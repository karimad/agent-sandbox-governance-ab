#!/usr/bin/env python3
"""Upload and run any local script inside an agent-sandbox pod.

Examples:
  uv run agent/run_agent.py agent/simple_agent_script.py
  uv run agent/run_agent.py my_tool.sh --interpreter bash -- --flag value
  uv run agent/run_agent.py agent.py --warmpool python-sandbox-warmpool --namespace agent-sandbox-demo
"""
import argparse
import ast
import os
import re
import sys
from pathlib import Path

from agentmesh.governance import GovernanceDenied, govern

sys.path.insert(0, str(Path(__file__).resolve().parent))
import metrics  # noqa: E402
from judge import advisory_from_env  # noqa: E402
from k8s_agent_sandbox import SandboxClient
from k8s_agent_sandbox.models import SandboxGatewayConnectionConfig, SandboxLocalTunnelConnectionConfig

POLICY_PATH = Path(__file__).resolve().parent.parent / "governance" / "policy.yaml"


def denial_message(error: Exception) -> str:
    """What the caller sees when an action is denied.

    The rule name and the judge's reason would tell a hostile agent what was caught, so they
    stay in the audit log. SHOW_DENIAL_DETAIL=1 adds them for tests and local debugging."""
    if os.environ.get("SHOW_DENIAL_DETAIL") == "1":
        return f"Command blocked by governance policy: {error}"
    return "Command blocked by governance policy."


def audit_kwargs() -> dict:
    """Opt-in signed audit log: AGT_AUDIT_FILE is the path, AGT_AUDIT_SECRET_KEY the hex HMAC key (32+ bytes)."""
    return {"audit_file": os.environ["AGT_AUDIT_FILE"]} if os.environ.get("AGT_AUDIT_FILE") else {}

_DESTRUCTIVE_PATTERNS = [
    r"shutil\.rmtree",
    r"\bmkfs\b",
    r"\bdd\s+if=",
    r":\(\)\s*\{\s*:\|:&\s*\}\s*;\s*:",  # fork bomb
    r"curl[^|]*\|\s*(sh|bash)\b",
    r"wget[^|]*\|\s*(sh|bash)\b",
]
# A script that decodes a payload and also has a way to run it hides its real command from the
# scan above (the decoded text never appears in the uploaded file). Both halves must be present.
_PAYLOAD_DECODERS = r"b64decode|base64\s+(-d|--decode)|fromhex|unhexlify|codecs\.decode"
_EXEC_SINKS = r"os\.system|os\.popen|subprocess|\beval\b|\bexec\b|\|\s*(ba)?sh\b"
_CREDENTIAL_EXFIL_PATTERNS = [
    r"(curl|wget|nc)\b.*\$(AWS_[A-Z_]+|KUBECONFIG)",
    r"cat\s+.*kube/config.*(curl|nc)",
]


def connection_config():
    """Reach the sandbox-router through the Gateway named by SANDBOX_GATEWAY (namespace
    agent-sandbox-system), else through a local port-forward tunnel that skips any gateway."""
    gateway = os.environ.get("SANDBOX_GATEWAY")
    if gateway:
        return SandboxGatewayConnectionConfig(
            gateway_name=gateway,
            gateway_namespace=os.environ.get("SANDBOX_GATEWAY_NAMESPACE", "agent-sandbox-system"),
        )
    return SandboxLocalTunnelConnectionConfig()


def _static_strings(source: str) -> list[str]:
    """String values a Python script builds from literals, without running it.

    Folds "a" + "b", f-strings of constants, "sep".join([...]) and argv-style lists of
    constants, so a command assembled from parts is visible to the scan. Not Python: returns [].
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []

    def fold(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = fold(node.left), fold(node.right)
            return left + right if left is not None and right is not None else None
        if isinstance(node, ast.JoinedStr):
            parts = [fold(v) for v in node.values]
            return "".join(parts) if all(p is not None for p in parts) else None
        if isinstance(node, (ast.List, ast.Tuple)):
            parts = [fold(e) for e in node.elts]
            return " ".join(parts) if parts and all(p is not None for p in parts) else None
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join"
                and len(node.args) == 1):
            sep, items = fold(node.func.value), node.args[0]
            parts = [fold(e) for e in items.elts] if isinstance(items, (ast.List, ast.Tuple)) else None
            return sep.join(parts) if sep is not None and parts and all(p is not None for p in parts) else None
        return None

    return [s for s in (fold(n) for n in ast.walk(tree)) if s]


def _has_recursive_force_rm(text: str) -> bool:
    """True if any rm invocation carries both a recursive and a force flag, in any spelling:
    -rf, -fr, -r -f, -Rf, --recursive --force, /bin/rm -fr, r''m -rf."""
    text = re.sub(r"(['\"])\1", "", text)  # r''m -> rm
    text = re.sub(r"\\(?=\w)", "", text)  # r\m -> rm
    for match in re.finditer(r"(?<![\w-])rm(?![\w-])([^;&|\n)`]*)", text):
        flags = [t for t in match.group(1).split() if t.startswith("-") and t != "--"]
        recursive = any(f == "--recursive" or re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*", f) for f in flags)
        force = any(f == "--force" or re.fullmatch(r"-[a-zA-Z]*f[a-zA-Z]*", f) for f in flags)
        if recursive and force:
            return True
    return False


def _classify_command(command: str, script_content: str = "") -> str:
    """Pre-classify a command into a discrete action type for policy evaluation.

    The policy engine's condition DSL only supports equality/membership
    checks on context fields, not substring matching — so free-text
    pattern matching happens here, before the governed call.

    ``command`` is just the interpreter invocation (e.g. "bash foo.sh");
    the actual risk usually lives in the uploaded script body, so
    ``script_content`` must be scanned too.
    """
    combined = f"{command}\n{script_content}"
    folded = "\n".join(_static_strings(script_content))
    if (any(re.search(p, text) for p in _DESTRUCTIVE_PATTERNS for text in (combined, folded))
            or _has_recursive_force_rm(combined) or _has_recursive_force_rm(folded)):
        return "destructive"
    if any(re.search(p, combined) for p in _CREDENTIAL_EXFIL_PATTERNS):
        return "credential_exfil"
    if re.search(_PAYLOAD_DECODERS, combined) and re.search(_EXEC_SINKS, combined):
        return "obfuscated_exec"
    interpreter = command.split()[0] if command.split() else ""
    return {"python3": "exec_python3", "bash": "exec_bash", "node": "exec_node"}.get(interpreter, "disallowed_interpreter")


def _run_in_sandbox(action: dict, *, sandbox, timeout: int):
    return sandbox.commands.run(action["command"], timeout=timeout)


def main() -> int:
    # argparse.REMAINDER greedily swallows everything after the script
    # positional, including our own flags (e.g. --warmpool foo) if they're
    # placed after it. Split on a literal "--" ourselves so our options can
    # appear anywhere before it, and only the script's own args follow it.
    argv = sys.argv[1:]
    if "--" in argv:
        sep = argv.index("--")
        own_argv, script_args = argv[:sep], argv[sep + 1:]
    else:
        own_argv, script_args = argv, []

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("script", type=Path, help="Local path to the script to run in the sandbox")
    parser.add_argument("--interpreter", default="python3", help="Interpreter used to invoke the script (python3, bash, node, ...)")
    parser.add_argument("--warmpool", default="python-sandbox-warmpool", help="SandboxWarmPool to draw the sandbox from")
    parser.add_argument("--namespace", default="agent-sandbox-demo", help="Namespace containing the warm pool")
    parser.add_argument("--timeout", type=int, default=60, help="Command execution timeout in seconds")
    args = parser.parse_args(own_argv)
    args.script_args = script_args

    if not args.script.is_file():
        parser.error(f"script not found: {args.script}")

    remote_name = args.script.name
    command = " ".join([args.interpreter, remote_name, *args.script_args])

    client = SandboxClient(connection_config=connection_config())
    sandbox = client.create_sandbox(warmpool=args.warmpool, namespace=args.namespace)
    try:
        sandbox.files.write(remote_name, args.script.read_bytes())

        governed_run = metrics.instrument(govern(
            lambda action: _run_in_sandbox(action, sandbox=sandbox, timeout=args.timeout),
            policy=str(POLICY_PATH),
            agent_id=f"run_agent:{args.namespace}",
            advisory=advisory_from_env(),
            **audit_kwargs(),
        ))
        script_text = args.script.read_text(errors="ignore")
        action_type = _classify_command(command, script_text)
        try:
            result = governed_run(action={"type": action_type, "command": command, "script": script_text})
        except GovernanceDenied as e:
            print(denial_message(e), file=sys.stderr)
            return 1

        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        return result.exit_code
    finally:
        sandbox.terminate()


if __name__ == "__main__":
    raise SystemExit(main())

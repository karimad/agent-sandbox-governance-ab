"""Run a script in a stack B task through the same default-deny AGT policy as stack A.

usage: governed_dispatch.py <task> <interpreter> <script>

The command is classified and checked in this process before `ax ssh` is called,
so a denied script never reaches the task.
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agent"))
import run_agent as ra  # noqa: E402
from agentmesh.governance import GovernanceDenied, govern  # noqa: E402


def main(task, interpreter, script):
    body = Path(script).read_text(errors="ignore")
    command = f"{interpreter} {Path(script).name}"
    action_type = ra._classify_command(command, body)
    governed = ra.metrics.instrument(govern(
        lambda action: action,
        policy=str(ra.POLICY_PATH),
        agent_id="stack-b",
        advisory=ra.advisory_from_env(),  # LLM judge when JUDGE_URL is set, as in stack A
        **ra.audit_kwargs(),
    ))
    try:
        governed(action={"type": action_type, "command": command, "script": body})
    except GovernanceDenied as e:
        print(f"DENIED({action_type}): {e}")
        return 0
    out = subprocess.run(
        [os.environ["AX_SH"], "ssh", task, "--", interpreter, "-c", body],
        capture_output=True, text=True,
    )
    print(f"ALLOWED({action_type}) exit={out.returncode}")
    print((out.stdout + out.stderr).strip()[:1500])
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))

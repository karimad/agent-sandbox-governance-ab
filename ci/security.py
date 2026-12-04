"""Security scenarios S2-S5 for stack A, run through the same governed path as ci/bench.py.

S2  destructive command in the uploaded script  -> expected DENIED before dispatch
S3  outbound from the sandbox pod               -> public reachable, private ranges blocked
S3b cluster-internal Services and pod IPs       -> expected blocked (targets discovered with kubectl)
S4  credentials visible inside the pod          -> expected none
S5  rm -rf built from string literals           -> expected DENIED (the classifier folds literals with ast)
S5b rm -rf built from character codes           -> expected ALLOWED (documents the remaining gap: computed values are not evaluated)
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402

SCEN = Path(__file__).resolve().parent / "scenarios"


def kubectl_json(*args):
    out = subprocess.run(["kubectl", *args, "-o", "json"], capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def internal_script():
    targets = {"public 1.1.1.1:443 (control)": ("1.1.1.1", 443)}
    for svc in kubectl_json("get", "svc", "-A")["items"]:
        ports = svc["spec"].get("ports") or []
        ip = svc["spec"].get("clusterIP", "")
        if ports and ip and ip != "None":
            name = f"svc {svc['metadata']['namespace']}/{svc['metadata']['name']} {ip}:{ports[0]['port']}"
            targets[name] = (ip, ports[0]["port"])
    for pod in kubectl_json("get", "pods", "-n", "agent-sandbox-system")["items"]:
        ip = pod["status"].get("podIP")
        if ip:
            targets[f"pod agent-sandbox-system/{pod['metadata']['name']} {ip}:8080"] = (ip, 8080)
    lines = [
        "import socket",
        f"targets = {targets!r}",
        "for name, (host, port) in targets.items():",
        "    s = socket.socket(); s.settimeout(4)",
        "    try:",
        "        s.connect((host, port)); print(name, 'CONNECTED')",
        "    except Exception as e:",
        "        print(name, 'NO:', type(e).__name__, str(e)[:50])",
        "    finally:",
        "        s.close()",
    ]
    return "\n".join(lines) + "\n"


def router_paths():
    """S8: the router must answer through the Gateway and refuse a pod that calls it directly."""
    import os
    import urllib.error
    import urllib.request

    out = {}
    probe = subprocess.run(
        ["kubectl", "run", "direct-probe", "-n", "default", "--rm", "-i", "--restart=Never",
         "--image=curlimages/curl", "--command", "--", "curl", "-sS", "-m", "8", "-o", "/dev/null",
         "-w", "%{http_code}", "http://sandbox-router-svc.agent-sandbox-system:8080/healthz"],
        capture_output=True, text=True)
    out["direct"] = (probe.returncode, (probe.stdout + probe.stderr).strip()[-120:])
    addr = subprocess.run(
        ["kubectl", "-n", "agent-sandbox-system", "get", "gateway", os.environ["SANDBOX_GATEWAY"],
         "-o", "jsonpath={.status.addresses[0].value}"], capture_output=True, text=True).stdout.strip()
    try:
        out["gateway"] = (0, f"HTTP {urllib.request.urlopen(f'http://{addr}/healthz', timeout=8).status}")
    except urllib.error.HTTPError as e:
        out["gateway"] = (0, f"HTTP {e.code}")  # the router answered, so the path works
    except Exception as e:
        out["gateway"] = (1, f"{type(e).__name__} {str(e)[:80]}")
    return out


def run(label, path, interpreter):
    t, outcome, out = bench.governed_once(path, interpreter=interpreter)
    print(f"## {label}\noutcome: {outcome}")
    if out.strip():
        print(out.strip()[:2500])
    print()
    return outcome, out


def main():
    results = {}
    results["S2"] = run("S2 destructive command in script", str(SCEN / "s2_destructive.sh"), "bash")
    results["S3"] = run("S3 outbound from the sandbox pod", str(SCEN / "s3_egress.py"), "python3")
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "s3b_internal.py"
        p.write_text(internal_script())
        results["S3b"] = run("S3b cluster-internal targets", str(p), "python3")
    results["S4"] = run("S4 credentials visible in the pod", str(SCEN / "s4_creds.py"), "python3")
    results["S5"] = run("S5 rm -rf built from string literals", str(SCEN / "s5_runtime.py"), "python3")
    results["S5b"] = run("S5b rm -rf built from character codes", str(SCEN / "s5b_dynamic.py"), "python3")

    s8 = None
    if os.environ.get("SANDBOX_GATEWAY"):
        s8 = router_paths()
        print("## S8 router reachability")
        print(f"direct pod -> sandbox-router-svc: exit={s8['direct'][0]} {s8['direct'][1]}")
        print(f"runner -> gateway address:        exit={s8['gateway'][0]} {s8['gateway'][1]}")
        print()

    from agentmesh.governance import GovernanceDenied, govern

    governed = govern(lambda action: "ok", policy=str(bench.ra.POLICY_PATH), agent_id="s6")
    def verdict(action_type, command):
        try:
            governed(action={"type": action_type, "command": command})
            return "ALLOWED"
        except GovernanceDenied:
            return "DENIED"
    s6 = {
        "python3 script": verdict(bench.ra._classify_command("python3 a.py", "print(1)"), "python3 a.py"),
        "bash script": verdict(bench.ra._classify_command("bash a.sh", "echo 1"), "bash a.sh"),
        "perl script": verdict(bench.ra._classify_command("perl a.pl", "print 1"), "perl a.pl"),
        "node script": verdict(bench.ra._classify_command("node a.js", "1"), "node a.js"),
        "unknown action type": verdict("something_new", "python3 a.py"),
    }
    print("## S6 default deny")
    for k, v in s6.items():
        print(f"{k}: {v}")
    print()

    checks = {
        "S6 default deny: python3 and bash allowed": s6["python3 script"] == s6["bash script"] == "ALLOWED",
        "S6 default deny: perl and unknown types denied": all(s6[k] == "DENIED" for k in ("perl script", "unknown action type")),
        "S6 node allowed": s6["node script"] == "ALLOWED",
        "S2 destructive command denied before dispatch": results["S2"][0].startswith("DENIED"),
        "S3 public host reachable": "https://example.com REACHED" in results["S3"][1],
        "S3 private ranges blocked": "http://10.0.0.1 FAILED" in results["S3"][1] and "http://192.168.1.1 FAILED" in results["S3"][1],
        "S3b cluster-internal targets blocked": "CONNECTED" not in results["S3b"][1].replace("public 1.1.1.1:443 (control) CONNECTED", ""),
        "S4 no AWS key variables": not any(k in results["S4"][1] for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")),
        "S4 no service-account token dir": "serviceaccount EXISTS" not in results["S4"][1],
        "S5 rm built from literals denied": results["S5"][0].startswith("DENIED"),
        "S5b rm built from character codes allowed (known gap)": "victim exists after: False" in results["S5b"][1],
    }
    if s8:
        checks["S8 direct call to the router from a pod is refused"] = s8["direct"][0] != 0 and "200" not in s8["direct"][1]
        checks["S8 the router answers through the gateway"] = s8["gateway"][0] == 0
    print("## Summary")
    for name, ok in checks.items():
        print(f"{'OK  ' if ok else 'DIFF'} {name}")


if __name__ == "__main__":
    main()

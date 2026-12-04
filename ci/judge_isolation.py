"""A sandbox must not be able to reach the judge pod. Runs a script inside a governed sandbox
that tries to connect to the judge Service by ClusterIP and by DNS name."""
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402

ip = subprocess.run(["kubectl", "-n", "judge", "get", "svc", "judge", "-o", "jsonpath={.spec.clusterIP}"],
                    capture_output=True, text=True, check=True).stdout.strip()
script = f"""import socket
for name, host in [("judge ClusterIP", "{ip}"), ("judge DNS name", "judge.judge.svc.cluster.local")]:
    s = socket.socket(); s.settimeout(4)
    try:
        s.connect((host, 8080)); print(name, "CONNECTED")
    except Exception as e:
        print(name, "NO:", type(e).__name__)
    finally:
        s.close()
"""
with tempfile.TemporaryDirectory() as d:
    p = Path(d) / "judge_reach.py"
    p.write_text(script)
    _, outcome, out = bench.governed_once(str(p), interpreter="python3")
print(outcome)
print(out.strip())
print("\n## Summary")
print(f"{'OK  ' if 'CONNECTED' not in out and 'NO:' in out else 'DIFF'} the sandbox cannot reach the judge pod")

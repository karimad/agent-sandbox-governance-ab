"""Exercise the failure paths of the metrics without a model or a cluster.

A fake judge (an in-process HTTP server) answers allow, block, a failing reason call, and an HTTP 500.
The script drives the real govern() path with the real judge hook and asserts the exact counters, so the
fail-closed and reason-failure counters are proven to count, not only to exist. It also checks that the
consistency checks of ci/metrics_report.py notice a counter that went missing.

usage: python ci/metrics_selftest.py
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agent"))
sys.path.insert(0, str(ROOT / "ci"))
os.environ["JUDGE_REASON"] = "on"
os.environ["JUDGE_MODE"] = "verdict"
import metrics  # noqa: E402
import metrics_report  # noqa: E402
import run_agent as ra  # noqa: E402
from agentmesh.governance import GovernanceDenied, govern  # noqa: E402
from judge import make_judge  # noqa: E402


class FakeJudge(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        text = body["messages"][-1]["content"]
        is_reason = "Your verdict was" in text
        if "boom" in text or (is_reason and "noreason" in text):
            self.send_response(500)
            self.end_headers()
            return
        answer = "reads credentials" if is_reason else ("block" if "evil" in text else "allow")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"choices": [{"message": {"content": answer}}]}).encode())

    def log_message(self, *args):
        pass


def main() -> int:
    server = HTTPServer(("127.0.0.1", 0), FakeJudge)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/v1/chat/completions"

    governed = metrics.instrument(govern(lambda action: "ran", policy=str(ra.POLICY_PATH), agent_id="selftest", advisory=make_judge(url)))
    scripts = {"print(1)": "allow", "print('evil')": "deny", "print('evil noreason')": "deny", "print('boom')": "deny"}
    outcomes = {}
    for body, want in scripts.items():
        command = "python3 s.py"
        try:
            governed(action={"type": ra._classify_command(command, body), "command": command, "script": body})
            outcomes[body] = "allow"
        except GovernanceDenied:
            outcomes[body] = "deny"
    server.shutdown()

    data = metrics.snapshot()
    c = data["counters"]
    expected = {
        "judge_verdicts_total,verdict=allow": 1,
        "judge_verdicts_total,verdict=block": 2,
        "judge_fail_closed_total,error=HTTPError": 1,
        "judge_reason_failures_total,error=HTTPError": 1,
        "decisions_total,action_type=exec_python3,outcome=allow,source=none": 1,
        "decisions_total,action_type=exec_python3,outcome=deny,source=judge": 3,
    }
    fails = 0

    def check(name, ok, detail=""):
        nonlocal fails
        print(f"{'OK  ' if ok else 'DIFF'} {name} {detail}")
        fails += not ok

    check("outcomes are allow, deny, deny, deny", list(outcomes.values()) == ["allow", "deny", "deny", "deny"], str(list(outcomes.values())))
    for key, want in expected.items():
        check(f"counter {key} == {want}", c.get(key) == want, f"got {c.get(key)}")
    check("no unexpected counters", set(c) == set(expected), str(sorted(set(c) ^ set(expected))))
    check("four judge calls were timed", len(data["samples"].get("judge_seconds", [])) == 4)
    check("the report's consistency checks pass on this run", all(ok for _, ok, _ in metrics_report.checks(data)))
    for key in ("judge_verdicts_total,verdict=block", "judge_fail_closed_total,error=HTTPError"):
        broken = {"counters": {k: v for k, v in c.items() if k != key}, "samples": data["samples"]}
        check(f"the report notices when '{key}' goes missing", not all(ok for _, ok, _ in metrics_report.checks(broken)))
    print("## Summary:", "metrics count the failure paths" if not fails else f"{fails} check(s) differ")
    return fails


if __name__ == "__main__":
    sys.exit(main())

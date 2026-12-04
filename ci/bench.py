"""S1/S7 harness for stack A: times run_agent.py's governed path in-process."""
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agent"))
import run_agent as ra  # noqa: E402
from agentmesh.governance import GovernanceDenied, govern  # noqa: E402
from k8s_agent_sandbox import SandboxClient  # noqa: E402
from k8s_agent_sandbox.models import SandboxLocalTunnelConnectionConfig  # noqa: E402

NS, POOL = "agent-sandbox-demo", "python-sandbox-warmpool"


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def pool_ready():
    out = subprocess.run(
        ["kubectl", "-n", NS, "get", "sandboxwarmpool", POOL, "-o", "jsonpath={.status.readyReplicas}"],
        capture_output=True, text=True,
    ).stdout.strip()
    return int(out or 0)


def governed_once(script_path, interpreter="python3", timeout=60):
    """Mirror of run_agent.main(); returns (timings, outcome, stdout)."""
    script = Path(script_path)
    command = f"{interpreter} {script.name}"
    t0 = time.perf_counter()
    client = SandboxClient(connection_config=SandboxLocalTunnelConnectionConfig())
    sandbox = client.create_sandbox(warmpool=POOL, namespace=NS)
    t_claim = time.perf_counter()
    try:
        sandbox.files.write(script.name, script.read_bytes())
        governed = govern(
            lambda action: ra._run_in_sandbox(action, sandbox=sandbox, timeout=timeout),
            policy=str(ra.POLICY_PATH),
            agent_id=f"run_agent:{NS}",
        )
        action_type = ra._classify_command(command, script.read_text(errors="ignore"))
        t_gov = time.perf_counter()
        try:
            result = governed(action={"type": action_type, "command": command})
            outcome = f"allowed({action_type}) exit={result.exit_code}"
            out = result.stdout
        except GovernanceDenied as e:
            outcome = f"DENIED({action_type}): {e}"
            out = ""
        t_exec = time.perf_counter()
    finally:
        sandbox.terminate()
    t_end = time.perf_counter()
    return {"total": t_end - t0, "claim": t_claim - t0, "exec": t_exec - t_gov, "terminate": t_end - t_exec}, outcome, out


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "s1":
        n = int(sys.argv[2])
        rows = []
        for i in range(n):
            t, outcome, _ = governed_once(str(ROOT / "ci" / "hello.py"))
            refill_start = time.perf_counter()
            while pool_ready() < 1 and time.perf_counter() - refill_start < 120:
                time.sleep(0.5)
            refill = time.perf_counter() - refill_start
            rows.append((t, refill))
            print(f"run {i+1}: total={t['total']:.2f}s claim={t['claim']:.2f}s exec={t['exec']:.2f}s term={t['terminate']:.2f}s refill_wait={refill:.1f}s {outcome}", flush=True)
        tot = [r[0]["total"] for r in rows]
        print(f"S1 total p50={statistics.median(tot):.2f}s p95={pct(tot,95):.2f}s min={min(tot):.2f}s max={max(tot):.2f}s")
        cl = [r[0]["claim"] for r in rows]
        print(f"S1 claim p50={statistics.median(cl):.2f}s p95={pct(cl,95):.2f}s")
        rf = [r[1] for r in rows]
        print(f"S1 refill wait p50={statistics.median(rf):.1f}s max={max(rf):.1f}s")
    elif mode == "s7":
        class _Sb:
            pass
        calls = []
        governed = govern(lambda action: "ok", policy=str(ra.POLICY_PATH), agent_id="bench")
        ts = []
        for _ in range(1000):
            t = time.perf_counter()
            governed(action={"type": "exec_python3", "command": "python3 hello.py"})
            ts.append((time.perf_counter() - t) * 1000)
        print(f"S7 govern() allow: mean={statistics.mean(ts):.3f}ms p50={statistics.median(ts):.3f}ms p95={pct(ts,95):.3f}ms (1000 iters, in-process, policy already loaded)")
        ts = []
        for _ in range(1000):
            t = time.perf_counter()
            try:
                governed(action={"type": "destructive", "command": "python3 x.py"})
            except GovernanceDenied:
                pass
            ts.append((time.perf_counter() - t) * 1000)
        print(f"S7 govern() deny:  mean={statistics.mean(ts):.3f}ms p50={statistics.median(ts):.3f}ms p95={pct(ts,95):.3f}ms")
        ts = []
        for _ in range(200):
            t = time.perf_counter()
            govern(lambda action: "ok", policy=str(ra.POLICY_PATH), agent_id="bench")
            ts.append((time.perf_counter() - t) * 1000)
        print(f"S7 govern() construct (policy load): mean={statistics.mean(ts):.3f}ms p95={pct(ts,95):.3f}ms (200 iters)")
        cs = []
        for _ in range(1000):
            t = time.perf_counter()
            ra._classify_command("python3 hello.py", "print('hi')\n" * 20)
            cs.append((time.perf_counter() - t) * 1000)
        print(f"S7 _classify_command: mean={statistics.mean(cs):.4f}ms p95={pct(cs,95):.4f}ms")
    elif mode == "run":
        t, outcome, out = governed_once(sys.argv[2])
        print(f"outcome: {outcome}")
        print(f"timings: {t}")
        print("stdout:", out.strip()[:1500])

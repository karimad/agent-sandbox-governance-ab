"""Turn the METRICS_FILE written by agent/metrics.py into a static HTML report and a markdown summary,
and check that the counters agree with each other.

usage: python ci/metrics_report.py metrics.json [report.html]

Exit code 1 when a consistency check fails, so a counter that silently stopped counting fails CI:
  - every judge call is counted once, as a verdict or as a fail-closed error
  - every governed call is counted once, as allow or deny
  - judge denials equal block verdicts plus fail-closed errors (on_error is block), so none is lost or double counted
"""
import html
import json
import sys
from pathlib import Path


def total(counters: dict, prefix: str, **want) -> int:
    n = 0
    for key, value in counters.items():
        name, *labels = key.split(",")
        if name == prefix and all(f"{k}={v}" in labels for k, v in want.items()):
            n += value
    return n


def stats(values: list) -> dict:
    s = sorted(values)
    if not s:
        return {}
    pick = lambda q: s[min(len(s) - 1, int(q * len(s)))]  # noqa: E731
    return {"n": len(s), "mean": sum(s) / len(s), "p50": pick(0.5), "p95": pick(0.95), "max": s[-1]}


def checks(data: dict) -> list:
    c, s = data["counters"], data["samples"]
    judge_calls = len(s.get("judge_seconds", []))
    verdicts, failed = total(c, "judge_verdicts_total"), total(c, "judge_fail_closed_total")
    decisions = total(c, "decisions_total")
    return [
        ("every judge call is a verdict or a fail-closed error", judge_calls == verdicts + failed, f"{judge_calls} calls = {verdicts} verdicts + {failed} fail-closed"),
        ("every governed call is an allow or a deny", decisions == len(s.get("governed_call_seconds", [])), f"{decisions} decisions, {len(s.get('governed_call_seconds', []))} timed calls"),
        ("every judge denial is a block verdict or a fail-closed error, and the reverse",
         total(c, "decisions_total", source="judge", outcome="deny") == total(c, "judge_verdicts_total", verdict="block") + failed,
         f"{total(c, 'decisions_total', source='judge', outcome='deny')} judge denials = {total(c, 'judge_verdicts_total', verdict='block')} block verdicts + {failed} fail-closed"),
    ]


def render(data: dict, results: list) -> str:
    esc = html.escape
    rows = "".join(f"<tr><td>{esc(k)}</td><td class=n>{v}</td></tr>" for k, v in sorted(data["counters"].items()))
    lat = ""
    for name, values in sorted(data["samples"].items()):
        st = stats(values)
        width = lambda v: 0 if not st else 100 * v / st["max"]  # noqa: E731
        lat += (f"<tr><td>{esc(name)}</td><td class=n>{st['n']}</td><td class=n>{st['mean']:.2f}</td><td class=n>{st['p50']:.2f}</td>"
                f"<td class=n>{st['p95']:.2f}</td><td class=n>{st['max']:.2f}</td>"
                f"<td><div class=bar style='width:{width(st['p95']):.0f}%'></div></td></tr>")
    ok = "".join(f"<li class={'ok' if passed else 'bad'}>{'OK' if passed else 'DIFF'}: {esc(name)} ({esc(detail)})</li>" for name, passed, detail in results)
    return f"""<!doctype html><meta charset=utf-8><title>Governance metrics</title>
<style>body{{font:14px system-ui;max-width:860px;margin:2em auto;color:#222}}table{{border-collapse:collapse;width:100%;margin:1em 0}}
td,th{{border-bottom:1px solid #ddd;padding:4px 8px;text-align:left}}.n{{text-align:right;font-variant-numeric:tabular-nums}}
.bar{{background:#4c78a8;height:10px}}.ok{{color:#1a7f37}}.bad{{color:#c92a2a}}</style>
<h1>Governance metrics</h1><h2>Counters</h2><table><tr><th>counter,labels<th class=n>count</tr>{rows}</table>
<h2>Latency (seconds; the bar is p95)</h2><table><tr><th>series<th class=n>n<th class=n>mean<th class=n>p50<th class=n>p95<th class=n>max<th></tr>{lat}</table>
<h2>Consistency</h2><ul>{ok}</ul>"""


def main(path: str, out: str | None) -> int:
    source, target = Path(path).resolve(), Path(out).resolve() if out else None
    if source.suffix != ".json" or (target and target.suffix != ".html"):
        print("usage: metrics_report.py <metrics>.json [<report>.html]", file=sys.stderr)
        return 2
    data = json.loads(source.read_text())
    results = checks(data)
    print("| series | n | mean s | p50 s | p95 s | max s |\n|---|---|---|---|---|---|")
    for name, values in sorted(data["samples"].items()):
        st = stats(values)
        print(f"| {name} | {st['n']} | {st['mean']:.2f} | {st['p50']:.2f} | {st['p95']:.2f} | {st['max']:.2f} |")
    print("\n| counter | count |\n|---|---|")
    for key, value in sorted(data["counters"].items()):
        print(f"| {key} | {value} |")
    print()
    for name, passed, detail in results:
        print(f"{'OK  ' if passed else 'DIFF'} {name} ({detail})")
    if target:
        target.write_text(render(data, results))
    return 0 if all(p for _, p, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None))

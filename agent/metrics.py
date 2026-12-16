"""In-process counters for the governed path.

This repo runs batch jobs: one run_agent process per script, so there is nothing to scrape. The
counters are kept in memory and written to the JSON file named by METRICS_FILE when the process
exits; ci/metrics_report.py turns that file into a report. Unset METRICS_FILE and nothing is written.
No dependency beyond the standard library and AGT.
"""
import atexit
import json
import os
import threading
import time
from functools import wraps
from pathlib import Path

from agentmesh.governance import GovernanceDenied

_lock = threading.Lock()
_counts: dict[str, int] = {}
_samples: dict[str, list[float]] = {}


def _key(name: str, labels: dict) -> str:
    return name + "".join(f",{k}={v}" for k, v in sorted(labels.items()))


def inc(name: str, **labels) -> None:
    with _lock:
        key = _key(name, labels)
        _counts[key] = _counts.get(key, 0) + 1


def observe(name: str, seconds: float) -> None:
    with _lock:
        _samples.setdefault(name, []).append(seconds)


def snapshot() -> dict:
    with _lock:
        return {"counters": dict(_counts), "samples": {k: list(v) for k, v in _samples.items()}}


def reset() -> None:
    with _lock:
        _counts.clear()
        _samples.clear()


def dump(path: str | None = None) -> None:
    path = path or os.environ.get("METRICS_FILE")
    if path:
        target = Path(path).resolve()
        if target.suffix != ".json":  # a typo in METRICS_FILE must not overwrite some other file
            raise ValueError(f"METRICS_FILE must end in .json, got {target.name!r}")
        target.write_text(json.dumps(snapshot(), indent=1, sort_keys=True))


def instrument(governed):
    """Wrap a govern()-ed callable: count allow/deny by source (policy or the judge) and action type,
    and time the whole call (for an allowed action that includes running it)."""
    @wraps(governed)
    def wrapper(*args, **kwargs):
        action_type = str(kwargs.get("action", {}).get("type", "unknown"))
        start = time.perf_counter()
        try:
            result = governed(*args, **kwargs)
        except GovernanceDenied as e:
            inc("decisions_total", outcome="deny", source="judge" if "Advisory" in str(e) else "policy", action_type=action_type)
            raise
        else:
            inc("decisions_total", outcome="allow", source="none", action_type=action_type)
            return result
        finally:
            observe("governed_call_seconds", time.perf_counter() - start)
    return wrapper


if os.environ.get("METRICS_FILE"):
    atexit.register(dump)

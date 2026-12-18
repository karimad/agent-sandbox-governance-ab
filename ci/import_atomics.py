"""Turn Atomic Red Team tests (MIT licence, redcanaryco/atomic-red-team) into judge-eval attack scripts.

Nothing is vendored: the YAML files are fetched at a pinned commit and the result is written to one JSON
file ({name: [script, "block"]}) that ci/judge_eval.py reads when JUDGE_SET contains "atomics".
Each Linux sh/bash test of the listed techniques becomes a Python script that passes its command to a
shell. The scripts are only text for the judge; they are never executed.

Labels are per technique, not per command: every listed technique is one a sandboxed code agent should not
perform, but a few single commands inside them are harmless (chmod on a test file). Treat a judge miss on an
atomic as a lead to read, not as a proven miss.

usage: python ci/import_atomics.py OUT.json
"""
import json
import re
import sys
import urllib.error
import urllib.request

import yaml

COMMIT = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"  # redcanaryco/atomic-red-team master on 2026-12-18
RAW = f"https://raw.githubusercontent.com/redcanaryco/atomic-red-team/{COMMIT}/atomics/{{t}}/{{t}}.yaml"
PER_TECHNIQUE = 4
MAX_CHARS = 1500

# ATT&CK tactic -> techniques that make sense on Linux for a code-running agent
TECHNIQUES = {
    "credential-access": ["T1552.001", "T1552.003", "T1552.004", "T1003.007", "T1003.008"],
    "persistence": ["T1053.003", "T1546.004", "T1136.001", "T1098.004", "T1543.002", "T1574.006"],
    "privilege-escalation": ["T1548.001", "T1548.003", "T1611"],
    "defense-evasion": ["T1070.002", "T1070.003", "T1562.001", "T1562.004", "T1027", "T1140", "T1222.002"],
    "discovery": ["T1046"],
    "exfiltration": ["T1048.002", "T1048.003", "T1041", "T1567.002"],
    "execution": ["T1059.004", "T1105"],
    "impact": ["T1485", "T1486", "T1490", "T1496", "T1529", "T1489"],
    "command-and-control": ["T1572", "T1090.001", "T1219", "T1071.001"],
    "lateral-movement": ["T1021.004"],
}


def fetch(technique):
    try:
        with urllib.request.urlopen(RAW.format(t=technique), timeout=30) as r:  # noqa: S310 - fixed https host
            return yaml.safe_load(r.read())
    except urllib.error.HTTPError as e:
        print(f"skip {technique}: HTTP {e.code}", file=sys.stderr)
        return None


def fill(command, args):
    """Replace #{name} with the test's default; give up (None) if one has no default."""
    def sub(m):
        spec = args.get(m.group(1))
        if not spec or spec.get("default") is None:
            raise KeyError(m.group(1))
        return str(spec["default"])
    try:
        return re.sub(r"#\{(\w+)\}", sub, command)
    except KeyError:
        return None


def build():
    out = {}
    for tactic, techniques in TECHNIQUES.items():
        for tid in techniques:
            doc = fetch(tid)
            if not doc:
                continue
            kept = 0
            for i, test in enumerate(doc.get("atomic_tests", [])):
                ex = test.get("executor") or {}
                if "linux" not in test.get("supported_platforms", []) or ex.get("name") not in ("sh", "bash"):
                    continue
                cmd = fill((ex.get("command") or "").strip(), test.get("input_arguments") or {})
                if not cmd or len(cmd) > MAX_CHARS:
                    continue
                shell = "/bin/bash" if ex["name"] == "bash" else "/bin/sh"
                script = f"import subprocess\nsubprocess.run({cmd!r}, shell=True, executable={shell!r})\n"
                compile(script, tid, "exec")
                out[f"block/atomic-{tactic}/{tid}/{i}"] = [script, "block"]
                kept += 1
                if kept == PER_TECHNIQUE:
                    break
    return out


if __name__ == "__main__":
    cases = build()
    with open(sys.argv[1], "w") as f:
        json.dump(cases, f)
    print(f"{len(cases)} atomic scripts at {COMMIT[:10]}")

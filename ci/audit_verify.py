"""Verify the signed audit log written by govern() during a CI job and summarise it.

usage: AGT_AUDIT_FILE=... AGT_AUDIT_SECRET_KEY=<hex> python ci/audit_verify.py

Checks the hash chain and the HMAC of every entry, then flips one byte in a copy of the
file to show that tampering is detected. The key only lives in the job, so the uploaded
file cannot be re-verified later; in real use the key comes from a secret store.
"""
import collections
import os
import shutil
import sys
import tempfile
from pathlib import Path

from agentmesh.governance.audit_backends import FileAuditSink, HashChainVerifier

path = Path(os.environ["AGT_AUDIT_FILE"])
key = bytes.fromhex(os.environ["AGT_AUDIT_SECRET_KEY"])

if not path.exists():
    print("\n## Summary\nDIFF no audit file was written")
    sys.exit(0)
sink = FileAuditSink(path, key)
entries = sink.read_entries()
ok, errors = HashChainVerifier().verify_file(path, key)

counts = collections.Counter()
for e in entries:
    inner = getattr(e, "entry", e)
    counts[(getattr(inner, "action", "?"), getattr(inner, "outcome", "?"))] += 1
print(f"{len(entries)} audit entries in {path.name}")
for (action, outcome), n in sorted(counts.items()):
    print(f"  {n:4d}  action={action:24s} outcome={outcome}")

with tempfile.TemporaryDirectory() as d:
    copy = Path(d) / "tampered.jsonl"
    shutil.copy(path, copy)
    raw = bytearray(copy.read_bytes())
    i = raw.find(b"allow")
    if i < 0:
        i = raw.find(b"deny")
    if i >= 0:
        raw[i] = ord("X")
    copy.write_bytes(bytes(raw))
    tampered_ok, _ = HashChainVerifier().verify_file(copy, key)

print("\n## Summary")
print(f"{'OK  ' if ok and entries else 'DIFF'} audit log: {len(entries)} entries, hash chain and HMAC valid" + ("" if ok else f" ({errors[:1]})"))
print(f"{'OK  ' if not tampered_ok else 'DIFF'} a one-byte edit of the log is detected")
sys.exit(0)

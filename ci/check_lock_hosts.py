"""Fail if uv.lock or pyproject.toml point at any host other than public PyPI and GitHub.

A lock made behind a private mirror records the mirror's URL for every package. This repo is public,
so such a lock must never be pushed. Usage: python ci/check_lock_hosts.py [file ...]
(default: uv.lock pyproject.toml). Exit 1 and list each offending line on a mismatch.
"""
import re
import sys
from urllib.parse import urlsplit

ALLOWED = {"pypi.org", "files.pythonhosted.org", "github.com"}
URL = re.compile(r"""(?:git\+)?https?://[^\s"')\]]+""")
DEFAULT_FILES = ["uv.lock", "pyproject.toml"]


def offenders(lines):
    """Yield (line_number, host) for each URL whose host is not allowed."""
    for n, line in enumerate(lines, 1):
        for url in URL.findall(line):
            host = urlsplit(url.removeprefix("git+")).hostname or ""
            if host not in ALLOWED:
                yield n, host


def main(paths):
    bad = 0
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            for n, host in offenders(fh.read().splitlines()):
                print(f"DIFF  {path}:{n}: host '{host}' is not one of {sorted(ALLOWED)}")
                bad += 1
    if bad:
        print(f"## Summary: {bad} URL(s) outside the allowed hosts")
        return 1
    print(f"OK    every URL in {', '.join(paths)} is on {sorted(ALLOWED)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or DEFAULT_FILES))

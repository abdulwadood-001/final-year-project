"""
HoneyBot-IoT — code integrity of the honeypot containers (FR-SD-06, NFR-S-06).

At image build time `python -m common.integrity --write` stores the SHA-256 of every file
under /app in /app/INTEGRITY.json (inside the read-only image). At start-up, and every
hour while running, each service compares the files with that manifest. A mismatch means
the container is not the clean image any more: the service logs it and exits with code
4, so Docker restarts it – and deploy/integrity.sh recreates such a container from the
image ("redeployment from clean images").

    python -m common.integrity --write      # build time
    python -m common.integrity --check      # exit 0 = clean
"""

import hashlib
import json
import logging
import os
import sys
import threading
import time

log = logging.getLogger("integrity")
ROOT = os.environ.get("INTEGRITY_ROOT", "/app")
MANIFEST = os.path.join(ROOT, "INTEGRITY.json")
SKIP_DIRS = {"data", "captures", "__pycache__", "geoip"}


def _files(root):
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            if f.endswith((".pyc",)) or f == "INTEGRITY.json":
                continue
            yield os.path.join(d, f)


def compute(root=ROOT):
    out = {}
    for p in _files(root):
        with open(p, "rb") as f:
            out[os.path.relpath(p, root).replace(os.sep, "/")] = hashlib.sha256(f.read()).hexdigest()
    return out


def check(root=ROOT, manifest=None):
    """List of problems; empty = clean (or no manifest, e.g. a developer checkout)."""
    path = manifest or os.path.join(root, "INTEGRITY.json")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        want = json.load(f)
    have = compute(root)
    problems = [f"changed: {p}" for p, h in want.items() if p in have and have[p] != h]
    problems += [f"missing: {p}" for p in want if p not in have]
    problems += [f"added: {p}" for p in have if p not in want]
    return problems


def guard(interval=3600):
    """Check now and then periodically; exit(4) on a mismatch."""
    bad = check()
    if bad:
        log.critical("code integrity check FAILED (%d): %s", len(bad), "; ".join(bad[:5]))
        os._exit(4)

    def loop():
        while True:
            time.sleep(interval)
            b = check()
            if b:
                log.critical("code changed while running (%d): %s", len(b), "; ".join(b[:5]))
                os._exit(4)
    threading.Thread(target=loop, daemon=True, name="integrity").start()


if __name__ == "__main__":
    if "--write" in sys.argv:
        m = compute()
        with open(MANIFEST, "w", encoding="utf-8") as f:
            json.dump(m, f, indent=0, sort_keys=True)
        print(f"integrity manifest: {len(m)} files")
    else:
        problems = check()
        print("\n".join(problems) or "clean")
        sys.exit(1 if problems else 0)

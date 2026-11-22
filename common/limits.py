"""
HoneyBot-IoT — resource limits shared by the honeypots (NFR-P-01, FR-SM-04).

* ConnLimiter  : how many connections may be open in total and per source IP
* safe_grep    : pattern matching for the fake `grep` that cannot be used to hang
                 the honeypot (an attacker typed `grep '(a+)+$'` and Python's
                 backtracking regex engine froze the whole Telnet service in v0.7)
"""

import os
import re
import time
import threading
from collections import defaultdict

MAX_TOTAL = int(os.environ.get("MAX_CONN_TOTAL", 400))
MAX_PER_IP = int(os.environ.get("MAX_CONN_PER_IP", 40))


class ConnLimiter:
    def __init__(self, max_total=MAX_TOTAL, max_per_ip=MAX_PER_IP):
        self.max_total, self.max_per_ip = max_total, max_per_ip
        self._lock = threading.Lock()
        self._per_ip = defaultdict(int)
        self.total = 0

    def acquire(self, ip):
        """True if the connection may proceed. Every True needs one release()."""
        with self._lock:
            if self.total >= self.max_total or self._per_ip[ip] >= self.max_per_ip:
                if not self._per_ip[ip]:
                    del self._per_ip[ip]
                return False
            self.total += 1
            self._per_ip[ip] += 1
            return True

    def release(self, ip):
        with self._lock:
            self.total = max(0, self.total - 1)
            if self._per_ip.get(ip, 0) <= 1:
                self._per_ip.pop(ip, None)
            else:
                self._per_ip[ip] -= 1


# ── bounded grep ────────────────────────────────────────────────────────────
MAX_PATTERN, MAX_LINE, MAX_LINES, BUDGET_S = 128, 512, 2000, 0.5
# one atom (literal, escape or [class]) with at most one quantifier; no groups
_ATOM = re.compile(r"(?:\\[^\d]|\[\^?\]?[^\]]*\]|[^\\\[\](){}*+?|])([*+?]|\{\d{1,2}(?:,\d{0,2})?\})?")


def _simple_branch(branch):
    """True if the branch is a plain sequence of atoms with at most 2 quantifiers."""
    pos, quantifiers = 0, 0
    while pos < len(branch):
        m = _ATOM.match(branch, pos)
        if not m or m.end() == pos:
            return False
        quantifiers += bool(m.group(1))
        pos = m.end()
    return quantifiers <= 2


def compile_safe(pattern, ignore_case=False):
    """Return match(line) -> bool. Patterns outside the safe subset match literally."""
    flags = re.I if ignore_case else 0
    pattern = pattern[:MAX_PATTERN]
    branches = re.split(r"\\\||(?<!\\)\|", pattern)
    if all(_simple_branch(b) for b in branches):
        try:
            rx = re.compile("|".join(branches), flags)
            return lambda line: rx.search(line[:MAX_LINE]) is not None
        except re.error:
            pass
    literal = re.sub(r"[\\()*+?^$]", "", pattern)
    if ignore_case:
        literal = literal.lower()
        return lambda line: literal in line.lower()
    return lambda line: literal in line


def safe_grep(pattern, text, ignore_case=False, invert=False):
    match = compile_safe(pattern, ignore_case)
    end, out = time.monotonic() + BUDGET_S, []
    for line in text.splitlines()[:MAX_LINES]:
        if time.monotonic() > end:
            break
        if match(line) != invert:
            out.append(line)
    return out

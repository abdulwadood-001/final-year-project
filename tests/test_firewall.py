"""
HoneyBot-IoT — logic test of deploy/firewall.sh with an emulated iptables.

It checks which rules the script creates, repairs and removes. It does NOT replace the
test on a real Docker host (docs/TEST_REPORT.md), where packets are actually dropped.
"""
import os
import sys
import json
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASH = shutil.which("bash")
if BASH and "system32" in BASH.lower():        # WSL launcher, not a POSIX shell for Windows paths
    BASH = next((p for p in (r"C:\Program Files\Git\bin\bash.exe", r"D:\Git\bin\bash.exe") if os.path.exists(p)), None)
pytestmark = pytest.mark.skipif(not BASH, reason="no bash")

SHIM = r'''
import json, os, shlex, sys
DB = os.environ["FAKE_IPT"]
st = json.load(open(DB))
a = [x for x in sys.argv[1:] if x not in ("-w", "-n")]
op, rest = a[0], a[1:]
def save(): json.dump(st, open(DB, "w"))
chain = rest[0] if rest else None
if op in ("-S", "-L"):
    if chain not in st: sys.exit(1)
    if op == "-S":
        print("-N " + chain)
        for r in st[chain]: print("-A " + chain + " " + " ".join(x if " " not in x else '"%s"' % x for x in r))
elif op == "-N":
    if chain in st: sys.exit(1)
    st[chain] = []; save()
elif op == "-F":
    if chain not in st: sys.exit(1)
    st[chain] = []; save()
elif op == "-X":
    if st.get(chain) != []: sys.exit(1)
    del st[chain]; save()
elif op == "-A":
    st[chain].append(rest[1:]); save()
elif op == "-I":
    st[chain].insert(int(rest[1]) - 1, rest[2:]); save()
elif op == "-D":
    if chain not in st or rest[1:] not in st[chain]: sys.exit(1)
    st[chain].remove(rest[1:]); save()
else:
    sys.exit(2)
'''


def posix(p):
    p = str(p).replace("\\", "/")
    return f"/{p[0].lower()}{p[2:]}" if len(p) > 1 and p[1] == ":" else p


@pytest.fixture
def fw(tmp_path):
    (tmp_path / "shim.py").write_text(SHIM)
    db = tmp_path / "rules.json"
    foreign = ["-p", "tcp", "--dport", "22", "-j", "ACCEPT"]
    db.write_text(json.dumps({"DOCKER-USER": [["-j", "RETURN"]], "INPUT": [foreign]}))
    ipt = tmp_path / "iptables"
    ipt.write_bytes(f'#!/bin/sh\nexec "{posix(sys.executable)}" "{posix(tmp_path)}/shim.py" "$@"\n'.encode())
    os.chmod(ipt, 0o755)

    def run(cmd):
        r = subprocess.run([BASH, "-c", f'export PATH="{posix(tmp_path)}:$PATH"; exec bash "{posix(ROOT)}/deploy/firewall.sh" {cmd}'],
                           env=dict(os.environ, FAKE_IPT=str(db)), capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout + r.stderr
    return run, lambda: json.loads(db.read_text()), lambda s: db.write_text(json.dumps(s)), foreign


def test_apply_isolates_outbound_and_host(fw):
    run, rules, _, foreign = fw
    assert run("check")[0] != 0                         # nothing there yet: not isolated
    rc, out = run("apply")
    assert rc == 0, out
    st = rules()
    user = st["DOCKER-USER"]
    assert user[-1] == ["-j", "RETURN"] and user[4][-1] == "DROP" and "172.31.66.0/24" in user[4]
    assert [r[-1] if "LOG" not in r else "LOG" for r in user[:5]] == ["RETURN", "RETURN", "RETURN", "LOG", "DROP"]
    assert st["INPUT"][0][-1] == "HONEYBOT-INPUT" and st["INPUT"][1] == foreign     # ours first, theirs kept
    host = st["HONEYBOT-INPUT"]
    assert host[0][-1] == "RETURN" and "ESTABLISHED,RELATED" in host[0] and host[-1][-1] == "DROP"
    assert run("check")[0] == 0


def test_apply_is_idempotent_and_flush_is_clean(fw):
    run, rules, _, foreign = fw
    before = rules()
    run("apply")
    once = rules()
    run("apply")
    assert rules() == once
    assert run("flush")[0] == 0
    assert rules() == before


@pytest.mark.parametrize("damage", ["host_drop", "input_jump", "jump_not_first", "user_drop"])
def test_damage_is_detected_and_repaired(fw, damage):
    run, rules, put, foreign = fw
    run("apply")
    good, st = rules(), rules()
    if damage == "host_drop":
        st["HONEYBOT-INPUT"].pop()
    elif damage == "input_jump":
        st["INPUT"].pop(0)
    elif damage == "jump_not_first":
        st["INPUT"].reverse()
    else:
        st["DOCKER-USER"].pop(4)
    put(st)
    assert run("check")[0] != 0
    assert run("ensure")[0] == 0
    assert run("check")[0] == 0
    assert sorted(map(str, rules()["INPUT"])) == sorted(map(str, good["INPUT"]))

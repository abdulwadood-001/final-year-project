"""
HoneyBot-IoT — SSH honeypot  (device: Smart Lock, port 2222)

* Paramiko ServerInterface: logs every password / public-key attempt
* Interactive shell AND exec requests (`ssh host "wget …"` – how most bots work)
* Every command goes through the shared FakeShell and is logged as an event
* 200–800 ms delay after failed logins (brute-force realism, FR-SL-04)
* Banner matches the device (Dropbear, as on real embedded locks)
"""

import os
import re
import sys
import random
import time
import socket
import logging
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import paramiko
from common.db import Session, install_shutdown_handler
from common.fakeshell import FakeShell
from common.state import STATE, start_heartbeat
from common.guard import wait_for_firewall
from common import integrity
from common.creds import is_weak
from common import capture
from common.limits import ConnLimiter

PORT = int(os.environ.get("SSH_PORT", 2222))
BIND = os.environ.get("HONEYPOT_BIND", "0.0.0.0")      # set 127.0.0.1 for local testing
DEVICE = "smartlock"
KEY_FILE = os.environ.get("SSH_HOST_KEY", "/app/data/ssh_host_rsa_key")
SERVER_VERSION = "SSH-2.0-dropbear_2019.78"
MAX_EXEC_LEN = 4096            # longest exec command checked for file uploads

logging.basicConfig(level=logging.INFO, format="%(asctime)s | ssh | %(message)s")
log = logging.getLogger("ssh")
logging.getLogger("paramiko").setLevel(logging.CRITICAL)

LIMIT = ConnLimiter(max_per_ip=20)


def get_host_key():
    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    if not os.path.exists(KEY_FILE):
        paramiko.RSAKey.generate(2048).write_private_key_file(KEY_FILE)
    return paramiko.RSAKey(filename=KEY_FILE)


class HoneySSH(paramiko.ServerInterface):
    def __init__(self, session):
        self.s = session
        self.term = None
        self.channels = {}          # chanid -> {"event": Event, "exec": str|None}

    def _chan(self, chanid):
        return self.channels.setdefault(chanid, {"event": threading.Event(), "exec": None})

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_none(self, username):
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        ok = is_weak(DEVICE, username, password)
        if not ok:
            time.sleep(random.uniform(0.2, 0.8))    # FR-SL-04: 200–800 ms after a failed login
        self.s.auth(username, password, ok, method="password")
        log.info("%s | %s:%s | %s", self.s.ip, username, password, "ACCEPT" if ok else "REJECT")
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.s.auth(username, None, False, method="publickey",
                    key_type=key.get_name(), fingerprint=key.get_fingerprint().hex())
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        self.s.event("channel_request", payload=kind, kind=kind)   # e.g. direct-tcpip tunnelling
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pw, ph, modes):
        self.term = term
        return True

    def check_channel_shell_request(self, channel):
        self._chan(channel.get_id())["event"].set()
        return True

    def check_channel_exec_request(self, channel, command):
        c = self._chan(channel.get_id())
        c["exec"] = command.decode("utf-8", "replace")
        c["event"].set()
        return True

    def check_channel_env_request(self, channel, name, value):
        return True

    def check_port_forward_request(self, address, port):
        self.s.event("port_forward_request", payload=f"{address}:{port}")
        return False


def interactive(chan, shell, session):
    motd = ("\r\nSmartLock-OS 2.1.4 (SL-200)  —  SecureHome Inc.\r\n"
            "Firmware build 2021-03-09.  Type 'lockctl help' for device control.\r\n\r\n")
    chan.send(motd.encode())
    chan.send(shell.prompt.encode())
    buf, last = "", ""
    while True:
        data = chan.recv(4096)
        if not data:
            break
        for ch in data.decode("utf-8", "replace"):
            if ch in ("\r", "\n"):
                if ch == "\n" and last == "\r":      # CRLF -> one line
                    last = ch
                    continue
                chan.send(b"\r\n")
                out, ex = shell.run(buf)
                buf = ""
                if out:
                    chan.send(out.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8", "replace") + b"\r\n")
                if ex:
                    return
                chan.send(shell.prompt.encode())
            elif ch in ("\x7f", "\x08"):
                if buf:
                    buf = buf[:-1]
                    chan.send(b"\x08 \x08")
            elif ch == "\x03":                 # Ctrl-C
                buf = ""
                chan.send(b"^C\r\n" + shell.prompt.encode())
            elif ch == "\x04":                 # Ctrl-D
                if not buf:
                    chan.send(b"logout\r\n")
                    return
            elif ch == "\t" or ch == "\x1b":
                continue
            else:
                buf += ch
                chan.send(ch.encode("utf-8", "replace"))
            last = ch


# exec commands that receive a file on stdin – how bots push binaries over SSH
STDIN_SINK_RE = re.compile(r"(?:^|[;&|]\s*)(?:sh\s+-c\s+['\"])?\s*(?:cat\s*>{1,2}\s*|dd\s+(?:[^;|&]*\s)?of=|tee\s+(?:-a\s+)?)"
                           r"([^\s;|&'\"]+)")
SCP_SINK_RE = re.compile(r"^\s*scp\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*t[a-zA-Z]*\s+(?:-[a-zA-Z]+\s+)*(\S+)")
STDIN_TIMEOUT = 20


def read_stdin(chan, limit=capture.MAX_SAMPLE):
    """Read the exec channel's stdin until EOF, a size cap, or a timeout."""
    chan.settimeout(STDIN_TIMEOUT)
    buf = bytearray()
    try:
        while len(buf) < limit:
            chunk = chan.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
    except socket.timeout:
        pass
    return bytes(buf[:limit])


def scp_sink(chan, shell, session, target):
    """Minimal `scp -t` receiver: accept every file the client pushes and capture it."""
    chan.settimeout(STDIN_TIMEOUT)
    files = 0

    def readline():
        line = bytearray()
        while not line.endswith(b"\n") and len(line) < 4096:
            c = chan.recv(1)
            if not c:
                raise EOFError
            line.extend(c)
        return line.decode("utf-8", "replace").rstrip("\n")

    try:
        chan.sendall(b"\0")
        while True:
            hdr = readline()
            if not hdr:
                break
            kind = hdr[0]
            if kind in "TDE":                 # times / directory push / end of directory
                chan.sendall(b"\0")
                continue
            if kind != "C":
                break
            _mode, size, name = (hdr[1:].split(" ", 2) + ["", ""])[:3]
            size = min(int(size), capture.MAX_SAMPLE) if size.isdigit() else 0
            chan.sendall(b"\0")
            data = bytearray()
            while len(data) < size:
                chunk = chan.recv(min(65536, size - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            chan.recv(1)                      # trailing \0 after the file body
            # `scp x host:/tmp/` or `host:/tmp` → directory target; `host:/tmp/x` → file target
            is_dir = target.endswith("/") or target in (".", "~") or shell._abs(target) in shell.dirs
            dest = f"{target.rstrip('/') or '/'}/{name}" if is_dir else target
            path = shell.put_file(dest, bytes(data))
            capture.store(session, bytes(data), "ssh_stdin", filename=path)
            session.event("file_upload", payload=f"scp {name} -> {path} ({len(data)} bytes)",
                          path=path, size=len(data), via="scp")
            files += 1
            chan.sendall(b"\0")
    except (EOFError, socket.timeout, OSError):
        pass
    return files


def serve_channel(chan, meta, session, machine):
    # every channel gets its own shell process, but all share the connection's filesystem:
    # bots run `wget`, `chmod` and `./x` as three separate exec requests
    shell = FakeShell(DEVICE, session=session, user=session.username or "root", parent=machine)
    try:
        cmd = meta["exec"]
        short = cmd if cmd and len(cmd) <= MAX_EXEC_LEN else None
        scp = SCP_SINK_RE.match(short) if short else None
        sink = STDIN_SINK_RE.search(short) if short and not scp else None
        if scp:
            session.command(cmd, output="")
            scp_sink(chan, shell, session, scp.group(1))
            chan.send_exit_status(0)
        elif sink and "<" not in cmd.split(sink.group(0))[0]:
            data = read_stdin(chan)
            session.command(cmd, output="")
            if data:
                path = shell.put_file(sink.group(1), data)
                capture.store(session, data, "ssh_stdin", filename=path)
                session.event("file_upload", payload=f"stdin -> {path} ({len(data)} bytes)",
                              path=path, size=len(data), via="exec-stdin")
            chan.send_exit_status(0)
        elif cmd is not None:
            out, _ = shell.run(cmd)
            if out:
                chan.sendall(out.replace("\n", "\r\n").encode("utf-8", "replace") + b"\r\n")
            chan.send_exit_status(0)
            try:
                chan.shutdown_write()
                time.sleep(0.2)
            except Exception:
                pass
        else:
            interactive(chan, shell, session)
    except Exception as e:
        log.debug("channel error: %s", e)
    finally:
        shell.finalize()
        try:
            chan.close()
        except Exception:
            pass


def handle(sock, addr):
    ip, sport = addr[0], addr[1]
    allowed = LIMIT.acquire(ip)
    session = Session("SSH", DEVICE, ip, sport, PORT)
    transport = None
    try:
        if not allowed:
            session.event("rate_limited")
            return
        if STATE.booting(DEVICE):                     # rebooted by an attacker: not there yet
            session.event("connect_while_booting")
            return
        transport = paramiko.Transport(sock)
        transport.local_version = SERVER_VERSION
        transport.add_server_key(HOST_KEY)
        server = HoneySSH(session)
        try:
            transport.start_server(server=server)
        except (paramiko.SSHException, EOFError) as e:
            session.event("malformed", payload=str(e)[:200])
            return
        session.set_client_version(transport.remote_version)
        # one SSH connection can open several channels (bots often do
        # `ssh host "cmd"` several times over one transport, or a shell + exec)
        served = 0
        workers = []
        machine = FakeShell(DEVICE, session=session)
        while transport.is_active() and served < 25:
            chan = transport.accept(20)
            if chan is None:
                # no new channel: keep the connection open while a shell is still running
                if any(t.is_alive() for t in workers):
                    continue
                break
            served += 1
            meta = server._chan(chan.get_id())
            meta["event"].wait(10)
            t = threading.Thread(target=serve_channel, args=(chan, meta, session, machine), daemon=True)
            t.start()
            workers.append(t)
        # wait for running shells / exec channels before closing the connection
        for t in workers:
            t.join()
        # give in-flight channels a moment to finish
        time.sleep(0.3)
    except Exception as e:
        log.debug("error %s: %s", ip, e)
    finally:
        session.close()
        if allowed:
            LIMIT.release(ip)
        if transport:
            transport.close()
        else:                       # rate-limited / failed before the transport existed
            try:
                sock.close()
            except Exception:
                pass


HOST_KEY = None


def main():
    global HOST_KEY
    HOST_KEY = get_host_key()
    install_shutdown_handler()
    wait_for_firewall()                 # fail closed: no isolation, no honeypot
    integrity.guard()                   # exits if the code is not the clean image
    STATE.init_defaults()
    start_heartbeat("ssh", port=PORT, device=DEVICE, protocol="SSH")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((BIND, PORT))
    srv.listen(200)
    log.info("SSH honeypot (Smart Lock) listening on :%d", PORT)
    while True:
        try:
            c, a = srv.accept()
            c.settimeout(120)
            threading.Thread(target=handle, args=(c, a), daemon=True).start()
        except Exception as e:
            log.error(e)


if __name__ == "__main__":
    main()
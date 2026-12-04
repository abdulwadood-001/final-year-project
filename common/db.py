"""
HoneyBot-IoT — shared PostgreSQL helper + unified event logging.

Every honeypot writes ONLY through this module:

    from common.db import Session
    s = Session("SSH", "smartlock", ip, src_port, dst_port=2222)
    s.auth("root", "1234", success=False)
    s.command("wget http://x/y.sh", output="...")
    s.close()

Writes are pushed onto an in-process queue and flushed by one background
writer thread, so a slow database never blocks an attacker connection and
rows are always written in order (session row before its events).
Each event is also published on Redis channel `honeybot:events` so the
dashboard / alerting can react in real time.
"""

import os
import sys
import json
import time
import signal
import uuid
import queue
import logging
import threading
from datetime import datetime, timezone

import psycopg2
import psycopg2.pool
import psycopg2.extras

log = logging.getLogger("db")

# No password in the fallback: the real DSN always comes from .env / the environment.
DB_URL = os.environ.get("DATABASE_URL", "postgresql://honeybot@db:5432/honeybot")

_pool = None
_pool_lock = threading.Lock()
POOL_MAX = int(os.environ.get("DB_POOL_MAX", 20))


def _getconn(pool, wait=10.0):
    """pool.getconn() raises immediately when every connection is busy; under a burst
    of dashboard requests that surfaced as HTTP 500s. Wait briefly instead."""
    end = time.time() + wait
    while True:
        try:
            return pool.getconn()
        except psycopg2.pool.PoolError:
            if time.time() > end:
                raise
            time.sleep(0.05)


def _rollback(conn):
    """After a database restart the pooled connection is dead and rollback() itself raises."""
    try:
        conn.rollback()
    except Exception:
        pass


# ── Connection pool / simple query helpers (used by API + intel engine) ─────

def get_pool():
    global _pool
    with _pool_lock:
        if _pool is None:
            retries = max(1, int(os.environ.get("DB_CONNECT_RETRIES", 30)))
            for attempt in range(retries):
                try:
                    # UTF-8 regardless of the server default: attacker input is arbitrary text
                    _pool = psycopg2.pool.ThreadedConnectionPool(1, POOL_MAX, dsn=DB_URL,
                                                                 client_encoding="UTF8")
                    log.info("DB pool connected.")
                    break
                except Exception as e:  # pragma: no cover - startup race
                    log.warning("DB not ready (%d/%d): %s", attempt + 1, retries, e)
                    if attempt + 1 < retries:
                        time.sleep(2)
            else:
                raise RuntimeError("Could not connect to PostgreSQL")
    return _pool


def _borrow():
    """(pool, connection), or (None, None) when the database cannot be reached."""
    try:
        pool = get_pool()
        return pool, _getconn(pool)
    except (psycopg2.Error, RuntimeError) as e:
        log.error("database unreachable: %s", str(e).strip().splitlines()[0] if str(e).strip() else e)
        return None, None


def execute(query, params=(), fetch=False):
    pool, conn = _borrow()
    if conn is None:
        return [] if fetch else None
    try:
        with conn.cursor() as cur:
            cur.execute(query, params)
            rows = cur.fetchall() if fetch else None
        conn.commit()
        return rows if fetch else None
    except Exception as e:
        _rollback(conn)
        log.error("DB error: %s | %s", e, query.strip().splitlines()[0][:80])
        return [] if fetch else None
    finally:
        pool.putconn(conn)


def fetchall(query, params=()):
    return execute(query, params, fetch=True) or []


def fetchdicts(query, params=()):
    pool, conn = _borrow()
    if conn is None:
        return []
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(query, params)
            rows = [dict(r) for r in cur.fetchall()]
        conn.commit()
        return rows
    except Exception as e:
        _rollback(conn)
        log.error("DB error: %s", e)
        return []
    finally:
        pool.putconn(conn)


def scalar(query, params=(), default=0):
    rows = fetchall(query, params)
    return rows[0][0] if rows and rows[0][0] is not None else default


# ── Background writer ────────────────────────────────────────────────────────

_q: "queue.Queue" = queue.Queue(maxsize=100_000)
_writer_started = False
_writer_lock = threading.Lock()
_redis = None


def _get_redis():
    global _redis
    if _redis is None:
        try:
            from common.state import redis_client
            _redis = redis_client()
        except Exception:
            _redis = False
    return _redis or None


def _now():
    return datetime.now(timezone.utc)


# ── outage spool (NFR-R-03: log data must not be lost) ──────────────────────
# v0.7 dropped queued rows after five failed flushes (about 15 s of database outage).
# Now they go to a file on the data volume and are replayed, in order, once the
# database answers again. Nothing overtakes the spool, so a session row is always
# written before its events.
SPOOL_DIR = os.environ.get("SPOOL_DIR", "")
# Addresses of our own health probes (the uptime sampler connects from the Docker gateway).
# A connection from one of them that only connects and disconnects is not stored, so the
# probes do not fill the event store; anything more (a login, a request) is logged as usual.
MONITOR_IPS = {a.strip() for a in os.environ.get("MONITOR_IPS", "").split(",") if a.strip()}
SPOOL_MAX = int(os.environ.get("SPOOL_MAX_BYTES", 200 * 1024 * 1024))
FLUSH_ATTEMPTS = 3
_write_lock = threading.RLock()        # writer thread vs. shutdown handler
_spool_full_logged = False


def _spool_name():
    # one file per service, not per process id: a restarted container finds its own file
    name = os.path.splitext(os.path.basename(sys.argv[0] or "main"))[0] or "main"
    return os.path.join(SPOOL_DIR, f"{name}.jsonl")


def _spooled():
    return bool(SPOOL_DIR) and os.path.exists(_spool_name()) and os.path.getsize(_spool_name()) > 0


def _spool(batch):
    """Append rows to the spool file. Returns how many were kept."""
    global _spool_full_logged
    if not SPOOL_DIR:
        log.error("dropped %d rows (database down, no SPOOL_DIR)", len(batch))
        return 0
    try:
        os.makedirs(SPOOL_DIR, exist_ok=True)
        path = _spool_name()
        if os.path.exists(path) and os.path.getsize(path) > SPOOL_MAX:
            if not _spool_full_logged:
                log.error("spool is full (%d bytes) – dropping rows", SPOOL_MAX)
                _spool_full_logged = True
            return 0
        with open(path, "a", encoding="utf-8") as f:
            for kind, sql, params in batch:
                f.write(json.dumps([kind, sql, params], default=lambda o: o.isoformat()
                                   if hasattr(o, "isoformat") else str(o)) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return len(batch)
    except OSError as e:
        log.error("spool write failed, %d rows lost: %s", len(batch), e)
        return 0


def _replay():
    """Write spooled rows to the database. True when nothing is left in the spool."""
    global _spool_full_logged
    if not _spooled():
        return True
    path = _spool_name()
    with open(path, encoding="utf-8") as f:
        lines = f.readlines()
    done = 0
    try:
        while done < len(lines):
            batch = []
            for ln in lines[done:done + 200]:
                try:
                    batch.append(tuple(json.loads(ln)))
                except ValueError:
                    pass                # half-written last line after a power cut
            _flush(batch)
            done += 200
    finally:
        rest = lines[done:] if done < len(lines) else []
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.writelines(rest)
        os.replace(tmp, path)
    _spool_full_logged = False
    log.info("replayed %d spooled rows", len(lines))
    return True


def _persist(batch):
    with _write_lock:
        for attempt in range(FLUSH_ATTEMPTS):
            try:
                _replay()
                if batch:
                    _flush(batch)
                return
            except Exception as e:
                log.error("writer flush failed (%d/%d): %s", attempt + 1, FLUSH_ATTEMPTS, e)
                if attempt + 1 < FLUSH_ATTEMPTS:
                    time.sleep(1 + attempt)
        if batch and _spool(batch):
            log.warning("database unreachable – %d rows spooled to disk", len(batch))


def _writer():
    while True:
        try:
            item = _q.get(timeout=10)
        except queue.Empty:
            if _spooled():              # idle: try again to empty the spool
                _persist([])
            continue
        batch = [item]
        try:
            while len(batch) < 200:
                batch.append(_q.get_nowait())
        except queue.Empty:
            pass
        try:
            _persist(batch)
        except Exception as e:
            log.error("writer error: %s", e)
        finally:
            for _ in batch:
                _q.task_done()


def _drain_to_spool():
    batch = []
    try:
        while True:
            batch.append(_q.get_nowait())
    except queue.Empty:
        pass
    if batch:
        _spool(batch)
        for _ in batch:
            _q.task_done()


def install_shutdown_handler(timeout=6.0):
    """`docker stop` sends SIGTERM: write what is queued, spool the rest, then exit."""
    def stop(_sig, _frm):
        flush(timeout)
        if _q.unfinished_tasks:
            _drain_to_spool()
        os._exit(0)
    signal.signal(signal.SIGTERM, stop)


def _flush(batch):
    pool = get_pool()
    conn = _getconn(pool)
    try:
        with conn.cursor() as cur:
            for kind, sql, params in batch:
                try:
                    cur.execute("SAVEPOINT sp")
                    cur.execute(sql, params)
                    cur.execute("RELEASE SAVEPOINT sp")
                except (psycopg2.OperationalError, psycopg2.InterfaceError):
                    raise               # connection lost: the whole batch is retried / spooled
                except Exception as e:
                    cur.execute("ROLLBACK TO SAVEPOINT sp")
                    log.error("write %s failed: %s", kind, e)
        conn.commit()
    except Exception:
        _rollback(conn)
        raise
    finally:
        pool.putconn(conn)


def _enqueue(kind, sql, params):
    global _writer_started
    if not _writer_started:
        with _writer_lock:
            if not _writer_started:
                threading.Thread(target=_writer, daemon=True, name="db-writer").start()
                _writer_started = True
    try:
        _q.put_nowait((kind, sql, params))
    except queue.Full:
        log.error("event queue full – dropping %s", kind)


def flush(timeout=5.0):
    """Block until every queued write has been committed (used by tests / shutdown)."""
    end = time.time() + timeout
    while _q.unfinished_tasks and time.time() < end:
        time.sleep(0.05)


def sanitize(v):
    """Make attacker-controlled text storable in PostgreSQL.

    PostgreSQL TEXT and JSONB both reject the NUL character (0x00), and binary
    payloads (ELF droppers, `echo -e '\\x00..'`, MQTT blobs) contain it all the
    time. v0.6 lost those rows entirely ("A string literal cannot contain NUL").
    NUL is rewritten as the visible escape `\\x00`, so nothing is lost and the
    stored text still shows exactly what the attacker sent.
    """
    if v is None:
        return None
    if isinstance(v, (bytes, bytearray)):
        v = bytes(v).decode("utf-8", "replace")
    if isinstance(v, str):
        return v.replace("\x00", "\\x00") if "\x00" in v else v
    if isinstance(v, dict):
        return {sanitize(str(k)): sanitize(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [sanitize(x) for x in v]
    return v


def _clip(v, n=4000):
    if v is None:
        return None
    v = sanitize(str(v))
    return v if len(v) <= n else v[:n] + "…[truncated]"


def _json(obj):
    return json.dumps(sanitize(obj), default=lambda o: sanitize(str(o)))


# ── Public logging API ──────────────────────────────────────────────────────

def log_event(session, event_type, username=None, password=None, success=None,
              command=None, payload=None, device=None, **raw):
    """Write one event row for `session` (a Session object). `device` overrides the
    session's device for protocols that serve several devices (MQTT)."""
    pending = getattr(session, "_pending", None)
    if pending is not None:
        if event_type in ("connect", "disconnect", "malformed"):   # a bare TCP probe
            if event_type == "connect":
                pending.append(("event", dict(device=device, **raw)))
            return
        session._pending = None                  # real activity from a probe address: store it all
        _enqueue(*pending[0])
        for _, kw in pending[1:]:
            log_event(session, "connect", **kw)
    ts = _now()
    device = device or session.device
    raw_json = _json(raw)
    _enqueue("event", """
        INSERT INTO events (ts, session_id, ip, src_port, device, protocol, event_type,
                            username, password, success, command, payload, raw)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
    """, (ts, session.id, session.ip, session.src_port, device, session.protocol,
          event_type, _clip(username, 256), _clip(password, 256), success,
          _clip(command), _clip(payload), raw_json))

    r = _get_redis()
    if r:
        try:
            # same shape as one row of GET /api/attacks/recent, so the dashboard
            # can prepend WebSocket events to its live feed without re-fetching
            r.publish("honeybot:events", _json({
                "ts": ts.isoformat(), "session_id": session.id, "ip": session.ip,
                "device": device, "protocol": session.protocol,
                "event_type": event_type, "username": _clip(username, 256),
                "password": _clip(password, 256), "success": success,
                "command": _clip(command, 160), "payload": _clip(payload, 120),
            }))
        except Exception:
            pass


def enqueue_capture(session, cap):
    """Index one quarantined malware sample (see common/capture.py)."""
    _enqueue("capture", """
        INSERT INTO file_captures (ts, session_id, ip, protocol, device, source, filename, sha256, md5,
                                   size, mime_type, arch, storage_path)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
    """, (_now(), getattr(session, "id", None), getattr(session, "ip", "unknown"),
          getattr(session, "protocol", None), getattr(session, "device", None), cap["source"],
          _clip(cap.get("filename"), 255), cap["sha256"], cap["md5"], cap["size"], cap["mime_type"],
          cap.get("arch"), cap.get("storage_path")))


class Session:
    """One attacker connection on one protocol/device."""

    def __init__(self, protocol, device, ip, src_port=None, dst_port=None,
                 client_version=None, log_connect=True, **meta):
        self.id = str(uuid.uuid4())
        self.protocol = protocol
        self.device = device
        self.ip = ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.auth_attempts = 0
        self.login_success = False
        self.username = None
        self.commands = 0
        self.closed = False
        self.started = time.time()
        insert = ("session", """
            INSERT INTO sessions (session_id, ip, src_port, dst_port, device, protocol,
                                  started_at, client_version, meta)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
        """, (self.id, ip, src_port, dst_port, device, protocol, _now(),
              _clip(client_version, 200), _json(meta)))
        self._pending = [insert] if ip in MONITOR_IPS else None
        if self._pending is None:
            _enqueue(*insert)
        if log_connect:
            self.event("connect", dst_port=dst_port)

    # convenience wrappers --------------------------------------------------
    def event(self, event_type, **kw):
        log_event(self, event_type, **kw)

    def auth(self, username, password, success, **kw):
        self.auth_attempts += 1
        if success:
            self.login_success = True
            self.username = username
        log_event(self, "auth", username=username, password=password, success=success, **kw)

    def command(self, cmd, output=None, **kw):
        self.commands += 1
        log_event(self, "command", username=self.username, command=cmd,
                  payload=_clip(output, 2000), **kw)

    def set_client_version(self, version):
        if self._pending is not None:
            return
        _enqueue("session_upd", "UPDATE sessions SET client_version=%s WHERE session_id=%s",
                 (_clip(version, 200), self.id))

    def set_device(self, device):
        self.device = device
        if self._pending is not None:
            return
        _enqueue("session_upd", "UPDATE sessions SET device=%s WHERE session_id=%s", (device, self.id))

    def close(self, reason="closed"):
        if self.closed:
            return
        self.closed = True
        if self._pending is not None:             # a health probe: nothing to keep
            return
        self.event("disconnect", reason=reason, duration=round(time.time() - self.started, 3))
        _enqueue("session_close", """
            UPDATE sessions SET ended_at=%s, auth_attempts=%s, login_success=%s,
                   username=%s, commands=%s
            WHERE session_id=%s
        """, (_now(), self.auth_attempts, self.login_success, self.username,
              self.commands, self.id))

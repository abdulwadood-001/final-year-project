"""
HoneyBot-IoT — dashboard login (NFR-S-04/S-05, FR-DB-07).

Session-based login instead of HTTP basic auth:
  * the password is checked against the bcrypt hash written by auth-init (.htpasswd);
  * a random session id is stored in Redis with a 60-minute TTL that is renewed on
    every request, so a session ends after 60 minutes of INACTIVITY;
  * the cookie is HttpOnly, Secure, SameSite=Strict and only ever travels over HTTPS;
  * 10 failed logins from one address in 15 minutes lock that address out for 15 minutes;
  * Nginx asks GET /auth/check before every dashboard, API and WebSocket request.

Fails closed: without Redis nobody can log in.
"""

import hmac
import html
import os
import secrets
import time
import warnings
from urllib.parse import urlparse

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from common.state import redis_client

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    try:
        import crypt                    # glibc/libxcrypt: verifies $2y$ bcrypt hashes
    except ImportError:                 # pragma: no cover - Python 3.13+
        crypt = None

router = APIRouter()
AUTH_DIR = os.environ.get("AUTH_DIR", "/etc/honeybot-auth")
IDLE = int(os.environ.get("SESSION_IDLE_SECONDS", 3600))
COOKIE = "hb_session"
MAX_FAILS, LOCK_S = 10, 900


def _users():
    users = {}
    try:
        with open(os.path.join(AUTH_DIR, ".htpasswd"), encoding="utf-8") as f:
            for line in f:
                if ":" in line:
                    u, h = line.strip().split(":", 1)
                    users[u] = h
    except OSError:
        pass
    return users


def check_password(user, password):
    users = _users()
    stored = users.get(user)
    if not stored or crypt is None:
        # same work either way, so the response time does not reveal valid user names
        if crypt is not None:
            crypt.crypt(password, "$2y$12$" + "a" * 22)
        return False
    return hmac.compare_digest(crypt.crypt(password, stored) or "", stored)


def _ip(request):
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "?")


def _locked(r, ip):
    try:
        return int(r.get(f"auth:fail:{ip}") or 0) >= MAX_FAILS
    except Exception:
        return True


def _safe_next(nxt):
    """Only local paths – never an open redirect to another site."""
    p = urlparse(nxt or "/")
    if p.scheme or p.netloc or not (nxt or "/").startswith("/") or (nxt or "").startswith("//"):
        return "/"
    return nxt


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HoneyBot-IoT · Sign in</title><style>
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0b1220;color:#e2e8f0}}
form{{width:min(360px,92vw);background:#111a2e;border:1px solid #1f2a44;border-radius:12px;padding:28px}}
h1{{font-size:18px;margin:0 0 4px}}p{{color:#94a3b8;font-size:13px;margin:0 0 20px}}
label{{display:block;font-size:12px;color:#94a3b8;margin:12px 0 6px}}
input{{width:100%;padding:10px;border-radius:8px;border:1px solid #2b3a5c;background:#0b1220;color:#e2e8f0;font-size:14px}}
button{{margin-top:20px;width:100%;padding:10px;border:0;border-radius:8px;background:#14b8a6;color:#04201c;font-weight:600;font-size:14px;cursor:pointer}}
.err{{background:#3b1220;color:#fda4af;border-radius:8px;padding:8px 10px;font-size:13px;margin-bottom:8px}}</style></head>
<body><form method="post" action="/auth/login"><h1>SOC dashboard</h1><p>Sign in to continue. Sessions end after {idle} minutes without activity.</p>
{err}<input type="hidden" name="next" value="{nxt}"><label for="u">User name</label><input id="u" name="username" autocomplete="username" required autofocus>
<label for="p">Password</label><input id="p" type="password" name="password" autocomplete="current-password" required>
<button type="submit">Sign in</button></form></body></html>"""


def page(nxt="/", err="", status=200):
    e = f'<div class="err">{html.escape(err)}</div>' if err else ""
    return HTMLResponse(PAGE.format(idle=IDLE // 60, err=e, nxt=html.escape(_safe_next(nxt), quote=True)),
                        status_code=status, headers={"Cache-Control": "no-store"})


@router.get("/auth/login")
def login_form(next: str = "/"):
    return page(next)


@router.post("/auth/login")
def login(request: Request, username: str = Form(..., max_length=64), password: str = Form(..., max_length=256),
          next: str = Form("/")):
    r = redis_client()
    if r is None:
        return page(next, "Sign-in is unavailable (session store down). Try again in a minute.", 503)
    ip = _ip(request)
    if _locked(r, ip):
        return page(next, "Too many failed attempts. Try again in 15 minutes.", 429)
    if not check_password(username, password):
        k = f"auth:fail:{ip}"
        r.incr(k)
        r.expire(k, LOCK_S)
        time.sleep(0.5)
        return page(next, "Wrong user name or password.", 401)
    r.delete(f"auth:fail:{ip}")
    sid = secrets.token_urlsafe(32)
    r.setex(f"auth:session:{sid}", IDLE, username)
    resp = RedirectResponse(_safe_next(next), status_code=303)
    resp.set_cookie(COOKIE, sid, httponly=True, secure=True, samesite="strict", path="/")
    return resp


@router.post("/auth/logout")
def logout(request: Request):
    sid = request.cookies.get(COOKIE)
    r = redis_client()
    if sid and r is not None:
        r.delete(f"auth:session:{sid}")
    resp = RedirectResponse("/auth/login", status_code=303)
    resp.delete_cookie(COOKIE, path="/")
    return resp


@router.get("/auth/check")
def check(request: Request):
    """Nginx auth_request: 204 = allowed (and the idle timer restarts), 401 = log in, 403 = cross-site."""
    method = request.headers.get("x-original-method", "GET").upper()
    origin = request.headers.get("origin")
    if method not in ("GET", "HEAD", "OPTIONS") and origin:
        if urlparse(origin).netloc != request.headers.get("x-original-host", request.headers.get("host", "")):
            return Response(status_code=403)              # CSRF: state changes only from our own pages
    sid = request.cookies.get(COOKIE)
    r = redis_client()
    if not sid or r is None:
        return Response(status_code=401)
    key = f"auth:session:{sid}"
    try:
        user = r.get(key)
        if not user:
            return Response(status_code=401)
        r.expire(key, IDLE)                                # sliding 60-minute idle timeout
    except Exception:
        return Response(status_code=401)
    return Response(status_code=204, headers={"X-User": str(user)})


@router.get("/auth/me")
def me(request: Request):
    sid = request.cookies.get(COOKIE)
    r = redis_client()
    user = r.get(f"auth:session:{sid}") if (sid and r is not None) else None
    ttl = r.ttl(f"auth:session:{sid}") if user else 0
    return {"user": user, "expires_in": ttl, "idle_timeout": IDLE}

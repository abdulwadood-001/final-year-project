#!/usr/bin/env python3
"""Create .env from .env.example with strong random passwords.

    python deploy/make-env.py                     new .env (refuses to overwrite)
    python deploy/make-env.py --from OLD/.env     also keep your own settings from an old
                                                  .env (dashboard login, Telegram, SMTP …);
                                                  database passwords are always new
Nothing secret is printed.
"""
import argparse
import os
import secrets
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALWAYS_NEW = {"POSTGRES_PASSWORD", "DB_APP_PASSWORD", "DB_INGEST_PASSWORD", "REDIS_APP_PASSWORD",
              "REDIS_HONEYPOT_PASSWORD", "EXPORT_SALT"}


def read(path):
    out = {}
    with open(path, encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="old", help="existing .env to take personal settings from")
    ap.add_argument("--force", action="store_true", help="overwrite an existing .env")
    a = ap.parse_args()
    target = os.path.join(ROOT, ".env")
    if os.path.exists(target) and not a.force:
        sys.exit(".env already exists (use --force to replace it)")
    old = read(a.old) if a.old else {}
    lines = []
    with open(os.path.join(ROOT, ".env.example"), encoding="utf-8") as f:
        for line in f.read().splitlines():
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                if old.get(k) and k not in ALWAYS_NEW:
                    v = old[k]
                elif v == "__RANDOM__":
                    v = secrets.token_hex(20)
                line = f"{k}={v}"
            lines.append(line)
    with open(target, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    print(f"created {target} with new random passwords")


if __name__ == "__main__":
    main()

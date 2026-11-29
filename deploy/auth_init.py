"""
HoneyBot-IoT — dashboard credentials and TLS certificate (one-shot `auth-init` service).

Writes into the `nginx_auth` volume:
    .htpasswd   bcrypt hash of DASHBOARD_PASSWORD (or of a random password, printed once)
    tls.crt     self-signed certificate for the dashboard (HTTPS, NFR-S-04) – created once;
    tls.key     replace both with a real certificate if the dashboard gets a domain name

    DASHBOARD_PASSWORD set     → hash (re)written on every start
    not set, hash exists       → kept
    not set, first start       → random password generated and printed once:
                                 docker compose logs auth-init
"""

import crypt  # noqa: F401  (glibc bcrypt; Python 3.12)
import datetime
import ipaddress
import os
import secrets
import string
import sys
import warnings

warnings.simplefilter("ignore", DeprecationWarning)
D = os.environ.get("AUTH_DIR", "/auth")
APP_UID = 10001                               # the API container's user reads .htpasswd


def bcrypt(password):
    h = crypt.crypt(password, crypt.mksalt(crypt.METHOD_BLOWFISH, rounds=1 << 12))
    if not h or not h.startswith("$2"):
        sys.exit("[auth-init] bcrypt is not available in this image")
    return h


def write(path, data, mode, uid=None):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(data)
    os.chmod(tmp, mode)
    if uid is not None and os.geteuid() == 0:
        os.chown(tmp, uid, uid)
    os.replace(tmp, path)


def certificate():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, os.environ.get("DASHBOARD_HOSTNAME", "localhost")),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "HoneyBot-IoT SOC")])
    now = datetime.datetime.now(datetime.timezone.utc)
    alt = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    if os.environ.get("DASHBOARD_HOSTNAME"):
        alt.append(x509.DNSName(os.environ["DASHBOARD_HOSTNAME"]))
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=825))
            .add_extension(x509.SubjectAlternativeName(alt), critical=False)
            .sign(key, hashes.SHA256()))
    write(os.path.join(D, "tls.key"), key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()).decode(), 0o600)
    write(os.path.join(D, "tls.crt"), cert.public_bytes(serialization.Encoding.PEM).decode(), 0o644)
    print("[auth-init] self-signed TLS certificate created (valid 825 days)")


def main():
    os.makedirs(D, exist_ok=True)
    user = os.environ.get("DASHBOARD_USER") or "admin"
    pw = os.environ.get("DASHBOARD_PASSWORD") or ""
    ht = os.path.join(D, ".htpasswd")
    if pw:
        if len(pw) < 10:
            print("[auth-init] WARNING: DASHBOARD_PASSWORD is shorter than 10 characters")
        write(ht, f"{user}:{bcrypt(pw)}\n", 0o640, APP_UID)
        print(f"[auth-init] dashboard login for user '{user}' set from DASHBOARD_PASSWORD")
    elif os.path.exists(ht) and os.path.getsize(ht):
        print("[auth-init] keeping existing dashboard credentials")
    else:
        pw = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
        write(ht, f"{user}:{bcrypt(pw)}\n", 0o640, APP_UID)
        print("[auth-init] " + "=" * 64)
        print(f"[auth-init]  generated dashboard login:   user: {user}    password: {pw}")
        print("[auth-init]  (set DASHBOARD_PASSWORD in .env to choose your own)")
        print("[auth-init] " + "=" * 64)
    if not (os.path.exists(os.path.join(D, "tls.crt")) and os.path.exists(os.path.join(D, "tls.key"))):
        certificate()


if __name__ == "__main__":
    main()

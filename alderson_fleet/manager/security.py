"""Password hashing, opaque session tokens and CSRF helpers for the manager."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import timedelta

from ..store import Store, utcnow
from .audit import log_action

SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
SESSION_TTL = timedelta(hours=12)
ROLES = ("viewer", "analyst", "admin")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return f"scrypt$n={SCRYPT_N},r={SCRYPT_R},p={SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, params, salt_hex, digest_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        kv = dict(part.split("=", 1) for part in params.split(","))
        digest = hashlib.scrypt(
            password.encode(),
            salt=bytes.fromhex(salt_hex),
            n=int(kv["n"]), r=int(kv["r"]), p=int(kv["p"]), dklen=32,
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False


DUMMY_HASH = hash_password(secrets.token_hex(16))
LOGIN_MAX_FAILURES = 10  # per source IP per 10 minutes


def check_login(store: Store, username: str, password: str, ip: str) -> dict | None:
    """User row when the credentials are right; shared by the dashboard and the Wazuh API."""
    failures = store.scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'login.failed' AND actor_ip = %s "
        "AND ts > now() - interval '10 minutes'", (ip or "",))
    # ponytail: per IP only, so nobody can lock the admin out; add a per-user limit if
    # distributed guessing shows up in the audit log
    if int(failures or 0) >= LOGIN_MAX_FAILURES:
        return None
    row = store.query_one(
        "SELECT id, username, password_hash, role, disabled FROM users WHERE username = %s", (username,))
    # same scrypt work for unknown users, so timing does not reveal which names exist
    ok = verify_password(password, row["password_hash"] if row else DUMMY_HASH)
    if not row or row["disabled"] or not ok:
        log_action(store, "login.failed", actor=username[:64], ip=ip, object="session")
        return None
    return row

def password_policy_error(password: str) -> str:
    """PCI DSS v4.0 8.3.6-style rule: 12-64 chars, at least one letter and one digit."""
    if not isinstance(password, str) or not (12 <= len(password) <= 64):
        return "password must be 12-64 characters"
    if not re.search(r"[A-Za-z]", password) or not re.search(r"[0-9]", password):
        return "password must contain letters and numbers"
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in password):
        return "password hanya printable ASCII tanpa spasi"
    return ""


def token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def token_hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def create_session(store: Store, user_id: int, ip: str = "", user_agent: str = "") -> tuple[str, str]:
    raw = token(32)
    csrf = token(24)
    expires = utcnow() + SESSION_TTL
    store.execute(
        "INSERT INTO sessions(token_hash, user_id, csrf_token, expires_at, ip, user_agent) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (token_hash(raw), user_id, csrf, expires, ip[:64], user_agent[:200]),
    )
    return raw, csrf


def get_session(store: Store, raw_token: str | None) -> dict | None:
    if not raw_token:
        return None
    row = store.query_one(
        "SELECT s.token_hash, s.csrf_token, s.expires_at, u.id AS user_id, u.username, u.role, u.disabled "
        "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = %s",
        (token_hash(raw_token),),
    )
    if not row:
        return None
    if row["expires_at"] <= utcnow() or row["disabled"]:
        return None
    return row


def delete_session(store: Store, raw_token: str | None) -> None:
    if raw_token:
        store.execute("DELETE FROM sessions WHERE token_hash = %s", (token_hash(raw_token),))


def purge_expired_sessions(store: Store) -> int:
    return store.execute("DELETE FROM sessions WHERE expires_at < now()")

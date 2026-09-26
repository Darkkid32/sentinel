"""Password hashing + JWT tokens for Sentinel API auth (Phase 4/5).

Replaces the Phase 1 X-API-Key seam. Secrets come from env
(SENTINEL_JWT_SECRET) — never committed, never logged.

Tokens:
- access: short-lived (SENTINEL_JWT_ACCESS_MINUTES), carries sub (user id),
  org, email, role. Sent as ``Authorization: Bearer <token>``.
- refresh: long-lived (SENTINEL_JWT_REFRESH_DAYS), carries sub + fam (token
  family id) + jti (this token's id). Refresh tokens are single-use and
  rotate on every /auth/refresh; the server keeps the SHA-256 of the latest
  valid jti per family (see common/sessions.py). Reuse of an already-rotated
  token revokes the whole family (reuse detection).
"""
from __future__ import annotations

import datetime
import hashlib
import uuid

import bcrypt
import jwt

from .config import get_settings

_ACCESS_TYPE = "access"
_REFRESH_TYPE = "refresh"


def hash_password(password: str) -> str:
    """bcrypt-hash a password. 72-byte bcrypt limit is enforced by callers."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except Exception:
        return False


def hash_token_id(token_id: str) -> str:
    """SHA-256 hex of a token identifier. Raw refresh tokens / jtis are never
    stored; only hashes are persisted."""
    return hashlib.sha256(token_id.encode("utf-8")).hexdigest()


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def create_access_token(*, user_id: str, org_id: str, email: str, role: str) -> tuple[str, int]:
    """Return (token, expires_in_seconds)."""
    s = get_settings()
    exp = _now() + datetime.timedelta(minutes=s.jwt_access_minutes)
    payload = {"type": _ACCESS_TYPE, "sub": user_id, "org": org_id,
               "email": email, "role": role,
               "iat": _now(), "exp": exp}
    return jwt.encode(payload, s.jwt_secret, algorithm=s.jwt_algorithm), s.jwt_access_minutes * 60


def create_refresh_token(*, user_id: str, family_id: str) -> tuple[str, str]:
    """Return (token, jti). The jti identifies this specific refresh token
    within the family; the caller persists hash_token_id(jti)."""
    s = get_settings()
    jti = uuid.uuid4().hex
    exp = _now() + datetime.timedelta(days=s.jwt_refresh_days)
    payload = {"type": _REFRESH_TYPE, "sub": user_id, "fam": family_id,
               "jti": jti, "iat": _now(), "exp": exp}
    return jwt.encode(payload, s.jwt_secret, algorithm=s.jwt_algorithm), jti


def decode_token(token: str, *, expected_type: str = _ACCESS_TYPE) -> dict:
    """Decode + verify signature/expiry/type. Raises jwt.PyJWTError on failure."""
    s = get_settings()
    payload = jwt.decode(token, s.jwt_secret, algorithms=[s.jwt_algorithm])
    if payload.get("type") != expected_type:
        raise jwt.InvalidTokenError(f"wrong token type: {payload.get('type')!r}")
    return payload


def is_refresh_token(token: str) -> bool:
    try:
        decode_token(token, expected_type=_REFRESH_TYPE)
        return True
    except Exception:
        return False

"""Server-side session lifecycle: token families, rotation, reuse detection,
revocation (Phase 5).

A login creates an AuthSession row (the "family"). The refresh JWT carries
``fam`` (family id) and ``jti`` (this token's id); the DB stores only
SHA-256(jti) of the latest valid token. Each /auth/refresh mints a new jti
and overwrites the stored hash — the old token becomes invalid (rotation).
If a validly-signed token arrives whose jti does NOT match the stored hash,
it was already rotated: that is reuse (likely theft) and the whole family is
revoked immediately.
"""
from __future__ import annotations

import datetime

from sqlalchemy.orm import Session

from . import auth as auth_mod
from .models import AuthSession, User


class SessionError(Exception):
    """Base for session failures."""


class SessionRevoked(SessionError):
    pass


class ReuseDetected(SessionError):
    """A rotated refresh token was presented again — family revoked."""
    def __init__(self, family_id: str):
        super().__init__(f"refresh token reuse detected for family {family_id[:8]}")
        self.family_id = family_id


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def create_session(db: Session, user: User, *, ip: str | None = None,
                   user_agent: str | None = None) -> tuple[AuthSession, str]:
    """Create a token family for a fresh login. Returns (session, refresh_token)."""
    session = AuthSession(user_id=user.id, current_token_hash="",
                          ip=ip, user_agent=(user_agent or "")[:255])
    db.add(session)
    db.flush()  # assign id
    refresh, jti = auth_mod.create_refresh_token(user_id=user.id, family_id=session.id)
    session.current_token_hash = auth_mod.hash_token_id(jti)
    session.last_used_at = _now()
    return session, refresh


def rotate_session(db: Session, family_id: str, presented_jti: str,
                   user_id: str) -> tuple[AuthSession, str]:
    """Validate + rotate. Returns (session, new_refresh_token).

    Raises SessionRevoked if the family is revoked or unknown, ReuseDetected
    (and revokes the family) if the presented jti is not the current one.
    """
    # Row-level lock (Postgres; silently ignored on SQLite): serialize
    # concurrent refreshes of the same family so rotation stays single-use.
    # Without it, two racing refreshes both read the pre-rotation
    # current_token_hash and both succeed — double-issuing refresh tokens
    # and leaving the loser's token as a reuse-detection landmine that
    # revokes the family when its legitimate holder uses it. (Phase 6
    # finding: 2 racing refreshes both returned 200 on PostgreSQL.)
    # With the lock, the loser blocks until the winner commits, then sees
    # the rotated hash and follows the designed reuse path (401 + revoke).
    session = (
        db.query(AuthSession)
        .filter(AuthSession.id == family_id)
        .with_for_update()
        .one_or_none()
    )
    if not session or session.user_id != user_id or session.revoked_at is not None:
        raise SessionRevoked("session revoked or unknown")
    if session.current_token_hash != auth_mod.hash_token_id(presented_jti):
        # Valid signature, stale jti => token was already rotated => reuse.
        session.revoked_at = _now()
        session.revoked_reason = "reuse_detected"
        db.flush()
        raise ReuseDetected(family_id)
    refresh, new_jti = auth_mod.create_refresh_token(user_id=user_id, family_id=family_id)
    session.current_token_hash = auth_mod.hash_token_id(new_jti)
    session.last_used_at = _now()
    return session, refresh


def revoke_session(db: Session, family_id: str, user_id: str, reason: str = "logout") -> bool:
    """Revoke one family. Returns True if a live family was revoked."""
    session = db.get(AuthSession, family_id)
    if not session or session.user_id != user_id or session.revoked_at is not None:
        return False
    session.revoked_at = _now()
    session.revoked_reason = reason
    return True


def revoke_all_user_sessions(db: Session, user_id: str, reason: str) -> int:
    """Revoke every live family for a user (password reset/change, admin action)."""
    rows = (db.query(AuthSession)
            .filter(AuthSession.user_id == user_id,
                    AuthSession.revoked_at.is_(None)).all())
    for s in rows:
        s.revoked_at = _now()
        s.revoked_reason = reason
    return len(rows)


def list_sessions(db: Session, user_id: str) -> list[AuthSession]:
    return (db.query(AuthSession)
            .filter(AuthSession.user_id == user_id)
            .order_by(AuthSession.created_at.desc()).all())

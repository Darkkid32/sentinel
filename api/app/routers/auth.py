"""Authentication endpoints: login / refresh / logout / sessions / password reset.

Phase 5 hardens the Phase 4 JWT model:
- login is rate-limited by client IP AND account email (both keys apply
  whether or not the account exists — no enumeration oracle);
- refresh tokens rotate: every /auth/refresh mints a new token and
  invalidates the previous one; reuse of a rotated token revokes the whole
  token family (reuse detection);
- sessions (token families) can be listed and revoked; password reset
  invalidates all sessions.
"""
from __future__ import annotations

import datetime
import logging
import secrets

import jwt as pyjwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

log = logging.getLogger(__name__)

from common import audit as audit_mod
from common import auth as auth_mod
from common import mfa as mfa_mod
from common import rate_limit as rl_mod
from common import sessions as sess_mod
from common.config import get_settings
from common.models import AuthSession, MfaRecoveryCode, PasswordResetToken, User

from ..deps import CurrentUser, get_current_user, get_db
from common.schemas import (AccessTokenOut, LoginIn, LoginOut, LogoutIn, MeOut, RefreshIn,
                            SessionOut, TokenOut,
                            PasswordResetConfirmIn, PasswordResetRequestIn,
                            PasswordResetRequestOut)

router = APIRouter(prefix="/auth", tags=["auth"])

_RESET_TOKEN_MINUTES = 30


def _find_user(db: Session, email: str) -> User | None:
    return (db.query(User)
            .filter(User.email == email.strip().lower())
            .first())


def _client_ip(request: Request) -> str:
    # Direct peer from the ASGI connection; X-Forwarded-For is only honored
    # when the peer itself is in SENTINEL_TRUSTED_PROXIES — a spoofed header
    # from an untrusted peer is ignored (see
    # common.rate_limit.derive_client_ip). Unset => peer IP, as before.
    peer = request.client.host if request.client else "unknown"
    return rl_mod.derive_client_ip(peer, request.headers.get("x-forwarded-for"))


def _rate_limit_check(ip: str, email: str) -> None:
    """Raise 429 if the IP or account key is throttled. Identical response for
    both keys so throttling reveals nothing about the account.

    Fail closed: if the shared limiter cannot be consulted (Redis down /
    timeout), raise 503 and refuse the attempt rather than letting it
    through uncounted. The 503 response is identical for known and unknown
    accounts, so the outage reveals nothing about account existence.
    """
    limiter = rl_mod.get_limiter()
    keys = [rl_mod.ip_key(ip), rl_mod.account_key(email)]
    retry_after = 0.0
    try:
        for key in keys:
            allowed, retry = limiter.check(key)
            if not allowed:
                retry_after = max(retry_after, retry)
    except rl_mod.RateLimitUnavailable:
        log.warning("login refused: rate limiter unavailable (fail closed)")
        raise HTTPException(
            status_code=503,
            detail="login temporarily unavailable; try again",
            headers={"Retry-After": "5"})
    if retry_after:
        raise HTTPException(status_code=429,
                            detail="too many login attempts; try again later",
                            headers={"Retry-After": str(int(retry_after) + 1)})


def _record_login_attempt(ip: str, email: str, *, success: bool) -> None:
    limiter = rl_mod.get_limiter()
    ipk, ack = rl_mod.ip_key(ip), rl_mod.account_key(email)
    try:
        limiter.record_hit(ipk)
        limiter.record_hit(ack)
        if success:
            limiter.record_success(ack)
        else:
            limiter.record_failure(ipk)
            limiter.record_failure(ack)
    except rl_mod.RateLimitUnavailable:
        # The attempt already passed the throttle gate; the accounting write
        # failed, so this attempt goes uncounted. Log loudly (ops signal)
        # but do not change the login outcome — the gate, not the ledger,
        # is the security boundary, and the next check() will fail closed
        # again if Redis is still down.
        log.warning("rate limiter unavailable while recording login attempt; "
                    "attempt went uncounted (fail-closed gate still applies)")


@router.post("/login", response_model=LoginOut)
def login(payload: LoginIn, request: Request, response: Response,
          db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    ip = _client_ip(request)
    _rate_limit_check(ip, email)

    user = _find_user(db, email)
    if not user or not user.is_active or not auth_mod.verify_password(payload.password, user.password_hash):
        # Same response for unknown user / wrong password / inactive: no
        # account-enumeration oracle. Audit the failure (no secret material).
        _record_login_attempt(ip, email, success=False)
        audit_mod.audit(db, organization_id=user.organization_id if user else None,
                        actor=email, action="auth.login_failed",
                        detail={"reason": "bad credentials or inactive"})
        db.commit()
        raise HTTPException(status_code=401, detail="invalid credentials")

    _record_login_attempt(ip, email, success=True)

    # --- Phase 8 (WS-2): two-step login for MFA. The password step NEVER
    # issues a session for MFA-enrolled users: it returns a short-lived
    # MFA-pending token that only authorizes the MFA verify/enroll
    # endpoints. No AuthSession row is created here.
    required_roles = {r.strip().lower()
                      for r in get_settings().mfa_required_roles.split(",")
                      if r.strip()}
    if user.mfa_enabled:
        pending, jti = mfa_mod.create_mfa_pending_token(
            user_id=user.id, purpose=mfa_mod.PURPOSE_VERIFY)
        remaining = (db.query(MfaRecoveryCode)
                     .filter(MfaRecoveryCode.user_id == user.id,
                             MfaRecoveryCode.used_at.is_(None)).count())
        audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                        action="auth.login_mfa_pending",
                        detail={"user_id": user.id, "pending_jti": jti[:8]})
        db.commit()
        return LoginOut(mfa_required=True, mfa_pending_token=pending,
                        recovery_codes_remaining=remaining,
                        recovery_codes_exhausted=(remaining == 0))
    if user.role.lower() in required_roles:
        # MFA is mandatory for this role and not enrolled: the ONLY thing
        # this login yields is an enroll-purpose pending token. The client
        # must complete enrollment before any session can exist.
        pending, jti = mfa_mod.create_mfa_pending_token(
            user_id=user.id, purpose=mfa_mod.PURPOSE_ENROLL)
        audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                        action="auth.login_mfa_enroll_required",
                        detail={"user_id": user.id, "pending_jti": jti[:8],
                                "role": user.role})
        db.commit()
        return LoginOut(mfa_setup_required=True, mfa_pending_token=pending)

    access, expires_in = auth_mod.create_access_token(
        user_id=user.id, org_id=user.organization_id, email=user.email, role=user.role)
    session, refresh = sess_mod.create_session(
        db, user, ip=ip, user_agent=request.headers.get("user-agent"))
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="auth.login",
                    detail={"user_id": user.id, "session_id": session.id[:8]})
    db.commit()
    return LoginOut(access_token=access, refresh_token=refresh,
                    expires_in=expires_in)


@router.post("/refresh", response_model=TokenOut)
def refresh(payload: RefreshIn, request: Request, db: Session = Depends(get_db)):
    try:
        decoded = auth_mod.decode_token(payload.refresh_token, expected_type="refresh")
    except pyjwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="refresh token expired")
    except pyjwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid refresh token")
    family_id = decoded.get("fam")
    jti = decoded.get("jti")
    user_id = decoded.get("sub")
    if not family_id or not jti:
        # Pre-rotation token (Phase 4): no longer accepted; client must log in.
        raise HTTPException(status_code=401, detail="invalid refresh token")
    try:
        session, new_refresh = sess_mod.rotate_session(db, family_id, jti, user_id)
    except sess_mod.ReuseDetected:
        audit_mod.audit(db, organization_id=None, actor=user_id or "unknown",
                        action="auth.refresh_reuse",
                        detail={"family_id": family_id[:8],
                                "note": "rotated refresh token reused; family revoked"})
        db.commit()
        raise HTTPException(status_code=401, detail="invalid refresh token")
    except sess_mod.SessionRevoked:
        raise HTTPException(status_code=401, detail="invalid refresh token")
    user = db.get(User, user_id)
    if not user or not user.is_active:
        sess_mod.revoke_session(db, family_id, user_id, reason="admin")
        audit_mod.audit(db, organization_id=None, actor="unknown",
                        action="auth.refresh_failed",
                        detail={"reason": "user inactive or deleted"})
        db.commit()
        raise HTTPException(status_code=401, detail="invalid refresh token")
    access, expires_in = auth_mod.create_access_token(
        user_id=user.id, org_id=user.organization_id, email=user.email, role=user.role)
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="auth.refresh", detail={"user_id": user.id})
    db.commit()
    return TokenOut(access_token=access, refresh_token=new_refresh,
                    expires_in=expires_in)


@router.post("/logout")
def logout(payload: LogoutIn, db: Session = Depends(get_db),
           user: CurrentUser = Depends(get_current_user)):
    """Revoke the token family the refresh token belongs to."""
    try:
        decoded = auth_mod.decode_token(payload.refresh_token, expected_type="refresh")
    except pyjwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid refresh token")
    family_id = decoded.get("fam")
    if not family_id or not sess_mod.revoke_session(db, family_id, user.id, reason="logout"):
        raise HTTPException(status_code=404, detail="session not found")
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="auth.logout", detail={"family_id": family_id[:8]})
    db.commit()
    return {"ok": True}


@router.get("/sessions", response_model=list[SessionOut])
def list_my_sessions(db: Session = Depends(get_db),
                     user: CurrentUser = Depends(get_current_user)):
    sessions = sess_mod.list_sessions(db, user.id)
    return [SessionOut(id=s.id, created_at=s.created_at, last_used_at=s.last_used_at,
                       revoked_at=s.revoked_at, revoked_reason=s.revoked_reason,
                       ip=s.ip, user_agent=s.user_agent) for s in sessions]


@router.delete("/sessions/{family_id}")
def revoke_my_session(family_id: str, db: Session = Depends(get_db),
                      user: CurrentUser = Depends(get_current_user)):
    if not sess_mod.revoke_session(db, family_id, user.id, reason="logout"):
        raise HTTPException(status_code=404, detail="session not found")
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="auth.session_revoked", detail={"family_id": family_id[:8]})
    db.commit()
    return {"ok": True}


def _deliver_reset_token(db: Session, user: User, raw_token: str) -> str:
    """Deliver the reset token. Returns where it went (for audit detail).

    Non-production: returned in the API response (documented dev seam).
    Production: recorded to the integration outbox when an email integration
    exists for the org (admin-retrievable in stub mode); otherwise the admin
    must deliver out-of-band and the request is audit-logged.
    """
    s = get_settings()
    if s.environment != "production":
        return "response_dev_seam"
    from common.models import Integration, IntegrationOutbox, Project
    email_integs = (db.query(Integration)
                    .join(Project, Project.id == Integration.project_id)
                    .filter(Project.organization_id == user.organization_id,
                            Integration.kind == "email",
                            Integration.enabled.is_(True)).all())
    if not email_integs:
        return "no_email_integration"
    integ = email_integs[0]
    db.add(IntegrationOutbox(
        project_id=integ.project_id, integration_id=integ.id, kind="email",
        target_label=f"password-reset for {user.email}",
        payload={"to": user.email,
                 "subject": "Sentinel password reset",
                 # Stub mode: the outbox is the delivery channel (admin
                 # retrievable). Live email sending is a deployment concern.
                 "reset_token": raw_token,
                 "expires_minutes": _RESET_TOKEN_MINUTES},
        status="recorded"))
    return f"outbox:{integ.id[:8]}"


@router.post("/password-reset/request", response_model=PasswordResetRequestOut)
def password_reset_request(payload: PasswordResetRequestIn,
                           db: Session = Depends(get_db)):
    # Always 200, even for unknown emails: no enumeration oracle.
    email = payload.email.strip().lower()
    user = _find_user(db, email)
    if user and user.is_active:
        # Invalidate any outstanding reset tokens for this user first.
        now = datetime.datetime.now(datetime.timezone.utc)
        for old in (db.query(PasswordResetToken)
                    .filter(PasswordResetToken.user_id == user.id,
                            PasswordResetToken.used_at.is_(None)).all()):
            old.used_at = now
        raw = secrets.token_urlsafe(32)
        token = PasswordResetToken(
            user_id=user.id,
            token_hash=auth_mod.hash_token_id(raw),
            expires_at=now + datetime.timedelta(minutes=_RESET_TOKEN_MINUTES))
        db.add(token)
        where = _deliver_reset_token(db, user, raw)
        audit_mod.audit(db, organization_id=user.organization_id, actor=email,
                        action="auth.password_reset_requested",
                        detail={"via": where})
        db.commit()
        if where == "response_dev_seam":
            return PasswordResetRequestOut(ok=True, reset_token=raw,
                                           note="dev seam: token in response (non-production only)")
    else:
        db.commit()
    return PasswordResetRequestOut(ok=True)


@router.post("/password-reset/confirm")
def password_reset_confirm(payload: PasswordResetConfirmIn,
                           db: Session = Depends(get_db)):
    token_hash = auth_mod.hash_token_id(payload.token)
    prt = (db.query(PasswordResetToken)
           .filter(PasswordResetToken.token_hash == token_hash).first())
    now = datetime.datetime.now(datetime.timezone.utc)
    # SQLite returns naive datetimes; Postgres returns aware ones. Normalize
    # before comparing so expiry works on both engines.
    exp = prt.expires_at if prt else None
    if exp is not None and exp.tzinfo is None:
        exp = exp.replace(tzinfo=datetime.timezone.utc)
    if not prt or prt.used_at is not None or exp < now:
        raise HTTPException(status_code=400, detail="invalid or expired reset token")
    user = db.get(User, prt.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=400, detail="invalid or expired reset token")
    prt.used_at = now
    user.password_hash = auth_mod.hash_password(payload.new_password)
    # A password change invalidates every session: the requester may not be
    # the account owner.
    n = sess_mod.revoke_all_user_sessions(db, user.id, reason="password_reset")
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="auth.password_reset",
                    detail={"sessions_revoked": n})
    db.commit()
    return {"ok": True}


@router.get("/me", response_model=MeOut)
def me(user: CurrentUser = Depends(get_current_user)):
    return MeOut(id=user.id, email=user.email,
                 organization_id=user.organization_id, role=user.role)

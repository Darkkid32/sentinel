"""TOTP MFA endpoints (Phase 8, WS-2; closes ASVS 4.3.1 gap).

Flow:
- POST /auth/login (password) -> for MFA-enrolled users returns
  ``mfa_required`` + a short-lived MFA-pending token (NOT a session);
  for owner/admin roles without MFA returns ``mfa_setup_required`` +
  an enroll-purpose pending token. No full session exists until the
  second factor verifies.
- POST /auth/mfa/verify {mfa_pending_token, totp_code | recovery_code}
  -> real access + refresh tokens (a real AuthSession family is created).
- POST /auth/mfa/enroll/start + /enroll/confirm: two-step enrollment.
  The secret / otpauth URI / recovery codes are returned ONCE and never
  again by the API.
- POST /auth/mfa/disable: self-service disable; requires TOTP or recovery
  code proof (password-only disable is REFUSED — account-takeover guard).
- POST /auth/mfa/recovery-codes/regenerate: fresh code set from an
  authenticated session + current TOTP.
- GET /auth/mfa/status: enrollment state.

Every enable/disable/reset revokes ALL of the user's sessions via the
existing session-lifecycle code (common/sessions.py). The TOTP verify step
is brute-force throttled through the distributed limiter with mfa:-prefixed
keys and the same fail-closed semantics as password login.
"""
from __future__ import annotations

import datetime
import logging

import jwt as pyjwt
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

log = logging.getLogger(__name__)

from common import audit as audit_mod
from common import auth as auth_mod
from common import mfa as mfa_mod
from common import rate_limit as rl_mod
from common import sessions as sess_mod
from common import vault as vault_mod
from common.config import get_settings
from common.models import MfaRecoveryCode, User

from ..deps import CurrentUser, get_current_user, get_db
from common.schemas import (LoginOut, MfaDisableIn, MfaEnrollConfirmIn,
                            MfaEnrollConfirmOut, MfaEnrollStartIn,
                            MfaEnrollStartOut, MfaRecoveryCodesOut,
                            MfaStatusOut, MfaVerifyIn)

router = APIRouter(prefix="/auth/mfa", tags=["mfa"])


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _required_roles() -> set[str]:
    return {r.strip().lower()
            for r in get_settings().mfa_required_roles.split(",") if r.strip()}


def _mfa_ip_key(ip: str) -> str:
    # Distinct budget from password logins: a password-guessing attack must
    # not be able to eat the TOTP budget (or vice versa).
    return f"mfa:ip:{ip or 'unknown'}"


def _mfa_account_key(email: str) -> str:
    return f"mfa:acct:{email.strip().lower()}"


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    return rl_mod.derive_client_ip(peer, request.headers.get("x-forwarded-for"))


def _rate_limit_check(ip: str, email: str) -> None:
    """Throttle the TOTP verify step. Fail closed exactly like password
    login: limiter unavailable => 503, attempt refused."""
    limiter = rl_mod.get_limiter()
    keys = [_mfa_ip_key(ip), _mfa_account_key(email)]
    retry_after = 0.0
    try:
        for key in keys:
            allowed, retry = limiter.check(key)
            if not allowed:
                retry_after = max(retry_after, retry)
    except rl_mod.RateLimitUnavailable:
        log.warning("mfa verify refused: rate limiter unavailable (fail closed)")
        raise HTTPException(
            status_code=503,
            detail="mfa verification temporarily unavailable; try again",
            headers={"Retry-After": "5"})
    if retry_after:
        raise HTTPException(status_code=429,
                            detail="too many mfa attempts; try again later",
                            headers={"Retry-After": str(int(retry_after) + 1)})


def _record_mfa_attempt(ip: str, email: str, *, success: bool) -> None:
    limiter = rl_mod.get_limiter()
    ipk, ack = _mfa_ip_key(ip), _mfa_account_key(email)
    try:
        limiter.record_hit(ipk)
        limiter.record_hit(ack)
        if success:
            limiter.record_success(ack)
        else:
            limiter.record_failure(ipk)
            limiter.record_failure(ack)
    except rl_mod.RateLimitUnavailable:
        log.warning("rate limiter unavailable while recording mfa attempt; "
                    "attempt went uncounted (fail-closed gate still applies)")


def _pending_user(db: Session, token: str, purpose: str) -> User:
    """Resolve an MFA-pending token to its user. 401 on bad signature /
    expiry / wrong type / purpose mismatch / inactive user."""
    try:
        payload = mfa_mod.decode_mfa_pending_token(token, expected_purpose=purpose)
    except pyjwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid or expired mfa token")
    except ValueError as exc:
        # Purpose mismatch: a verify token presented to an enroll endpoint
        # or vice versa. Not a server error — refuse.
        raise HTTPException(status_code=403, detail=str(exc))
    user = db.get(User, payload.get("sub"))
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="invalid or expired mfa token")
    return user


def _resolve_enroll_caller(request: Request, db: Session,
                           pending_token: str | None) -> tuple[User, str]:
    """Who is allowed to (re)start enrollment? Either:
    - an enroll-purpose MFA-pending token from a FRESH password login
      (mandatory first-login flow; proves recent password auth), or
    - a live access token (opt-in / re-enrollment from an active session).
    Returns (user, method). 401 when neither credential is present/valid.
    """
    if pending_token:
        return _pending_user(db, pending_token, mfa_mod.PURPOSE_ENROLL), "pending"
    authz = request.headers.get("authorization") or ""
    if authz.lower().startswith("bearer "):
        try:
            payload = auth_mod.decode_token(authz[7:].strip(), expected_type="access")
        except pyjwt.PyJWTError:
            raise HTTPException(status_code=401, detail="invalid access token")
        user = db.get(User, payload.get("sub"))
        if not user or not user.is_active:
            raise HTTPException(status_code=401, detail="user inactive or deleted")
        return user, "session"
    raise HTTPException(
        status_code=401,
        detail="enrollment requires a fresh password login (mfa_pending_token) "
               "or an active session")


def _codes_remaining(db: Session, user_id: str) -> int:
    return (db.query(MfaRecoveryCode)
            .filter(MfaRecoveryCode.user_id == user_id,
                    MfaRecoveryCode.used_at.is_(None)).count())


def _issue_codes(db: Session, user: User) -> list[str]:
    """Generate, hash-store, and return a fresh recovery-code set. Any
    previous codes for the user are invalidated (deleted). Plaintext is
    returned ONLY here — the caller shows it once."""
    s = get_settings()
    (db.query(MfaRecoveryCode)
       .filter(MfaRecoveryCode.user_id == user.id).delete())
    codes = mfa_mod.generate_recovery_codes(count=s.mfa_recovery_code_count)
    for code in codes:
        db.add(MfaRecoveryCode(user_id=user.id,
                              code_hash=mfa_mod.hash_recovery_code(code)))
    db.flush()
    return codes


def _consume_recovery_code(db: Session, user: User, code: str) -> bool:
    """Atomically consume one recovery code (row lock: concurrent use of the
    same code succeeds at most once). Returns True on success."""
    row = (db.query(MfaRecoveryCode)
           .filter(MfaRecoveryCode.user_id == user.id,
                   MfaRecoveryCode.code_hash == mfa_mod.hash_recovery_code(code))
           .with_for_update()
           .one_or_none())
    if not row or row.used_at is not None:
        return False
    row.used_at = _now()
    db.flush()
    return True


def _clear_mfa(db: Session, user: User) -> None:
    """Remove all MFA state for a user (secret, pending enrollment, codes)."""
    user.totp_secret_enc = None
    user.mfa_enabled = False
    user.mfa_enrolled_at = None
    user.pending_totp_secret_enc = None
    user.pending_enrollment_expires_at = None
    (db.query(MfaRecoveryCode)
       .filter(MfaRecoveryCode.user_id == user.id).delete())


# ---------------------------------------------------------------------------
# Enrollment.
# ---------------------------------------------------------------------------

@router.post("/enroll/start", response_model=MfaEnrollStartOut)
def enroll_start(payload: MfaEnrollStartIn, request: Request,
                 db: Session = Depends(get_db)):
    user, method = _resolve_enroll_caller(request, db, payload.mfa_pending_token)
    if user.mfa_enabled:
        raise HTTPException(status_code=409,
                            detail="mfa already enabled; disable it first to re-enroll")
    if not vault_mod.vault_configured():
        # Fail closed: an unenrolled admin must never silently skip MFA
        # because the vault key is missing.
        log.error("mfa enrollment refused: SENTINEL_VAULT_KEY not configured")
        raise HTTPException(status_code=503,
                            detail="mfa enrollment unavailable (server misconfigured)")
    secret = mfa_mod.generate_totp_secret()
    try:
        user.pending_totp_secret_enc = mfa_mod.encrypt_totp_secret(secret)
    except vault_mod.VaultNotConfigured:
        # Invalid key (not just missing): fail closed, never silently skip.
        log.error("mfa enrollment refused: SENTINEL_VAULT_KEY invalid")
        raise HTTPException(status_code=503,
                            detail="mfa enrollment unavailable (server misconfigured)")
    ttl = get_settings().mfa_pending_minutes * 2
    user.pending_enrollment_expires_at = _now() + datetime.timedelta(minutes=ttl)
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="auth.mfa_enroll_started",
                    detail={"user_id": user.id, "via": method})
    db.commit()
    # The secret / URI are returned ONCE — never again by any endpoint.
    return MfaEnrollStartOut(
        otpauth_uri=mfa_mod.provisioning_uri(secret, user.email),
        secret=secret,
        expires_in=ttl * 60)


@router.post("/enroll/confirm", response_model=MfaEnrollConfirmOut)
def enroll_confirm(payload: MfaEnrollConfirmIn, request: Request,
                   db: Session = Depends(get_db)):
    user, method = _resolve_enroll_caller(request, db, payload.mfa_pending_token)
    if user.mfa_enabled:
        raise HTTPException(status_code=409, detail="mfa already enabled")
    # The confirm step verifies a TOTP code: throttle it exactly like the
    # login verify step (same mfa: keys, same fail-closed semantics).
    ip = _client_ip(request)
    _rate_limit_check(ip, user.email)
    blob = user.pending_totp_secret_enc
    exp = user.pending_enrollment_expires_at
    if exp is not None and exp.tzinfo is None:  # sqlite returns naive datetimes
        exp = exp.replace(tzinfo=datetime.timezone.utc)
    if not blob or not exp or exp < _now():
        raise HTTPException(status_code=400,
                            detail="no pending mfa enrollment; start enrollment first")
    try:
        secret = mfa_mod.decrypt_totp_secret(blob)
    except Exception:
        log.exception("mfa enrollment: pending secret undecryptable")
        raise HTTPException(status_code=500, detail="mfa enrollment failed")
    if not mfa_mod.verify_totp(secret, payload.totp_code):
        _record_mfa_attempt(ip, user.email, success=False)
        audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                        action="auth.mfa_enroll_failed",
                        detail={"user_id": user.id, "reason": "bad totp at confirm"})
        db.commit()
        raise HTTPException(status_code=401, detail="invalid totp code")
    _record_mfa_attempt(ip, user.email, success=True)
    user.totp_secret_enc = blob  # promote the confirmed secret
    user.mfa_enabled = True
    user.mfa_enrolled_at = _now()
    user.pending_totp_secret_enc = None
    user.pending_enrollment_expires_at = None
    codes = _issue_codes(db, user)
    # Enabling MFA invalidates every existing session: the enrollment may
    # have happened on a device the account owner does not control.
    n = sess_mod.revoke_all_user_sessions(db, user.id, reason="mfa_enabled")
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="auth.mfa_enabled",
                    detail={"user_id": user.id, "via": method,
                            "recovery_codes_issued": len(codes),
                            "sessions_revoked": n})
    db.commit()
    return MfaEnrollConfirmOut(recovery_codes=codes)


# ---------------------------------------------------------------------------
# Second step: exchange the pending token for a real session.
# ---------------------------------------------------------------------------

@router.post("/verify", response_model=LoginOut)
def mfa_verify(payload: MfaVerifyIn, request: Request,
               db: Session = Depends(get_db)):
    has_totp = bool(payload.totp_code)
    has_rc = bool(payload.recovery_code)
    if has_totp == has_rc:  # both or neither
        raise HTTPException(status_code=400,
                            detail="provide exactly one of totp_code, recovery_code")
    try:
        pending = mfa_mod.decode_mfa_pending_token(
            payload.mfa_pending_token, expected_purpose=mfa_mod.PURPOSE_VERIFY)
    except pyjwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid or expired mfa token")
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    user = db.get(User, pending.get("sub"))
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="invalid or expired mfa token")
    if not user.mfa_enabled or not user.totp_secret_enc:
        # Fail closed on corrupted MFA state: never fall back to
        # password-only login for an MFA-flagged account.
        log.error("mfa verify for user %s with mfa_enabled but no secret", user.id[:8])
        raise HTTPException(status_code=500, detail="mfa misconfigured; contact admin")

    ip = _client_ip(request)
    _rate_limit_check(ip, user.email)

    method = "totp"
    if has_totp:
        try:
            secret = mfa_mod.decrypt_totp_secret(user.totp_secret_enc)
        except Exception:
            log.exception("mfa verify: secret undecryptable")
            raise HTTPException(status_code=500, detail="mfa misconfigured; contact admin")
        ok = mfa_mod.verify_totp(secret, payload.totp_code or "")
    else:
        method = "recovery_code"
        ok = _consume_recovery_code(db, user, payload.recovery_code or "")

    if not ok:
        _record_mfa_attempt(ip, user.email, success=False)
        audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                        action="auth.mfa_verify_failed",
                        detail={"user_id": user.id, "method": method})
        db.commit()
        raise HTTPException(status_code=401, detail="invalid mfa code")

    _record_mfa_attempt(ip, user.email, success=True)
    access, expires_in = auth_mod.create_access_token(
        user_id=user.id, org_id=user.organization_id, email=user.email, role=user.role)
    session, refresh = sess_mod.create_session(
        db, user, ip=ip, user_agent=request.headers.get("user-agent"))
    remaining = _codes_remaining(db, user.id)
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="auth.login",
                    detail={"user_id": user.id, "session_id": session.id[:8],
                            "mfa": method})
    if method == "recovery_code":
        audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                        action="auth.mfa_recovery_code_used",
                        detail={"user_id": user.id,
                                "recovery_codes_remaining": remaining})
    db.commit()
    return LoginOut(access_token=access, refresh_token=refresh,
                    expires_in=expires_in,
                    recovery_codes_remaining=remaining,
                    recovery_codes_exhausted=(remaining == 0))


# ---------------------------------------------------------------------------
# Authenticated self-service: status / disable / regenerate codes.
# ---------------------------------------------------------------------------

@router.get("/status", response_model=MfaStatusOut)
def mfa_status(db: Session = Depends(get_db),
               user: CurrentUser = Depends(get_current_user)):
    full = db.get(User, user.id)
    remaining = _codes_remaining(db, user.id)
    return MfaStatusOut(
        mfa_enabled=bool(full.mfa_enabled),
        enrolled_at=full.mfa_enrolled_at,
        recovery_codes_remaining=remaining,
        recovery_codes_exhausted=(bool(full.mfa_enabled) and remaining == 0),
        mfa_required_for_role=user.role.lower() in _required_roles())


@router.post("/disable")
def mfa_disable(payload: MfaDisableIn, db: Session = Depends(get_db),
                user: CurrentUser = Depends(get_current_user)):
    """Self-service MFA disable. Requires possession proof (current TOTP or
    an unused recovery code). Password-only disable is REFUSED: a stolen
    password alone must never be able to strip the second factor."""
    has_totp = bool(payload.totp_code)
    has_rc = bool(payload.recovery_code)
    if has_totp == has_rc:
        raise HTTPException(status_code=400,
                            detail="provide exactly one of totp_code, recovery_code")
    full = db.get(User, user.id)
    if not full.mfa_enabled:
        raise HTTPException(status_code=409, detail="mfa not enabled")
    if has_totp:
        try:
            secret = mfa_mod.decrypt_totp_secret(full.totp_secret_enc or "")
        except Exception:
            raise HTTPException(status_code=500, detail="mfa misconfigured; contact admin")
        if not mfa_mod.verify_totp(secret, payload.totp_code or ""):
            audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                            action="auth.mfa_disable_failed",
                            detail={"reason": "bad totp"})
            db.commit()
            raise HTTPException(status_code=401, detail="invalid totp code")
        method = "totp"
    else:
        if not _consume_recovery_code(db, full, payload.recovery_code or ""):
            audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                            action="auth.mfa_disable_failed",
                            detail={"reason": "bad recovery code"})
            db.commit()
            raise HTTPException(status_code=401, detail="invalid recovery code")
        method = "recovery_code"
        audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                        action="auth.mfa_recovery_code_used",
                        detail={"user_id": user.id, "context": "mfa_disable"})
    _clear_mfa(db, full)
    n = sess_mod.revoke_all_user_sessions(db, user.id, reason="mfa_disabled")
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="auth.mfa_disabled",
                    detail={"user_id": user.id, "via": method,
                            "sessions_revoked": n})
    db.commit()
    # NOTE: the caller's own session is among the revoked ones; the client
    # must log in again. For owner/admin roles the next login forces
    # re-enrollment (MFA is mandatory for those roles).
    return {"ok": True}


@router.post("/recovery-codes/regenerate", response_model=MfaRecoveryCodesOut)
def regenerate_recovery_codes(payload: MfaDisableIn, db: Session = Depends(get_db),
                              user: CurrentUser = Depends(get_current_user)):
    """Issue a fresh recovery-code set (old codes invalidated). Requires
    current TOTP proof. Sessions are NOT revoked: the caller already proved
    possession of the enrolled factor."""
    if not payload.totp_code:
        raise HTTPException(status_code=400, detail="totp_code is required")
    full = db.get(User, user.id)
    if not full.mfa_enabled:
        raise HTTPException(status_code=409, detail="mfa not enabled")
    try:
        secret = mfa_mod.decrypt_totp_secret(full.totp_secret_enc or "")
    except Exception:
        raise HTTPException(status_code=500, detail="mfa misconfigured; contact admin")
    if not mfa_mod.verify_totp(secret, payload.totp_code):
        audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                        action="auth.mfa_recovery_codes_regenerate_failed",
                        detail={"reason": "bad totp"})
        db.commit()
        raise HTTPException(status_code=401, detail="invalid totp code")
    codes = _issue_codes(db, full)
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="auth.mfa_recovery_codes_regenerated",
                    detail={"user_id": user.id, "codes_issued": len(codes)})
    db.commit()
    return MfaRecoveryCodesOut(recovery_codes=codes)

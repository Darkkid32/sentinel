"""User management (Phase 4). Owner/admin only.

Users belong to exactly one org; management actions are scoped to the
caller's org. Owners manage everyone; admins manage analyst/viewer only
(privilege-escalation guard in deps.user_can_manage).
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from common import audit as audit_mod
from common import auth as auth_mod
from common import sessions as sess_mod
from common.models import ROLE_RANK, MfaRecoveryCode, User

from ..deps import (CurrentUser, get_current_user, get_db, require_min_role,
                    user_can_manage)
from common.schemas import UserCreate, UserOut, UserUpdate

router = APIRouter(tags=["users"])
_manage = require_min_role("admin")


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(payload: UserCreate, db: Session = Depends(get_db),
                user: CurrentUser = Depends(_manage)):
    if not user_can_manage(user, payload.role):
        raise HTTPException(403, "cannot create a user with that role")
    email = payload.email.strip().lower()
    if db.query(User).filter_by(email=email).first():
        raise HTTPException(409, "email already registered")
    new = User(organization_id=user.organization_id, email=email,
               password_hash=auth_mod.hash_password(payload.password),
               role=payload.role, is_active=True)
    db.add(new)
    db.flush()
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="user.created",
                    detail={"user_id": new.id, "email": email, "role": payload.role})
    db.commit()
    db.refresh(new)
    return new


@router.get("/users", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), user: CurrentUser = Depends(_manage)):
    return (db.query(User).filter_by(organization_id=user.organization_id)
            .order_by(User.email).all())


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: str, payload: UserUpdate, db: Session = Depends(get_db),
                user: CurrentUser = Depends(_manage)):
    target = db.get(User, user_id)
    if not target or target.organization_id != user.organization_id:
        raise HTTPException(404, "user not found")
    if payload.role is not None:
        if not user_can_manage(user, payload.role) or not user_can_manage(user, target.role):
            raise HTTPException(403, "cannot change to/from that role")
        target.role = payload.role
    if payload.is_active is not None:
        if target.id == user.id and payload.is_active is False:
            raise HTTPException(400, "cannot deactivate yourself")
        target.is_active = payload.is_active
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="user.updated",
                    detail={"user_id": target.id, "role": target.role,
                            "is_active": target.is_active})
    db.commit()
    db.refresh(target)
    return target


@router.delete("/users/{user_id}", status_code=204)
def delete_user(user_id: str, db: Session = Depends(get_db),
                user: CurrentUser = Depends(_manage)):
    target = db.get(User, user_id)
    if not target or target.organization_id != user.organization_id:
        raise HTTPException(404, "user not found")
    if target.id == user.id:
        raise HTTPException(400, "cannot delete yourself")
    if not user_can_manage(user, target.role):
        raise HTTPException(403, "cannot delete a user with that role")
    # Deleting the last owner would orphan the org.
    if target.role == "owner":
        owners = (db.query(User).filter_by(organization_id=user.organization_id,
                                           role="owner", is_active=True).count())
        if owners <= 1:
            raise HTTPException(400, "cannot delete the last active owner")
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="user.deleted",
                    detail={"user_id": target.id, "email": target.email})
    db.delete(target)
    db.commit()
    return None


@router.post("/users/{user_id}/mfa/disable")
def admin_disable_mfa(user_id: str, db: Session = Depends(get_db),
                      user: CurrentUser = Depends(_manage)):
    """Admin-assisted MFA reset: disable another user's MFA (lost
    authenticator AND lost recovery codes).

    This is the ONLY password-less MFA reset path, and it deliberately
    requires a second human (owner, or admin for analyst/viewer — the same
    privilege rules as user management):
    - the target's sessions are ALL revoked (reason=mfa_admin_disabled);
    - the action is audited with the admin as actor;
    - an admin can never disable their OWN mfa here (that would bypass
      possession proof — use the self-service endpoint with TOTP/code).

    There is intentionally NO self-service password-only MFA reset:
    a stolen password alone must never strip the second factor.
    """
    target = db.get(User, user_id)
    if not target or target.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="user not found")
    if target.id == user.id:
        raise HTTPException(
            status_code=400,
            detail="cannot reset your own mfa here; use POST /auth/mfa/disable "
                   "with your totp code or a recovery code")
    if not user_can_manage(user, target.role):
        raise HTTPException(status_code=403,
                            detail="cannot reset mfa for a user with that role")
    if not target.mfa_enabled:
        raise HTTPException(status_code=409, detail="mfa not enabled for this user")
    target.totp_secret_enc = None
    target.mfa_enabled = False
    target.mfa_enrolled_at = None
    target.pending_totp_secret_enc = None
    target.pending_enrollment_expires_at = None
    (db.query(MfaRecoveryCode)
       .filter(MfaRecoveryCode.user_id == target.id).delete())
    n = sess_mod.revoke_all_user_sessions(db, target.id, reason="mfa_admin_disabled")
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="auth.mfa_admin_disabled",
                    detail={"target_user_id": target.id,
                            "target_email": target.email,
                            "sessions_revoked": n})
    db.commit()
    # For owner/admin roles the target's next login forces re-enrollment
    # (MFA is mandatory for those roles).
    return {"ok": True}

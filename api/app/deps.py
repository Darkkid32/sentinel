"""Shared API dependencies: DB session + JWT identity + RBAC + org scoping.

Phase 4 replaces the X-API-Key seam with JWT login (POST /auth/login).
Every protected endpoint depends on ``get_current_user``; role gates use
``require_role(...)`` / ``require_min_role(...)``; every resource lookup goes
through the ``*_for_user`` helpers below so a user can only ever see their
own organization's data (cross-org access returns 404, never 403, to avoid
leaking resource existence).
"""
from __future__ import annotations

import dataclasses

import jwt as pyjwt
from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session

from common import auth as auth_mod
from common.config import get_settings
from common.models import (ROLE_RANK, Organization, Project, ProjectMember, Scan,
                           Target, User)

_engine = None


def get_engine():
    global _engine
    if _engine is None:
        from sqlalchemy import create_engine
        _engine = create_engine(get_settings().database_url, pool_pre_ping=True)
    return _engine


def get_db():
    from sqlalchemy.orm import sessionmaker
    session = sessionmaker(bind=get_engine())()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@dataclasses.dataclass(frozen=True)
class CurrentUser:
    id: str
    email: str
    organization_id: str
    role: str


def _unauthorized(detail: str = "authentication required") -> HTTPException:
    return HTTPException(status_code=401, detail=detail,
                         headers={"WWW-Authenticate": "Bearer"})


def get_current_user(authorization: str | None = Header(default=None)) -> CurrentUser:
    """Validate the Bearer JWT and return the caller's identity.

    The token is cross-checked against the users table (org, role,
    is_active) so role changes / deactivation take effect without waiting
    for token expiry.
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        raise _unauthorized()
    token = authorization[7:].strip()
    try:
        payload = auth_mod.decode_token(token, expected_type="access")
    except pyjwt.ExpiredSignatureError:
        raise _unauthorized("token expired")
    except pyjwt.PyJWTError:
        raise _unauthorized("invalid token")
    # Cross-check against the DB: never trust a stale token's role/org.
    from sqlalchemy.orm import sessionmaker
    session = sessionmaker(bind=get_engine())()
    try:
        user = session.get(User, payload.get("sub"))
    finally:
        session.close()
    if not user or not user.is_active:
        raise _unauthorized("user inactive or deleted")
    return CurrentUser(id=user.id, email=user.email,
                       organization_id=user.organization_id, role=user.role)


def require_min_role(minimum: str):
    """Dependency factory: caller must have at least ``minimum`` role.

    Hierarchy: viewer < analyst < admin < owner.
    """
    need = ROLE_RANK[minimum]

    def checker(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        have = ROLE_RANK.get(user.role, 0)
        if have < need:
            raise HTTPException(status_code=403,
                                detail=f"requires {minimum} role or higher")
        return user

    return checker


def require_role(*roles: str):
    """Dependency factory: caller must have exactly one of ``roles``."""

    def checker(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if user.role not in roles:
            raise HTTPException(status_code=403,
                                detail=f"requires one of roles: {', '.join(roles)}")
        return user

    return checker


# ---------------------------------------------------------------------------
# Org-scoped resource lookups. All return 404 for missing OR foreign-org
# resources (no existence oracle across org boundaries).
# ---------------------------------------------------------------------------

def org_for_user(db: Session, user: CurrentUser, org_id: str) -> Organization:
    if org_id != user.organization_id:
        raise HTTPException(404, "organization not found")
    org = db.get(Organization, org_id)
    if not org:
        raise HTTPException(404, "organization not found")
    return org


def project_for_user(db: Session, user: CurrentUser, project_id: str) -> Project:
    proj = db.get(Project, project_id)
    if not proj or proj.organization_id != user.organization_id:
        raise HTTPException(404, "project not found")
    if ROLE_RANK.get(user.role, 0) >= ROLE_RANK["admin"]:
        return proj
    member = (db.query(ProjectMember)
              .filter_by(project_id=proj.id, user_id=user.id).first())
    if not member:
        raise HTTPException(404, "project not found")
    return proj


def target_for_user(db: Session, user: CurrentUser, target_id: str) -> Target:
    target = db.get(Target, target_id)
    if not target:
        raise HTTPException(404, "target not found")
    project_for_user(db, user, target.project_id)  # org + membership check
    return target


def scan_for_user(db: Session, user: CurrentUser, scan_id: str) -> Scan:
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    target_for_user(db, user, scan.target_id)  # org + membership check
    return scan


def user_can_manage(manager: CurrentUser, target_role: str) -> bool:
    """Can ``manager`` create/modify a user with ``target_role``?

    Owners manage everyone; admins manage analyst/viewer only (never
    owner/admin — privilege-escalation guard).
    """
    if manager.role == "owner":
        return True
    if manager.role == "admin":
        return ROLE_RANK.get(target_role, 0) < ROLE_RANK["admin"]
    return False

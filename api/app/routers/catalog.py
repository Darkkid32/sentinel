"""Organization / project / target endpoints (Phase 4: JWT + RBAC + org isolation).

- Any authenticated user may create an organization; the creator moves into
  it as owner (single-org membership model — see docs/API.md).
- Targets: admin+ to create/delete. Reads: any org member with project access.
- Credentials: admin+ to write; reads are redacted metadata only.
- Project membership: owner/admin manage the member list.
"""
from __future__ import annotations

from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from common import audit as audit_mod
from common import redact as redact_mod
from common import vault as vault_mod
from common.models import (ROLE_RANK, Organization, Project, ProjectMember,
                           Target, User)
from common.schemas import (CredentialsIn, OrgCreate, OrgOut, ProjectCreate,
                            ProjectMemberAdd, ProjectMemberOut, ProjectOut,
                            TargetCreate, TargetOut)

from ..deps import (CurrentUser, get_current_user, org_for_user,
                    project_for_user, require_min_role, target_for_user, get_db)

router = APIRouter()
_admin = require_min_role("admin")


# ---------------------------------------------------------------------------
# Organizations
# ---------------------------------------------------------------------------

@router.post("/organizations", response_model=OrgOut, status_code=201)
def create_org(payload: OrgCreate, db: Session = Depends(get_db),
               user: CurrentUser = Depends(get_current_user)):
    """Create an org and move the caller into it as owner (single-org model)."""
    org = Organization(name=payload.name)
    db.add(org)
    db.flush()
    me = db.get(User, user.id)
    assert me is not None
    old_org = me.organization_id
    me.organization_id = org.id
    me.role = "owner"
    audit_mod.audit(db, organization_id=org.id, actor=user.email, action="org.created",
                    detail={"org_id": org.id, "name": org.name,
                            "moved_from_org": old_org})
    db.commit()
    db.refresh(org)
    return org


@router.get("/organizations", response_model=list[OrgOut])
def list_orgs(db: Session = Depends(get_db), user: CurrentUser = Depends(get_current_user)):
    org = db.get(Organization, user.organization_id)
    return [org] if org else []


@router.get("/organizations/{org_id}", response_model=OrgOut)
def get_org(org_id: str, db: Session = Depends(get_db),
            user: CurrentUser = Depends(get_current_user)):
    return org_for_user(db, user, org_id)


# ---------------------------------------------------------------------------
# Projects (+ membership)
# ---------------------------------------------------------------------------

@router.get("/projects", response_model=list[ProjectOut])
def list_projects(db: Session = Depends(get_db),
                  user: CurrentUser = Depends(get_current_user)):
    """Projects in the caller's org that they can access (admin+ sees all)."""
    q = db.query(Project).filter_by(organization_id=user.organization_id)
    if ROLE_RANK.get(user.role, 0) < ROLE_RANK["admin"]:
        member_ids = [r[0] for r in
                      db.query(ProjectMember.project_id).filter_by(user_id=user.id).all()]
        q = q.filter(Project.id.in_(member_ids))
    return q.order_by(Project.created_at.desc()).all()


@router.post("/projects", response_model=ProjectOut, status_code=201)
def create_project(payload: ProjectCreate, db: Session = Depends(get_db),
                   user: CurrentUser = Depends(require_min_role("admin"))):
    org = org_for_user(db, user, payload.organization_id)
    proj = Project(organization_id=org.id, name=payload.name)
    db.add(proj)
    db.flush()
    # Creator is auto-added so analysts/viewers keep access to their projects.
    db.add(ProjectMember(project_id=proj.id, user_id=user.id))
    audit_mod.audit(db, organization_id=org.id, actor=user.email, action="project.created",
                    detail={"project_id": proj.id, "name": proj.name})
    db.commit()
    db.refresh(proj)
    return proj


@router.get("/projects/{project_id}", response_model=ProjectOut)
def get_project(project_id: str, db: Session = Depends(get_db),
                user: CurrentUser = Depends(get_current_user)):
    return project_for_user(db, user, project_id)


@router.get("/projects/{project_id}/members", response_model=list[ProjectMemberOut])
def list_members(project_id: str, db: Session = Depends(get_db),
                 user: CurrentUser = Depends(get_current_user)):
    proj = project_for_user(db, user, project_id)
    rows = db.query(ProjectMember).filter_by(project_id=proj.id).all()
    out = []
    for m in rows:
        u = db.get(User, m.user_id)
        o = ProjectMemberOut.model_validate(m)
        o.user_email = u.email if u else None
        out.append(o)
    return out


@router.post("/projects/{project_id}/members", response_model=ProjectMemberOut, status_code=201)
def add_member(project_id: str, payload: ProjectMemberAdd, db: Session = Depends(get_db),
               user: CurrentUser = Depends(_admin)):
    proj = project_for_user(db, user, project_id)
    member_user = db.get(User, payload.user_id)
    if not member_user or member_user.organization_id != user.organization_id:
        raise HTTPException(404, "user not found in this organization")
    existing = (db.query(ProjectMember)
                .filter_by(project_id=proj.id, user_id=member_user.id).first())
    if existing:
        raise HTTPException(409, "already a member")
    m = ProjectMember(project_id=proj.id, user_id=member_user.id)
    db.add(m)
    db.flush()
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="project.member_added",
                    detail={"project_id": proj.id, "user_id": member_user.id,
                            "email": member_user.email})
    db.commit()
    db.refresh(m)
    o = ProjectMemberOut.model_validate(m)
    o.user_email = member_user.email
    return o


@router.delete("/projects/{project_id}/members/{member_user_id}", status_code=204)
def remove_member(project_id: str, member_user_id: str, db: Session = Depends(get_db),
                  user: CurrentUser = Depends(_admin)):
    proj = project_for_user(db, user, project_id)
    m = (db.query(ProjectMember)
         .filter_by(project_id=proj.id, user_id=member_user_id).first())
    if not m:
        raise HTTPException(404, "member not found")
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="project.member_removed",
                    detail={"project_id": proj.id, "user_id": member_user_id})
    db.delete(m)
    db.commit()
    return None


# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------

@router.post("/targets", response_model=TargetOut, status_code=201)
def create_target(payload: TargetCreate, db: Session = Depends(get_db),
                  user: CurrentUser = Depends(_admin)):
    proj = project_for_user(db, user, payload.project_id)
    parsed = urlparse(payload.url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(400, "target url must be an http(s) URL with a host")
    allowed = list(dict.fromkeys(payload.allowed_domains or [parsed.hostname]))
    target = Target(project_id=proj.id, name=payload.name, url=payload.url,
                    allowed_domains=allowed, excluded_paths=list(payload.excluded_paths or []),
                    auth_config=payload.auth_config, notes=payload.notes)
    db.add(target)
    db.flush()
    audit_mod.audit(db, organization_id=proj.organization_id, actor=user.email,
                    action="target.created",
                    detail={"target_id": target.id, "url": target.url,
                            "allowed_domains": allowed,
                            "excluded_paths": target.excluded_paths,
                            "auth_provided": bool(payload.auth_config)})
    db.commit()
    out = TargetOut.model_validate(target)
    out.auth_config = redact_mod.redact(payload.auth_config)
    return out


@router.get("/targets/{target_id}", response_model=TargetOut)
def get_target(target_id: str, db: Session = Depends(get_db),
               user: CurrentUser = Depends(get_current_user)):
    target = target_for_user(db, user, target_id)
    out = TargetOut.model_validate(target)
    out.auth_config = redact_mod.redact(target.auth_config)
    return out


@router.get("/projects/{project_id}/targets", response_model=list[TargetOut])
def list_targets(project_id: str, db: Session = Depends(get_db),
                 user: CurrentUser = Depends(get_current_user)):
    proj = project_for_user(db, user, project_id)
    targets = (db.query(Target).filter(Target.project_id == proj.id)
               .order_by(Target.created_at.desc()).all())
    outs = []
    for t in targets:
        out = TargetOut.model_validate(t)
        out.auth_config = redact_mod.redact(t.auth_config)
        outs.append(out)
    return outs


@router.delete("/targets/{target_id}", status_code=204)
def delete_target(target_id: str, db: Session = Depends(get_db),
                  user: CurrentUser = Depends(_admin)):
    target = target_for_user(db, user, target_id)
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="target.deleted",
                    detail={"target_id": target.id, "url": target.url})
    db.delete(target)
    db.commit()
    return None


# ---------------------------------------------------------------------------
# Credential vault (Phase 4): encrypted-at-rest target credentials.
# ---------------------------------------------------------------------------

@router.post("/targets/{target_id}/credentials", status_code=201)
def store_credentials(target_id: str, payload: CredentialsIn,
                      db: Session = Depends(get_db),
                      user: CurrentUser = Depends(_admin)):
    """Encrypt credential material with the vault and store the ciphertext.

    Never returns plaintext; the audit log records only that credentials
    were stored (never the values).
    """
    target = target_for_user(db, user, target_id)
    try:
        token = vault_mod.get_vault().encrypt_json(payload.credentials)
    except vault_mod.VaultNotConfigured as exc:
        raise HTTPException(503, str(exc))
    target.auth_config_enc = token
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="target.credentials_stored",
                    detail={"target_id": target.id,
                            "keys": sorted(str(k) for k in payload.credentials)})
    db.commit()
    return {"stored": True, "target_id": target.id}


@router.get("/targets/{target_id}/credentials")
def read_credentials(target_id: str, db: Session = Depends(get_db),
                     user: CurrentUser = Depends(_admin)):
    """Redacted metadata only: key names with secret values masked."""
    target = target_for_user(db, user, target_id)
    if not target.auth_config_enc:
        return {"stored": False, "credentials": None}
    try:
        plain = vault_mod.get_vault().decrypt_json(target.auth_config_enc)
    except vault_mod.VaultNotConfigured as exc:
        raise HTTPException(503, str(exc))
    except ValueError as exc:
        raise HTTPException(500, f"vault decryption failed: {exc}")
    return {"stored": True, "credentials": redact_mod.redact(plain)}


@router.delete("/targets/{target_id}/credentials", status_code=204)
def delete_credentials(target_id: str, db: Session = Depends(get_db),
                       user: CurrentUser = Depends(_admin)):
    target = target_for_user(db, user, target_id)
    target.auth_config_enc = None
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="target.credentials_deleted",
                    detail={"target_id": target.id})
    db.commit()
    return None

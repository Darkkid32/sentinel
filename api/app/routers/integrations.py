"""Per-project notification integrations (Phase 4): Slack, Jira, generic
webhook, and an email stub. Admin+ to manage; config secrets are redacted on
every read and never written to the audit log.

Dispatch behavior: on scan completion (and per-finding above the severity
threshold) the dispatcher in ``integrations/dispatcher.py`` fires. With
``SENTINEL_INTEGRATIONS_STUB=true`` (the default) dispatches are recorded to
the local outbox table instead of hitting the network — safe for tests.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from common import audit as audit_mod
from common import redact as redact_mod
from common.models import Integration, IntegrationOutbox

from ..deps import (CurrentUser, get_db, project_for_user, require_min_role)
from common.schemas import (IntegrationCreate, IntegrationOut,
                            IntegrationUpdate, OutboxOut)

router = APIRouter(tags=["integrations"])
_admin = require_min_role("admin")


def _out(row: Integration) -> IntegrationOut:
    o = IntegrationOut.model_validate(row)
    o.config = redact_mod.redact(row.config)
    return o


@router.post("/projects/{project_id}/integrations", response_model=IntegrationOut,
             status_code=201)
def create_integration(project_id: str, payload: IntegrationCreate,
                       db: Session = Depends(get_db),
                       user: CurrentUser = Depends(_admin)):
    proj = project_for_user(db, user, project_id)
    integ = Integration(project_id=proj.id, kind=payload.kind, name=payload.name,
                        enabled=payload.enabled, config=dict(payload.config or {}),
                        severity_threshold=payload.severity_threshold)
    db.add(integ)
    db.flush()
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="integration.created",
                    detail={"integration_id": integ.id, "project_id": proj.id,
                            "kind": integ.kind, "name": integ.name})
    db.commit()
    db.refresh(integ)
    return _out(integ)


@router.get("/projects/{project_id}/integrations", response_model=list[IntegrationOut])
def list_integrations(project_id: str, db: Session = Depends(get_db),
                      user: CurrentUser = Depends(_admin)):
    proj = project_for_user(db, user, project_id)
    rows = (db.query(Integration).filter_by(project_id=proj.id)
            .order_by(Integration.created_at).all())
    return [_out(r) for r in rows]


@router.patch("/projects/{project_id}/integrations/{integration_id}",
              response_model=IntegrationOut)
def update_integration(project_id: str, integration_id: str,
                       payload: IntegrationUpdate, db: Session = Depends(get_db),
                       user: CurrentUser = Depends(_admin)):
    proj = project_for_user(db, user, project_id)
    integ = db.get(Integration, integration_id)
    if not integ or integ.project_id != proj.id:
        raise HTTPException(404, "integration not found")
    if payload.name is not None:
        integ.name = payload.name
    if payload.enabled is not None:
        integ.enabled = payload.enabled
    if payload.config is not None:
        integ.config = dict(payload.config)
    if payload.severity_threshold is not None:
        integ.severity_threshold = payload.severity_threshold
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="integration.updated",
                    detail={"integration_id": integ.id, "enabled": integ.enabled})
    db.commit()
    db.refresh(integ)
    return _out(integ)


@router.delete("/projects/{project_id}/integrations/{integration_id}", status_code=204)
def delete_integration(project_id: str, integration_id: str,
                       db: Session = Depends(get_db),
                       user: CurrentUser = Depends(_admin)):
    proj = project_for_user(db, user, project_id)
    integ = db.get(Integration, integration_id)
    if not integ or integ.project_id != proj.id:
        raise HTTPException(404, "integration not found")
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="integration.deleted",
                    detail={"integration_id": integ.id, "kind": integ.kind})
    db.delete(integ)
    db.commit()
    return None


@router.get("/projects/{project_id}/integrations/outbox", response_model=list[OutboxOut])
def list_outbox(project_id: str, db: Session = Depends(get_db),
                user: CurrentUser = Depends(_admin), limit: int = 100):
    """Dispatch history (stub-mode records and live attempts)."""
    proj = project_for_user(db, user, project_id)
    rows = (db.query(IntegrationOutbox).filter_by(project_id=proj.id)
            .order_by(IntegrationOutbox.created_at.desc()).limit(limit).all())
    return rows

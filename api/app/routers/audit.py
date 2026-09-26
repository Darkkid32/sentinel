"""Audit-log query endpoint (Phase 4). Owners/admins only, org-scoped.

Every auth event (login success/failure, token refresh), scan action
(create/kill/schedule), finding verification, and integration dispatch is
written to the audit log with actor + timestamp + org scope; this endpoint
exposes it with filters.
"""
from __future__ import annotations

import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from common.models import AuditLog

from ..deps import CurrentUser, get_db, require_min_role
from common.schemas import AuditQueryOut

router = APIRouter(tags=["audit"])
_admin = require_min_role("admin")


@router.get("/audit-log", response_model=list[AuditQueryOut])
def query_audit(
    db: Session = Depends(get_db),
    user: CurrentUser = Depends(_admin),
    action: str | None = Query(default=None, description="Exact action name, e.g. scan.created"),
    actor: str | None = Query(default=None, description="Actor email substring"),
    since: datetime.datetime | None = Query(default=None),
    until: datetime.datetime | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
):
    q = (db.query(AuditLog)
         .filter(AuditLog.organization_id == user.organization_id))
    if action:
        q = q.filter(AuditLog.action == action)
    if actor:
        q = q.filter(AuditLog.actor.ilike(f"%{actor}%"))
    if since:
        q = q.filter(AuditLog.created_at >= since)
    if until:
        q = q.filter(AuditLog.created_at <= until)
    rows = q.order_by(AuditLog.created_at.desc()).limit(limit).all()
    # Build explicitly: model_validate would choke on datetime -> str.
    return [AuditQueryOut(
        id=r.id, organization_id=r.organization_id, actor=r.actor,
        action=r.action, detail=dict(r.detail or {}),
        created_at=r.created_at.isoformat() if r.created_at else None)
        for r in rows]

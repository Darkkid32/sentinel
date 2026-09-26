"""Scan schedules: recurring scans per target (Phase 4).

A schedule carries either ``interval_seconds`` (>= 60) or a 5-field ``cron``
expression (evaluated with croniter). The scheduler worker
(``scripts/run_scheduler.py`` one-shot, or the Celery beat tick
``sentinel.scheduler_tick`` in production) fires due schedules by creating a
scan with the schedule's profile + config overrides.
"""
from __future__ import annotations

import datetime

from croniter import croniter
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from common import audit as audit_mod
from common.models import ScanSchedule

from ..deps import (CurrentUser, get_db, require_min_role, target_for_user)
from common.schemas import (ScheduleCreate, ScheduleOut, ScheduleUpdate)

router = APIRouter(tags=["schedules"])
_analyst = require_min_role("analyst")


def _validate_cron(expr: str) -> None:
    if not croniter.is_valid(expr):
        raise HTTPException(400, f"invalid cron expression: {expr!r}")


def _next_run(schedule: ScanSchedule,
              from_time: datetime.datetime | None = None) -> datetime.datetime | None:
    base = from_time or datetime.datetime.now(datetime.timezone.utc)
    if schedule.cron:
        return croniter(schedule.cron, base).get_next(datetime.datetime)
    if schedule.interval_seconds:
        return base + datetime.timedelta(seconds=schedule.interval_seconds)
    return None


def _out(row: ScanSchedule) -> ScheduleOut:
    # Build explicitly: model_validate would choke on datetime -> str fields.
    return ScheduleOut(
        id=row.id, target_id=row.target_id, name=row.name, enabled=row.enabled,
        interval_seconds=row.interval_seconds, cron=row.cron,
        profile=row.profile, config=dict(row.config or {}),
        last_run_at=row.last_run_at.isoformat() if row.last_run_at else None,
        next_run_at=row.next_run_at.isoformat() if row.next_run_at else None,
        last_scan_id=row.last_scan_id)


@router.post("/targets/{target_id}/schedules", response_model=ScheduleOut, status_code=201)
def create_schedule(target_id: str, payload: ScheduleCreate,
                    db: Session = Depends(get_db),
                    user: CurrentUser = Depends(_analyst)):
    target = target_for_user(db, user, target_id)
    if not payload.interval_seconds and not payload.cron:
        raise HTTPException(400, "either interval_seconds or cron is required")
    if payload.cron:
        _validate_cron(payload.cron)
    sched = ScanSchedule(
        target_id=target.id, name=payload.name, enabled=payload.enabled,
        interval_seconds=payload.interval_seconds, cron=payload.cron,
        profile=payload.profile, config=dict(payload.config or {}),
        created_by=user.id)
    sched.next_run_at = _next_run(sched) if sched.enabled else None
    db.add(sched)
    db.flush()
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="schedule.created",
                    detail={"schedule_id": sched.id, "target_id": target.id,
                            "interval_seconds": sched.interval_seconds,
                            "cron": sched.cron, "profile": sched.profile})
    db.commit()
    db.refresh(sched)
    return _out(sched)


@router.get("/targets/{target_id}/schedules", response_model=list[ScheduleOut])
def list_schedules(target_id: str, db: Session = Depends(get_db),
                   user: CurrentUser = Depends(_analyst)):
    target = target_for_user(db, user, target_id)
    rows = (db.query(ScanSchedule).filter_by(target_id=target.id)
            .order_by(ScanSchedule.created_at).all())
    return [_out(r) for r in rows]


@router.patch("/targets/{target_id}/schedules/{schedule_id}", response_model=ScheduleOut)
def update_schedule(target_id: str, schedule_id: str, payload: ScheduleUpdate,
                    db: Session = Depends(get_db),
                    user: CurrentUser = Depends(_analyst)):
    target = target_for_user(db, user, target_id)
    sched = db.get(ScanSchedule, schedule_id)
    if not sched or sched.target_id != target.id:
        raise HTTPException(404, "schedule not found")
    if payload.name is not None:
        sched.name = payload.name
    if payload.enabled is not None:
        sched.enabled = payload.enabled
    if payload.interval_seconds is not None:
        sched.interval_seconds = payload.interval_seconds
    if payload.cron is not None:
        _validate_cron(payload.cron)
        sched.cron = payload.cron
    if payload.profile is not None:
        sched.profile = payload.profile
    if payload.config is not None:
        sched.config = dict(payload.config)
    # Recompute next run when the cadence or enabled flag changed.
    sched.next_run_at = _next_run(sched) if sched.enabled else None
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="schedule.updated",
                    detail={"schedule_id": sched.id, "enabled": sched.enabled,
                            "next_run_at": sched.next_run_at.isoformat()
                            if sched.next_run_at else None})
    db.commit()
    db.refresh(sched)
    return _out(sched)


@router.delete("/targets/{target_id}/schedules/{schedule_id}", status_code=204)
def delete_schedule(target_id: str, schedule_id: str, db: Session = Depends(get_db),
                    user: CurrentUser = Depends(_analyst)):
    target = target_for_user(db, user, target_id)
    sched = db.get(ScanSchedule, schedule_id)
    if not sched or sched.target_id != target.id:
        raise HTTPException(404, "schedule not found")
    audit_mod.audit(db, organization_id=user.organization_id, actor=user.email,
                    action="schedule.deleted",
                    detail={"schedule_id": sched.id, "target_id": target.id})
    db.delete(sched)
    db.commit()
    return None

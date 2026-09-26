"""Scheduled-scan engine (Phase 4).

``tick()`` is the single implementation behind both the dev one-shot
``scripts/run_scheduler.py`` and the production Celery beat task
``sentinel.scheduler_tick`` (worker/tasks.py). It finds enabled schedules
whose ``next_run_at`` has passed, creates a scan per schedule with the
schedule's profile + config overrides, advances the schedule's next run
(interval or croniter-evaluated cron), and hands the scan to ``launch``.

Safety: schedules never bypass target scope — the scan runs the normal
pipeline (allowlist, budgets, kill checks) via run_scan / the Celery task.
"""
from __future__ import annotations

import datetime
import logging
from collections.abc import Callable
from typing import Any

from croniter import croniter
from sqlalchemy.orm import Session

from common import audit as audit_mod
from common.models import Scan, ScanSchedule, Target

log = logging.getLogger("sentinel.scheduler")

_SCAN_DEFAULTS = {
    "rate_rps": 5.0, "max_duration_s": 600, "payload_budget": 200,
    "max_pages": 50, "max_depth": 3, "max_authz_cells": 200,
}


def compute_next_run(schedule: ScanSchedule,
                     from_time: datetime.datetime | None = None
                     ) -> datetime.datetime | None:
    """Next fire time for a schedule (cron wins over interval when both set)."""
    base = from_time or datetime.datetime.now(datetime.timezone.utc)
    if schedule.cron:
        if not croniter.is_valid(schedule.cron):
            raise ValueError(f"invalid cron expression: {schedule.cron!r}")
        return croniter(schedule.cron, base).get_next(datetime.datetime)
    if schedule.interval_seconds:
        return base + datetime.timedelta(seconds=schedule.interval_seconds)
    return None


def due_schedules(db: Session,
                  now: datetime.datetime | None = None) -> list[ScanSchedule]:
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return (db.query(ScanSchedule)
            .filter(ScanSchedule.enabled.is_(True),
                    ScanSchedule.next_run_at.is_not(None),
                    ScanSchedule.next_run_at <= now)
            .order_by(ScanSchedule.next_run_at).all())


def _make_scan(db: Session, schedule: ScanSchedule, target: Target) -> Scan:
    cfg = dict(_SCAN_DEFAULTS)
    cfg.update(dict(schedule.config or {}))
    scan = Scan(target_id=target.id, profile=schedule.profile or "standard",
                config=cfg)
    db.add(scan)
    db.flush()
    return scan


def tick(db: Session, launch: Callable[[Any, Any], Any]) -> list[dict[str, Any]]:
    """Fire all due schedules. Returns [{schedule_id, scan_id, ...}].

    WS-3: ``launch`` receives the (scan, target) objects so the caller can
    route dispatch through the API's ``enqueue_scan`` (per-scan credential
    envelope + ``credentials_expected``). Passing only the scan id would
    silently run scheduled authenticated scans as anonymous.
    """
    fired: list[dict[str, Any]] = []
    now = datetime.datetime.now(datetime.timezone.utc)
    for sched in due_schedules(db, now):
        target = db.get(Target, sched.target_id)
        if not target:
            log.warning("schedule %s: target %s gone; disabling",
                        sched.id, sched.target_id)
            sched.enabled = False
            db.commit()
            continue
        if target.url and not target.allowed_domains:
            log.warning("schedule %s: target has no allowlist; skipping run",
                        sched.id)
            sched.next_run_at = compute_next_run(sched, now)
            db.commit()
            continue
        scan = _make_scan(db, sched, target)
        sched.last_run_at = now
        sched.last_scan_id = scan.id
        try:
            sched.next_run_at = compute_next_run(sched, now)
        except ValueError as exc:
            log.warning("schedule %s: %s; disabling", sched.id, exc)
            sched.enabled = False
            sched.next_run_at = None
        from common.models import Project
        proj = db.get(Project, target.project_id)
        audit_mod.audit(db, organization_id=proj.organization_id if proj else None,
                        actor=f"system:scheduler", action="schedule.fired",
                        detail={"schedule_id": sched.id, "target_id": target.id,
                                "scan_id": scan.id, "profile": scan.profile,
                                "next_run_at": (sched.next_run_at.isoformat()
                                                if sched.next_run_at else None)})
        db.commit()
        log.info("schedule %s fired scan %s (next %s)",
                 sched.id, scan.id, sched.next_run_at)
        try:
            launch(scan, target)
        except Exception:
            log.exception("schedule %s: launch of scan %s failed",
                          sched.id, scan.id)
        fired.append({"schedule_id": sched.id, "scan_id": scan.id,
                      "target_id": target.id})
    return fired

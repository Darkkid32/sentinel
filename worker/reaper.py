"""Stale-scan reaper (WS-1).

Closes the defect proven in Phase 8 staging: a Redis loss (or a SIGKILLed
worker) permanently orphans in-flight scans in ``running`` state, because
nothing ever reconciles them. The worker side of the contract is the
heartbeat lease in common/task_lease.py; this module is the detection side.

Runs scheduler-side as the Celery beat task ``sentinel.reaper_tick``
(worker/tasks.py), i.e. with the privileged API database role and the
privileged ``api`` Redis user — like ``sentinel.scheduler_tick``. One beat
replica is the intended deployment; the per-scan claim key (SET NX) makes
concurrent reapers safe anyway.

What it does, per tick
----------------------
1. Fail closed: if Redis is unreachable, do nothing (a reaper that cannot
   see heartbeats must never reap — that path is exactly how false-positive
   mass-failures happen). Returns ``{"redis_unreachable": True}``.
2. ``running`` scans older than ``reaper_stale_after_s`` whose heartbeat
   key is absent are stale. Claim each via ``SET NX
   sentinel:reaper:claim:<scan_id>`` (5 min TTL), then RE-CHECK the
   heartbeat (double-check: a worker refresh may have landed between the
   scan query and the claim). Only then:
   - every ``running`` ScanTask row -> ``interrupted`` (with detail noting
     the reaper and the reason);
   - the Scan -> ``failed`` with ``finished_at`` and an explicit ``error``
     (never silently left ``running``);
   - an audit event ``scan.stale_reaped`` (actor ``system:reaper``);
   - retry policy (below): safe stages get one cloned retry scan
     re-dispatched through the normal ``enqueue_scan`` path (fresh
     credential envelope included); anything else fails explicitly.
3. ``queued`` scans older than ``reaper_stale_after_s`` are re-dispatched
   (bounded: max 3 requeues per scan) **only if the broker queue is empty
   and Redis is reachable** — an empty queue plus an old queued scan means
   the Celery message is gone (e.g. FLUSHALL before pickup), and the task
   never ran, so re-dispatch is always safe. Audit event ``scan.requeued``.

Retry policy — per pipeline stage (worker/orchestrator.py)
----------------------------------------------------------
Auto-retry re-runs the whole pipeline on a FRESH scan id (stage-level resume
is not supported; the original scan keeps its partial rows for forensics).
It is allowed only when the dead scan never got past the read-only stages:

- ``verify-target`` ... passive GET + scope check. Read-only. RETRY SAFE.
- ``crawl`` ............ passive GETs (GuardedSession kind="passive"). RETRY SAFE.
- ``browser-render`` ... page renders via the browser worker (GETs). RETRY SAFE.
- ``api-discovery`` .... discovery probes: passive GETs, GraphQL
                         introspection (schema read-only), WebSocket
                         connect+ping (benign handshake). RETRY SAFE.

Everything from ``auth-setup`` onward is NOT auto-retried — explicit
failure, human re-runs:

- ``auth-setup`` ...... performs real LOGINS (server-side session state)
  and creates canary FIXTURES (HTTP writes on the target,
  ``sentinel-canary-<scanid>-<role>``). A crashed worker never ran its
  finally-block teardown, so fixtures/sessions are orphaned; a retry clone
  (new scan id) would orphan a second set. Only a human can decide to
  re-run. NO AUTO-RETRY.
- ``authz-matrix`` .... role-scoped request matrix; read-only itself, but
  unreachable without completed auth-setup (canaries exist). NO AUTO-RETRY.
- ``security-checks`` . ACTIVE checks fire real attack payloads (SQLi/XSS
  probes — designed non-destructive, but real payloads against the
  target). Re-firing them without human review is not acceptable.
  NO AUTO-RETRY.
- ``risk-scoring`` / ``reasoning`` / ``report``: pure local computation,
  but only reachable after active checks ran. NO AUTO-RETRY.

Bounded: at most ``reaper_max_auto_retries`` (default 1) auto-retries per
scan lineage, tracked in the clone's ``config["_reaper_attempt"]``.
"""
from __future__ import annotations

import datetime
import logging
import os
import socket
import uuid

from sqlalchemy.orm import Session

from common import audit as audit_mod
from common import task_lease as lease_mod
from common.config import get_settings
from common.models import Project, Scan, ScanTask, Target

log = logging.getLogger("sentinel.reaper")

#: Stages that never write to the target — safe for automatic retry.
RETRY_SAFE_STAGES = frozenset({
    "verify-target",
    "crawl",
    "browser-render",
    "api-discovery",
})

CLAIM_TTL_MS = 5 * 60 * 1000
BROKER_QUEUE_KEY = "celery"  # default Celery queue name (see common/celery_app.py)


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _org_id(db: Session, scan: Scan) -> str | None:
    target = db.get(Target, scan.target_id)
    if not target:
        return None
    proj = db.get(Project, target.project_id)
    return proj.organization_id if proj else None


def last_stage(db: Session, scan_id: str) -> str | None:
    """The furthest pipeline stage the scan reached (None if none started)."""
    row = (db.query(ScanTask)
           .filter(ScanTask.scan_id == scan_id)
           .order_by(ScanTask.created_at.desc())
           .first())
    return row.stage if row else None


def decide_retry(profile: str, stage: str | None, attempt: int,
                 max_attempts: int) -> tuple[bool, str]:
    """Retry policy. Returns (allowed, reason).

    ``stage`` is the furthest stage reached (None = died before any stage).
    Pure function of (profile, stage, attempt) so it is unit-testable.
    """
    if attempt > max_attempts:
        return False, f"auto-retry budget exhausted (attempt {attempt}/{max_attempts})"
    if stage is None or stage in RETRY_SAFE_STAGES:
        return True, (f"died in read-only stage {stage!r}; "
                      "no target-side state to reconcile")
    if stage == "auth-setup":
        return False, ("died during auth-setup: login sessions and/or canary "
                       "fixtures may exist on the target with no teardown; "
                       "manual re-run required")
    if stage in ("authz-matrix", "security-checks", "risk-scoring",
                 "reasoning", "report"):
        return False, (f"died in stage {stage!r}: target-side state from "
                       "auth-setup/active checks is unknown; manual re-run "
                       "required")
    return False, f"died in unknown stage {stage!r}; manual re-run required"


def _claim(redis_client, scan_id: str, reaper_id: str) -> bool:
    try:
        return bool(redis_client.set(lease_mod.claim_key(scan_id), reaper_id,
                                    nx=True, px=CLAIM_TTL_MS))
    except Exception as exc:  # noqa: BLE001 - claim failure => skip, don't reap
        log.warning("reaper: claim for scan %s failed: %s", scan_id,
                    type(exc).__name__)
        return False


def _release_claim(redis_client, scan_id: str) -> None:
    try:
        redis_client.delete(lease_mod.claim_key(scan_id))
    except Exception:  # noqa: BLE001 - TTL bounds the claim anyway
        pass


def _interrupt_tasks(db: Session, scan: Scan, reason: str) -> int:
    n = 0
    for task in (db.query(ScanTask)
                 .filter(ScanTask.scan_id == scan.id,
                         ScanTask.status == "running")
                 .all()):
        task.status = "interrupted"
        detail = dict(task.detail or {})
        detail.update({"reaped_by": "system:reaper", "reason": reason})
        task.detail = detail
        n += 1
    return n


def _clone_for_retry(db: Session, scan: Scan, attempt: int) -> Scan:
    """Fresh scan row carrying the original's knobs + retry bookkeeping."""
    cfg = dict(scan.config or {})
    cfg["_reaper_retry_of"] = scan.id
    cfg["_reaper_attempt"] = attempt
    clone = Scan(target_id=scan.target_id, profile=scan.profile, config=cfg)
    db.add(clone)
    db.flush()
    return clone


def reap_stale_running(db: Session, redis_client, launch, s,
                       reaper_id: str) -> dict:
    """Reap ``running`` scans whose heartbeat lease is gone. Returns stats."""
    stats = {"stale": 0, "reaped": 0, "retried": 0, "explicit_failures": 0,
             "dark_skipped": 0}
    cutoff = _now() - datetime.timedelta(seconds=s.reaper_stale_after_s)
    candidates = (db.query(Scan)
                  .filter(Scan.status == "running",
                          Scan.started_at.is_not(None),
                          Scan.started_at < cutoff)
                  .order_by(Scan.started_at)
                  .all())
    for scan in candidates:
        if not (scan.config or {}).get("_ws1_heartbeat"):
            # The worker never acquired a heartbeat lease for this scan
            # (Redis was unreachable at task start). We cannot prove the
            # worker is dead, so we must not reap — fail closed.
            stats["dark_skipped"] += 1
            log.info("reaper: scan %s never held a heartbeat lease; skip",
                     scan.id)
            continue
        stats["stale"] += 1
        owner = lease_mod.read_owner(redis_client, scan.id)
        if owner is not None:
            log.info("reaper: scan %s still heartbeating (owner %s); skip",
                     scan.id, owner[:32])
            continue
        if not _claim(redis_client, scan.id, reaper_id):
            continue  # another reaper (or a racing worker) owns it
        try:
            # Double-check after the claim: a worker refresh may have
            # landed between the first read and the claim.
            if lease_mod.read_owner(redis_client, scan.id) is not None:
                log.info("reaper: scan %s heartbeat reappeared after claim; skip",
                         scan.id)
                continue
            stage = last_stage(db, scan.id)
            attempt = int((scan.config or {}).get("_reaper_attempt", 0)) + 1
            retry_ok, retry_reason = decide_retry(
                scan.profile, stage, attempt, s.reaper_max_auto_retries)
            reason = f"worker heartbeat expired (owner gone); last stage {stage!r}"
            n_tasks = _interrupt_tasks(db, scan, reason)
            retry_clone_id = None
            if retry_ok:
                clone = _clone_for_retry(db, scan, attempt)
                retry_clone_id = clone.id
                # NOTE: the Celery dispatch happens AFTER the commit below
                # (commit-before-dispatch): a fast worker must never observe
                # the retry message before the clone row is committed.
            else:
                stats["explicit_failures"] += 1
            scan.status = "failed"
            scan.finished_at = _now()
            scan.error = (
                f"stale scan reaped: {reason}. "
                + (f"Auto-retry clone created as scan {retry_clone_id}; "
                    "dispatch attempted after commit."
                   if retry_clone_id
                   else f"No auto-retry: {retry_reason}"))
            audit_mod.audit(
                db, organization_id=_org_id(db, scan), actor="system:reaper",
                action="scan.stale_reaped",
                detail={"scan_id": scan.id, "last_stage": stage,
                        "interrupted_tasks": n_tasks,
                        "retry_clone_id": retry_clone_id,
                        "retry_reason": retry_reason})
            db.commit()
            stats["reaped"] += 1
            log.warning("reaper: scan %s marked failed (%s); retry=%s",
                        scan.id, reason, retry_clone_id)
            if retry_clone_id is not None:
                try:
                    # Re-fetch post-commit: attribute state is expired and
                    # the worker tier must see committed rows.
                    clone_row = db.get(Scan, retry_clone_id)
                    target_row = db.get(Target, scan.target_id)
                    launch(clone_row, target_row)
                except Exception as exc:  # noqa: BLE001 - dispatch failure must not undo the reap
                    log.exception("reaper: retry dispatch for scan %s failed",
                                  scan.id)
                    # The reap is already committed; record the clone as
                    # undispatched in its own transaction so an operator
                    # can re-run it manually. Never rolls back the reap.
                    db.rollback()
                    try:
                        c2 = db.get(Scan, retry_clone_id)
                        if c2 is not None and c2.status == "queued":
                            c2.status = "failed"
                            c2.finished_at = _now()
                            c2.error = (f"reaper retry dispatch failed: "
                                        f"{exc}"[:500])
                            audit_mod.audit(
                                db, organization_id=_org_id(db, c2),
                                actor="system:reaper",
                                action="scan.retry_dispatch_failed",
                                detail={"scan_id": c2.id,
                                        "error": str(exc)[:200]})
                            db.commit()
                    except Exception:
                        log.exception("reaper: could not record "
                                      "retry-dispatch failure")
                        db.rollback()
                else:
                    stats["retried"] += 1
        finally:
            _release_claim(redis_client, scan.id)
    return stats


def requeue_orphaned_queued(db: Session, redis_client, launch, s) -> dict:
    """Re-dispatch ``queued`` scans whose Celery message is gone.

    Sound only when Redis is reachable AND the broker queue is empty: an old
    queued scan with an empty queue means the task message was lost (e.g.
    FLUSHALL before pickup). The task never ran, so re-dispatch through the
    normal ``enqueue_scan`` path is always safe. Bounded per scan.
    """
    stats = {"orphaned": 0, "requeued": 0}
    try:
        qlen = redis_client.llen(BROKER_QUEUE_KEY)
    except Exception as exc:  # noqa: BLE001 - fail closed
        log.warning("reaper: cannot read broker queue: %s", type(exc).__name__)
        return stats
    if qlen:
        return stats  # workers may just be busy; not our call
    cutoff = _now() - datetime.timedelta(seconds=s.reaper_stale_after_s)
    candidates = (db.query(Scan)
                  .filter(Scan.status == "queued",
                          Scan.created_at < cutoff)
                  .order_by(Scan.created_at)
                  .all())
    for scan in candidates:
        requeues = int((scan.config or {}).get("_reaper_requeues", 0))
        if requeues >= 3:
            continue
        stats["orphaned"] += 1
        if not _claim(redis_client, scan.id, f"requeue-{uuid.uuid4().hex[:8]}"):
            continue
        try:
            cfg = dict(scan.config or {})
            cfg["_reaper_requeues"] = requeues + 1
            scan.config = cfg
            target = db.get(Target, scan.target_id)
            try:
                launch(scan, target)
            except Exception:  # noqa: BLE001
                log.exception("reaper: requeue dispatch for scan %s failed",
                              scan.id)
                db.rollback()
                continue
            audit_mod.audit(
                db, organization_id=_org_id(db, scan), actor="system:reaper",
                action="scan.requeued",
                detail={"scan_id": scan.id,
                        "reason": "broker queue empty; task message lost",
                        "requeue_n": requeues + 1})
            db.commit()
            stats["requeued"] += 1
            log.warning("reaper: queued scan %s re-dispatched (message lost)",
                        scan.id)
        finally:
            _release_claim(redis_client, scan.id)
    return stats


def tick(db: Session, redis_client, launch, settings=None) -> dict:
    """One reaper pass. ``launch(scan, target)`` dispatches via enqueue_scan.

    Never raises for Redis/DB hiccups on a single scan; aborts the whole
    pass (fail closed) only when Redis itself is unreachable.
    """
    s = settings or get_settings()
    reaper_id = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
    out: dict = {"reaper_id": reaper_id}
    if not s.reaper_enabled:
        out["enabled"] = False
        return out
    out["enabled"] = True
    try:
        redis_client.ping()
    except Exception as exc:  # noqa: BLE001 - fail closed: never reap blind
        log.warning("reaper: redis unreachable (%s); skipping pass",
                    type(exc).__name__)
        out["redis_unreachable"] = True
        return out
    out["running"] = reap_stale_running(db, redis_client, launch, s, reaper_id)
    out["queued"] = requeue_orphaned_queued(db, redis_client, launch, s)
    return out

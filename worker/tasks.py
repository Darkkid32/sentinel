"""Celery task wrappers. The orchestrator itself is a plain function (see orchestrator.py)."""
import logging

from common.celery_app import celery

from .orchestrator import run_scan
from .reaper import tick as _reaper_tick
from .scheduler import tick as _scheduler_tick

log = logging.getLogger("sentinel.tasks")


def _fetch_credential_envelope(scan_id: str) -> dict | None:
    """GETDEL the per-scan credential envelope the API stored at dispatch.

    WS-3: the worker never holds SENTINEL_VAULT_KEY, so for authenticated
    scans this envelope is the only credential source. Returns None when
    the API stored nothing (anonymous scan) or the key expired — the
    orchestrator then fails closed if the target actually has credentials.
    """
    from common import scan_envelope as envelope_mod
    from common.config import get_settings

    s = get_settings()
    try:
        import redis as redis_lib
        r = redis_lib.Redis.from_url(s.worker_redis_url or s.redis_url,
                                     socket_timeout=5)
        envelope = envelope_mod.fetch_scan_envelope(r, scan_id)
        if envelope is not None:
            log.info("scan %s: fetched credential envelope (key hint %s)",
                     scan_id, envelope_mod.b64_data_key_hint(envelope))
        return envelope
    except Exception as exc:  # noqa: BLE001 - envelope fetch must not crash dispatch
        log.warning("scan %s: credential envelope fetch failed: %s",
                    scan_id, type(exc).__name__)
        return None


@celery.task(bind=True, name="sentinel.run_scan", max_retries=0)
def run_scan_task(self, scan_id: str, credentials_expected: bool = False) -> None:
    envelope = _fetch_credential_envelope(scan_id)
    run_scan(scan_id, credential_envelope=envelope,
             credentials_expected=credentials_expected)


@celery.task(bind=True, name="sentinel.scheduler_tick", max_retries=0)
def scheduler_tick_task(self) -> list:
    """Celery beat target: fire due scan schedules.

    Wire into beat with e.g.:
        celery -A common.celery_app beat --scheduler redbeat.RedBeatScheduler
    or the built-in scheduler with a 60s beat_schedule entry for
    ``sentinel.scheduler_tick`` (see docs/DEPLOYMENT.md).

    WS-3 note: the scheduler CREATES scans across all tenants, so it must
    run with the privileged API database role (SENTINEL_DATABASE_URL), NOT
    the restricted SENTINEL_WORKER_DATABASE_URL. It keeps using
    ``s.database_url`` deliberately. Dispatch goes through the API's
    ``enqueue_scan`` so scheduled authenticated scans get a per-scan
    credential envelope (build + Redis store happen with the vault key here).
    """
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from common.config import get_settings

    s = get_settings()
    connect_args = {"check_same_thread": False} if s.database_url.startswith("sqlite") else {}
    engine = create_engine(s.database_url, connect_args=connect_args)
    db = sessionmaker(bind=engine)()
    try:
        # Lazy import: api routers pull in the web tier; beat is privileged
        # control-plane and this keeps worker.tasks import-light.
        from api.app.routers.scans import enqueue_scan
        return _scheduler_tick(
            db, launch=lambda scan, target: enqueue_scan(scan.id, db, target))
    finally:
        db.close()


@celery.task(bind=True, name="sentinel.reaper_tick", max_retries=0)
def reaper_tick_task(self) -> dict:
    """Celery beat target: reap stale scans (WS-1).

    Fires every ``reaper`` beat interval (see beat_schedule in
    common/celery_app.py). Like ``sentinel.scheduler_tick`` this runs with
    the privileged API database role (SENTINEL_DATABASE_URL) and the
    privileged ``api`` Redis user: the reaper reconciles scans across all
    tenants and re-dispatches retries through the API's ``enqueue_scan``
    (per-scan credential envelope), so it must NOT use the restricted
    worker credentials.
    """
    import redis as redis_lib
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from common.config import get_settings

    s = get_settings()
    connect_args = {"check_same_thread": False} if s.database_url.startswith("sqlite") else {}
    engine = create_engine(s.database_url, connect_args=connect_args)
    db = sessionmaker(bind=engine)()
    try:
        # Lazy import: api routers pull in the web tier; beat is privileged
        # control-plane and this keeps worker.tasks import-light.
        from api.app.routers.scans import enqueue_scan
        r = redis_lib.Redis.from_url(s.redis_url, socket_timeout=5)
        return _reaper_tick(
            db, r,
            launch=lambda scan, target: enqueue_scan(scan.id, db, target))
    finally:
        db.close()

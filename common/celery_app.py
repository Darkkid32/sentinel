"""Celery application. Task implementations live in worker/tasks.py."""
from celery import Celery

from .config import get_settings


def make_celery() -> Celery:
    s = get_settings()
    # WS-3: worker processes set SENTINEL_WORKER_REDIS_URL (the `worker`
    # Redis user, ACL-restricted). The API / beat keep the full URL.
    broker_url = s.worker_redis_url or s.redis_url
    app = Celery("sentinel", broker=broker_url, backend=broker_url, include=["worker.tasks"])
    app.conf.update(
        task_acks_late=True,
        worker_prefetch_multiplier=1,
        task_time_limit=3600,
        task_track_started=True,
        # WS-1: control-plane tasks (scheduler + stale-scan reaper) run with
        # the privileged API tier credentials (cross-tenant DB reads, the
        # `api` Redis user, the vault key for envelope rebuilds). They are
        # routed to the `control` queue, consumed ONLY by a privileged
        # control-plane worker — never by the restricted scan worker.
        task_routes={
            "sentinel.scheduler_tick": {"queue": "control"},
            "sentinel.reaper_tick": {"queue": "control"},
        },
        # Phase 4: the `scheduler` compose service runs `celery beat` against
        # this app; the tick below fires due scan schedules every 60s.
        beat_schedule={
            "scheduler-tick": {
                "task": "sentinel.scheduler_tick",
                "schedule": 60.0,
            },
            # WS-1: stale-scan reaper — reconciles `running` scans whose
            # worker heartbeat lease expired (dead worker / Redis loss).
            # Same privileged beat process as scheduler-tick.
            "reaper-tick": {
                "task": "sentinel.reaper_tick",
                "schedule": 60.0,
            },
        },
    )
    return app


celery = make_celery()

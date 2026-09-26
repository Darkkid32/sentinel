#!/usr/bin/env python3
"""One-shot scheduler tick (Phase 4).

Fires due scan schedules: creates a scan per due schedule and runs it.
Dev/local mode (SENTINEL_TASK_EAGER=true): scans run inline via run_scan.
Production mode: hands scans to Celery (sentinel.run_scan).

For continuous operation run this on a loop / cron every minute, or use the
Celery beat task ``sentinel.scheduler_tick`` (see docs/DEPLOYMENT.md).

Usage:
    SENTINEL_DATABASE_URL=... SENTINEL_TASK_EAGER=true \\
        python scripts/run_scheduler.py [--once]
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _db_session():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from common.config import get_settings
    s = get_settings()
    connect_args = {"check_same_thread": False} if s.database_url.startswith("sqlite") else {}
    engine = create_engine(s.database_url, connect_args=connect_args)
    return sessionmaker(bind=engine)()


def main() -> int:
    # Proxy env vars break loopback clients; scheduler only talks to the DB.
    for k in list(os.environ):
        if k.lower().endswith("_proxy") and k.lower() != "no_proxy":
            os.environ.pop(k, None)

    from common.config import get_settings
    from worker.scheduler import tick

    s = get_settings()
    once = "--once" in sys.argv or s.task_eager
    db = _db_session()
    try:
        if s.task_eager:
            from worker.orchestrator import run_scan
            # WS-3: eager mode runs inline; the vault key is local, so the
            # envelope is not needed — run_scan resolves creds directly.
            launch = lambda scan, target: run_scan(scan.id)  # noqa: E731
        else:
            # WS-3: route through the API's enqueue_scan so scheduled
            # authenticated scans get a per-scan credential envelope.
            from api.app.routers.scans import enqueue_scan
            launch = lambda scan, target: enqueue_scan(scan.id, db, target)  # noqa: E731
        while True:
            fired = tick(db, launch=launch)
            print(f"tick: fired {len(fired)} schedule(s)")
            for f in fired:
                print(f"  schedule {f['schedule_id']} -> scan {f['scan_id']}")
            if once:
                break
            time.sleep(60)
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())

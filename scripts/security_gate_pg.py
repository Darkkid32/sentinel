#!/usr/bin/env python3
"""Sentinel security gate against REAL PostgreSQL (Phase 6).

Runs the same stages as scripts/security_gate.py, but each stage gets a
FRESH scratch database on a real Postgres server (created before the stage,
dropped after), so stages stay isolated exactly like their default
scratch-SQLite behavior. The stage scripts honor SENTINEL_DATABASE_URL when
set (see scripts/dbshim.py); this wrapper only provisions the databases and
sets that variable per stage.

Requires:
  SENTINEL_PG_ADMIN_URL — SQLAlchemy URL of a Postgres server where the
    caller may CREATE/DROP DATABASE, e.g.
    postgresql+psycopg2://sentinel:<pw>@127.0.0.1:8460/postgres

Usage:
  export SENTINEL_PG_ADMIN_URL="postgresql+psycopg2://sentinel:<pw>@127.0.0.1:8460/postgres"
  .venv/bin/python scripts/security_gate_pg.py

Exit status: 0 iff every stage passed.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))

from security_gate import STAGES, run_stage  # noqa: E402


def admin_engine(url: str):
    from sqlalchemy import create_engine

    return create_engine(url, isolation_level="AUTOCOMMIT")


def stage_db_url(admin_url: str, dbname: str) -> str:
    p = urlparse(admin_url)
    return f"{p.scheme}://{p.netloc}/{dbname}"


def recreate_db(admin_url: str, dbname: str) -> None:
    from sqlalchemy import text

    eng = admin_engine(admin_url)
    with eng.connect() as c:
        c.execute(text(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = :db AND pid <> pg_backend_pid()"),
            {"db": dbname})
        c.execute(text(f'DROP DATABASE IF EXISTS "{dbname}"'))
        c.execute(text(f'CREATE DATABASE "{dbname}"'))
    eng.dispose()


def drop_db(admin_url: str, dbname: str) -> None:
    from sqlalchemy import text

    eng = admin_engine(admin_url)
    with eng.connect() as c:
        c.execute(text(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = :db AND pid <> pg_backend_pid()"),
            {"db": dbname})
        c.execute(text(f'DROP DATABASE IF EXISTS "{dbname}"'))
    eng.dispose()


def slug_for(script: str) -> str:
    return Path(script).stem.replace("test_", "").replace("smoke_", "")


def main() -> int:
    admin_url = os.environ.get("SENTINEL_PG_ADMIN_URL", "")
    if not admin_url.startswith("postgresql"):
        print("ERROR: set SENTINEL_PG_ADMIN_URL to a postgresql:// URL with "
              "CREATE/DROP DATABASE rights (see module docstring).")
        return 2

    print("Sentinel security gate on REAL PostgreSQL")
    print(f"  admin: {admin_url.split('@')[-1]}")
    results: list[tuple[str, bool]] = []
    for name, script in STAGES:
        slug = slug_for(script)
        dbname = f"sentinel_gate_{slug}"
        url = stage_db_url(admin_url, dbname)
        print(f"\n--- provisioning fresh database {dbname}")
        recreate_db(admin_url, dbname)
        # Per-stage env: the app database AND the OAST store each get the
        # fresh database (table names do not collide).
        os.environ["SENTINEL_DATABASE_URL"] = url
        os.environ["SENTINEL_OAST_DATABASE_URL"] = url
        t0 = time.time()
        ok = run_stage(f"[pg:{dbname}] {name}", script)
        dt = time.time() - t0
        print(f"--- stage database {dbname} {'dropped' if ok else 'KEPT for inspection'} "
              f"({dt:.1f}s)")
        if ok:
            drop_db(admin_url, dbname)
        else:
            print(f"    inspect with: {stage_db_url(admin_url, dbname)}")
        results.append((name, ok))
        os.environ.pop("SENTINEL_DATABASE_URL", None)
        os.environ.pop("SENTINEL_OAST_DATABASE_URL", None)

    print(f"\n{'=' * 70}\nPG GATE SUMMARY")
    failed = [n for n, ok in results if not ok]
    for n, ok in results:
        print(f"  [{'PASS' if ok else 'FAIL'}] {n}")
    if failed:
        print(f"\nPG GATE FAILED: {len(failed)} stage(s) failed — deploy NOT allowed")
        return 1
    print("\nPG GATE GREEN: all stages passed on real PostgreSQL")
    return 0


if __name__ == "__main__":
    sys.exit(main())

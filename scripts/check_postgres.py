"""PostgreSQL migration + smoke validation for Sentinel (Phase 5/6).

======================================================================
IMPORTANT — READ FIRST
======================================================================
This script REQUIRES a real PostgreSQL server. Two ways to get one:

A. On a host with Docker (CI, staging, a developer machine) — see the
   docker sequence below.

B. In the development sandbox via the pgserver wheel (real PostgreSQL 16
   binaries bundled in a wheel; no Docker needed) — validated 2026-09-25
   (Phase 6). The wheel is unpacked under scripts' reach as
   pgsql/bin/{initdb,pg_ctl,postgres}; binaries refuse to run as root, so
   run them as an unprivileged user.

On a host with Docker, the exact sequence is:

    docker run -d --name sentinel-pg \
      -e POSTGRES_PASSWORD=changeme -e POSTGRES_DB=sentinel \
      -p 5432:5432 postgres:16-alpine

    cd ~/workspace/sentinel
    .venv/bin/pip install "psycopg2-binary>=2.9"
    export SENTINEL_DATABASE_URL="postgresql+psycopg2://postgres:changeme@localhost:5432/sentinel"

    # fresh database, apply all migrations, verify schema + round-trip:
    .venv/bin/python scripts/check_postgres.py --create-db

What the script does:
  1. Preconditions: SENTINEL_DATABASE_URL must be postgresql://... and a
     Postgres DBAPI driver (psycopg2 or psycopg) must be importable.
  2. Optionally (--create-db) drops/recreates the target database from
     scratch (DESTRUCTIVE to that database only; refuses unless the URL
     database name starts with "sentinel" or "test" as a guard).
  3. Runs `python -m db.migrate` (applies db/migrations/*.sql in order,
     tracked in schema_migrations).
  4. Verifies every table declared by the migration files exists in
     information_schema, and that all migration versions are recorded.
  5. Performs a temp-table write/read/drop round-trip to prove the app
     role can read and write.
  6. Prints the follow-up: run the Phase 4 smoke suite against Postgres.

NOTE (Phase 6): scripts/smoke_test_phase4.py and the other gate scripts now
honor SENTINEL_DATABASE_URL when set (see scripts/dbshim.py), so the whole
gate can run against Postgres via scripts/security_gate_pg.py — the old
"hardcodes sqlite" gap is closed.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

MIGRATIONS = ROOT / "db" / "migrations"

PASS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))
    if cond:
        PASS += 1
    else:
        raise SystemExit(f"Postgres validation failed: {name} {detail}")


def expected_tables() -> set[str]:
    tables: set[str] = set()
    for f in sorted(MIGRATIONS.glob("*.sql")):
        for m in re.finditer(r"CREATE TABLE (?:IF NOT EXISTS )?\"?([a-z_]+)",
                             f.read_text()):
            tables.add(m.group(1))
    return tables


def expected_versions() -> set[str]:
    versions = set()
    for f in sorted(MIGRATIONS.glob("*.sql")):
        m = re.match(r"(\d+)_", f.name)
        versions.add(m.group(1) if m else f.name)
    return versions


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--create-db", action="store_true",
                    help="drop and recreate the target database first")
    args = ap.parse_args()

    url = os.environ.get("SENTINEL_DATABASE_URL", "")
    check("SENTINEL_DATABASE_URL is postgresql://",
          url.startswith("postgresql"), f"got {url[:24]!r}")

    try:
        import psycopg2  # noqa: F401
        driver = "psycopg2"
    except ImportError:
        try:
            import psycopg  # noqa: F401
            driver = "psycopg"
        except ImportError:
            driver = None
    check("postgres DBAPI driver importable", driver is not None,
          'install with: .venv/bin/pip install "psycopg2-binary>=2.9"')

    from sqlalchemy import create_engine, text
    from urllib.parse import urlparse

    # --create-db guard: only touch obviously non-production database names
    dbname = urlparse(url if "://" in url else "postgresql://" + url).path.lstrip("/") or url.rsplit("/", 1)[-1].split("?")[0]
    if args.create_db:
        check("--create-db safety guard (name looks disposable)",
              dbname.startswith(("sentinel", "test")),
              f"refusing to drop database {dbname!r}")
        admin_url = re.sub(r"/[^/]*(\?|$)", "/postgres\\1", url, count=1)
        admin = create_engine(admin_url, isolation_level="AUTOCOMMIT")
        with admin.connect() as c:
            c.execute(text(f'DROP DATABASE IF EXISTS "{dbname}"'))
            c.execute(text(f'CREATE DATABASE "{dbname}"'))
        print(f"recreated database {dbname}")

    env = {**os.environ}
    r = subprocess.run([sys.executable, "-m", "db.migrate"], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    print(r.stdout.strip())
    check("db.migrate succeeded against Postgres", r.returncode == 0,
          r.stderr.strip()[-500:])

    engine = create_engine(url)
    with engine.connect() as conn:
        have = {row[0] for row in conn.execute(text(
            "SELECT tablename FROM pg_tables WHERE schemaname='public'"))}
        missing = expected_tables() - have
        check("all migration tables exist", not missing,
              f"missing: {sorted(missing)}")

        applied = {row[0] for row in conn.execute(
            text("SELECT version FROM schema_migrations"))}
        missing_v = expected_versions() - applied
        check("all migration versions recorded", not missing_v,
              f"missing: {sorted(missing_v)}")

        conn.execute(text("CREATE TEMP TABLE _sentinel_pg_check (id serial primary key, v text)"))
        conn.execute(text("INSERT INTO _sentinel_pg_check (v) VALUES ('ping')"))
        val = conn.execute(text("SELECT v FROM _sentinel_pg_check")).scalar()
        conn.execute(text("DROP TABLE _sentinel_pg_check"))
        check("write/read round-trip", val == "ping")

    print(f"\nAll {PASS} Postgres validation checks passed.")
    print("Follow-up: run the Phase 4 smoke suite against this database once")
    print("smoke_test_phase4.py accepts SENTINEL_DATABASE_URL (see header).")


if __name__ == "__main__":
    main()

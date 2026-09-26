"""Create the restricted `sentinel_worker` Postgres role (WS-3).

Run ONCE per database, as a DB superuser (or a role with CREATEROLE):

    SENTINEL_DATABASE_URL=postgresql+psycopg2://postgres:...@host/db \\
        .venv/bin/python scripts/setup_worker_role.py

What it does:
  1. Generates a strong random password (never written to disk by this
     script — it is printed once for the operator to store in the worker's
     secret manager as SENTINEL_WORKER_DATABASE_URL).
  2. CREATE ROLE sentinel_worker LOGIN PASSWORD <generated>
     (or resets the password if the role already exists).
  3. Applies db/migrations/008_worker_least_privilege.sql (grants + RLS),
     which is a no-op unless the role exists — it does now.

The worker deployment then sets ONLY:
    SENTINEL_WORKER_DATABASE_URL=postgresql+psycopg2://sentinel_worker:<pw>@host/db
and must NOT set SENTINEL_DATABASE_URL (god credentials) or
SENTINEL_VAULT_KEY (master credential-decryption key).
"""
from __future__ import annotations

import os
import secrets
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

MIGRATION = ROOT / "db" / "migrations" / "008_worker_least_privilege.sql"
ROLE = "sentinel_worker"


def main() -> None:
    admin_url = os.environ.get("SENTINEL_DATABASE_URL", "")
    if not admin_url.startswith("postgresql"):
        sys.exit("SENTINEL_DATABASE_URL must be a postgresql:// URL of an admin "
                 "(superuser/CREATEROLE) connection")
    try:
        from sqlalchemy import create_engine, text
    except ImportError:
        sys.exit("sqlalchemy is required")
    try:
        import psycopg2  # noqa: F401
    except ImportError:
        try:
            import psycopg  # noqa: F401
        except ImportError:
            sys.exit("a postgres DBAPI driver (psycopg2/psycopg) is required")

    password = secrets.token_urlsafe(32)
    engine = create_engine(admin_url)
    with engine.begin() as conn:
        exists = conn.execute(
            text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": ROLE}).first()
        # Passwords cannot be bind parameters in CREATE/ALTER ROLE, so quote
        # via the server: use quote_literal through a SELECT.
        qpw = conn.execute(text("SELECT quote_literal(:p)"),
                           {"p": password}).scalar()
        if exists:
            conn.execute(text(f"ALTER ROLE {ROLE} WITH LOGIN PASSWORD {qpw}"))
            print(f"role {ROLE} exists: password rotated")
        else:
            conn.execute(text(f"CREATE ROLE {ROLE} WITH LOGIN PASSWORD {qpw}"))
            print(f"role {ROLE} created")
        # Now apply the grants + RLS (the migration no-ops without the role;
        # it exists now, so the full grant set lands).
        conn.execute(text(MIGRATION.read_text()))
        print("applied 008_worker_least_privilege.sql (grants + RLS)")

    parts = urllib.parse.urlsplit(admin_url)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.split("@", 1)[1]
    # strip any "+psycopg2" driver suffix for the canonical URL form
    scheme = "postgresql"
    worker_url = urllib.parse.urlunsplit(
        (scheme, f"{ROLE}:{password}@{netloc}", parts.path, "", ""))
    print()
    print("Store this in the WORKER's secret manager (and nowhere else):")
    print(f"  SENTINEL_WORKER_DATABASE_URL={worker_url}")
    print()
    print("Worker deployment checklist:")
    print("  - set SENTINEL_WORKER_DATABASE_URL (above)")
    print("  - set SENTINEL_WORKER_REDIS_URL (see scripts/setup_worker_redis.py)")
    print("  - do NOT set SENTINEL_DATABASE_URL / SENTINEL_VAULT_KEY /")
    print("    SENTINEL_JWT_SECRET / SENTINEL_OAST_API_KEY on workers")


if __name__ == "__main__":
    main()

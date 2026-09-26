"""Migration runner. Usage: python -m db.migrate  (or python db/migrate.py)

Applies pending SQL files from db/migrations/ against SENTINEL_DATABASE_URL.
SQLite (dev) uses create_all instead since the SQL is Postgres-flavored.
"""
from __future__ import annotations

import re
from pathlib import Path

from sqlalchemy import create_engine, text

from common.config import get_settings
from common.models import Base  # noqa: F401  (registers models for create_all)

MIGRATIONS = Path(__file__).parent / "migrations"


def applied_versions(conn) -> set[str]:
    conn.execute(text(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY)"))
    return {r[0] for r in conn.execute(text("SELECT version FROM schema_migrations"))}


def migrate() -> None:
    s = get_settings()
    if s.database_url.startswith("sqlite"):
        engine = create_engine(s.database_url)
        Base.metadata.create_all(engine)
        print("sqlite: ensured schema via create_all")
        return
    engine = create_engine(s.database_url)
    files = sorted(MIGRATIONS.glob("*.sql"), key=lambda p: p.name)
    with engine.begin() as conn:
        applied = applied_versions(conn)
        for f in files:
            m = re.match(r"(\d+)_", f.name)
            version = m.group(1) if m else f.name
            if version in applied:
                print(f"skip {f.name} (already applied)")
                continue
            print(f"apply {f.name}")
            conn.execute(text(f.read_text()))
            conn.execute(text("INSERT INTO schema_migrations (version) VALUES (:v)"), {"v": version})
    print("migrations complete")


if __name__ == "__main__":
    migrate()

"""DB portability shim for Phase 6 PostgreSQL validation (additive).

Lets the Phase 5 gate/test scripts run against real PostgreSQL without
changing their SQLite defaults: when SENTINEL_DATABASE_URL is already set
in the environment it is honored; otherwise the script's scratch SQLite
file is used.

Also provides connect_db(url), which returns a DBAPI-2 connection exposing
a uniform ``?``-placeholder execute()/commit()/close() API on both sqlite3
and psycopg2 (the placeholder is rewritten to ``%s`` for Postgres).
"""
from __future__ import annotations

import os
import re
from urllib.parse import urlparse


def resolve_database_url(sqlite_path) -> str:
    """Return the explicit SENTINEL_DATABASE_URL, or a sqlite URL for the
    given scratch file path."""
    return os.environ.get("SENTINEL_DATABASE_URL") or f"sqlite:///{sqlite_path}"


def is_postgres(url: str) -> bool:
    return url.startswith("postgresql")


def sqlite_path_of(url: str):
    """Local filesystem path when the URL is a sqlite file URL, else None."""
    if url.startswith("sqlite:///"):
        return urlparse(url).path or url.split("sqlite:///", 1)[1]
    return None


class _PgConn:
    """Thin psycopg2 wrapper translating the scripts' ``?`` placeholders."""

    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql: str, params=()):
        # The gate scripts only ever use ``?`` as a placeholder (no JSONB
        # ``?`` operators or literal question marks in their SQL).
        cur = self._conn.cursor()
        cur.execute(sql.replace("?", "%s"), params or ())
        return cur

    def commit(self):
        self._conn.commit()

    def close(self):
        self._conn.close()


def connect_db(url: str):
    """Open a DBAPI connection for url (sqlite file or postgresql)."""
    if is_postgres(url):
        import psycopg2  # noqa: F401  (project venv provides psycopg2-binary)

        # psycopg2.connect() takes a libpq DSN, not a SQLAlchemy URL:
        # drop the ``+psycopg2``/``+psycopg`` driver suffix.
        dsn = re.sub(r"^postgresql\+psycopg2?://", "postgresql://", url)
        return _PgConn(psycopg2.connect(dsn))
    import sqlite3

    path = sqlite_path_of(url)
    if path is None:
        raise ValueError(f"unsupported database url: {url[:24]!r}")
    return sqlite3.connect(path)

"""Sentinel OAST callback service (Phase 3: real implementation; Phase 5: durable store).

A small FastAPI service that collects out-of-band interactions triggered by
scan canaries. Checks induce the *target* to request a per-scan callback URL
of the form::

    http(s)://<oast-host>/<scan_id>/<token>[/...]

and this service records the hit, attributing it to the scan via the
unguessable token (``secrets.token_urlsafe``) registered beforehand by the
scanner's OAST provider. The orchestrator polls
``GET /api/interactions?token=...&since_id=...`` to learn what arrived.

Design decisions (documented, deliberate):
- **HTTP(S) callbacks only.** Capturing DNS interactions would require an
  authoritative wildcard nameserver on a public IP; that is out of scope for
  the loopback lab and for most customer VPCs. The provider interface still
  speaks "identifiers" so a DNS-capable provider can be added later without
  touching the checks.
- Tokens are minted by the *provider* (unguessable) and merely *registered*
  here; unknown tokens get a 404 and are never recorded, so stray internet
  noise cannot pollute a scan's evidence.

Durable-evidence design (Phase 5 hardening):
- Tokens and interactions live in a SQLAlchemy-backed store, **not** process
  memory, so a service restart cannot wipe confirmed findings' evidence.
- Database selection: ``SENTINEL_OAST_DATABASE_URL`` if set (any SQLAlchemy
  URL, e.g. ``postgresql+psycopg2://...`` or ``sqlite:////data/oast.db``),
  else a SQLite file at ``SENTINEL_OAST_DB_PATH`` (default ``oast.db`` next
  to this file), opened in WAL mode for concurrent readers/writers.
- **Raw tokens are never stored.** Only ``sha256(token)`` hex is persisted;
  every lookup hashes the presented token first. Correlation between a
  callback and its scan is enforced at ingest time (``token <-> scan_id``
  binding) and re-checked on the query API.
- Interactions record: id, scan_id, token hash, optional ``finding_id``
  (populated later to correlate a hit with a confirmed finding), protocol,
  method, path, query, source IP, headers (auth-ish ones dropped), a capped
  body, and a timestamp. This is the minimum needed to attribute an
  out-of-band hit to a scan after the fact.
- Retention: ``SENTINEL_OAST_RETENTION_DAYS`` (default 30). Rows older than
  the window are pruned at startup and on demand via
  ``POST /api/maintenance/prune`` (key-protected).
- The query API requires ``X-OAST-Key``; the callback ingestion endpoints are
  intentionally open (that is their job — the target must reach them without
  credentials). Recorded bodies are capped and auth-ish headers are dropped.

Run: uvicorn oast.service:app --port 8200
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import (Column, Float, Integer, MetaData, String, Text,
                        create_engine, event, func)
from sqlalchemy.orm import Session, declarative_base, sessionmaker

API_KEY = os.environ.get("SENTINEL_OAST_API_KEY", "dev-oast-key")
_BODY_CAP = 2048
_DROP_HEADERS = {"authorization", "cookie", "set-cookie", "x-oast-key"}
_RETENTION_DAYS = int(os.environ.get("SENTINEL_OAST_RETENTION_DAYS", "30"))

app = FastAPI(title="Sentinel OAST", version="0.4.0")

Base = declarative_base(metadata=MetaData())


class OASTToken(Base):
    """Registered callback token. The raw token is NEVER stored — only its sha256."""

    __tablename__ = "oast_tokens"
    token_sha256 = Column(String(64), primary_key=True)
    scan_id = Column(String(64), nullable=False, index=True)
    created_at = Column(Float, nullable=False, default=time.time)


class OASTAPIToken(Base):
    """Per-scan query-API token (WS-3 task-scoped identity).

    Minted by the API at scan dispatch (master key required) and delivered
    to the worker inside the scan's credential envelope. Scoped to ONE
    scan_id and short-lived: the worker can register callback tokens and
    poll interactions for its own scan, but never needs the shared master
    SENTINEL_OAST_API_KEY. Raw token never stored — sha256 only.
    """

    __tablename__ = "oast_api_tokens"
    token_sha256 = Column(String(64), primary_key=True)
    scan_id = Column(String(64), nullable=False, index=True)
    created_at = Column(Float, nullable=False, default=time.time)
    expires_at = Column(Float, nullable=False)


class OASTInteraction(Base):
    """One recorded out-of-band hit, attributable to a scan via the token hash."""

    __tablename__ = "oast_interactions"
    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(64), nullable=False, index=True)
    token_sha256 = Column(String(64), nullable=False, index=True)
    finding_id = Column(String(64), nullable=True, index=True)  # linked later by the orchestrator
    protocol = Column(String(16), nullable=False, default="http")
    method = Column(String(16), nullable=False)
    path = Column(String(500), nullable=False, default="")
    query = Column(String(500), nullable=False, default="")
    source_ip = Column(String(64), nullable=True)
    headers = Column(Text, nullable=False, default="{}")  # JSON object
    body = Column(Text, nullable=False, default="")
    ts = Column(Float, nullable=False, default=time.time)


def _database_url() -> tuple[str, bool]:
    """Return (url, is_sqlite)."""
    explicit = os.environ.get("SENTINEL_OAST_DATABASE_URL")
    if explicit:
        return explicit, explicit.startswith("sqlite")
    path = os.environ.get("SENTINEL_OAST_DB_PATH")
    if not path:
        path = str(Path(__file__).resolve().parent / "oast.db")
    return f"sqlite:///{path}", True


def _make_engine():
    url, is_sqlite = _database_url()
    kwargs: dict[str, Any] = {"pool_pre_ping": True}
    if is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False}
    engine = create_engine(url, **kwargs)

    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _wal(dbapi_conn, _record):  # pragma: no cover - sqlite only
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.close()

    return engine


_engine = _make_engine()
_Session = sessionmaker(bind=_engine, expire_on_commit=False)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@contextmanager
def _session() -> Session:
    s = _Session()
    try:
        yield s
    finally:
        s.close()


def _prune_older_than(retention_days: int) -> dict[str, int]:
    """Delete tokens/interactions older than the retention window."""
    cutoff = time.time() - retention_days * 86400
    with _session() as s:
        n_hits = s.query(OASTInteraction).filter(OASTInteraction.ts < cutoff).delete()
        n_toks = s.query(OASTToken).filter(OASTToken.created_at < cutoff).delete()
        n_api = s.query(OASTAPIToken).filter(
            OASTAPIToken.expires_at < time.time()).delete()
        s.commit()
    return {"interactions": n_hits, "tokens": n_toks, "api_tokens": n_api}


class TokenRegistration(BaseModel):
    scan_id: str
    token: str


class ScanTokenRequest(BaseModel):
    scan_id: str
    ttl_seconds: int = 7200  # default 2h; must cover dispatch -> scan end


@app.post("/api/scan-tokens", status_code=201)
def mint_scan_token(req: ScanTokenRequest,
                    x_oast_key: str | None = Header(default=None)):
    """Mint a short-lived, single-scan query-API token (master key only).

    The API calls this at scan dispatch and places the token in the scan's
    credential envelope so the worker never needs the master key.
    """
    _require_master(x_oast_key)
    if not req.scan_id or len(req.scan_id) > 64:
        raise HTTPException(status_code=400, detail="bad scan_id")
    ttl = max(60, min(int(req.ttl_seconds or 7200), 86400))
    raw = secrets.token_urlsafe(32)
    now = time.time()
    with _session() as s:
        s.add(OASTAPIToken(token_sha256=_token_hash(raw), scan_id=req.scan_id,
                           created_at=now, expires_at=now + ttl))
        s.commit()
    return {"token": raw, "scan_id": req.scan_id, "expires_in": ttl}


def _check_key(x_oast_key: str | None) -> None:
    _resolve_key(x_oast_key)


def _resolve_key(x_oast_key: str | None) -> tuple[bool, str | None]:
    """Resolve the presented key.

    Returns (is_master, scan_id): the master key yields (True, None); a
    valid, unexpired per-scan API token yields (False, its scan_id).
    Raises 401 otherwise. Expired per-scan tokens are pruned lazily here.
    """
    if x_oast_key == API_KEY:
        return True, None
    if x_oast_key:
        digest = _token_hash(x_oast_key.strip())
        with _session() as s:
            row = s.get(OASTAPIToken, digest)
            if row is not None:
                if row.expires_at < time.time():
                    s.delete(row)
                    s.commit()
                else:
                    return False, row.scan_id
    raise HTTPException(status_code=401, detail="bad or missing X-OAST-Key")


def _require_master(x_oast_key: str | None) -> None:
    is_master, _ = _resolve_key(x_oast_key)
    if not is_master:
        raise HTTPException(status_code=403,
                            detail="per-scan token: master key required")


def _scope_scan(x_oast_key: str | None) -> str | None:
    """scan_id the caller is restricted to, or None for the master key."""
    _, scan_id = _resolve_key(x_oast_key)
    return scan_id


@app.on_event("startup")
def _on_startup():
    Base.metadata.create_all(_engine)
    _prune_older_than(_RETENTION_DAYS)


@app.get("/health")
def health():
    with _session() as s:
        n_tokens = s.query(func.count(OASTToken.token_sha256)).scalar() or 0
        n_hits = s.query(func.count(OASTInteraction.id)).scalar() or 0
    return {"status": "ok", "service": "sentinel-oast",
            "tokens": n_tokens, "interactions": n_hits,
            "store": "sqlalchemy", "retention_days": _RETENTION_DAYS}


@app.post("/api/tokens", status_code=201)
def register_token(reg: TokenRegistration, x_oast_key: str | None = Header(default=None)):
    """Register a provider-minted token for a scan. Idempotent.

    Only the sha256 of the token is persisted; the raw token is never stored.
    A per-scan API token may only register callback tokens for its own scan.
    """
    scope = _scope_scan(x_oast_key)
    if scope is not None and reg.scan_id != scope:
        raise HTTPException(status_code=403,
                            detail="per-scan token is scoped to another scan")
    token = reg.token.strip()
    if not (16 <= len(token) <= 128):
        raise HTTPException(status_code=400, detail="token length out of range")
    digest = _token_hash(token)
    with _session() as s:
        existing = s.get(OASTToken, digest)
        if existing is None:
            s.add(OASTToken(token_sha256=digest, scan_id=reg.scan_id,
                            created_at=time.time()))
            s.commit()
            scan_id = reg.scan_id
        else:
            # Re-registration must not silently rebind a token to another scan.
            if existing.scan_id != reg.scan_id:
                raise HTTPException(status_code=409,
                                    detail="token already registered for another scan")
            scan_id = existing.scan_id
    return {"token": token, "scan_id": scan_id}


@app.get("/api/interactions")
def list_interactions(token: str, since_id: int = 0,
                      x_oast_key: str | None = Header(default=None)):
    """Interactions recorded for a token after ``since_id`` (exclusive).

    A per-scan API token may only poll interactions for its own scan.
    """
    scope = _scope_scan(x_oast_key)
    digest = _token_hash(token.strip())
    with _session() as s:
        reg = s.get(OASTToken, digest)
        if reg is None:
            raise HTTPException(status_code=404, detail="unknown token")
        if scope is not None and reg.scan_id != scope:
            raise HTTPException(status_code=403,
                                detail="per-scan token is scoped to another scan")
        rows = (s.query(OASTInteraction)
                .filter(OASTInteraction.token_sha256 == digest,
                        OASTInteraction.id > since_id)
                .order_by(OASTInteraction.id.asc())
                .all())
        hits = [{
            "id": r.id,
            "ts": r.ts,
            "scan_id": r.scan_id,
            "token": token,  # echo of the presented token; never stored
            "protocol": r.protocol,
            "method": r.method,
            "path": r.path,
            "query": r.query,
            "source_ip": r.source_ip,
            "headers": json.loads(r.headers or "{}"),
            "body": r.body,
            "finding_id": r.finding_id,
        } for r in rows]
        scan_id = reg.scan_id
    return {"token": token, "scan_id": scan_id, "interactions": hits}


@app.post("/api/interactions/{interaction_id}/correlate")
def correlate_finding(interaction_id: int, finding_id: str = Body(...),
                      x_oast_key: str | None = Header(default=None)):
    """Link a recorded interaction to a confirmed finding (key-protected).

    A per-scan API token may only correlate its own scan's interactions.
    """
    scope = _scope_scan(x_oast_key)
    with _session() as s:
        row = s.get(OASTInteraction, interaction_id)
        if row is None:
            raise HTTPException(status_code=404, detail="unknown interaction")
        if scope is not None and row.scan_id != scope:
            raise HTTPException(status_code=403,
                                detail="per-scan token is scoped to another scan")
        row.finding_id = finding_id[:64]
        s.commit()
    return {"interaction_id": interaction_id, "finding_id": finding_id}


@app.post("/api/maintenance/prune")
def maintenance_prune(x_oast_key: str | None = Header(default=None)):
    """Prune tokens/interactions older than the retention window."""
    _require_master(x_oast_key)
    pruned = _prune_older_than(_RETENTION_DAYS)
    return {"ok": True, "retention_days": _RETENTION_DAYS, "pruned": pruned}


@app.get("/api/debug/state")
def debug_state(x_oast_key: str | None = Header(default=None)) -> dict[str, Any]:
    _require_master(x_oast_key)
    with _session() as s:
        n_tokens = s.query(func.count(OASTToken.token_sha256)).scalar() or 0
        n_hits = s.query(func.count(OASTInteraction.id)).scalar() or 0
    url, _ = _database_url()
    # Never reveal credentials embedded in the DB URL.
    redacted = url.split("@")[-1] if "@" in url else url
    return {"tokens": n_tokens, "interactions": n_hits,
            "store": "sqlalchemy",
            "backend": redacted if url.startswith("sqlite") else url.split("://")[0],
            "retention_days": _RETENTION_DAYS,
            "note": "durable store; raw tokens are never persisted (sha256 only; "
                    "token segments are redacted from stored paths/queries)"}


def _redact_token(value: str, token: str) -> str:
    """Strip the raw callback token from a stored path/query.

    The token is a bearer secret; it must not be recoverable from stored
    evidence (the URL path inherently carries it as a segment).
    """
    return value.replace(token, "<token>") if token else value


def _record(scan_id: str, token: str, request: Request, body: bytes) -> dict:
    digest = _token_hash(token)
    with _session() as s:
        reg = s.get(OASTToken, digest)
        if reg is None or reg.scan_id != scan_id:
            raise HTTPException(status_code=404, detail="unknown callback token")
        headers = {k: v[:500] for k, v in request.headers.items()
                   if k.lower() not in _DROP_HEADERS}
        client = request.client.host if request.client else None
        hit = OASTInteraction(
            scan_id=scan_id,
            token_sha256=digest,
            protocol="http",
            method=request.method,
            path=_redact_token(request.url.path[:500], token),
            query=_redact_token(str(request.url.query)[:500], token),
            source_ip=client,
            headers=json.dumps(headers),
            body=body[:_BODY_CAP].decode("utf-8", errors="replace"),
            ts=time.time(),
        )
        s.add(hit)
        s.flush()
        out = {
            "id": hit.id,
            "ts": hit.ts,
            "scan_id": hit.scan_id,
            "token": token,  # echo of the presented token; never stored
            "protocol": hit.protocol,
            "method": hit.method,
            "path": hit.path,
            "query": hit.query,
            "source_ip": client,
            "headers": headers,
            "body": hit.body,
        }
        s.commit()
    return out


async def _ingest(request: Request, scan_id: str, token: str) -> JSONResponse:
    body = await request.body()
    hit = _record(scan_id, token, request, body)
    # A tiny benign response body; the content is irrelevant to the check.
    return JSONResponse({"ok": True, "interaction_id": hit["id"]})


@app.api_route("/{scan_id}/{token}", methods=["GET", "POST", "PUT", "HEAD"])
async def callback_root(request: Request, scan_id: str, token: str):
    return await _ingest(request, scan_id, token)


@app.api_route("/{scan_id}/{token}/{path:path}", methods=["GET", "POST", "PUT", "HEAD"])
async def callback_path(request: Request, scan_id: str, token: str, path: str):
    return await _ingest(request, scan_id, token)

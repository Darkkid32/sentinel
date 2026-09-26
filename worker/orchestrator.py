"""Scan orchestrator: the pipeline skeleton.

    verify target (allowlist) -> crawl -> browser render -> API discovery
        -> passive checks -> active checks -> evidence -> dedup
        -> risk scoring -> report

Runs as a plain function so it can be unit/smoke-tested without Celery;
worker/tasks.py wraps it in a Celery task for production.
"""
from __future__ import annotations

import datetime
import hashlib
import logging
from urllib.parse import urlparse

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, defer, sessionmaker

from checks import CheckContext, RawFinding, get_checks
from checks.base import TrafficSample, _is_excluded
from common import audit as audit_mod
from common import scan_envelope as envelope_mod
from common import task_lease as lease_mod
from common import vault as vault_mod
from common.config import get_settings
from common.evidence import EvidenceStore
from common.models import (
    AuthzCell, CapturedTraffic, Endpoint, Evidence, Finding, Project, Remediation,
    Report, Scan, ScanSession, ScanTask, Target, Validation,
)
from common.net import Budget, DnsPin, EgressBlocked, EgressGuard, GuardedSession
from oast import get_oast_provider

from .auth_engine import SessionManager, open_scan_envelope as _open_envelope
from .authz_matrix import build_matrix
from .browser_client import BrowserClient
from .canary import CanaryManager
from .discovery import (crawl, discover_apis, discover_graphql,
                        discover_websockets, extract_js_hints)
from .ratelimit import Deadline, RateLimiter, ScanTimeout
from .report import render_report
from reasoning import run_reasoning

log = logging.getLogger("sentinel.orchestrator")

SEVERITY_WEIGHTS = {"Critical": 10.0, "High": 7.0, "Medium": 4.0, "Low": 1.5, "Info": 0.5}
CONFIDENCE_MULT = {"confirmed": 1.0, "detected": 0.6, "false_positive": 0.0}


def _db() -> Session:
    """Worker DB session.

    WS-3: prefers ``SENTINEL_WORKER_DATABASE_URL`` (the restricted
    ``sentinel_worker`` role) over the god-credential ``SENTINEL_DATABASE_URL``.
    When the worker URL is unset this falls back to the legacy behavior —
    and the worker holds god credentials (see docs/WORKER_CAPABILITY_MODEL.md).
    """
    s = get_settings()
    url = s.worker_database_url or s.database_url
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    engine = create_engine(url, pool_pre_ping=True, connect_args=connect_args)
    # WS-3: expire_on_commit=False. The worker loads Target with its
    # credential columns deferred (the restricted role cannot read them);
    # a post-commit refresh would re-SELECT the full row — including the
    # denied columns — and blow up. Instances keep their loaded attributes
    # instead; code that needs fresh state refreshes explicitly.
    return sessionmaker(bind=engine, expire_on_commit=False)()


def _is_postgres(db: Session) -> bool:
    return db.bind.dialect.name == "postgresql" if db.bind is not None else False


def _scope_session(db: Session, *, scan_id: str, target_id: str | None = None,
                   project_id: str | None = None,
                   organization_id: str | None = None) -> None:
    """Set the RLS scope for this worker session (Postgres only).

    db/migrations/008_worker_least_privilege.sql gates every worker grant
    behind these settings; when they are unset every policy evaluates to
    "no rows" (fail closed). Called with scan_id before the scan row is even
    loaded — the worker can only ever see the one scan it was dispatched for.
    """
    if not _is_postgres(db):
        return
    # set_config(name, value, is_local=false): session-level, survives the
    # pipeline's many commits (SET LOCAL would not). Reset in run_scan's
    # finally block so pooled connections never leak scope between tasks.
    db.execute(text("SELECT set_config('app.current_scan_id', :v, false)"),
               {"v": scan_id})
    for name, value in (("app.current_target_id", target_id),
                        ("app.current_project_id", project_id),
                        ("app.current_org_id", organization_id)):
        if value is not None:
            db.execute(text("SELECT set_config(:n, :v, false)"),
                       {"n": name, "v": value})


def _unscope_session(db: Session) -> None:
    """Clear RLS scope (defense in depth for pooled connections)."""
    if not _is_postgres(db):
        return
    for name in ("app.current_scan_id", "app.current_target_id",
                 "app.current_project_id", "app.current_org_id"):
        db.execute(text("SELECT set_config(:n, NULL, false)"), {"n": name})


def resolve_target_auth_config(target: Target) -> dict | None:
    """Resolve a target's credential material for scan time (Phase 4 vault).

    LEGACY PATH (kept for backward compatibility and for the sqlite-based
    regression suites). Decrypts ``auth_config_enc`` with SENTINEL_VAULT_KEY
    held by *this* process. Production worker deployments must NOT rely on
    this: the worker is not given SENTINEL_VAULT_KEY anymore, and with the
    restricted ``sentinel_worker`` DB role it cannot even read the
    ``auth_config``/``auth_config_enc`` columns (they are deferred below and
    excluded from its grants). Use per-scan envelopes instead — see
    ``_resolve_scan_auth`` and common/scan_envelope.py.

    Backward compatible: the legacy plaintext ``auth_config`` JSON (incl. the
    ``{"env": ...}`` indirection, resolved later by auth_engine) is still
    read; the Fernet-encrypted ``auth_config_enc`` blob takes precedence on
    key conflicts. Plaintext exists only in memory here — never logged,
    never persisted.
    """
    if get_settings().worker_database_url:
        raise RuntimeError(
            "legacy vault-direct decrypt is disabled when the worker runs "
            "under SENTINEL_WORKER_DATABASE_URL: dispatch must supply a "
            "per-scan credential envelope (see common/scan_envelope.py)")
    base = dict(target.auth_config or {})
    if target.auth_config_enc:
        try:
            base.update(vault_mod.get_vault().decrypt_json(target.auth_config_enc))
        except vault_mod.VaultNotConfigured as exc:
            raise RuntimeError(f"credential vault unavailable: {exc}")
    return base or None


def _resolve_scan_auth(target: Target,
                       credential_envelope: dict | None,
                       credentials_expected: bool = False) -> dict | None:
    """Resolve credential material for this scan (WS-3 envelope-first).

    - Envelope present: decrypt it (pure crypto, no vault key, no DB) and
      return the scan's auth_config. The worker never touches
      SENTINEL_VAULT_KEY or the target's stored credential columns.
    - No envelope + credentials_expected + SENTINEL_VAULT_KEY set: legacy
      vault-direct path (dev/tests only; loudly warned). Under the
      restricted worker DB role this raises (the role cannot read the
      credential columns) — legacy mode needs the privileged role.
    - No envelope + credentials_expected + vault key absent: fail closed —
      refuse to silently downgrade to an anonymous scan.
    - No credential material at all: None (anonymous scan, as before).

    ``credentials_expected`` is set by the dispatcher (which *can* read the
    target row), so the worker never has to probe the credential columns it
    is denied.
    """
    if credential_envelope is not None:
        if credential_envelope.get("oast_only"):
            # WS-3: OAST-identity-only envelope (anonymous target under the
            # real OAST provider). No auth config; the per-scan OAST token
            # is picked up separately by _ScanCtx.
            return None
        cfg = _open_envelope(credential_envelope)
        log.info("scan auth: opened per-scan credential envelope "
                 "(key hint %s)", envelope_mod.b64_data_key_hint(credential_envelope))
        return cfg or None
    if credentials_expected:
        if not get_settings().vault_key:
            raise RuntimeError(
                "target carries credential material but no per-scan envelope "
                "was supplied and SENTINEL_VAULT_KEY is absent: refusing to "
                "run an unauthenticated scan against an authenticated target")
        log.warning("scan auth: no envelope supplied; using LEGACY "
                    "vault-direct decrypt (set up per-scan envelopes)")
        return resolve_target_auth_config(target)
    return None


def _org_id(db: Session, target: Target) -> str | None:
    # WS-3: the worker role may only read (id, organization_id) on projects;
    # defer everything else so the ORM never selects ungranted columns.
    proj = db.get(Project, target.project_id,
                  options=[defer(Project.name), defer(Project.created_at)])
    return proj.organization_id if proj else None


def _finding_uid(scan_id: str, n: int) -> str:
    return f"F-{hashlib.sha256(f'{scan_id}:{n}'.encode()).hexdigest()[:6]}"


def _fit(value: str | None, limit: int) -> str | None:
    """Clamp a worker-persisted string to its storage budget.

    Check output and captured traffic are influenced by hostile targets
    (overlong cookie names, URLs, headers). Without clamping, a single
    hostile response can exceed a String(N) column (Postgres DataError ->
    scan crash) or bloat the DB. Truncation is lossy but safe; the full
    bytes (when needed) live in the evidence store.
    """
    if value is None:
        return None
    s = str(value)
    return s if len(s) <= limit else s[:limit]


def _fit_headers(headers: dict | None, max_items: int = 200,
                 max_name: int = 256, max_value: int = 4096) -> dict:
    """Clamp a captured header dict: hostile servers send huge/many headers."""
    out: dict = {}
    for k, v in list((headers or {}).items())[:max_items]:
        out[str(_fit(k, max_name))] = str(_fit(v, max_value))
    return out


def _fit_str_list(items: list | None, max_items: int = 500, max_len: int = 1024) -> list:
    return [str(_fit(i, max_len)) for i in list(items or [])[:max_items]]


def _dedup_key(check_id: str, title: str, endpoint: str | None, parameter: str | None) -> str:
    return hashlib.sha256(
        f"{check_id}|{title}|{endpoint or ''}|{parameter or ''}".encode()).hexdigest()[:16]


class _ScanCtx:
    def __init__(self, db: Session, scan: Scan, target: Target,
                 credential_envelope: dict | None = None,
                 credentials_expected: bool = False,
                 lease: lease_mod.TaskLease | None = None):
        s = get_settings()
        cfg = scan.config or {}
        self.db = db
        self.scan = scan
        self.target = target
        self.settings = s
        # WS-3: per-scan credential envelope (bearer capability for this
        # scan's target credentials) + dispatcher hint for fail-closed auth.
        self.credential_envelope = credential_envelope
        self.credentials_expected = credentials_expected
        self.deadline = Deadline(int(cfg.get("max_duration_s", s.default_max_duration_s)))
        self.budget = Budget(int(cfg.get("payload_budget", s.default_payload_budget)))
        self.rate = RateLimiter(float(cfg.get("rate_rps", s.default_rate_rps)))
        self.guard = EgressGuard(target.allowed_domains or [], allow_private=s.allow_private_ips)
        # Per-scan DNS pin: one resolve per hostname for the whole scan, so
        # the guard's private-IP policy and every TCP connect (crawl,
        # discovery, checks, role logins, redirects) use the same answer.
        self.dns_pin = DnsPin()
        self.evidence = EvidenceStore(s.evidence_dir, scan.id)
        self.http = GuardedSession(self.guard, self.budget, kind="passive", pin=self.dns_pin)
        self.active_http = GuardedSession(self.guard, self.budget, kind="active", pin=self.dns_pin)
        self.browser = BrowserClient(s.browser_worker_url, self.guard,
                                      pin=self.dns_pin)
        # The OAST provider's service calls go through the scan's EgressGuard
        # too (passive budget class): polling must not exfiltrate either.
        # WS-3: when the envelope carries a per-scan OAST token, the worker
        # uses it instead of the shared SENTINEL_OAST_API_KEY (which the
        # worker deployment should then omit entirely).
        oast_token = (credential_envelope or {}).get("oast_token")
        self.oast = get_oast_provider(s.oast_provider, guard=self.guard,
                                      budget=self.budget, pin=self.dns_pin,
                                      api_token=oast_token)
        self.excluded = list(target.excluded_paths or [])
        self.max_pages = int(cfg.get("max_pages", s.default_max_pages))
        self.max_depth = int(cfg.get("max_depth", s.default_max_depth))
        self.max_authz_cells = int(cfg.get("max_authz_cells", s.default_max_authz_cells))
        self.asset = urlparse(target.url).netloc
        # WS-1: heartbeat lease proving this scan is actively being worked
        # (worker/reaper.py reaps scans whose lease expires). None when Redis
        # was unreachable at task start — the scan then runs "dark".
        self.lease = lease
        # Phase 2: populated by the auth-setup stage; None in safe profile.
        self.auth_mgr: SessionManager | None = None
        self.canary_mgr: CanaryManager | None = None

    def check_alive(self) -> None:
        """Raise if the scan was killed or timed out. Called at every stage boundary."""
        self.deadline.check()
        self.db.refresh(self.scan)
        if self.scan.kill_requested:
            raise _Killed("kill requested via API")
        # WS-1 fencing: if our heartbeat lease is positively gone while
        # Redis is reachable (expired, reaped, or superseded by a redelivered
        # task), stop instead of writing findings into a scan that no longer
        # belongs to us. verify_ownership() returns None when throttled or
        # when Redis is unreachable — neither is treated as loss.
        if self.lease is not None and self.lease.verify_ownership() is False:
            raise _LeaseLost("task lease lost (heartbeat expired or reaped)")


class _Killed(Exception):
    pass


class _LeaseLost(Exception):
    """Heartbeat lease positively gone (Redis wiped, key expired, or this
    task run superseded) while the scan row still says ``running``.

    Deliberately distinct from :class:`_Killed`: on lease loss the worker
    must NOT write any terminal scan state, audit event, or finished_at —
    the reaper owns the authoritative ``failed``/``interrupted`` transition
    and the ``scan.stale_reaped`` audit. The worker only fences itself:
    stops target I/O, rolls back partial work, and leaves the scan/task
    rows in ``running`` for the reaper to reconcile.
    """


def _stage(sc: _ScanCtx, name: str):
    sc.check_alive()
    task = ScanTask(scan_id=sc.scan.id, stage=name, status="running")
    sc.db.add(task)
    sc.db.commit()
    log.info("scan %s: stage %s", sc.scan.id, name)
    return task


def _finish_stage(sc: _ScanCtx, task: ScanTask, status: str = "done", detail: dict | None = None):
    task.status = status
    task.detail = detail or {}
    sc.db.commit()


def _acquire_heartbeat_lease(scan_id: str) -> lease_mod.TaskLease | None:
    """Take the WS-1 heartbeat lease for this task run.

    Returns None (scan runs "dark", never reaped) when Redis is unreachable
    at task start — a scan must not die just because the liveness channel is
    down. The reaper skips dark scans (no ``_ws1_heartbeat`` marker).
    """
    s = get_settings()
    try:
        import redis as redis_lib
        r = redis_lib.Redis.from_url(s.worker_redis_url or s.redis_url,
                                     socket_timeout=5)
        lease = lease_mod.TaskLease(
            r, scan_id, lease_mod.mint_owner(),
            ttl_s=s.reaper_heartbeat_ttl_s,
            interval_s=s.reaper_heartbeat_interval_s)
        lease.acquire()
        lease.start_heartbeat()
        return lease
    except Exception as exc:  # noqa: BLE001 - liveness must not gate scanning
        log.warning("scan %s: heartbeat lease unavailable (%s); "
                    "scan proceeds without liveness", scan_id,
                    type(exc).__name__)
        return None


def _to_terminal(db: Session, scan: Scan, status: str) -> bool:
    """Move a scan to a terminal state only from ``running``.

    Never overwrites a terminal state written by someone else — notably the
    reaper, which may have marked this scan ``failed`` while this worker was
    still running (fencing in check_alive() normally stops us first, but the
    guard is cheap and closes the race). Returns True when the transition
    happened.
    """
    try:
        db.refresh(scan)
    except Exception as exc:  # noqa: BLE001 - best effort; don't mask the outcome
        log.warning("scan %s: pre-terminal refresh failed: %s",
                    scan.id, type(exc).__name__)
    if scan.status != "running":
        log.warning("scan %s: not transitioning to %s; already %s",
                    scan.id, status, scan.status)
        return False
    scan.status = status
    return True


def run_scan(scan_id: str, credential_envelope: dict | None = None,
           credentials_expected: bool = False) -> None:
    """Run one scan end-to-end (WS-3: envelope-capable).

    ``credential_envelope``: per-scan credential capability built by the API
    at dispatch (common/scan_envelope.py). When the worker runs without
    SENTINEL_VAULT_KEY this is the ONLY way an authenticated scan can get
    its credentials.
    """
    db = _db()
    lease = _acquire_heartbeat_lease(scan_id)
    try:
        _run(db, scan_id, credential_envelope=credential_envelope,
             credentials_expected=credentials_expected, lease=lease)
    finally:
        # WS-3: roll back any aborted transaction BEFORE clearing scope:
        # otherwise set_config raises InFailedSqlTransaction and masks the
        # primary scan exception. Cleanup must never mask it either.
        try:
            if lease is not None:
                lease.release()
            db.rollback()
            _unscope_session(db)
        except Exception:
            log.warning("scan %s: session cleanup failed", scan_id,
                        exc_info=True)
        finally:
            db.close()


def _run(db: Session, scan_id: str, credential_envelope: dict | None = None,
         credentials_expected: bool = False,
         lease: lease_mod.TaskLease | None = None) -> None:
    # WS-3: scope the session to this scan BEFORE loading anything. Under
    # the restricted worker role every table is RLS-gated on these settings;
    # unset => no rows visible (fail closed).
    _scope_session(db, scan_id=scan_id)
    scan = db.get(Scan, scan_id)
    if not scan:
        raise ValueError(f"scan {scan_id} not found")
    # Scope the target BEFORE loading it: the targets RLS policy needs
    # app.current_target_id (taken from the scan row, which is already
    # scope-visible).
    _scope_session(db, scan_id=scan_id, target_id=scan.target_id)
    # The worker role is denied the credential columns entirely; defer them
    # so the ORM never selects them (envelope mode never touches them).
    target = db.get(Target, scan.target_id,
                    options=[defer(Target.auth_config),
                             defer(Target.auth_config_enc)])
    assert target is not None
    # Scope project BEFORE _org_id: the projects RLS policy needs
    # app.current_project_id to let the lookup through.
    _scope_session(db, scan_id=scan_id, target_id=target.id,
                   project_id=target.project_id)
    # WS-3: resolve the org and snapshot the scalars the pipeline needs
    # BEFORE the first commit below. With expire_on_commit=False (see _db)
    # the instances stay usable, but snapshotting keeps this robust even if
    # that ever changes — and it avoids re-selecting Target's denied
    # credential columns on any refresh.
    org_id = _org_id(db, target)
    _scope_session(db, scan_id=scan_id, organization_id=org_id)
    target_url, profile = target.url, scan.profile
    sc = _ScanCtx(db, scan, target,
                  credential_envelope=credential_envelope,
                  credentials_expected=credentials_expected,
                  lease=lease)

    # WS-1: at-least-once redelivery (task_acks_late) can hand us a task whose
    # scan already reached a terminal state — e.g. the worker died, the
    # reaper marked the scan failed and dispatched a retry clone, and then
    # the broker redelivered the original message. Re-running a terminal scan
    # would resurrect it (failed -> running) and duplicate the retry clone's
    # work. Refuse; the audit event keeps the trail legible.
    db.refresh(scan)
    if scan.status in ("completed", "failed", "killed"):
        log.warning("scan %s: task arrived for terminal scan (%s); skipping",
                    scan.id, scan.status)
        audit_mod.audit(db, organization_id=org_id, actor="system",
                        action="scan.redelivery_skipped",
                        detail={"scan_id": scan.id, "status": scan.status})
        db.commit()
        return

    scan.status = "running"
    scan.started_at = datetime.datetime.now(datetime.timezone.utc)
    if lease is not None:
        # WS-1 marker: this scan holds a heartbeat lease, so the reaper may
        # reconcile it. Scans that started "dark" (no lease) are never reaped.
        scan.config = {**(scan.config or {}), "_ws1_heartbeat": True}
    db.commit()
    audit_mod.audit(db, organization_id=org_id, actor="system",
                    action="scan.started", detail={"scan_id": scan.id, "target": target_url,
                                                  "profile": profile})
    db.commit()

    n_findings = 0
    lease_lost = False
    try:
        # ---- Stage 0: verify target against the allowlist (step zero) ----
        t = _stage(sc, "verify-target")
        try:
            sc.guard.check_url(target.url)
        except EgressBlocked as exc:
            raise RuntimeError(f"target failed scope verification: {exc}")
        r = sc.http.get(target.url)
        _finish_stage(sc, t, detail={"status": r.status_code, "final_url": r.url})

        # ---- Stage 1: crawl ----
        t = _stage(sc, "crawl")
        pages = crawl(target.url, sc.guard, sc.http, sc.excluded,
                      sc.max_pages, sc.max_depth, sc.check_alive).pages
        _persist_traffic(sc, pages, source="crawl")
        _finish_stage(sc, t, detail={"pages": len(pages)})

        # ---- Stage 2: browser render (graceful when unavailable) ----
        t = _stage(sc, "browser-render")
        rendered = 0
        if sc.browser.healthy():
            for page in pages[: sc.settings.browser_page_cap]:
                sc.check_alive()
                data = sc.browser.render(page["url"], target.allowed_domains or [])
                if data:
                    rendered += 1
                    _persist_browser(sc, data)
        _finish_stage(sc, t, detail={"rendered": rendered})

        # ---- Stage 3: API discovery ----
        t = _stage(sc, "api-discovery")
        api_hits = discover_apis(target.url, sc.http, sc.guard, sc.check_alive)
        _persist_traffic(sc, api_hits, source="discovery")
        js_hints = extract_js_hints(pages)
        _persist_js_endpoints(sc, js_hints)
        # Phase 3: GraphQL + WebSocket discovery.
        gql_hits = discover_graphql(target.url, sc.active_http, sc.guard, sc.check_alive)
        _persist_graphql(sc, gql_hits)
        ws_hits = discover_websockets(target.url, sc.guard, sc.budget,
                                      sc.check_alive, pin=sc.dns_pin)
        _persist_websockets(sc, ws_hits)
        _finish_stage(sc, t, detail={"descriptors": len(api_hits), "js_hints": len(js_hints),
                                     "graphql": len(gql_hits), "websockets": len(ws_hits)})

        # ---- Stage 4: auth setup — multi-role sessions + canary fixtures ----
        t = _stage(sc, "auth-setup")
        auth_summary: dict = {"roles": ["anonymous"], "sessions": [], "canaries": {}}
        # Safe profile: anonymous only, no logins, no fixture writes.
        # WS-3: credentials arrive via the per-scan envelope; the worker
        # never holds SENTINEL_VAULT_KEY in envelope mode.
        auth_cfg = (_resolve_scan_auth(target, sc.credential_envelope,
                                       sc.credentials_expected)
                    if scan.profile in ("standard", "pentest") else None)
        mgr = SessionManager(guard=sc.guard, budget=sc.budget, base_url=target.url,
                             auth_config=auth_cfg, scan_id=scan.id,
                             check_alive=sc.check_alive, rate=sc.rate,
                             pin=sc.dns_pin)
        sc.auth_mgr = mgr
        mgr.establish_all()
        for st in mgr.redacted_states():
            sc.db.add(ScanSession(scan_id=scan.id, role=st["role"], state=st))
        sc.db.commit()
        _seed_endpoints(sc, target, auth_cfg)
        cm = CanaryManager(mgr, scan.id, scan.profile, sc.check_alive)
        sc.canary_mgr = cm
        canaries = cm.setup()
        auth_summary["roles"] = mgr.roles
        auth_summary["sessions"] = mgr.redacted_states()
        auth_summary["canaries"] = {r: len(v) for r, v in canaries.items()}
        _finish_stage(sc, t, detail=auth_summary)

        # ---- Stage 5: authorization matrix ----
        t = _stage(sc, "authz-matrix")
        matrix_cells: list = []
        mstats: dict = {"cells": 0, "skipped": True}
        if sc.auth_mgr is not None:
            eps = sc.db.query(Endpoint).filter_by(scan_id=scan.id).all()
            matrix_cells, mstats = build_matrix(
                endpoints=eps, sessions=sc.auth_mgr, excluded=sc.excluded,
                max_cells=sc.max_authz_cells, profile=scan.profile,
                check_alive=sc.check_alive)
            for c in matrix_cells:
                sc.db.add(AuthzCell(scan_id=scan.id, endpoint_url=c.endpoint_url,
                                    method=c.method, role=c.role,
                                    status_code=c.status_code, outcome=c.outcome))
            sc.db.commit()
        _finish_stage(sc, t, detail=mstats)

        # ---- Stage 6: security checks ----
        t = _stage(sc, "security-checks")
        traffic = _load_traffic(sc)
        ep_rows = sc.db.query(Endpoint).filter_by(scan_id=scan.id).all()
        ctx = CheckContext(
            scan_id=scan.id, asset=sc.asset, target_url=target.url,
            excluded_paths=sc.excluded, guard=sc.guard, http=sc.http,
            active_http=sc.active_http, traffic=traffic, evidence=sc.evidence,
            browser=sc.browser, oast=sc.oast, budget=sc.budget,
            endpoints=[{"url": e.url, "method": e.method, "params": e.params,
                        "discovered_via": e.discovered_via} for e in ep_rows],
            roles=mgr.roles,
            canaries=cm.canaries if sc.canary_mgr else {},
            authz_cells=[{"endpoint_url": c.endpoint_url, "method": c.method,
                           "role": c.role, "status_code": c.status_code,
                           "outcome": c.outcome} for c in matrix_cells],
            auth=mgr,
            dns_pin=sc.dns_pin,
        )
        n_findings = _run_checks(sc, ctx)
        _finish_stage(sc, t, detail={"findings": n_findings,
                                     "active_requests": sc.budget.active_used,
                                     "passive_requests": sc.budget.passive_used})

        # ---- Stage 7: risk scoring ----
        t = _stage(sc, "risk-scoring")
        scan.risk_score = _score_scan(sc)
        db.commit()
        _finish_stage(sc, t, detail={"risk_score": scan.risk_score})

        # ---- Stage 8: reasoning (Phase 3) — correlation, attack-path chaining,
        # business-impact summaries, remediation enrichment. Runs after the
        # deterministic engine; never sets confidence; degrades gracefully.
        t = _stage(sc, "reasoning")
        rstats = run_reasoning(sc)
        db.commit()
        _finish_stage(sc, t, detail=rstats)

        # ---- Stage 9: report ----
        t = _stage(sc, "report")
        html = render_report(sc)
        rel = sc.evidence.save_report("report.html", html)
        db.add(Report(scan_id=scan.id, format="html", storage_path=rel))
        db.commit()
        _finish_stage(sc, t, detail={"report": rel})
        # Optional S3 artifact mirror (no-op unless SENTINEL_EVIDENCE_S3_BUCKET
        # is set; never fails the scan). See common/s3store.py.
        try:
            from common.s3store import upload_scan_artifact
            upload_scan_artifact(sc.settings, scan.id, "report.html", html)
        except Exception:  # noqa: BLE001 - belt and suspenders
            log.warning("scan %s: s3store hook failed", scan.id, exc_info=True)

        if _to_terminal(db, scan, "completed"):
            audit_mod.audit(db, organization_id=_org_id(db, target), actor="system",
                            action="scan.completed",
                            detail={"scan_id": scan.id, "findings": n_findings, "risk_score": scan.risk_score})
        # Phase 4: fan out to configured notification integrations (Slack /
        # Jira / webhook / email stub). Never fails the pipeline.
        # WS-3: under the restricted worker role this is skipped — the
        # worker has no grant on the integrations tables (they hold
        # third-party credentials) and cannot read Target's full row.
        # Integration dispatch is the API tier's job (it owns those grants).
        try:
            if get_settings().worker_database_url:
                log.info("scan %s: skipping integration dispatch "
                         "(restricted worker role; API tier owns it)", scan.id)
            else:
                from integrations.dispatcher import dispatch_scan_completed
                dispatch_scan_completed(db, scan)
        except Exception:
            db.rollback()  # never leave the tx aborted for the finally block
            log.exception("scan %s: integration dispatch failed", scan.id)
    except _LeaseLost as exc:
        # WS-1 fencing: our heartbeat lease is positively gone but the scan
        # row still says `running`. Write NOTHING terminal — no status
        # change, no finished_at, no audit event. The reaper owns the
        # authoritative failed/interrupted transition (it fails closed when
        # Redis is unreachable, so it will never reap blindly). Just roll
        # back partial work and stop touching the target.
        lease_lost = True
        log.error("scan %s: task lease lost (%s); fencing worker, "
                  "leaving scan for the reaper", scan.id, exc)
        db.rollback()
    except _Killed as exc:
        # WS-1: the worker may have fenced itself because the reaper already
        # marked this scan failed — never overwrite that terminal state.
        if _to_terminal(db, scan, "killed"):
            audit_mod.audit(db, organization_id=_org_id(db, target), actor="system",
                            action="scan.killed",
                            detail={"scan_id": scan.id,
                                    "reason": str(exc) or "kill requested via API"})
    except ScanTimeout as exc:
        if _to_terminal(db, scan, "failed"):
            scan.error = str(exc)
    except Exception as exc:  # noqa: BLE001 - pipeline must record failures, not crash silently
        log.exception("scan %s failed", scan.id)
        if _to_terminal(db, scan, "failed"):
            scan.error = f"{type(exc).__name__}: {exc}"
    finally:
        if lease_lost:
            # Fencing: no terminal writes at all (see _LeaseLost). The
            # reaper will set finished_at with its own transition. Canary
            # teardown is skipped too — no more target I/O once fenced
            # (fixtures may linger; manual cleanup, documented residual).
            # lease.release() already ran in run_scan's finally and is
            # ownership-safe (no-op when the key is gone or owned by
            # someone else).
            return
        # Best-effort canary teardown: never fail the scan over cleanup.
        if sc.canary_mgr is not None:
            try:
                td = sc.canary_mgr.teardown()
                audit_mod.audit(db, organization_id=_org_id(db, target), actor="system",
                                action="scan.canaries_teardown",
                                detail={"scan_id": scan.id, **td})
            except Exception:
                log.exception("scan %s: canary teardown failed", scan.id)
        scan.finished_at = datetime.datetime.now(datetime.timezone.utc)
        db.commit()

def _seed_endpoints(sc: _ScanCtx, target: Target,
                    auth_cfg: dict | None = None) -> None:
    """Add customer-declared seed URLs as attack-surface nodes.

    Useful for authenticated API surface that the crawler cannot reach
    (SPAs, unlinked endpoints). Guard-checked like everything else.

    WS-3: seed URLs come from the already-resolved scan auth config (the
    envelope), not from the target row — the worker role cannot read the
    ``auth_config`` column.
    """
    from urllib.parse import urljoin
    seeds = (auth_cfg or {}).get("seed_urls") or []
    added = 0
    for s in seeds:
        url = s if "://" in s else urljoin(target.url.rstrip("/") + "/", str(s).lstrip("/"))
        if _is_excluded(url, sc.excluded):
            continue
        try:
            sc.guard.check_url(url)
        except EgressBlocked:
            continue
        exists = sc.db.query(Endpoint).filter_by(
            scan_id=sc.scan.id, url=url, method="GET").first()
        if not exists:
            sc.db.add(Endpoint(scan_id=sc.scan.id, url=url, method="GET",
                               discovered_via="seed", params=[]))
            added += 1
    if added:
        sc.db.commit()
    log.info("scan %s: seeded %d endpoints", sc.scan.id, added)


def _persist_traffic(sc: _ScanCtx, pages: list[dict], source: str) -> None:
    from urllib.parse import parse_qsl, urljoin as _uj, urlparse as _up
    for p in pages:
        url = _fit(p["url"], 8192)
        if _is_excluded(url, sc.excluded):
            continue
        params = _fit_str_list(list({k for k, _ in parse_qsl(_up(url).query)}))
        ep = Endpoint(scan_id=sc.scan.id, url=url,
                      method=_fit(p.get("method", "GET"), 16),
                      discovered_via=_fit(p.get("discovered_via", source), 64),
                      params=params)
        sc.db.add(ep)
        sc.db.flush()
        for form in p.get("forms", []):
            action = form.get("action") or url
            furl = _fit(_uj(url, action), 8192)
            if not _is_excluded(furl, sc.excluded):
                sc.db.add(Endpoint(scan_id=sc.scan.id, url=furl,
                                   method=_fit(form.get("method", "GET"), 16),
                                   discovered_via="form",
                                   params=_fit_str_list(form.get("inputs", []))))
        sc.db.add(CapturedTraffic(
            scan_id=sc.scan.id, endpoint_id=ep.id, method=_fit(p.get("method", "GET"), 16),
            url=url,
            status=p.get("status"), req_headers={}, req_body=None,
            resp_headers=_fit_headers(p.get("headers")),
            resp_set_cookies=_fit_str_list(p.get("set_cookies"), max_len=4096),
            resp_body=(p.get("body") or "")[:8192], source=_fit(source, 32)))
    sc.db.commit()


def _persist_browser(sc: _ScanCtx, data: dict) -> None:
    for req in data.get("requests", []) or []:
        url = _fit(req.get("url", ""), 8192)
        if not url.startswith(("http://", "https://")) or _is_excluded(url, sc.excluded):
            continue
        try:
            sc.guard.check_url(url)
        except EgressBlocked:
            continue
        sc.db.add(CapturedTraffic(
            scan_id=sc.scan.id, endpoint_id=None, method=_fit(req.get("method", "GET"), 16),
            url=url, status=req.get("status"),
            req_headers=_fit_headers(req.get("req_headers")),
            req_body=None, resp_headers=_fit_headers(req.get("resp_headers")),
            resp_set_cookies=[], resp_body=(req.get("body_snippet") or "")[:8192],
            source="browser"))
    for link in data.get("links", []) or []:
        if _is_excluded(link, sc.excluded):
            continue
        try:
            sc.guard.check_url(link)
        except EgressBlocked:
            continue
        sc.db.add(Endpoint(scan_id=sc.scan.id, url=_fit(link, 8192), method="GET",
                           discovered_via="browser", params=[]))
    sc.db.commit()


def _persist_graphql(sc: _ScanCtx, hits: list[dict]) -> None:
    """Fold GraphQL endpoints + introspected schema into the attack-surface graph."""
    for h in hits:
        url = _fit(h.get("url", ""), 8192)
        if _is_excluded(url, sc.excluded):
            continue
        try:
            sc.guard.check_url(url)
        except EgressBlocked:
            continue
        exists = sc.db.query(Endpoint).filter_by(
            scan_id=sc.scan.id, url=url, method="POST").first()
        if not exists:
            sc.db.add(Endpoint(scan_id=sc.scan.id, url=url, method="POST",
                               discovered_via="graphql",
                               params=_fit_str_list(h.get("params")),
                               meta=h.get("meta")))
            sc.db.add(CapturedTraffic(
                scan_id=sc.scan.id, endpoint_id=None, method="POST", url=url,
                status=h.get("status"), req_headers={},
                req_body="GraphQL introspection (schema read-only)",
                resp_headers=_fit_headers(h.get("headers")), resp_set_cookies=[],
                resp_body=(h.get("body") or "")[:8192], source="graphql"))
    sc.db.commit()


def _persist_websockets(sc: _ScanCtx, hits: list[dict]) -> None:
    """Record WebSocket endpoints discovered via benign connect+ping probing."""
    for h in hits:
        url = _fit(h.get("url", ""), 8192)
        exists = sc.db.query(Endpoint).filter_by(
            scan_id=sc.scan.id, url=url, method="WS").first()
        if not exists:
            sc.db.add(Endpoint(scan_id=sc.scan.id, url=url, method="WS",
                               discovered_via="websocket",
                               params=[], meta=h.get("meta")))
    sc.db.commit()


def _persist_js_endpoints(sc: _ScanCtx, hints: set[str]) -> None:
    from urllib.parse import urljoin
    for hint in sorted(hints):
        url = urljoin(sc.target.url, hint)
        if _is_excluded(url, sc.excluded):
            continue
        try:
            sc.guard.check_url(url)
        except EgressBlocked:
            continue
        sc.db.add(Endpoint(scan_id=sc.scan.id, url=url, method="GET",
                           discovered_via="js-hint", params=[]))
    sc.db.commit()


def _load_traffic(sc: _ScanCtx) -> list[TrafficSample]:
    rows = sc.db.query(CapturedTraffic).filter_by(scan_id=sc.scan.id).all()
    return [TrafficSample(method=r.method, url=r.url, status=r.status,
                          req_headers=r.req_headers or {},
                          resp_headers=r.resp_headers or {},
                          resp_set_cookies=r.resp_set_cookies or [],
                          resp_body=r.resp_body, source=r.source) for r in rows]


def _run_checks(sc: _ScanCtx, ctx: CheckContext) -> int:
    n = 0
    for check in get_checks(sc.scan.profile):
        sc.check_alive()
        log.info("scan %s: check %s", sc.scan.id, check.id)
        try:
            candidates = check.discover(ctx)
        except Exception:
            log.exception("check %s discover failed", check.id)
            continue
        for cand in candidates:
            sc.check_alive()
            if cand.url and _is_excluded(cand.url, sc.excluded):
                continue
            try:
                raws = check.test(ctx, cand)
            except Exception:
                log.exception("check %s test failed on %s", check.id, cand.url)
                continue
            for raw in raws:
                try:
                    verdict = check.validate(ctx, raw)
                except Exception:
                    log.exception("check %s validate failed", check.id)
                    continue
                n += _persist_finding(sc, check, raw, verdict)
    return n


def _persist_finding(sc: _ScanCtx, check, raw: RawFinding, verdict) -> int:
    dedup = _dedup_key(check.id, raw.title, raw.endpoint, raw.parameter)
    exists = sc.db.query(Finding).filter_by(scan_id=sc.scan.id, dedup_key=dedup).first()
    if exists:
        return 0
    n = sc.db.query(Finding).filter_by(scan_id=sc.scan.id).count()
    uid = _finding_uid(sc.scan.id, n)
    weight = SEVERITY_WEIGHTS.get(raw.severity, 0.0)
    # A "rejected" PoI verdict means the check itself ruled the candidate a
    # false positive: persist it as such (the Validation row keeps "rejected"
    # as the PoI outcome) so the confidence column honors its contract.
    confidence = "false_positive" if verdict.status == "rejected" else verdict.status
    mult = CONFIDENCE_MULT.get(confidence, 0.5)
    finding = Finding(
        scan_id=sc.scan.id, finding_uid=uid, check_id=_fit(check.id, 64),
        title=_fit(raw.title, 255),
        category=_fit(raw.category, 32), severity=_fit(raw.severity, 16),
        confidence=_fit(confidence, 16),
        asset=_fit(raw.asset, 255), endpoint=_fit(raw.endpoint, 8192),
        parameter=_fit(raw.parameter, 255),
        method=_fit(raw.method, 16), description=_fit(raw.description, 20000),
        impact=_fit(raw.impact, 20000),
        remediation=_fit(raw.remediation, 20000),
        references=_fit_str_list(raw.references, max_items=50, max_len=2048),
        dedup_key=dedup, fingerprint=dedup,
        risk_points=round(weight * mult, 2))
    sc.db.add(finding)
    sc.db.flush()
    for blob in raw.evidence:
        rel = sc.evidence.save(uid, blob.kind, blob.filename, blob.data)
        sc.db.add(Evidence(finding_id=finding.id, kind=blob.kind,
                           filename=blob.filename, storage_path=rel, meta=blob.meta))
    # Always attach a request/response note so every finding carries evidence.
    note = (f"check: {check.id}\nvalidation: {verdict.method}\n{verdict.detail}\n"
            f"endpoint: {raw.endpoint}\nparameter: {raw.parameter}")
    rel = sc.evidence.save(uid, "note", "finding.txt", note)
    sc.db.add(Evidence(finding_id=finding.id, kind="note", filename="finding.txt",
                       storage_path=rel, meta={"validation_method": verdict.method}))
    sc.db.add(Validation(finding_id=finding.id, status=_fit(verdict.status, 32),
                         method=_fit(verdict.method, 128), detail=_fit(verdict.detail, 20000)))
    sc.db.add(Remediation(finding_id=finding.id, text=raw.remediation, verified=False))
    sc.db.commit()
    return 1


def _score_scan(sc: _ScanCtx) -> float:
    rows = sc.db.query(Finding).filter_by(scan_id=sc.scan.id).all()
    return round(sum(f.risk_points for f in rows), 2)

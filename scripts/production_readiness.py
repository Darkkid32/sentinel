#!/usr/bin/env python3
"""Sentinel production-readiness gate (Phase 6, WS-D) — the second gate.

Pipeline:  scripts/security_gate.py  ->  scripts/production_readiness.py  ->  DEPLOY

security_gate.py proves the CODE is correct (auth, rotation, rate limits,
OAST persistence, audit chain, tenant isolation, quotas) against throwaway
test fixtures. This script proves the DEPLOYMENT TARGET is correct: it
fails (non-zero exit, per-check PASS/FAIL output) unless every production
precondition holds against the real environment and real infrastructure.

It is additive and check-only: it never mutates infrastructure, never
weakens existing validation, and reuses the product's own helpers
(common.config.validate_production_settings, sqlalchemy's URL parser —
the same parser family the app's create_engine uses).

Usage:
    SENTINEL_ENVIRONMENT=production \
    SENTINEL_JWT_SECRET="$(python -c 'import secrets;print(secrets.token_urlsafe(64))')" \
    SENTINEL_OAST_API_KEY="$(python -c 'import secrets;print(secrets.token_urlsafe(32))')" \
    SENTINEL_VAULT_KEY="$(python -c 'from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())')" \
    SENTINEL_DATABASE_URL="postgresql+psycopg2://sentinel:...@postgres:5432/sentinel" \
    SENTINEL_REDIS_URL="redis://redis:6379/0" \
    SENTINEL_TLS_ENABLED=true \
    SENTINEL_BACKUP_ENABLED=true \
    SENTINEL_BACKUP_DESTINATION="s3://sentinel-backups/prod" \
    .venv/bin/python scripts/production_readiness.py
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from common.config import Settings, validate_production_settings  # noqa: E402

# ---------------------------------------------------------------------------
# check plumbing
# ---------------------------------------------------------------------------

@dataclass
class CheckResult:
    name: str
    ok: bool
    details: list[str] = field(default_factory=list)


def _mask_url(url: str) -> str:
    # hide userinfo (password) in any printed URL
    return re.sub(r"(://[^:/@\s]+:)[^@\s]*@", r"\1***@", url)


def check_environment(s: Settings) -> CheckResult:
    r = CheckResult("1. SENTINEL_ENVIRONMENT=production", s.environment == "production")
    r.details.append(f"SENTINEL_ENVIRONMENT={s.environment!r}")
    if not r.ok:
        r.details.append("refusing: production gates only apply when the "
                         "environment is explicitly 'production'")
    return r


def check_secrets(s: Settings) -> CheckResult:
    # Reuse the product's own fail-closed validation — the exact function
    # api/app/main.py calls at startup. Do NOT reimplement the rules here.
    problems = validate_production_settings(s)
    r = CheckResult("2. JWT/OAST/vault secrets strong and non-default", not problems)
    if problems:
        r.details.append("validate_production_settings() reported:")
        r.details.extend(f"  - {p}" for p in problems)
    else:
        r.details.append("validate_production_settings() returned no problems "
                         "(jwt_secret, oast_api_key, vault_key all set, "
                         "non-default, and long enough)")
    return r


def check_database_postgres(s: Settings) -> CheckResult:
    r = CheckResult("3. DATABASE_URL is PostgreSQL (not sqlite)", False)
    raw = s.database_url
    r.details.append(f"configured DATABASE_URL: {_mask_url(raw)}")
    try:
        from sqlalchemy.engine.url import make_url
        url = make_url(raw)  # same parser family the app's create_engine() uses
    except Exception as exc:
        r.details.append(f"URL parse FAILED: {exc}")
        return r
    driver = (url.drivername or "").lower()
    r.details.append(f"parsed drivername: {driver!r}")
    if driver.startswith("sqlite"):
        r.details.append("refusing: sqlite is not a production datastore "
                         "(no concurrent writers, no pg_trgm, no audit anti-mutation trigger)")
    elif driver.startswith("postgresql"):
        r.ok = True
        r.details.append("postgres scheme confirmed (parse-only; live "
                         "connectivity is proven by scripts/check_postgres.py)")
    else:
        r.details.append(f"refusing: unsupported drivername {driver!r}; "
                         "expected postgresql[+driver]")
    return r


def check_redis(s: Settings) -> CheckResult:
    r = CheckResult("4. SENTINEL_REDIS_URL configured and Redis reachable", False)
    raw = s.redis_url
    explicitly_set = "SENTINEL_REDIS_URL" in os.environ
    r.details.append(f"SENTINEL_REDIS_URL {'explicitly set' if explicitly_set else 'NOT set (compose default in use)'}: "
                     f"{_mask_url(raw)}")
    try:
        import redis as redis_lib
    except ImportError:
        r.details.append("redis-py is not installed; cannot probe Redis")
        return r
    from urllib.parse import urlsplit
    try:
        scheme = urlsplit(raw).scheme.lower()
    except Exception as exc:
        r.details.append(f"URL parse FAILED: {exc}")
        return r
    if scheme not in ("redis", "rediss", "unix"):
        r.details.append(f"refusing: unexpected redis URL scheme {scheme!r}; "
                         "expected redis://, rediss:// or unix://")
        return r
    try:
        client = redis_lib.Redis.from_url(raw, socket_connect_timeout=4,
                                          socket_timeout=4)
        if client.ping():
            r.ok = True
            kw = client.connection_pool.connection_kwargs
            host = kw.get("host") or kw.get("path") or "?"
            port = kw.get("port", "")
            r.details.append(f"PING ok against {host}:{port} (real socket "
                             f"connect + RESP PING, 4s timeout)")
    except Exception as exc:
        r.details.append(f"Redis unreachable: {type(exc).__name__}: {exc}")
    return r


def check_rate_limiter_distributed(s: Settings) -> CheckResult:
    r = CheckResult("5. distributed (Redis-backed) rate limiter enabled", False)
    # WS-B implementation (merged): SENTINEL_RATE_LIMIT_REDIS_URL set ->
    # shared Redis limiter via common.rate_limit.get_limiter(). Unset ->
    # in-memory per-process limiter (dev / single replica only).
    redis_url = (getattr(s, "rate_limit_redis_url", "") or "").strip()
    r.details.append(
        f"SENTINEL_RATE_LIMIT_REDIS_URL={'set (shared Redis counter)' if redis_url else 'NOT set (per-process in-memory)'}")
    backend_is_redis = bool(redis_url)
    # Also introspect the actually-resolved limiter, in case WS-B wires it
    # without (only) a flag: a Redis-backed limiter must not be the
    # in-memory class and should carry a redis client.
    resolved_kind = "unknown"
    try:
        from common import rate_limit as rl_mod
        limiter = rl_mod.get_limiter()
        cls = type(limiter).__name__
        has_redis_client = any(
            "redis" in a.lower() for a in vars(limiter)) or "redis" in cls.lower()
        resolved_kind = f"{cls} (redis client attached: {has_redis_client})"
        if has_redis_client or "redis" in cls.lower():
            backend_is_redis = True
    except Exception as exc:
        resolved_kind = f"introspection failed: {exc}"
    r.details.append(f"resolved limiter: {resolved_kind}")
    if backend_is_redis:
        r.ok = True
        r.details.append("rate limiting resolves to the Redis-backed limiter")
    else:
        r.details.append(
            "refusing: login throttling is still the in-memory per-process "
            "limiter (common/rate_limit.py). Multi-replica deploys need the "
            "shared Redis counter — set SENTINEL_RATE_LIMIT_REDIS_URL. "
            "Note: this is distinct from SENTINEL_REDIS_URL, which is the "
            "Celery broker URL and never means 'unset'."
        )
    return r


def check_tls(s: Settings) -> CheckResult:
    r = CheckResult("6. TLS enabled (deployment contract flag)", bool(s.tls_enabled))
    r.details.append(f"SENTINEL_TLS_ENABLED={s.tls_enabled}")
    r.details.append(
        "HONEST LIMITATION: TLS is terminated at the ingress / load "
        "balancer (docs/DEPLOYMENT_HARDENING.md section 4), never in the app "
        "containers. This flag cannot prove the LB serves a valid "
        "certificate from inside this sandbox — it proves the deployment "
        "declares TLS termination and the app expects https (HSTS is gated "
        "on SENTINEL_ENVIRONMENT=production in api/app/security_headers.py). "
        "Verify the real certificate at the LB/ingress before going live.")
    if not r.ok:
        r.details.append("refusing: set SENTINEL_TLS_ENABLED=true once the "
                         "ingress/LB terminates TLS")
    return r


def check_cookies(s: Settings) -> CheckResult:
    r = CheckResult("7. secure cookie attributes (contract flags)", False)
    r.details.append(f"SENTINEL_COOKIE_SECURE={s.cookie_secure}, "
                     f"SENTINEL_COOKIE_HTTPONLY={s.cookie_httponly}, "
                     f"SENTINEL_COOKIE_SAMESITE={s.cookie_samesite!r}")
    # How does the app set cookies today? Scan for set_cookie call sites.
    sites: list[str] = []
    for base in (ROOT / "api", ROOT / "dashboard"):
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if path.suffix not in {".py", ".js", ".ts", ".html"} or not path.is_file():
                continue
            try:
                text = path.read_text(errors="replace")
            except OSError:
                continue
            if "set_cookie(" in text or "Set-Cookie" in text:
                sites.append(str(path.relative_to(ROOT)))
    if sites:
        r.details.append("cookie call sites found in the app:")
        r.details.extend(f"  - {p}" for p in sites)
    else:
        r.details.append("no cookie call sites found: auth is bearer-token "
                         "based (api/app/routers/auth.py returns TokenOut, "
                         "no set_cookie); these flags are the forward "
                         "contract any future cookie-setting code must follow")
    samesite_ok = str(s.cookie_samesite).lower() in ("lax", "strict")
    r.ok = bool(s.cookie_secure and s.cookie_httponly and samesite_ok)
    if not r.ok:
        r.details.append("refusing: require Secure + HttpOnly and "
                         "SameSite=Lax|Strict in production")
    return r


def check_worker_isolation(s: Settings) -> CheckResult:
    r = CheckResult("8. worker-isolation configuration present", False)
    manifests = [ROOT / "k8s" / "networkpolicy-worker.yaml",
                 ROOT / "k8s" / "networkpolicy-api.yaml"]
    try:
        import yaml
    except ImportError:
        r.details.append("pyyaml is not installed; cannot parse manifests")
        return r
    all_ok = True
    for m in manifests:
        if not m.exists():
            r.details.append(f"MISSING: {m.relative_to(ROOT)}")
            all_ok = False
            continue
        try:
            docs = [d for d in yaml.safe_load_all(m.read_text()) if d]
        except Exception as exc:
            r.details.append(f"{m.name}: YAML parse FAILED: {exc}")
            all_ok = False
            continue
        for d in docs:
            kind = d.get("kind")
            api = d.get("apiVersion", "")
            name = (d.get("metadata") or {}).get("name", "?")
            has_selector = bool((d.get("spec") or {}).get("podSelector"))
            ok = (kind == "NetworkPolicy"
                  and api.startswith("networking.k8s.io/")
                  and has_selector)
            r.details.append(f"{m.name}: kind={kind} apiVersion={api} "
                             f"name={name} podSelector={'yes' if has_selector else 'NO'} "
                             f"-> {'valid' if ok else 'INVALID'}")
            all_ok = all_ok and ok
    # config reference naming the isolation model + docs reference
    r.details.append(f"SENTINEL_WORKER_ISOLATION_MODEL={s.worker_isolation_model!r}")
    if not s.worker_isolation_model:
        r.details.append("refusing: worker isolation model flag is empty")
        all_ok = False
    doc = ROOT / "docs" / "DEPLOYMENT_HARDENING.md"
    doc_refs = doc.exists() and "networkpolicy" in doc.read_text().lower()
    r.details.append(f"docs/DEPLOYMENT_HARDENING.md references the isolation "
                     f"model: {'yes' if doc_refs else 'NO'}")
    if not doc_refs:
        all_ok = False
    r.ok = all_ok
    return r


def check_backup(s: Settings) -> CheckResult:
    r = CheckResult("9. backup configuration present", False)
    r.details.append(f"SENTINEL_BACKUP_ENABLED={s.backup_enabled}, "
                     f"SENTINEL_BACKUP_SCHEDULE_CRON={s.backup_schedule_cron!r}, "
                     f"SENTINEL_BACKUP_DESTINATION={s.backup_destination!r}")
    cron_ok = len(str(s.backup_schedule_cron).split()) == 5
    r.details.append(f"cron expression has 5 fields: {'yes' if cron_ok else 'NO'}")
    dest_ok = bool(str(s.backup_destination).strip())
    if not dest_ok:
        r.details.append("backup destination is empty (expected an object-store "
                         "URI, e.g. s3://sentinel-backups/prod)")
    r.details.append(
        "NOTE: these flags are the declarative contract. The actual pg_dump / "
        "pg_basebackup cron and object-store wiring is deployment-side "
        "(docs/DEPLOYMENT_HARDENING.md section 5); verify the cron exists in "
        "the target environment and run the quarterly restore game-day.")
    r.ok = bool(s.backup_enabled and cron_ok and dest_ok)
    if not r.ok and not s.backup_enabled:
        r.details.append("refusing: set SENTINEL_BACKUP_ENABLED=true with a "
                         "schedule and destination")
    return r


def check_startup_failclosed(_s: Settings) -> CheckResult:
    # Check-only mode: prove the product itself would refuse to boot, by
    # statically verifying api/app/main.py's lifespan calls the same
    # validate_production_settings() this gate used in check 2 — without
    # importing the whole FastAPI app.
    r = CheckResult("10. production startup is fail-closed (check-only)", False)
    main_py = ROOT / "api" / "app" / "main.py"
    if not main_py.exists():
        r.details.append("api/app/main.py not found")
        return r
    src = main_py.read_text()
    calls_validation = "validate_production_settings" in src
    production_gated = 'environment == "production"' in src or "environment=='production'" in src
    refuses = ("refusing to start" in src) or ("RuntimeError" in src and "problems" in src)
    r.details.append(f"main.py calls validate_production_settings: {'yes' if calls_validation else 'NO'}")
    r.details.append(f"gated on environment == 'production': {'yes' if production_gated else 'NO'}")
    r.details.append(f"raises / refuses to start on problems: {'yes' if refuses else 'NO'}")
    r.ok = calls_validation and production_gated and refuses
    if r.ok:
        r.details.append("the API process itself refuses to boot in production "
                         "with the same secret problems this gate reports — "
                         "this gate is a pre-deploy mirror of that startup check")
    else:
        r.details.append("refusing: startup fail-closed validation not provable "
                         "from main.py")
    return r


def check_proxy_headers_disabled(_s: Settings) -> CheckResult:
    # Phase 7 (WS-2): uvicorn >=0.53 enables --proxy-headers by default,
    # which rewrites request.client from X-Forwarded-For BEFORE the app sees
    # it — a forged header would then arrive as the "peer" and bypass the
    # trusted-proxy check in common/rate_limit.py. The app must see the true
    # TCP peer, so the shipped boot command must pass --no-proxy-headers.
    # This check asserts the repo's own Dockerfile; any custom boot command
    # in staging must carry the same flag (see docs/DEPLOYMENT_HARDENING.md).
    r = CheckResult("11. uvicorn proxy-headers disabled in boot command", False)
    dockerfile = ROOT / "api" / "Dockerfile"
    if not dockerfile.exists():
        r.details.append("api/Dockerfile not found")
        return r
    src = dockerfile.read_text()
    has_flag = "--no-proxy-headers" in src
    has_proxy_headers_on = "--proxy-headers" in src.replace("--no-proxy-headers", "")
    r.details.append(f"api/Dockerfile passes --no-proxy-headers: {'yes' if has_flag else 'NO'}")
    r.details.append(f"explicit --proxy-headers (would re-enable spoofing): {'YES - BAD' if has_proxy_headers_on else 'no'}")
    r.ok = has_flag and not has_proxy_headers_on
    if r.ok:
        r.details.append("the app sees the true TCP peer; X-Forwarded-For is "
                         "interpreted solely by the trusted-proxy logic")
    else:
        r.details.append("refusing: without --no-proxy-headers a forged "
                         "X-Forwarded-For can spoof the rate-limiter client IP")
    return r


CHECKS = [
    check_environment,
    check_secrets,
    check_database_postgres,
    check_redis,
    check_rate_limiter_distributed,
    check_tls,
    check_cookies,
    check_worker_isolation,
    check_backup,
    check_startup_failclosed,
    check_proxy_headers_disabled,
]


def main() -> int:
    s = Settings()  # fresh instance: reads the current process environment
    print("=" * 70)
    print("Sentinel production-readiness gate (second gate)")
    print("proves the DEPLOYMENT TARGET; code correctness is proven by")
    print("scripts/security_gate.py (first gate).")
    print("=" * 70)
    results: list[CheckResult] = []
    for fn in CHECKS:
        try:
            res = fn(s)
        except Exception as exc:  # a check must never crash the gate
            res = CheckResult(fn.__name__, False,
                              [f"check raised {type(exc).__name__}: {exc}"])
        results.append(res)
        print(f"\n[{ 'PASS' if res.ok else 'FAIL' }] {res.name}")
        for d in res.details:
            print(f"    {d}")
    failed = [r for r in results if not r.ok]
    print("\n" + "=" * 70 + "\nREADINESS SUMMARY")
    for r in results:
        print(f"  [{'PASS' if r.ok else 'FAIL'}] {r.name}")
    if failed:
        print(f"\nREADINESS FAILED: {len(failed)} check(s) failing — DEPLOY BLOCKED")
        for r in failed:
            print(f"  - {r.name}")
        return 1
    print("\nREADINESS GREEN: all checks passed — deploy allowed "
          "(pending-for-user items, if any, are listed above)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

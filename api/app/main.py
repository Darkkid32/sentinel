"""Sentinel API — FastAPI service (Phase 4: JWT auth + RBAC)."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import sessionmaker

from common import audit as audit_mod
from common import auth as auth_mod
from common.config import get_settings, validate_production_settings, warn_on_dev_defaults
from common.models import Organization, User

from .deps import get_engine
from .routers import audit as audit_router
from .routers import auth as auth_router
from .routers import catalog, integrations as integrations_router
from .routers import mfa as mfa_router
from .routers import scans
from .routers import schedules as schedules_router
from .routers import users as users_router

log = logging.getLogger("sentinel.api")


def bootstrap_owner() -> None:
    """Seed the initial owner on first startup.

    Only runs when the users table is empty AND the bootstrap env vars are
    set (SENTINEL_BOOTSTRAP_OWNER_EMAIL / SENTINEL_BOOTSTRAP_OWNER_PASSWORD).
    Creates the org (SENTINEL_BOOTSTRAP_ORG_NAME) + owner user. Idempotent.
    """
    s = get_settings()
    if not (s.bootstrap_owner_email and s.bootstrap_owner_password):
        return
    session = sessionmaker(bind=get_engine())()
    try:
        if session.query(User).count() > 0:
            return  # already bootstrapped
        email = s.bootstrap_owner_email.strip().lower()
        org = Organization(name=s.bootstrap_org_name)
        session.add(org)
        session.flush()
        owner = User(organization_id=org.id, email=email,
                     password_hash=auth_mod.hash_password(s.bootstrap_owner_password),
                     role="owner", is_active=True)
        session.add(owner)
        session.flush()
        audit_mod.audit(session, organization_id=org.id, actor="system",
                        action="auth.bootstrap",
                        detail={"user_id": owner.id, "email": email,
                                "org": org.name})
        session.commit()
        log.warning("bootstrapped initial owner %s in org %s", email, org.name)
    except Exception as exc:
        # Never fail API startup over bootstrap (e.g. tables not migrated yet
        # in a fresh Postgres deploy — migrate runs alongside).
        log.warning("owner bootstrap skipped: %s", exc)
        session.rollback()
    finally:
        session.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    if s.environment == "production":
        # Fail closed: refuse to boot with missing/weak/dev-default secrets.
        problems = validate_production_settings(s)
        if problems:
            for p in problems:
                log.error("production secret check FAILED: %s", p)
            raise RuntimeError(
                "refusing to start in production: " + "; ".join(problems))
        log.info("production secret checks passed")
    else:
        for w in warn_on_dev_defaults(s):
            log.warning("dev default in use: %s", w)
    # Phase 6: loud (not fatal) warning when production runs without the
    # shared Redis limiter. Not fatal because the in-memory limiter still
    # bounds attempts per process (never unlimited); fatal would break
    # legitimate single-replica production deployments. Multi-replica
    # production MUST set SENTINEL_RATE_LIMIT_REDIS_URL or the effective
    # limit multiplies by the replica count. See docs/rate-limiting.md.
    if s.environment == "production" and not (s.rate_limit_redis_url or "").strip():
        log.error("PRODUCTION WARNING: SENTINEL_RATE_LIMIT_REDIS_URL is not set; "
                  "login rate limiting is per-process in-memory only. "
                  "Deploy a shared Redis and set the variable for "
                  "multi-replica enforcement.")
    bootstrap_owner()
    yield


app = FastAPI(title="Sentinel", version="0.4.0",
              description="Automated web/API security assessment (Phase 4: enterprise).",
              lifespan=lifespan)

# Security headers (Phase 5). The middleware module is optional so the API
# still boots if it is absent (e.g. partial checkout).
try:
    from .security_headers import SecurityHeadersMiddleware
    app.add_middleware(SecurityHeadersMiddleware)
except ImportError:
    log.warning("security_headers module missing; running without header middleware")


@app.get("/health")
def health():
    return {"status": "ok", "service": "sentinel-api", "version": "0.4.0"}


app.include_router(auth_router.router)
app.include_router(mfa_router.router)
app.include_router(users_router.router)
app.include_router(audit_router.router)
app.include_router(catalog.router, tags=["catalog"])
app.include_router(scans.router, tags=["scans"])
app.include_router(schedules_router.router)
app.include_router(integrations_router.router)

# Web dashboard (single-page app) — mounted last so API routes take precedence.
from pathlib import Path as _Path
_dashboard_dir = _Path(__file__).resolve().parent.parent.parent / "dashboard"
if _dashboard_dir.is_dir():
    app.mount("/", StaticFiles(directory=str(_dashboard_dir), html=True),
              name="dashboard")

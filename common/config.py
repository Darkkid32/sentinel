"""Central configuration. Everything is env-driven (SENTINEL_ prefix); no secrets in code."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=".env", extra="ignore")

    # --- deployment environment ---
    # dev: local/lab use, dev defaults tolerated (with warnings).
    # production: fail-closed secret validation runs at API startup —
    # the process refuses to boot with missing/weak/default secrets.
    environment: str = "dev"

    # --- datastores ---
    database_url: str = "postgresql+psycopg2://sentinel:sentinel@postgres:5432/sentinel"
    redis_url: str = "redis://redis:6379/0"

    # --- worker least-privilege (WS-3): the scan worker must not hold the
    # API's god credentials. When set, the worker uses these instead of
    # database_url / redis_url:
    #   SENTINEL_WORKER_DATABASE_URL -> postgres role `sentinel_worker`
    #       (restricted grants + row-level security; see
    #       db/migrations/008_worker_least_privilege.sql)
    #   SENTINEL_WORKER_REDIS_URL    -> redis user `worker`
    #       (ACL restricted to its queue/result keys; see
    #       deploy/redis-worker.acl)
    # Empty => fall back to database_url / redis_url (legacy single-credential
    # deployment; the worker then still holds god credentials — see
    # docs/WORKER_CAPABILITY_MODEL.md).
    worker_database_url: str = ""
    worker_redis_url: str = ""

    # --- services ---
    browser_worker_url: str = "http://browser-worker:8100"
    evidence_dir: str = "/data/evidence"
    # S3-compatible artifact store (staging/prod). Empty => local-only evidence.
    evidence_s3_bucket: str = ""        # SENTINEL_EVIDENCE_S3_BUCKET
    evidence_s3_endpoint: str = ""      # SENTINEL_EVIDENCE_S3_ENDPOINT
    evidence_s3_access_key: str = ""    # SENTINEL_EVIDENCE_S3_ACCESS_KEY
    evidence_s3_secret_key: str = ""    # SENTINEL_EVIDENCE_S3_SECRET_KEY
    evidence_s3_region: str = "garage"  # SENTINEL_EVIDENCE_S3_REGION

    # --- dev / testing seams ---
    api_key: str = "dev-key"  # TODO(phase2): real auth (SSO/OAuth2 + RBAC)
    allow_private_ips: bool = False  # True only for local smoke tests / isolated labs
    task_eager: bool = False  # run scans inline (dev) instead of via Celery

    # --- scan defaults ---
    default_profile: str = "standard"
    default_max_pages: int = 50
    default_max_depth: int = 3
    default_rate_rps: float = 5.0
    default_max_duration_s: int = 600
    default_payload_budget: int = 200
    default_max_concurrency: int = 4
    browser_page_cap: int = 5  # max pages rendered via browser-worker per scan
    default_max_authz_cells: int = 200  # cap on (endpoint x role x method) matrix probes

    # --- data-plane hardening (Phase 7): response body cap ---
    # Maximum response body the scanner will buffer, in bytes, measured on
    # DECOMPRESSED content. GuardedSession rejects anything larger with
    # ResponseTooLarge instead of buffering it (decompression-bomb defense).
    # Applies to every fetch through the shared fetch path (crawl,
    # discovery, checks, OAST polling, integrations).
    max_response_bytes: int = 10_000_000  # SENTINEL_MAX_RESPONSE_BYTES

    # --- oast ---
    oast_provider: str = "mock"  # mock|real (real = oast/service.py callback collector)
    oast_url: str = "http://127.0.0.1:8200"  # base URL of the OAST service
    oast_api_key: str = "dev-oast-key"  # X-OAST-Key for the service query API

    # --- llm reasoning layer (Phase 3) ---
    llm_api_key: str = ""  # SENTINEL_LLM_API_KEY; empty => rule-based fallback only
    llm_base_url: str = "https://api.openai.com/v1"  # OpenAI-compatible endpoint
    llm_model: str = "sentinel-reasoner"

    # --- auth (Phase 4): JWT identity, replaces the X-API-Key seam ---
    # Generate with: python -c "import secrets; print(secrets.token_urlsafe(64))"
    jwt_secret: str = "dev-jwt-secret-change-me"
    jwt_algorithm: str = "HS256"
    jwt_access_minutes: int = 15
    jwt_refresh_days: int = 7
    # Phase 5: refresh-token rotation. A refresh token is single-use: every
    # /auth/refresh mints a new one and invalidates the previous. Reuse of an
    # already-rotated token revokes the whole token family (reuse detection).
    refresh_rotation: bool = True
    # Bootstrap owner seeded on first API startup (only when users table empty).
    bootstrap_owner_email: str = ""
    bootstrap_owner_password: str = ""
    bootstrap_org_name: str = "Sentinel"

    # --- login rate limiting (Phase 5) ---
    # Sliding-window limits, keyed by client IP AND normalized account email
    # (account key applies whether or not the account exists — no
    # enumeration oracle). Exceeding the failure threshold blocks further
    # attempts for rate_limit_block_minutes. In-memory per process; use a
    # shared Redis counter for multi-replica deployments.
    rate_limit_enabled: bool = True
    rate_limit_login_ip_per_min: int = 30
    rate_limit_login_account_per_min: int = 10
    rate_limit_login_max_failures: int = 10
    rate_limit_block_minutes: int = 15

    # --- login rate limiting: shared Redis backend (Phase 6) ---
    # Dedicated Redis for the login limiter, shared across API replicas.
    # NOTE on naming: SENTINEL_REDIS_URL is already bound to the Celery
    # broker setting (redis_url, default redis://redis:6379/0) and is never
    # "unset", so the limiter deliberately uses its own variable. Coupling
    # the limiter to the broker URL would tie limiter availability to the
    # task queue and make the unset->dev-mode rule impossible to express.
    # Unset => dev in-memory per-process limiter (single replica only).
    # Set   => Redis-backed limiter shared across replicas; if Redis is
    #          unreachable the limiter FAILS CLOSED (login attempts are
    #          refused with 503, never permitted uncounted).
    rate_limit_redis_url: str = ""  # SENTINEL_RATE_LIMIT_REDIS_URL
    # Per-operation socket timeout (seconds) for limiter Redis calls. Kept
    # small so a dead Redis fails closed fast instead of hanging logins.
    rate_limit_redis_timeout: float = 0.5  # SENTINEL_RATE_LIMIT_REDIS_TIMEOUT

    # --- login rate limiting: trusted proxy client IP (Phase 7) ---
    # Comma-separated CIDR list of reverse proxies / load balancers that sit
    # in front of the API, e.g. "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16".
    # Single IPs are allowed (treated as /32 or /128).
    # When the direct TCP peer (ASGI request.client.host) is inside one of
    # these CIDRs, the client IP used for login rate-limit keys is derived
    # from X-Forwarded-For (leftmost entry, walking right-to-left past
    # trusted entries — see common.rate_limit.derive_client_ip). The
    # X-Forwarded-For header from a peer NOT in this list is ALWAYS ignored.
    # Unset (default) => the direct peer IP is used, exactly as before.
    trusted_proxies: str = ""  # SENTINEL_TRUSTED_PROXIES

    # --- per-tenant quotas (Phase 5) ---
    quota_max_concurrent_scans: int = 3
    quota_max_scans_per_day: int = 50
    quota_max_targets: int = 25

    # --- credential vault (Phase 4): Fernet key, base64 urlsafe 32 bytes ---
    # Generate with: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
    vault_key: str = ""

    # --- integrations (Phase 4) ---
    # Default TRUE: dispatches are recorded to the local outbox table instead
    # of hitting the network. Set false only with real integration config.
    integrations_stub: bool = True

    # --- SSO seam (Phase 4): OIDC config stub ---
    # Documented plug-in point only; no provider is wired up (see docs/DEPLOYMENT.md).
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_redirect_url: str = ""

    # --- TLS (Phase 6, WS-D): termination happens at the ingress / load
    # balancer, never inside the app containers. This flag documents the
    # deployment contract and is asserted by scripts/production_readiness.py.
    # It must be true in production; it does NOT make the app serve TLS
    # itself. See docs/DEPLOYMENT_HARDENING.md section 4.
    tls_enabled: bool = False  # SENTINEL_TLS_ENABLED

    # --- TOTP MFA (Phase 8, WS-2; closes ASVS 4.3.1) ---
    # Roles for which MFA enrollment is MANDATORY: users with one of these
    # roles cannot obtain a session until TOTP is enrolled. At password
    # login they receive an enroll-purpose MFA-pending token that only
    # authorizes the enrollment endpoints — no session is issued.
    # Other roles: MFA is opt-in (available, not required).
    mfa_required_roles: str = "owner,admin"  # SENTINEL_MFA_REQUIRED_ROLES
    # TTL of the MFA-pending token issued after password verification
    # (the "second step" carrier). Short by design: it only authorizes the
    # MFA verify/enroll endpoints and can never mint a session by itself.
    mfa_pending_minutes: int = 5  # SENTINEL_MFA_PENDING_MINUTES
    # Number of single-use recovery codes issued at enrollment.
    mfa_recovery_code_count: int = 10  # SENTINEL_MFA_RECOVERY_CODE_COUNT

    # --- cookie attributes (Phase 6, WS-D): forward-looking contract flags
    # for any session cookie the API/dashboard may set in the future. Auth
    # is currently bearer-token based and the app issues no cookies, so
    # these are asserted by scripts/production_readiness.py as the contract
    # any future cookie-setting code must follow. Defaults are production-
    # safe; they do not affect dev because no cookies are currently set.
    cookie_secure: bool = True        # SENTINEL_COOKIE_SECURE
    cookie_httponly: bool = True      # SENTINEL_COOKIE_HTTPONLY
    cookie_samesite: str = "Lax"      # SENTINEL_COOKIE_SAMESITE: Lax|Strict|None

    # --- worker isolation model (Phase 6, WS-D): names the isolation
    # mechanism the deployment enforces for scan workers. Asserted (with the
    # manifests) by scripts/production_readiness.py. See
    # docs/DEPLOYMENT_HARDENING.md section 1 and
    # k8s/networkpolicy-{worker,api}.yaml.
    worker_isolation_model: str = "k8s-networkpolicy"  # SENTINEL_WORKER_ISOLATION_MODEL

    # --- stale-scan reaper (WS-1) ---
    # The scan worker holds a short-TTL heartbeat lease in Redis while a scan
    # runs (common/task_lease.py); the beat task ``sentinel.reaper_tick``
    # (worker/reaper.py) marks ``running`` scans whose lease expired as
    # failed instead of leaving them stuck. Disabled => the old behavior
    # (orphaned ``running`` rows) returns.
    reaper_enabled: bool = True  # SENTINEL_REAPER_ENABLED
    reaper_heartbeat_ttl_s: int = 30  # SENTINEL_REAPER_HEARTBEAT_TTL_S
    reaper_heartbeat_interval_s: int = 10  # SENTINEL_REAPER_HEARTBEAT_INTERVAL_S
    # Grace before a ``running`` scan becomes reap-eligible: must comfortably
    # exceed heartbeat TTL + one beat interval so a merely-slow worker is
    # never reaped.
    reaper_stale_after_s: int = 120  # SENTINEL_REAPER_STALE_AFTER_S
    # Auto-retry budget per scan lineage (read-only stages only; see
    # worker/reaper.py for the per-stage policy).
    reaper_max_auto_retries: int = 1  # SENTINEL_REAPER_MAX_AUTO_RETRIES

    # --- backups (Phase 6, WS-D): declarative contract only. The actual
    # pg_dump / pg_basebackup cron and object-store destination wiring is
    # deployment-side; see docs/DEPLOYMENT_HARDENING.md section 5. The
    # readiness gate asserts these are set so a deploy cannot go out with
    # "we'll wire backups later".
    backup_enabled: bool = False            # SENTINEL_BACKUP_ENABLED
    backup_schedule_cron: str = "0 2 * * *"  # SENTINEL_BACKUP_SCHEDULE_CRON
    backup_destination: str = ""            # SENTINEL_BACKUP_DESTINATION, e.g. s3://bucket/prefix


@lru_cache
def get_settings() -> Settings:
    return Settings()


# ---------------------------------------------------------------------------
# Phase 5: fail-closed production secrets.
# ---------------------------------------------------------------------------

#: Values that must never be used in production. (field_name, dev_default)
_FATAL_DEV_DEFAULTS = (
    ("jwt_secret", "dev-jwt-secret-change-me"),
    ("oast_api_key", "dev-oast-key"),
)

#: Values that only produce warnings (unused legacy seams, etc.).
_WARN_DEV_DEFAULTS = (
    ("api_key", "dev-key"),
)


def validate_production_settings(s: "Settings | None" = None) -> list[str]:
    """Return a list of fatal secret problems for production startup.

    Empty list => safe to boot. Non-empty => the caller must refuse to start.
    """
    s = s or get_settings()
    problems: list[str] = []
    for field, dev_default in _FATAL_DEV_DEFAULTS:
        value = getattr(s, field, "")
        if not value or value == dev_default:
            problems.append(
                f"SENTINEL_{field.upper()} is missing or still the dev default; "
                "generate a strong secret and set it in the environment")
    if s.jwt_secret and len(s.jwt_secret) < 32:
        problems.append("SENTINEL_JWT_SECRET must be at least 32 characters")
    if s.oast_api_key and len(s.oast_api_key) < 16:
        problems.append("SENTINEL_OAST_API_KEY must be at least 16 characters")
    if not s.vault_key:
        problems.append("SENTINEL_VAULT_KEY is not set; target credentials "
                        "cannot be encrypted at rest without it")
    if s.bootstrap_owner_password and len(s.bootstrap_owner_password) < 12:
        problems.append("SENTINEL_BOOTSTRAP_OWNER_PASSWORD must be at least "
                        "12 characters")
    return problems


def warn_on_dev_defaults(s: "Settings | None" = None) -> list[str]:
    """Non-fatal version for dev/lab: returns warnings, never raises."""
    s = s or get_settings()
    warnings: list[str] = []
    for field, dev_default in _FATAL_DEV_DEFAULTS + _WARN_DEV_DEFAULTS:
        if getattr(s, field, "") == dev_default:
            warnings.append(f"SENTINEL_{field.upper()} is the dev default")
    return warnings

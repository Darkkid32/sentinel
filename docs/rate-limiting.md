# Login Rate Limiting (Phase 5 → Phase 6)

## What it does

`POST /auth/login` is throttled by **client IP** AND by **normalized account
email**. The account key applies whether or not the account exists, so
throttling can never be used as an account-enumeration oracle: a throttled
unknown email gets the identical `429` (same status, same detail string, same
`Retry-After` header shape) as a throttled real account.

Two mechanisms, both keyed per IP and per account:

1. **Per-minute window** — at most `rate_limit_login_ip_per_min` /
   `rate_limit_login_account_per_min` login attempts per 60s window.
2. **Progressive block** — after `rate_limit_login_max_failures` failed
   logins, the key is blocked for `rate_limit_block_minutes`; further
   failures while blocked *extend* the block. A successful login clears the
   failure count / block for the account key.

All four knobs are env-driven (`SENTINEL_RATE_LIMIT_LOGIN_IP_PER_MIN`,
`SENTINEL_RATE_LIMIT_LOGIN_ACCOUNT_PER_MIN`,
`SENTINEL_RATE_LIMIT_LOGIN_MAX_FAILURES`,
`SENTINEL_RATE_LIMIT_BLOCK_MINUTES`); `SENTINEL_RATE_LIMIT_ENABLED=false`
disables the limiter (dev/testing only — never in production).

## Backends

| Backend | When | Scope |
|---|---|---|
| In-memory (`RateLimiter`) | `SENTINEL_RATE_LIMIT_REDIS_URL` **unset** | Per process. Fine for dev and single-replica deployments. |
| Redis (`RedisRateLimiter`) | `SENTINEL_RATE_LIMIT_REDIS_URL` **set** | Shared across all API replicas via atomic Lua scripts. Required for multi-replica production. |

The Redis check is one atomic Lua script per key: *is the key blocked? →
deny with block TTL; else INCR the 60s fixed-window counter (with EXPIRE)
→ deny with window TTL past the limit*. Because the check itself does the
increment, `record_hit()` is a no-op in Redis mode; `record_failure()` runs
a second Lua script that bumps the 10-minute failure counter and
(re)imposes/extends the block.

Minor semantic difference vs in-memory: the Redis window is a **fixed** 60s
window (INCR+EXPIRE), the in-memory window is sliding. Both bound attempts
to ~limit per minute; the fixed window is the standard shared-counter
trade-off and is documented here so nobody is surprised.

### Why not `SENTINEL_REDIS_URL`?

The task asked for `SENTINEL_REDIS_URL`, but that name is already bound to
the Celery broker setting (`redis_url`, default `redis://redis:6379/0`) and
is therefore never "unset". The limiter deliberately uses its own variable,
**`SENTINEL_RATE_LIMIT_REDIS_URL`**, so that:

- "unset → dev in-memory mode" is expressible at all, and
- limiter availability is not coupled to the task-queue broker
  (a broker outage should not silently change login-throttling behavior).

`SENTINEL_RATE_LIMIT_REDIS_TIMEOUT` (seconds, default `0.5`) bounds every
limiter Redis call so a dead Redis fails closed fast instead of hanging
logins.

## FAIL-CLOSED POLICY (the important part)

**If Redis is unreachable or times out during an auth-throttled request,
the limiter raises `RateLimitUnavailable` and the login is refused with
`503 login temporarily unavailable; try again` (+ `Retry-After: 5`). It is
never permitted uncounted.**

Design decisions, all deliberate:

- **503, not 429.** A Redis outage is not the client's fault; 429 means
  "you exceeded your limit" and clients back off differently. 503 +
  `Retry-After` says "server trouble, retry shortly" and keeps the two
  cases distinguishable in logs and dashboards.
- **503, not 401/200.** Returning 401 would keep "flowing" password checks
  against the DB with no throttle — exactly the unlimited-attempts regime
  we must never enter. Returning 200 is unthinkable. 503 refuses the
  attempt before any credential is checked.
- **Identical 503 for known and unknown accounts.** The outage path runs
  before `_find_user`, so it cannot leak account existence.
- **The gate is the boundary, not the ledger.** If Redis dies *between* a
  successful `check()` and the `record_*` write, the attempt was already
  admitted by the gate; the accounting write is logged loudly and the login
  outcome stands. The next `check()` fails closed again if Redis is still
  down, so the exposure is at most one uncounted attempt per in-flight
  request — not an open throttle.
- **The production default is never "unlimited attempts".** With no Redis
  URL configured the in-memory limiter still bounds attempts per process;
  there is no configuration in which the limiter silently disables itself.

## Production startup

If `SENTINEL_ENVIRONMENT=production` and `SENTINEL_RATE_LIMIT_REDIS_URL`
is not set, the API **boots with a loud ERROR-level warning** (it does not
refuse to start). Rationale: the in-memory limiter still bounds attempts,
so refusing would break legitimate single-replica production deployments
for no security gain; multi-replica production without a shared Redis
multiplies the effective limit by the replica count, which operators must
fix — hence the loud warning, not silence. (Failing closed at *request*
time when Redis is configured but down is handled by the 503 policy
above.)

## Operational notes / residual risks

- **Redis HA is the operator's job.** A single Redis is a single point of
  failure for logins (by design: fail closed). For production, run Redis
  with Sentinel or Cluster and point the URL at it. Not validated here —
  needs the real staging environment.
- **TLS to Redis** (`rediss://`) is supported by the client but was not
  exercised in tests; validate against staging.
- **Clock/edge cases:** fixed-window counters reset on expiry; a Redis
  restart wipes counters (fail-open for *past* attempts, fail-closed for
  *new* ones only while Redis is down — verified in
  `scripts/test_redis_ratelimit.py`).
- **Proxy deployments:** the IP key uses the direct client IP; behind a
  reverse proxy, pass the real IP explicitly (never trust
  `X-Forwarded-For` from untrusted sources) or all clients share one
  bucket.

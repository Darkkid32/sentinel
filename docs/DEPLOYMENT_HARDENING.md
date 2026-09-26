# Deployment Hardening Guide — Sentinel

This document is the operational companion to the code. Nothing here changes
product behavior; it describes how to deploy Sentinel so that the scanner —
a system that intentionally talks to untrusted targets — does not become
your weakest security boundary. (Originally written in Phase 5; updated
through the Phase 7 closeout and Phase 8 staging.)

Related manifests: `k8s/networkpolicy-worker.yaml`, `k8s/networkpolicy-api.yaml`.
Related validation: `scripts/check_postgres.py`.

---

## 1. Worker-isolation architecture

The scanner is the highest-value attack surface in the system: it runs a
crawler, a Playwright browser worker, active injection/SSRF checks, OAST
callbacks, and target-supplied credentials. Design target:

```
                    ┌─────────────────┐
                    │  Control Plane  │  API, Postgres, Redis,
                    │  (trusted)      │  vault keys, JWT secrets
                    └────────┬────────┘
                             │ job message (scan id + target allowlist)
                             ▼
                    ┌─────────────────┐
                    │   Scan Queue    │  Redis / Celery broker
                    └────────┬────────┘
                             ▼
              ┌──────────────────────────────┐
              │ Ephemeral scan worker        │
              │  - isolated filesystem       │
              │    (read-only root, tmpfs    │
              │    scratch, no host mounts)   │
              │  - CPU / memory / process    │
              │    limits (cgroups)          │
              │  - short TTL: one scan per   │
              │    worker, then terminate    │
              │  - NO control-plane secrets  │
              │    mounted (no JWT key, no   │
              │    vault key, no DB creds)   │
              │  - target allowlist enforced │
              │    in-app (EgressGuard) AND  │
              │    at the network layer      │
              │  - no cloud-metadata access  │
              └──────────────────────────────┘
```

Rules:

1. **A compromised worker must not reach** Postgres beyond its restricted
   role, Redis data beyond its own job keys, JWT/vault secrets, other
   workers, the control-plane API, the Kubernetes API, or cloud metadata
   endpoints. Enforced in-app by the restricted `sentinel_worker` Postgres
   role + scan-scoped RLS (`db/migrations/008_worker_least_privilege.sql`),
   worker Redis ACLs (`deploy/redis-worker.acl`), and the absence of
   control-plane secrets from the worker environment (see rule 2); the
   staging topology additionally asserts this **live** — `assert_worker_env_clean`
   in `scripts/staging_topology.sh` reads `/proc/<worker-pid>/environ` and
   fails the bring-up if `SENTINEL_VAULT_KEY`, `SENTINEL_JWT_SECRET`,
   `SENTINEL_OAST_API_KEY`, `SENTINEL_DATABASE_URL`, `SENTINEL_REDIS_URL`,
   or operator passwords are present.
2. Workers receive only what they need, and **never control-plane secrets in
   the environment or the job message**. Target credentials travel as
   per-scan, short-TTL, single-use Redis envelopes (`common/scan_envelope.py`,
   GETDEL-consumed by the worker); the worker process env carries only
   `SENTINEL_WORKER_DATABASE_URL` / `SENTINEL_WORKER_REDIS_URL` (restricted,
   worker-scoped). Launch workers under a clean environment (`env -i`) so the
   parent shell's secret set cannot leak in via inheritance — this was a real
   Phase 8 staging finding, now asserted fail-closed. Workers never call back
   into the API.
3. One scan per worker lifetime where feasible; at minimum, recycle workers
   aggressively so a compromise has a short half-life.
4. Enforce `k8s/networkpolicy-worker.yaml` (egress: DNS, broker, OAST,
   targets on 80/443 only; RFC1918 and 169.254.169.254 explicitly denied)
   and `k8s/networkpolicy-api.yaml` (API never reachable from workers).
   Note: the manifests are reviewed, not yet exercised against live traffic
   (no k8s cluster in staging) — this remains an environmental residual.
5. The in-app `EgressGuard` (`common/net.py`) is the second layer, not the
   first: it blocks private/loopback DNS at the transport layer, evaluated
   against the scan's **pinned** DNS answer (`DnsPin`, resolve-once), with
   every network-capable worker path funneled through the single
   `resolve_and_authorize_target()` primitive. Browser egress additionally
   traverses the per-render pinned-egress proxy. Both layers must agree on
   the target allowlist.

## 2. Cloud metadata (IMDS) protection

SSRF testing plus a browser worker means metadata-service access must be
blocked at every layer:

- **NetworkPolicy:** `169.254.169.254/32` is in the worker policy's deny
  list (see `k8s/networkpolicy-worker.yaml`).
- **Host/iptables fallback** (nodes without NetworkPolicy support):
  `iptables -A OUTPUT -d 169.254.169.254/32 -j DROP` (and the IPv6
  `fd00:ec2::254` equivalent on AWS).
- **IMDSv2:** on AWS, enforce IMDSv2 with hop limit 1
  (`aws ec2 modify-instance-metadata-options --http-tokens required
  --http-put-response-hop-limit 1`) so container-level requests cannot
  reach the metadata service even if a rule is misconfigured.
- The API tier does not need metadata access either; deny it there too.

## 3. Redis failure behavior

Sentinel has two execution modes (`SENTINEL_TASK_EAGER`):

| Situation | Eager mode (`true`, dev/demo) | Celery mode (`false`, production) |
|---|---|---|
| Redis down at scan creation | No effect — scans run inline in the API process (`api/app/routers/scans.py:40`) | `celery.send_task(...)` raises a broker connection error; the scan row stays `queued` and the API returns 5xx for the create call. Fail **closed**: no scan is silently dropped. |
| Redis down mid-scan | N/A | Running workers continue; result-backend writes fail and are retried by Celery; `task_acks_late=True` + `worker_prefetch_multiplier=1` mean the job is redelivered, not lost, when the broker returns. |
| Redis down for beat | N/A | `celery beat` cannot fire `scheduler_tick`; scheduled scans are missed until beat recovers (no catch-up by default — set an alert on beat liveness, not just worker liveness). |

Operational requirements:

- Run Redis with persistence (AOF) and a replica; alert on broker
  unavailability — it is a single point of failure for scan dispatch.
- The API should surface broker errors as 503 with `Retry-After`, not 500
  (tracked as a follow-up; currently the kombu exception propagates).
- Do **not** run eager mode in production: it executes untrusted-target
  scanning inside the API process with full control-plane secrets in memory.

## 4. TLS termination guidance

- Terminate TLS at the ingress (or load balancer), never in the app
  containers. Minimum TLS 1.2, prefer 1.3 only; disable TLS 1.0/1.1.
- HSTS is emitted only when `SENTINEL_ENVIRONMENT=production`
  (`api/app/security_headers.py`) — set that variable in production so
  browsers pin HTTPS; leave it unset in dev so local HTTP is not bricked.
- Certificates: automated renewal (cert-manager / ACM). Alert at < 21 days
  to expiry.
- Internal traffic (API → Postgres/Redis/workers) should also be TLS where
  the platform supports it; at minimum keep it inside the cluster network
  policies above.
- The dashboard is served by the API; the security-headers middleware sets
  `Content-Security-Policy`, `X-Frame-Options: DENY`, `nosniff`, and a
  restrictive `Permissions-Policy`.

### Reference: Caddy as the TLS-terminating reverse proxy (staging-exercised)

Phase 8 staging terminates TLS with **Caddy v2.10.2** in front of the API
replicas (`scripts/staging_topology.sh`): TLS 1.2/1.3 only, HSTS
`max-age=31536000; includeSubDomains`, `Server`/`Via` headers stripped,
`round_robin` across the API backends. Caddy's `reverse_proxy` appends the
observed client IP to `X-Forwarded-For` by default (it does not blindly
forward a client-supplied header), which is what §7's trust model expects —
`SENTINEL_TRUSTED_PROXIES` must list exactly the CIDRs Caddy connects from.

**Failover (Phase 8 staging finding):** a dead API replica initially produced
client-visible 502s. Fixed in the staging Caddyfile with retry + passive
health checking — a failed request is retried on another backend instead of
returning 502:

```
reverse_proxy 127.0.0.1:8551 127.0.0.1:8552 127.0.0.1:8553 {
    lb_policy round_robin
    lb_retries 3
    lb_try_duration 5s
    lb_try_interval 100ms
    fail_duration 30s
    max_fails 1
}
```

After 1 failed request the backend is avoided for 30 s. Replicate equivalent
retry + passive-health-check behavior on whatever LB fronts production; a
reverse proxy that fails open to the first 502 breaks the availability half
of the deployment contract.

## 5. Backup, restore, and disaster recovery

### What to back up

- **Postgres:** nightly `pg_basebackup` or WAL archiving (point-in-time
  recovery); retain 30 days. Contains: organizations, users, scans,
  findings, evidence metadata, audit log, integrations, schedules.
- **Evidence object storage** (`SENTINEL_EVIDENCE_DIR` in production should
  be object storage, per-tenant prefixes): versioned bucket, cross-region
  replication for the prefix holding confirmed findings.
- **Vault key** (`SENTINEL_VAULT_KEY`): stored in the platform secret
  manager (NOT in the database backup). Losing it = losing all stored
  target credentials (by design); have a documented re-entry procedure.
- **OAST data:** persisted to Postgres (Phase 5); covered by the DB backup.

### Restore test (quarterly, game-day)

1. Restore the latest Postgres backup to an isolated instance.
2. Run `scripts/check_postgres.py` against it (migration/schema check).
3. Spot-check: decrypt one vault credential, render one report, verify the
   audit-log hash chain verifies end-to-end.
4. Record RTO/RPO actually achieved vs. targets.

### DR checklist

- [ ] RTO / RPO targets written down and owned (suggested: RTO 4h, RPO 24h)
- [ ] Runbook: promote Postgres replica / restore from backup
- [ ] Runbook: rotate `SENTINEL_VAULT_KEY` (`scripts/rotate_vault_key.py`)
      and `SENTINEL_JWT_SECRET` (forces re-login everywhere)
- [ ] Runbook: revoke all sessions / refresh-token families after a
      suspected control-plane compromise
- [ ] Evidence bucket restore tested, per-tenant prefixes intact
- [ ] Post-incident: new OAST tokens, new webhook secrets, audit-log
      chain re-anchored

## 6. Pre-deployment security gate (recap)

Before every production deploy, green on: unit tests, auth tests,
tenant-isolation adversarial suite, token-reuse tests, rate-limit tests,
secret-default tests (`scripts/test_redaction.py`), OAST persistence tests,
audit-integrity tests, `pip-audit --local`, and `scripts/check_postgres.py`
against a staging Postgres — **plus** the data-plane adversarial suites:
`test_hostile_target.py` (72/72), `test_cred_exfil.py` (11/11),
`test_dns_pinning.py` (6/6), `test_browser_dns_pinning.py` (16/16),
`test_egress_primitive.py` (31/31), `test_no_direct_egress.py` (3/3),
`test_dataplane_trust.py` (9/9), and `test_worker_least_privilege.py` (62/62).
See the Phase 5 acceptance criteria and
`docs/EXTERNAL_REVIEW/10-regression-suite-inventory.md` for the full suite
list and re-run commands.

## 7. Trusted proxy / client-IP handling for login rate limiting (Phase 7)

The login rate limiter keys on the client IP (`common/rate_limit.py`). The
app derives that IP itself from the TCP peer plus `X-Forwarded-For`, gated
by `SENTINEL_TRUSTED_PROXIES`. Getting this wrong breaks the limiter in one
of two directions — there is no safe default, so configure it deliberately.

### The parsing rule (implemented in `derive_client_ip`)

1. The direct peer is taken from the ASGI connection (`request.client.host`)
   — never from a header. Uvicorn must therefore run with
   `--no-proxy-headers` (already in `api/Dockerfile`): uvicorn >= 0.30
   enables proxy-headers by default and would otherwise rewrite
   `request.client` from `X-Forwarded-For` for loopback peers, letting a
   spoofed header bypass the trust check below.
2. If `SENTINEL_TRUSTED_PROXIES` is unset, or the peer is NOT inside one of
   its CIDRs, the `X-Forwarded-For` header is **ignored entirely** and the
   peer IP is used. A spoofed header from an untrusted peer can never move
   a request into another client's bucket (or out of the attacker's own).
3. If the peer IS trusted, the header is split on commas and each entry is
   parsed as an IP (bare, bracketed, or port-suffixed IPv4/IPv6;
   unparseable entries such as `unknown` or garbage are skipped, never
   fatal). Walking **right-to-left**, entries inside the trusted CIDRs are
   skipped; the first untrusted entry is the client IP. If every entry is
   trusted, the leftmost entry is used. Rationale: the rightmost untrusted
   entry is the address the closest trusted proxy actually appended, so
   fake entries an attacker prepended to the left cannot steer the result.
4. Absent, empty, or fully-unparseable header → fall back to the peer IP.
   The function never returns an empty string and never raises.

`SENTINEL_TRUSTED_PROXIES` is a comma-separated CIDR list, e.g.
`"10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"`; single IPs are allowed
(treated as /32 or /128). Malformed entries are logged and skipped.

### Load-balancer requirements

The LB (or ingress) **must sanitize and append** — never blindly forward —
`X-Forwarded-For`:

- Strip any `X-Forwarded-For` the client sent, OR append the observed
  client IP to it (`$proxy_add_x_forwarded_for` semantics). Blindly
  forwarding a client-supplied header lets the attacker choose the leftmost
  entry; the right-to-left rule then still lands on the LB-appended
  (rightmost) address, but only if the LB actually appended one.
- `SENTINEL_TRUSTED_PROXIES` must list exactly the CIDRs the LB / VPC
  infrastructure connects from — no wider.

Example nginx (as reverse proxy in front of the API):

```nginx
# $proxy_add_x_forwarded_for = client-supplied XFF + $remote_addr appended
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_pass http://sentinel-api:8000;
```

Example haproxy:

```haproxy
frontend https-in
    bind :443 ssl crt /etc/haproxy/cert.pem
    # "forwardfor" appends the observed client IP; "except" keeps internal
    # hops from accumulating noise. Do NOT use "option forwardfor" together
    # with blindly trusting a client-supplied header.
    option forwardfor except 127.0.0.1
    default_backend sentinel-api

backend sentinel-api
    server api1 10.0.1.10:8000 check
```

Example Caddy (the staging-exercised terminator, §4):

```
:443 {
    tls /etc/caddy/server.crt /etc/caddy/server.key {
        protocols tls1.2 tls1.3
    }
    # reverse_proxy appends the observed client IP to X-Forwarded-For by
    # default (it does not blindly forward a client-supplied header), which
    # satisfies the sanitize-and-append rule above with no extra config.
    # See §4 for the staging failover (lb_retries / passive health check).
    reverse_proxy 10.0.1.10:8000 10.0.1.11:8000 10.0.1.12:8000
}
```

With the examples above and the LB at `10.0.1.5`:
`SENTINEL_TRUSTED_PROXIES="10.0.0.0/8"` and the API sees peer `10.0.1.5`
(trusted) + `X-Forwarded-For: <real-client>, 10.0.1.5` → client IP =
`<real-client>`.

### What happens if it is misconfigured

| Misconfiguration | Effect |
|---|---|
| `SENTINEL_TRUSTED_PROXIES` unset (or missing the LB CIDR) behind an LB | Every login keys on the LB's IP: **one shared bucket** — a handful of users (or one attacker) trips the IP limit for everyone (**self-DoS**), and per-attacker throttling is lost. |
| `SENTINEL_TRUSTED_PROXIES` too broad (e.g. `0.0.0.0/0`) | Any client is treated as a trusted proxy: attackers **spoof** `X-Forwarded-For` to rotate identities per request (**bucket evasion** — the login throttle becomes unenforceable). |
| LB blindly forwards client-supplied `X-Forwarded-For` without appending | The attacker controls the leftmost entries. The right-to-left rule still anchors on the LB-appended rightmost address **only if** the LB appends; without that, the derived IP is attacker-chosen. |
| Uvicorn started without `--no-proxy-headers` | Uvicorn rewrites `request.client` from `X-Forwarded-For` for peers in its own allow-list (default: loopback), so the app's "direct peer" is already spoofed before the trust check runs. The Dockerfile pins the flag; any custom boot command must too. |

Verify in staging (`scripts/test_trusted_proxy.py` covers the matrix against
a real boot): with the LB in place, failed logins from two different client
IPs behind the LB throttle independently; a request with a forged
`X-Forwarded-For` sent *around* the LB (direct to the API) is keyed on the
direct peer, not the forged header.

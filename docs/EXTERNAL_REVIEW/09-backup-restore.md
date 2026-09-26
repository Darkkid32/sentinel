# 09 — Backup and Restore

## What is backed up

- **PostgreSQL:** nightly `pg_basebackup` or WAL archiving (point-in-time recovery); retain 30 days. Contains: organizations, users, scans, findings, evidence metadata, audit log, integrations, schedules (`docs/DEPLOYMENT_HARDENING.md` §5).
- **Evidence object storage:** versioned bucket, cross-region replication for the prefix holding confirmed findings (REQUIRES-STAGING — see open items below).
- **Vault key** (`SENTINEL_VAULT_KEY`): stored in the platform secret manager, **NOT** in the database backup. Losing it = losing all stored target credentials (by design); re-entry procedure required. Rotation: `scripts/rotate_vault_key.py`.
- **OAST data:** persisted to Postgres (Phase 5); covered by the DB backup.

## Scheduler design (declarative contract)

`common/config.py:155-157`: `SENTINEL_BACKUP_ENABLED`, `SENTINEL_BACKUP_SCHEDULE_CRON` (default `0 2 * * *`), `SENTINEL_BACKUP_DESTINATION` (e.g. `s3://sentinel-backups/prod`). The comments state plainly that the actual pg_dump/pg_basebackup cron and object-store destination wiring is **deployment-side**; the readiness gate (`scripts/production_readiness.py:282`, `check_backup`) only asserts the variables are set so a deploy cannot go out with "we'll wire backups later". **A scheduled backup job has never run anywhere — not in the sandbox, not anywhere else.** The config contract is real; the cron job is not.

## Restore drill (proven mechanics)

`scripts/test_backup_restore.py` — 23/23 checks (last reported) on real PostgreSQL:

1. Migrate a fresh scratch database.
2. Create org/user/project/target; run a real scan against the repo's loopback demo target (eager mode, no Celery), generating findings + audit rows + auth sessions + a refresh-token family.
3. Snapshot row counts + findings JSON + audit-chain verification.
4. `pg_dump` (custom format) → DROP + recreate the database → `pg_restore`.
5. Restart the API and verify: counts match, audit chain still verifies, refresh-token rotation still works, findings query returns identical rows.

Exact commands for a manual drill (adapted from the script and `docs/STAGING_CERTIFICATION.md` item 6):

```bash
# 1. Dump (custom format) — run against the staging primary:
pg_dump -h <staging-pg-host> -U sentinel -d sentinel -Fc -f /tmp/sentinel-$(date -u +%Y%m%d).dump

# 2. Upload the artifact to the backup destination:
aws s3 cp /tmp/sentinel-$(date -u +%Y%m%d).dump "s3://${BACKUP_BUCKET}/postgres/"

# 3. Restore drill — to an ISOLATED instance, never the primary:
LATEST=$(aws s3 ls "s3://${BACKUP_BUCKET}/postgres/" --recursive | sort | tail -1 | awk '{print $4}')
aws s3 cp "s3://${BACKUP_BUCKET}/${LATEST}" /tmp/restore.dump
pg_restore -h <isolated-pg-host> -U sentinel -d sentinel_restore /tmp/restore.dump

# 4. Verify: schema, chain, secrets, reports:
~/workspace/sentinel/.venv/bin/python scripts/check_postgres.py --dsn "postgresql://sentinel@<isolated-pg-host>/sentinel_restore"
~/workspace/sentinel/.venv/bin/python scripts/test_audit_integrity.py --dsn "postgresql://sentinel@<isolated-pg-host>/sentinel_restore"
# spot-check: decrypt one vault credential, render one report

# 5. Record RTO/RPO actually achieved vs. targets (suggested: RTO 4h, RPO 24h).
```

The script's own self-contained run: `~/workspace/sentinel/.venv/bin/python scripts/test_backup_restore.py` (needs a Postgres at `SENTINEL_DATABASE_URL`, default `127.0.0.1:8543`; creates its own scratch database `sentinel_wse_drill`).

## Open items (REQUIRES-STAGING)

- The real scheduled cronjob has never run; staging must show `kubectl get cronjob -n sentinel sentinel-pg-backup` with a fresh artifact (< 26h) and a working retention policy.
- Evidence-bucket restore with per-tenant prefixes intact is unwritten work.
- Quarterly restore game-day (DR checklist, `docs/DEPLOYMENT_HARDENING.md` §5) belongs in staging.

## DR checklist (from the deployment guide)

- [ ] RTO / RPO targets written down and owned (suggested: RTO 4h, RPO 24h)
- [ ] Runbook: promote Postgres replica / restore from backup
- [ ] Runbook: rotate `SENTINEL_VAULT_KEY` (`scripts/rotate_vault_key.py`) and `SENTINEL_JWT_SECRET` (forces re-login everywhere)
- [ ] Runbook: revoke all sessions / refresh-token families after a suspected control-plane compromise
- [ ] Evidence bucket restore tested, per-tenant prefixes intact
- [ ] Post-incident: new OAST tokens, new webhook secrets, audit-log chain re-anchored

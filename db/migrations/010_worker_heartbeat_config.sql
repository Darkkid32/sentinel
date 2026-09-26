-- 010_worker_heartbeat_config.sql — WS-1: let the restricted worker role
-- write the heartbeat marker into scans.config.
--
-- The worker records {"_ws1_heartbeat": true} in scans.config at task start
-- (worker/orchestrator.py::_run). The reaper (worker/reaper.py) relies on
-- that PG-side marker to distinguish scans that held a Redis heartbeat
-- lease from scans that started "dark" (no lease): after a total Redis
-- data loss both the heartbeat key and any Redis-side marker are gone, so
-- the marker MUST live in Postgres to be reapable.
--
-- Security: scans.config carries only scan parameters (rate_rps,
-- max_pages, budgets) plus WS-1's _ws1_heartbeat / _reaper_* markers — no
-- secrets (target credentials live in the per-scan Redis envelope, never
-- in scans.config). The 008 RLS policy worker_own_scan still scopes the
-- worker to its single assigned scan, and the worker already holds UPDATE
-- on the other lifecycle columns; this adds no new row scope, only the
-- one column the reaper protocol needs. Idempotent; no-op when the role
-- does not exist (same convention as 008).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_worker') THEN
        GRANT UPDATE (config) ON scans TO sentinel_worker;
    END IF;
END
$$;

-- 008_worker_least_privilege.sql — WS-3: restricted `sentinel_worker` role.
--
-- Blast-radius goal: a compromised scan worker must not be able to read
-- other tenants' data, user/auth tables, or any target's stored credential
-- material — even though it shares the same database as the API.
--
-- What this file does (idempotent; safe to re-run):
--   1. Enables ROW LEVEL SECURITY on every table the worker touches.
--   2. Creates per-table policies that scope the worker to the ONE scan it
--      was dispatched for, driven by three session settings the worker sets
--      at task start (worker/orchestrator.py::_scope_session):
--        app.current_scan_id  — the assigned scan (fail closed when unset:
--                                every policy evaluates to "no rows")
--        app.current_target_id / app.current_project_id / app.current_org_id
--   3. Grants the `sentinel_worker` role ONLY the privileges the pipeline
--      needs — but ONLY IF the role already exists. The role itself is
--      created by scripts/setup_worker_role.py (needs CREATEROLE), NOT here,
--      so a plain `migrate` on a database without the role is a safe no-op.
--
-- Explicit DENIALS (no grant at all — permission denied, provable):
--   users, auth_sessions, password_reset_tokens, project_members,
--   organizations, scan_schedules, integrations, integration_outbox,
--   schema_migrations.
-- Column-level denial: targets.auth_config / targets.auth_config_enc
--   (credential material) are NOT in the worker's column grant, so even
--   `SELECT *` on targets fails; the worker loads only the listed columns.
--
-- NOTE: RLS is bypassed for table OWNERS. The worker role must never own
-- these tables (it doesn't — the migrating/API role does). If the worker
-- ever connects with owner credentials (SENTINEL_WORKER_DATABASE_URL unset
-- or misconfigured), RLS does not apply: that misconfiguration is detected
-- by scripts/test_worker_least_privilege.py check W0.

-- ---------------------------------------------------------------- 1. RLS on
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'scans','scan_tasks','scan_sessions','endpoints','captured_traffic',
        'findings','evidence','authz_cells','validations','remediations',
        'reports','verifications','targets','projects','audit_log']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    END LOOP;
END $$;

-- ------------------------------------------------- 2+3. policies + grants
-- Everything below only fires when the role exists (see header).
DO $$
DECLARE
    w text := 'sentinel_worker';
    role_exists boolean;
BEGIN
    SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = w) INTO role_exists;
    IF NOT role_exists THEN
        RAISE NOTICE 'role sentinel_worker does not exist; skipping worker grants (run scripts/setup_worker_role.py)';
        RETURN;
    END IF;

    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', w);

    -- ---- scans: read own row; update only lifecycle columns ----
    EXECUTE format('GRANT SELECT ON scans TO %I', w);
    EXECUTE format('GRANT UPDATE (status, started_at, finished_at, risk_score, error) ON scans TO %I', w);
    EXECUTE 'DROP POLICY IF EXISTS worker_own_scan ON scans';
    EXECUTE format(
        'CREATE POLICY worker_own_scan ON scans FOR ALL TO %I '
        'USING (id = current_setting(%L, true)) '
        'WITH CHECK (id = current_setting(%L, true))',
        w, 'app.current_scan_id', 'app.current_scan_id');

    -- ---- per-scan write tables: read/write own scan's rows only ----
    DECLARE
        wt text;
    BEGIN
        -- tables keyed directly by scan_id
        FOREACH wt IN ARRAY ARRAY[
            'scan_tasks','scan_sessions','endpoints','captured_traffic',
            'findings','authz_cells']
        LOOP
            EXECUTE format('GRANT SELECT, INSERT ON %I TO %I', wt, w);
            EXECUTE format('DROP POLICY IF EXISTS worker_own_scan ON %I', wt);
            EXECUTE format(
                'CREATE POLICY worker_own_scan ON %I FOR ALL TO %I '
                'USING (scan_id = current_setting(%L, true)) '
                'WITH CHECK (scan_id = current_setting(%L, true))',
                wt, w, 'app.current_scan_id', 'app.current_scan_id');
        END LOOP;
        -- findings: the reasoning stage enriches the worker's OWN findings
        -- with AI summaries (UPDATE ai_summary/ai_remediation/ai_cluster).
        -- Column-limited: the worker may not change severity, status, or
        -- any other finding field after insert.
        EXECUTE format('GRANT UPDATE (ai_summary, ai_remediation, ai_cluster) '
                       'ON findings TO %I', w);
        -- finding-child tables (evidence, validations, remediations):
        -- scoped through their finding's scan_id
        FOREACH wt IN ARRAY ARRAY['evidence','validations','remediations']
        LOOP
            EXECUTE format('GRANT SELECT, INSERT ON %I TO %I', wt, w);
            EXECUTE format('DROP POLICY IF EXISTS worker_own_scan ON %I', wt);
            EXECUTE format(
                'CREATE POLICY worker_own_scan ON %I FOR ALL TO %I '
                'USING (EXISTS (SELECT 1 FROM findings f '
                '              WHERE f.id = %I.finding_id '
                '                AND f.scan_id = current_setting(%L, true))) '
                'WITH CHECK (EXISTS (SELECT 1 FROM findings f '
                '              WHERE f.id = %I.finding_id '
                '                AND f.scan_id = current_setting(%L, true)))',
                wt, w, wt, 'app.current_scan_id', wt, 'app.current_scan_id');
        END LOOP;
    END;
    -- scan_tasks additionally needs UPDATE (stage status/detail flips)
    EXECUTE format('GRANT UPDATE ON scan_tasks TO %I', w);
    -- reports: worker writes the row for its scan. SELECT is also granted
    -- (RLS-scoped to the assigned scan): SQLAlchemy's INSERT ... RETURNING
    -- requires SELECT on the returned columns, and the worker gains nothing
    -- an attacker could not already get from the scan it ran.
    EXECUTE format('GRANT SELECT, INSERT ON reports TO %I', w);
    EXECUTE 'DROP POLICY IF EXISTS worker_own_scan ON reports';
    EXECUTE format(
        'CREATE POLICY worker_own_scan ON reports FOR ALL TO %I '
        'USING (scan_id = current_setting(%L, true)) '
        'WITH CHECK (scan_id = current_setting(%L, true))',
        w, 'app.current_scan_id', 'app.current_scan_id');

    -- ---- verifications: read-only, scoped through their finding ----
    EXECUTE format('GRANT SELECT ON verifications TO %I', w);
    EXECUTE 'DROP POLICY IF EXISTS worker_own_scan ON verifications';
    EXECUTE format(
        'CREATE POLICY worker_own_scan ON verifications FOR SELECT TO %I '
        'USING (EXISTS (SELECT 1 FROM findings f '
        '              WHERE f.id = verifications.finding_id '
        '                AND f.scan_id = current_setting(%L, true)))',
        w, 'app.current_scan_id');

    -- ---- targets: every column EXCEPT credential material ----
    EXECUTE format(
        'GRANT SELECT (id, project_id, name, url, allowed_domains, '
        'excluded_paths, notes, created_at) ON targets TO %I', w);
    EXECUTE 'DROP POLICY IF EXISTS worker_own_target ON targets';
    EXECUTE format(
        'CREATE POLICY worker_own_target ON targets FOR SELECT TO %I '
        'USING (id = current_setting(%L, true))',
        w, 'app.current_target_id');

    -- ---- projects: id + org link only (enough for audit org attribution) ----
    EXECUTE format('GRANT SELECT (id, organization_id) ON projects TO %I', w);
    EXECUTE 'DROP POLICY IF EXISTS worker_own_project ON projects';
    EXECUTE format(
        'CREATE POLICY worker_own_project ON projects FOR SELECT TO %I '
        'USING (id = current_setting(%L, true))',
        w, 'app.current_project_id');

    -- ---- audit_log: append-only, own org (chain-head reads + inserts) ----
    EXECUTE format('GRANT SELECT, INSERT ON audit_log TO %I', w);
    EXECUTE 'DROP POLICY IF EXISTS worker_own_org_audit ON audit_log';
    EXECUTE format(
        'CREATE POLICY worker_own_org_audit ON audit_log FOR ALL TO %I '
        'USING (organization_id = current_setting(%L, true)) '
        'WITH CHECK (organization_id = current_setting(%L, true))',
        w, 'app.current_org_id', 'app.current_org_id');

    RAISE NOTICE 'sentinel_worker grants + RLS policies applied';
END $$;

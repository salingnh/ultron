-- SQL gate test for 0019_projects.sql (item 297):
--   1. project + versioned targets/policy/schedule + status_change + fire invariants
--   2. partial unique index campaign_one_open_per_project blocks two open runs and allows multiple terminal runs

BEGIN;

INSERT INTO aegis.project (project_id, name, objective, status, on_expiry, created_by)
VALUES (
    '01900000-0000-7000-8000-00000000aa01',
    'Test Project',
    'Verify project constraints',
    'ACTIVE',
    'cancel_active',
    '{"kind":"operator","id":"op-1"}'
);

INSERT INTO aegis.project_target_version (project_id, version, targets, targets_hash, created_by)
VALUES (
    '01900000-0000-7000-8000-00000000aa01',
    1,
    '{"domains":["lab.aegis.test"]}',
    repeat('a', 64),
    '{"kind":"operator","id":"op-1"}'
);

INSERT INTO aegis.project_policy (project_id, version, policy, policy_hash, created_by)
VALUES (
    '01900000-0000-7000-8000-00000000aa01',
    1,
    '{"network_profile":"lab","max_parallel_jobs":4,"max_duration_hours":12}',
    repeat('b', 64),
    '{"kind":"operator","id":"op-1"}'
);

INSERT INTO aegis.project_schedule (project_id, version, spec, created_by)
VALUES (
    '01900000-0000-7000-8000-00000000aa01',
    1,
    '{"kind":"interval","timezone":"Asia/Ho_Chi_Minh","every_minutes":60}',
    '{"kind":"operator","id":"op-1"}'
);

INSERT INTO aegis.policy_snapshot VALUES (
    'roe-297',
    '01900000-0000-7000-8000-00000000bb01',
    '{"network_profile":"lab","max_parallel_jobs":4,"max_duration_hours":12}',
    repeat('b', 64),
    '{"kind":"operator","id":"op-1"}'
);
INSERT INTO aegis.scope_snapshot VALUES (
    '01900000-0000-7000-8000-00000000cc01',
    '01900000-0000-7000-8000-00000000bb01',
    '{"domains":["lab.aegis.test"]}'
);

-- Completed campaign + running campaign on the same project are allowed.
INSERT INTO aegis.campaign (
    campaign_id, name, objective, status, current_policy_version, scope_id,
    created_by, project_id, project_target_version, trigger
) VALUES (
    '01900000-0000-7000-8000-00000000bb01', 'Test Project · #1', 'Verify', 'COMPLETED',
    'roe-297', '01900000-0000-7000-8000-00000000cc01', '{"kind":"operator","id":"op-1"}',
    '01900000-0000-7000-8000-00000000aa01', 1, 'manual'
), (
    '01900000-0000-7000-8000-00000000bb02', 'Test Project · #2', 'Verify', 'RUNNING',
    'roe-297', '01900000-0000-7000-8000-00000000cc01', '{"kind":"operator","id":"op-1"}',
    '01900000-0000-7000-8000-00000000aa01', 1, 'schedule'
);

-- A second open campaign on the same project must be rejected by campaign_one_open_per_project.
DO $$
BEGIN
    INSERT INTO aegis.campaign (
        campaign_id, name, objective, status, current_policy_version, scope_id,
        created_by, project_id, project_target_version, trigger
    ) VALUES (
        '01900000-0000-7000-8000-00000000bb03', 'Test Project · #3', 'Verify', 'CREATED',
        'roe-297', '01900000-0000-7000-8000-00000000cc01', '{"kind":"operator","id":"op-1"}',
        '01900000-0000-7000-8000-00000000aa01', 1, 'manual'
    );
    RAISE EXCEPTION 'expected unique_violation from campaign_one_open_per_project';
EXCEPTION WHEN unique_violation THEN
    NULL;
END $$;

-- CIDR and keyword targets with NULL canonical_key must be accepted.
INSERT INTO aegis.project_target (target_id, project_id, version, kind, raw_value, canonical_key)
VALUES
    ('01900000-0000-7000-8000-00000000dd01', '01900000-0000-7000-8000-00000000aa01', 1, 'cidr', '10.20.0.0/24', NULL),
    ('01900000-0000-7000-8000-00000000dd02', '01900000-0000-7000-8000-00000000aa01', 1, 'keyword', 'acme corp', NULL);

-- Status invariants, cols_only, schedule spec, labels, and FKs.
DO $$
BEGIN
    -- Dangling version pointer on project fails when deferred constraints are checked.
    BEGIN
        UPDATE aegis.project SET current_target_version = 99 WHERE project_id = '01900000-0000-7000-8000-00000000aa01';
        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION 'expected foreign_key_violation for current_target_version=99';
    EXCEPTION WHEN foreign_key_violation THEN
        NULL;
    END;

    -- Dangling project_target_version on campaign fails.
    BEGIN
        INSERT INTO aegis.campaign (
            campaign_id, name, objective, status, current_policy_version, scope_id,
            created_by, project_id, project_target_version, trigger
        ) VALUES (
            '01900000-0000-7000-8000-00000000bb04', 'Test Project · #4', 'Verify', 'COMPLETED',
            'roe-297', '01900000-0000-7000-8000-00000000cc01', '{"kind":"operator","id":"op-1"}',
            '01900000-0000-7000-8000-00000000aa01', 77, 'manual'
        );
        RAISE EXCEPTION 'expected foreign_key_violation for campaign.project_target_version=77';
    EXCEPTION WHEN foreign_key_violation THEN
        NULL;
    END;

    -- Invalid project_fire outcome/reason combinations fail.
    BEGIN
        INSERT INTO aegis.project_fire (project_id, scheduled_for, schedule_version, outcome, reason, campaign_id)
        VALUES ('01900000-0000-7000-8000-00000000aa01', '2026-12-10T08:00:00Z', 1, 'created', 'overlap', '01900000-0000-7000-8000-00000000bb01');
        RAISE EXCEPTION 'expected check_violation on project_fire created+reason';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;

    -- Valid project_fire succeeds, then append-only update fails.
    INSERT INTO aegis.project_fire (project_id, scheduled_for, schedule_version, outcome, campaign_id)
    VALUES ('01900000-0000-7000-8000-00000000aa01', '2026-12-10T08:00:00Z', 1, 'created', '01900000-0000-7000-8000-00000000bb01');
    BEGIN
        UPDATE aegis.project_fire SET outcome = 'skipped' WHERE project_id = '01900000-0000-7000-8000-00000000aa01';
        RAISE EXCEPTION 'expected append-only refusal on project_fire';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    -- Schedule spec and labels CHECKs (including missing required keys).
    DECLARE
        bad_spec jsonb;
    BEGIN
        FOREACH bad_spec IN ARRAY ARRAY[
            '{"kind":"every-second"}'::jsonb,
            '{}'::jsonb,
            '{"timezone":"UTC"}'::jsonb,
            '{"kind":"daily"}'::jsonb,
            '{"kind":"weekly"}'::jsonb,
            '{"kind":"weekly","at":"02:00"}'::jsonb
        ] LOOP
            BEGIN
                INSERT INTO aegis.project_schedule (project_id, version, spec, created_by)
                VALUES ('01900000-0000-7000-8000-00000000aa01', 2, bad_spec, '{"kind":"operator","id":"op-1"}');
                RAISE EXCEPTION 'expected check_violation on invalid schedule spec: %', bad_spec;
            EXCEPTION WHEN check_violation THEN
                NULL;
            END;
        END LOOP;
    END;

    BEGIN
        UPDATE aegis.project SET labels = '[1,2]'::jsonb WHERE project_id = '01900000-0000-7000-8000-00000000aa01';
        RAISE EXCEPTION 'expected check_violation on non-object labels';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;

    -- cols_only on project refuses objective update; campaign.project_id is immutable.
    BEGIN
        UPDATE aegis.project SET objective = 'changed' WHERE project_id = '01900000-0000-7000-8000-00000000aa01';
        RAISE EXCEPTION 'expected cols_only refusal on project.objective';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    BEGIN
        UPDATE aegis.campaign SET project_id = NULL WHERE campaign_id = '01900000-0000-7000-8000-00000000bb01';
        RAISE EXCEPTION 'expected cols_only refusal on campaign.project_id';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    -- CLOSED requires closed_at and closed_by; non-operator closed_by (module) is allowed; CLOSED cannot reopen.
    BEGIN
        UPDATE aegis.project SET status = 'CLOSED' WHERE project_id = '01900000-0000-7000-8000-00000000aa01';
        RAISE EXCEPTION 'expected check_violation on CLOSED without closed_at/closed_by';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;

    UPDATE aegis.project
       SET status = 'CLOSED',
           closed_at = now(),
           closed_by = '{"kind":"module","id":"M01"}'
     WHERE project_id = '01900000-0000-7000-8000-00000000aa01';

    BEGIN
        UPDATE aegis.project
           SET status = 'ACTIVE', closed_at = NULL, closed_by = NULL
         WHERE project_id = '01900000-0000-7000-8000-00000000aa01';
        RAISE EXCEPTION 'expected project_no_reopen refusal on CLOSED -> ACTIVE';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;
END $$;

DO $$
BEGIN
    IF NOT aegis.is_roe_authorization(
        '{"owner":"owner","reference":"ticket #297","date":"2026-12-10","valid_until":"2026-12-31","authorized_suffixes":["salingnh.com"]}'::jsonb
    ) THEN
        RAISE EXCEPTION 'is_roe_authorization must accept valid_until';
    END IF;
    IF aegis.is_roe_authorization(
        '{"owner":"owner","reference":"ticket #297","date":"2026-12-10","valid_until":"not-a-date","authorized_suffixes":["salingnh.com"]}'::jsonb
    ) THEN
        RAISE EXCEPTION 'is_roe_authorization must reject malformed valid_until';
    END IF;
END $$;

-- 0020 index check: CREATED + CREATED on the same project is refused by campaign_one_open_per_project.
INSERT INTO aegis.policy_snapshot VALUES (
    'roe-298',
    '01900000-0000-7000-8000-00000000bb02',
    '{"network_profile":"lab","max_parallel_jobs":4,"max_duration_hours":12}',
    repeat('b', 64),
    '{"kind":"operator","id":"op-1"}'
);
INSERT INTO aegis.scope_snapshot VALUES (
    '01900000-0000-7000-8000-00000000cc02',
    '01900000-0000-7000-8000-00000000bb02',
    '{"domains":["lab.aegis.test"]}'
);
DO $$
BEGIN
    INSERT INTO aegis.campaign (
        campaign_id, name, objective, status, current_policy_version, scope_id,
        created_by, project_id, project_target_version, trigger
    ) VALUES (
        '01900000-0000-7000-8000-00000000bb02',
        'Run #2 CREATED conflict', 'Verify CREATED index', 'CREATED', 'roe-298',
        '01900000-0000-7000-8000-00000000cc02', '{"kind":"operator","id":"op-1"}',
        '01900000-0000-7000-8000-00000000aa01', 1, 'manual'
    );
    RAISE EXCEPTION 'expected campaign_one_open_per_project refusal on CREATED + RUNNING';
EXCEPTION WHEN unique_violation THEN
    NULL;
END $$;

ROLLBACK;

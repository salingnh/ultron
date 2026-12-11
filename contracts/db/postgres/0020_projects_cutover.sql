-- Cutover to Project-over-Campaign (item 297 PR B / OQ-4):
--   1. Pre-checks (abort loudly): refuse WAITING campaigns, >1 open campaign per group,
--      or mixed network_profile within the same target set. Never auto-cancel open runs.
--   2. Backfill legacy campaigns without project_id into canonical projects grouped by
--      (canonical target set, network_profile). All-cancelled groups become CLOSED.
--   3. Enforce NOT NULL on campaign.project_id, campaign.project_target_version, campaign.trigger.
--   4. Replace campaign_one_open_per_project partial index without the IS NOT NULL predicate,
--      preserving all four non-terminal statuses (CREATED, RUNNING, WAITING, PAUSED).

BEGIN;

DO $$
DECLARE
    v_errors text := '';
    rec RECORD;
    grp RECORD;
    v_project_id uuid;
    v_md5 text;
    v_targets jsonb;
    v_targets_hash char(64);
    v_policy jsonb;
    v_policy_hash char(64);
BEGIN
    -- Pre-check 1: any WAITING legacy campaign
    FOR rec IN
        SELECT c.campaign_id, c.status, c.scope_id
          FROM aegis.campaign c
         WHERE c.project_id IS NULL
           AND c.status = 'WAITING'
         ORDER BY c.created_at, c.campaign_id
    LOOP
        v_errors := v_errors || format(
            'WAITING campaign %s (status=%s, scope=%s); ',
            rec.campaign_id, rec.status, rec.scope_id
        );
    END LOOP;

    -- Pre-check 2: mixed network_profile for the same canonical target set
    FOR rec IN
        WITH legacy AS (
            SELECT c.campaign_id,
                   c.status,
                   COALESCE(
                       (SELECT string_agg(
                                   t.kind || ':' || COALESCE(t.canonical_key, t.raw_value),
                                   '|' ORDER BY t.kind, COALESCE(t.canonical_key, t.raw_value)
                               )
                          FROM aegis.campaign_target t
                         WHERE t.scope_id = c.scope_id),
                       'scope:' || c.scope_id::text
                   ) AS target_key,
                   COALESCE(ps.policy->>'network_profile', 'unknown') AS network_profile
              FROM aegis.campaign c
              JOIN aegis.policy_snapshot ps
                ON ps.campaign_id = c.campaign_id
               AND ps.policy_version = c.current_policy_version
             WHERE c.project_id IS NULL
        )
        SELECT target_key,
               string_agg(
                   format('%s[%s:%s]', campaign_id, status, network_profile),
                   ', ' ORDER BY campaign_id
               ) AS details
          FROM legacy
         GROUP BY target_key
        HAVING count(DISTINCT network_profile) > 1
    LOOP
        v_errors := v_errors || format(
            'mixed network_profile in group (%s): %s; ',
            rec.target_key, rec.details
        );
    END LOOP;

    -- Pre-check 3: more than 1 open campaign (CREATED/RUNNING/WAITING/PAUSED) per group
    FOR rec IN
        WITH legacy AS (
            SELECT c.campaign_id,
                   c.status,
                   COALESCE(
                       (SELECT string_agg(
                                   t.kind || ':' || COALESCE(t.canonical_key, t.raw_value),
                                   '|' ORDER BY t.kind, COALESCE(t.canonical_key, t.raw_value)
                               )
                          FROM aegis.campaign_target t
                         WHERE t.scope_id = c.scope_id),
                       'scope:' || c.scope_id::text
                   ) AS target_key,
                   COALESCE(ps.policy->>'network_profile', 'unknown') AS network_profile
              FROM aegis.campaign c
              JOIN aegis.policy_snapshot ps
                ON ps.campaign_id = c.campaign_id
               AND ps.policy_version = c.current_policy_version
             WHERE c.project_id IS NULL
               AND c.status IN ('CREATED', 'RUNNING', 'WAITING', 'PAUSED')
        )
        SELECT target_key,
               network_profile,
               string_agg(format('%s(%s)', campaign_id, status), ', ' ORDER BY campaign_id) AS details
          FROM legacy
         GROUP BY target_key, network_profile
        HAVING count(*) > 1
    LOOP
        v_errors := v_errors || format(
            'multiple open campaigns in group (%s, profile=%s): %s; ',
            rec.target_key, rec.network_profile, rec.details
        );
    END LOOP;

    IF v_errors <> '' THEN
        RAISE EXCEPTION '0020 cutover pre-check failed: %', v_errors;
    END IF;

    FOR grp IN
        WITH legacy AS (
            SELECT c.campaign_id,
                   c.name,
                   c.objective,
                   c.status,
                   c.scope_id,
                   c.current_policy_version,
                   c.labels,
                   c.created_by,
                   c.created_at,
                   c.ended_at,
                   COALESCE(
                       (SELECT string_agg(
                                   t.kind || ':' || COALESCE(t.canonical_key, t.raw_value),
                                   '|' ORDER BY t.kind, COALESCE(t.canonical_key, t.raw_value)
                               )
                          FROM aegis.campaign_target t
                         WHERE t.scope_id = c.scope_id),
                       'scope:' || c.scope_id::text
                   ) AS target_key,
                   COALESCE(ps.policy->>'network_profile', 'unknown') AS network_profile
              FROM aegis.campaign c
              JOIN aegis.policy_snapshot ps
                ON ps.campaign_id = c.campaign_id
               AND ps.policy_version = c.current_policy_version
             WHERE c.project_id IS NULL
        ),
        grouped AS (
            SELECT target_key,
                   network_profile,
                   min(created_at) AS first_created_at,
                   bool_and(status = 'CANCELLED') AS all_cancelled,
                   max(ended_at) AS last_ended_at,
                   (array_agg(campaign_id ORDER BY created_at DESC, campaign_id DESC))[1] AS latest_campaign_id
              FROM legacy
             GROUP BY target_key, network_profile
             ORDER BY min(created_at), target_key, network_profile
        )
        SELECT g.target_key,
               g.network_profile,
               g.first_created_at,
               g.all_cancelled,
               g.last_ended_at,
               c.campaign_id AS latest_campaign_id,
               c.name,
               c.objective,
               c.scope_id,
               c.current_policy_version,
               c.labels,
               c.created_by,
               c.created_at
          FROM grouped g
          JOIN aegis.campaign c ON c.campaign_id = g.latest_campaign_id
    LOOP
        v_md5 := md5('project:' || grp.target_key || ':' || grp.network_profile);
        v_project_id := (
            substr(v_md5, 1, 12) || '7' ||
            substr(v_md5, 14, 3) || '8' ||
            substr(v_md5, 18, 15)
        )::uuid;

        SELECT ss.targets
          INTO v_targets
          FROM aegis.scope_snapshot ss
         WHERE ss.scope_id = grp.scope_id
           AND ss.campaign_id = grp.latest_campaign_id;

        IF v_targets IS NULL THEN
            v_targets := '{}'::jsonb;
        END IF;
        v_targets_hash := encode(sha256(convert_to(v_targets::text, 'UTF8')), 'hex');

        SELECT ps.policy, ps.policy_hash
          INTO v_policy, v_policy_hash
          FROM aegis.policy_snapshot ps
         WHERE ps.campaign_id = grp.latest_campaign_id
           AND ps.policy_version = grp.current_policy_version;

        INSERT INTO aegis.project (
            project_id, name, objective, status,
            current_target_version, current_policy_version, current_schedule_version,
            on_expiry, labels, created_by, created_at,
            closed_at, closed_by
        ) VALUES (
            v_project_id,
            left(btrim(grp.name), 180),
            grp.objective,
            CASE WHEN grp.all_cancelled THEN 'CLOSED' ELSE 'ACTIVE' END,
            1,
            1,
            NULL,
            'skip_new_runs',
            grp.labels,
            grp.created_by,
            grp.first_created_at,
            CASE WHEN grp.all_cancelled THEN COALESCE(grp.last_ended_at, now()) ELSE NULL END,
            CASE WHEN grp.all_cancelled THEN '{"kind":"module","id":"M01"}'::jsonb ELSE NULL END
        )
        ON CONFLICT (project_id) DO NOTHING;

        INSERT INTO aegis.project_target_version (
            project_id, version, targets, targets_hash, created_by, created_at
        ) VALUES (
            v_project_id, 1, v_targets, v_targets_hash, grp.created_by, grp.first_created_at
        )
        ON CONFLICT (project_id, version) DO NOTHING;

        INSERT INTO aegis.project_target (
            target_id, project_id, version, kind, raw_value, canonical_key
        )
        SELECT gen_random_uuid(), v_project_id, 1, t.kind, t.raw_value, t.canonical_key
          FROM aegis.campaign_target t
         WHERE t.scope_id = grp.scope_id
           AND NOT EXISTS (
               SELECT 1 FROM aegis.project_target pt
                WHERE pt.project_id = v_project_id AND pt.version = 1
           );

        INSERT INTO aegis.project_policy (
            project_id, version, policy, policy_hash, created_by, created_at
        ) VALUES (
            v_project_id, 1, v_policy, v_policy_hash, grp.created_by, grp.first_created_at
        )
        ON CONFLICT (project_id, version) DO NOTHING;

        INSERT INTO aegis.project_status_change (
            project_id, seq, from_status, to_status, reason, actor, trace_id, created_at
        ) VALUES (
            v_project_id, 1, NULL, 'ACTIVE', 'backfill_cutover',
            '{"kind":"module","id":"M01"}'::jsonb,
            '00000000000000000000000000000000',
            grp.first_created_at
        )
        ON CONFLICT (project_id, seq) DO NOTHING;

        IF grp.all_cancelled THEN
            INSERT INTO aegis.project_status_change (
                project_id, seq, from_status, to_status, reason, actor, trace_id, created_at
            ) VALUES (
                v_project_id, 2, 'ACTIVE', 'CLOSED', 'backfill_cutover',
                '{"kind":"module","id":"M01"}'::jsonb,
                '00000000000000000000000000000000',
                COALESCE(grp.last_ended_at, now())
            )
            ON CONFLICT (project_id, seq) DO NOTHING;
        END IF;
    END LOOP;
END $$;

ALTER TABLE aegis.campaign DISABLE TRIGGER cols_only;

UPDATE aegis.campaign c
   SET project_id = (
           substr(m.v_md5, 1, 12) || '7' ||
           substr(m.v_md5, 14, 3) || '8' ||
           substr(m.v_md5, 18, 15)
       )::uuid,
       project_target_version = COALESCE(c.project_target_version, 1),
       trigger = COALESCE(c.trigger, 'manual')
  FROM (
      SELECT c2.campaign_id,
             md5(
                 'project:' ||
                 COALESCE(
                     (SELECT string_agg(
                                 t.kind || ':' || COALESCE(t.canonical_key, t.raw_value),
                                 '|' ORDER BY t.kind, COALESCE(t.canonical_key, t.raw_value)
                             )
                        FROM aegis.campaign_target t
                       WHERE t.scope_id = c2.scope_id),
                     'scope:' || c2.scope_id::text
                 ) || ':' || COALESCE(ps.policy->>'network_profile', 'unknown')
             ) AS v_md5
        FROM aegis.campaign c2
        JOIN aegis.policy_snapshot ps
          ON ps.campaign_id = c2.campaign_id
         AND ps.policy_version = c2.current_policy_version
       WHERE c2.project_id IS NULL
  ) m
 WHERE c.campaign_id = m.campaign_id;

ALTER TABLE aegis.campaign ENABLE TRIGGER cols_only;

ALTER TABLE aegis.campaign
    ALTER COLUMN project_id SET NOT NULL,
    ALTER COLUMN project_target_version SET NOT NULL,
    ALTER COLUMN trigger SET NOT NULL;

DROP INDEX aegis.campaign_one_open_per_project;
CREATE UNIQUE INDEX campaign_one_open_per_project
    ON aegis.campaign (project_id)
    WHERE status IN ('CREATED', 'RUNNING', 'WAITING', 'PAUSED');

COMMIT;

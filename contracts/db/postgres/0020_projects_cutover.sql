-- Cutover to Project-over-Campaign (item 297 PR B / OQ-4):
--   1. Backfill legacy campaigns without project_id into canonical projects grouped by
--      canonical target set, copying their latest target set and policy snapshot.
--   2. Enforce NOT NULL on campaign.project_id, campaign.project_target_version, campaign.trigger.
--   3. Replace campaign_one_open_per_project partial index without the IS NOT NULL predicate.

ALTER TABLE aegis.campaign DISABLE TRIGGER cols_only;

DO $$
DECLARE
    grp RECORD;
    v_project_id uuid;
    v_md5 text;
    v_targets jsonb;
    v_targets_hash char(64);
    v_policy jsonb;
    v_policy_hash char(64);
BEGIN
    FOR grp IN
        WITH legacy AS (
            SELECT c.campaign_id,
                   c.name,
                   c.objective,
                   c.scope_id,
                   c.current_policy_version,
                   c.labels,
                   c.created_by,
                   c.created_at,
                   COALESCE(
                       (SELECT string_agg(
                                   t.kind || ':' || COALESCE(t.canonical_key, t.raw_value),
                                   '|' ORDER BY t.kind, COALESCE(t.canonical_key, t.raw_value)
                               )
                          FROM aegis.campaign_target t
                         WHERE t.scope_id = c.scope_id),
                       'scope:' || c.scope_id::text
                   ) AS target_key
              FROM aegis.campaign c
             WHERE c.project_id IS NULL
        ),
        grouped AS (
            SELECT target_key,
                   min(created_at) AS first_created_at,
                   (array_agg(campaign_id ORDER BY created_at DESC, campaign_id DESC))[1] AS latest_campaign_id
              FROM legacy
             GROUP BY target_key
             ORDER BY min(created_at), target_key
        )
        SELECT g.target_key,
               g.first_created_at,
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
        v_md5 := md5('project:' || grp.target_key);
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
            on_expiry, labels, created_by, created_at
        ) VALUES (
            v_project_id,
            left(btrim(grp.name), 180),
            grp.objective,
            'ACTIVE',
            1,
            1,
            NULL,
            'skip_new_runs',
            grp.labels,
            grp.created_by,
            grp.first_created_at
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

        -- Close any older open legacy campaigns in the same canonical project so
        -- campaign_one_open_per_project holds unconditionally.
        WITH ranked_open AS (
            SELECT c.campaign_id,
                   row_number() OVER (ORDER BY c.created_at DESC, c.campaign_id DESC) AS rn
              FROM aegis.campaign c
             WHERE c.project_id IS NULL
               AND c.status IN ('RUNNING', 'PAUSED')
               AND COALESCE(
                       (SELECT string_agg(
                                   t.kind || ':' || COALESCE(t.canonical_key, t.raw_value),
                                   '|' ORDER BY t.kind, COALESCE(t.canonical_key, t.raw_value)
                               )
                          FROM aegis.campaign_target t
                         WHERE t.scope_id = c.scope_id),
                       'scope:' || c.scope_id::text
                   ) = grp.target_key
        )
        UPDATE aegis.campaign c
           SET status = 'CANCELLED',
               status_reason = COALESCE(c.status_reason, 'cutover_closed'),
               ended_at = COALESCE(c.ended_at, now())
          FROM ranked_open ro
         WHERE c.campaign_id = ro.campaign_id
           AND ro.rn > 1;

        UPDATE aegis.campaign c
           SET project_id = v_project_id,
               project_target_version = COALESCE(c.project_target_version, 1),
               trigger = COALESCE(c.trigger, 'manual')
         WHERE c.project_id IS NULL
           AND COALESCE(
                   (SELECT string_agg(
                               t.kind || ':' || COALESCE(t.canonical_key, t.raw_value),
                               '|' ORDER BY t.kind, COALESCE(t.canonical_key, t.raw_value)
                           )
                      FROM aegis.campaign_target t
                     WHERE t.scope_id = c.scope_id),
                   'scope:' || c.scope_id::text
               ) = grp.target_key;
    END LOOP;
END $$;

ALTER TABLE aegis.campaign ENABLE TRIGGER cols_only;

ALTER TABLE aegis.campaign
    ALTER COLUMN project_id SET NOT NULL,
    ALTER COLUMN project_target_version SET NOT NULL,
    ALTER COLUMN trigger SET NOT NULL;

DROP INDEX aegis.campaign_one_open_per_project;
CREATE UNIQUE INDEX campaign_one_open_per_project
    ON aegis.campaign (project_id)
    WHERE status IN ('RUNNING', 'PAUSED');

-- 0019_projects.sql (item 297, 2026-12-10)
--
-- Long-lived Project over single-run Campaign:
--   * aegis.project: owns current state (ACTIVE/PAUSED/CLOSED), current target/policy/schedule
--     version pointers, and on_expiry action ('skip_new_runs' | 'cancel_active', OQ-3).
--   * aegis.project_target_version + aegis.project_target: versioned, editable target sets (OQ-1=B).
--   * aegis.project_policy: append-only RoE template versions.
--   * aegis.project_schedule: append-only schedule versions (spec NULL = disabled).
--   * aegis.project_status_change: append-only status audit trail.
--   * aegis.project_fire: idempotent per-(project_id, scheduled_for) schedule fire ledger.
--   * aegis.campaign: gains project_id, project_target_version, trigger, scheduled_for, plus the
--     partial unique index enforcing at most one open campaign per project. (project_id remains
--     nullable in this contract-first slice so existing campaign callers stay green until the
--     M01/M26 cutover PRs land.)

BEGIN;

CREATE OR REPLACE FUNCTION aegis.is_roe_authorization(v jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'aegis', 'pg_temp'
    AS $$
  SELECT CASE
    WHEN v IS NULL OR jsonb_typeof(v) <> 'object' THEN false
    WHEN EXISTS (SELECT 1 FROM jsonb_object_keys(v) k
                  WHERE k NOT IN ('owner','reference','date','valid_until','authorized_suffixes')) THEN false
    WHEN v->'owner' IS NULL OR jsonb_typeof(v->'owner') <> 'string'
         OR length(btrim(v->>'owner')) NOT BETWEEN 1 AND 200 THEN false
    WHEN v->'reference' IS NULL OR jsonb_typeof(v->'reference') <> 'string'
         OR length(btrim(v->>'reference')) NOT BETWEEN 3 AND 300 THEN false
    WHEN v->'date' IS NULL OR jsonb_typeof(v->'date') <> 'string'
         OR (v->>'date') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' THEN false
    WHEN v ? 'valid_until' AND (
         jsonb_typeof(v->'valid_until') <> 'string'
         OR (v->>'valid_until') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') THEN false
    WHEN jsonb_typeof(v->'authorized_suffixes') <> 'array'
         OR jsonb_array_length(v->'authorized_suffixes') < 1 THEN false
    WHEN NOT aegis.is_json_strings(v->'authorized_suffixes', 100, NULL, 1) THEN false
    ELSE true
  END
$$;

COMMENT ON FUNCTION aegis.is_roe_authorization(jsonb) IS
  'Kiểm tra object authorization của roe-policy.v2 (owner, reference, date, optional valid_until, authorized_suffixes).';

CREATE OR REPLACE FUNCTION aegis.is_project_schedule_v2(v jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'aegis', 'pg_temp'
    AS $$
  SELECT CASE
    WHEN v IS NULL OR jsonb_typeof(v) <> 'object' THEN false
    WHEN EXISTS (SELECT 1 FROM jsonb_object_keys(v) k
                  WHERE k NOT IN ('kind','timezone','every_minutes','at','days_of_week')) THEN false
    WHEN NOT (v ? 'kind')
         OR jsonb_typeof(v->'kind') <> 'string'
         OR (v->>'kind') NOT IN ('interval', 'daily', 'weekly') THEN false
    WHEN v ? 'timezone' AND (
         jsonb_typeof(v->'timezone') <> 'string'
         OR length(btrim(v->>'timezone')) < 1) THEN false
    WHEN (v->>'kind') = 'interval' THEN
         (v ? 'every_minutes')
         AND aegis.is_json_int(v->'every_minutes', 15, 10080)
         AND NOT (v ? 'at')
         AND NOT (v ? 'days_of_week')
    WHEN (v->>'kind') = 'daily' THEN
         (v ? 'at')
         AND jsonb_typeof(v->'at') = 'string'
         AND (v->>'at') ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'
         AND NOT (v ? 'every_minutes')
         AND NOT (v ? 'days_of_week')
    WHEN (v->>'kind') = 'weekly' THEN
         (v ? 'at')
         AND jsonb_typeof(v->'at') = 'string'
         AND (v->>'at') ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'
         AND (v ? 'days_of_week')
         AND jsonb_typeof(v->'days_of_week') = 'array'
         AND jsonb_array_length(v->'days_of_week') BETWEEN 1 AND 7
         AND NOT (v ? 'every_minutes')
         AND NOT EXISTS (
             SELECT 1 FROM jsonb_array_elements(v->'days_of_week') elem
             WHERE NOT aegis.is_json_int(elem, 1, 7)
         )
    ELSE false
  END
$$;

CREATE TABLE aegis.project (
    project_id uuid PRIMARY KEY,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 180),
    objective text NOT NULL CHECK (length(btrim(objective)) BETWEEN 1 AND 4000),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'PAUSED', 'CLOSED')),
    status_reason text,
    current_target_version integer NOT NULL DEFAULT 1 CHECK (current_target_version >= 1),
    current_policy_version integer NOT NULL DEFAULT 1 CHECK (current_policy_version >= 1),
    current_schedule_version integer CHECK (current_schedule_version IS NULL OR current_schedule_version >= 1),
    on_expiry text NOT NULL DEFAULT 'skip_new_runs' CHECK (on_expiry IN ('skip_new_runs', 'cancel_active')),
    labels jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(labels) = 'object'),
    created_by jsonb NOT NULL CHECK (aegis.is_actor(created_by)),
    created_at timestamptz NOT NULL DEFAULT now(),
    closed_at timestamptz,
    closed_by jsonb CHECK (closed_by IS NULL OR aegis.is_actor(closed_by)),
    CONSTRAINT project_closed_fields_check CHECK (
        (status = 'CLOSED') = (closed_at IS NOT NULL AND closed_by IS NOT NULL)
    )
);

CREATE TABLE aegis.project_target_version (
    project_id uuid NOT NULL REFERENCES aegis.project(project_id),
    version integer NOT NULL CHECK (version >= 1),
    targets jsonb NOT NULL,
    targets_hash char(64) NOT NULL CHECK (targets_hash ~ '^[0-9a-f]{64}$'),
    created_by jsonb NOT NULL CHECK (aegis.is_actor(created_by)),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, version)
);

CREATE TABLE aegis.project_target (
    target_id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    version integer NOT NULL,
    kind text NOT NULL CHECK (kind IN ('domain', 'ip', 'cidr', 'url', 'email', 'keyword', 'oci_image')),
    raw_value text NOT NULL CHECK (length(raw_value) >= 1),
    canonical_key text CHECK (canonical_key IS NULL OR length(canonical_key) BETWEEN 3 AND 2048),
    FOREIGN KEY (project_id, version) REFERENCES aegis.project_target_version(project_id, version)
);

CREATE INDEX project_target_version_idx ON aegis.project_target (project_id, version);

CREATE TABLE aegis.project_policy (
    project_id uuid NOT NULL REFERENCES aegis.project(project_id),
    version integer NOT NULL CHECK (version >= 1),
    policy jsonb NOT NULL CHECK (aegis.is_roe_policy_v2(policy)),
    policy_hash char(64) NOT NULL CHECK (policy_hash ~ '^[0-9a-f]{64}$'),
    created_by jsonb NOT NULL CHECK (aegis.is_actor(created_by)),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, version)
);

CREATE TABLE aegis.project_schedule (
    project_id uuid NOT NULL REFERENCES aegis.project(project_id),
    version integer NOT NULL CHECK (version >= 1),
    spec jsonb CHECK (spec IS NULL OR aegis.is_project_schedule_v2(spec)),
    created_by jsonb NOT NULL CHECK (aegis.is_actor(created_by)),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, version)
);

ALTER TABLE aegis.project
    ADD CONSTRAINT project_current_target_fk
        FOREIGN KEY (project_id, current_target_version)
        REFERENCES aegis.project_target_version(project_id, version)
        DEFERRABLE INITIALLY DEFERRED,
    ADD CONSTRAINT project_current_policy_fk
        FOREIGN KEY (project_id, current_policy_version)
        REFERENCES aegis.project_policy(project_id, version)
        DEFERRABLE INITIALLY DEFERRED,
    ADD CONSTRAINT project_current_schedule_fk
        FOREIGN KEY (project_id, current_schedule_version)
        REFERENCES aegis.project_schedule(project_id, version)
        DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE aegis.project_status_change (
    project_id uuid NOT NULL REFERENCES aegis.project(project_id),
    seq integer NOT NULL CHECK (seq >= 1),
    from_status text CHECK (from_status IS NULL OR from_status IN ('ACTIVE', 'PAUSED', 'CLOSED')),
    to_status text NOT NULL CHECK (to_status IN ('ACTIVE', 'PAUSED', 'CLOSED')),
    reason text NOT NULL,
    actor jsonb NOT NULL CHECK (aegis.is_actor(actor)),
    trace_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, seq)
);

CREATE TABLE aegis.project_fire (
    project_id uuid NOT NULL REFERENCES aegis.project(project_id),
    scheduled_for timestamptz NOT NULL,
    schedule_version integer NOT NULL CHECK (schedule_version >= 1),
    outcome text NOT NULL CHECK (outcome IN ('created', 'skipped')),
    reason text CHECK (
        reason IS NULL
        OR reason IN ('overlap', 'missed', 'authorization_expired', 'authorization_denied', 'policy_invalid')
    ),
    campaign_id uuid REFERENCES aegis.campaign(campaign_id),
    blocking_campaign_id uuid REFERENCES aegis.campaign(campaign_id),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, scheduled_for),
    CONSTRAINT project_fire_outcome_fields_check CHECK (
        (outcome = 'created' AND campaign_id IS NOT NULL AND reason IS NULL)
        OR (outcome = 'skipped' AND campaign_id IS NULL AND reason IS NOT NULL)
    )
);

CREATE OR REPLACE FUNCTION aegis.forbid_project_reopen() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'aegis', 'pg_temp'
    AS $$
BEGIN
  IF OLD.status = 'CLOSED' AND NEW.status <> 'CLOSED' THEN
    RAISE EXCEPTION 'project % is CLOSED and cannot transition to %', OLD.project_id, NEW.status
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$$;

SELECT aegis.protect('aegis.project'::regclass, false);
CREATE TRIGGER project_no_reopen
    BEFORE UPDATE ON aegis.project
    FOR EACH ROW
    EXECUTE FUNCTION aegis.forbid_project_reopen();
CREATE TRIGGER cols_only
    BEFORE UPDATE ON aegis.project
    FOR EACH ROW
    EXECUTE FUNCTION aegis.forbid_value_update(
        'name',
        'status',
        'status_reason',
        'current_target_version',
        'current_policy_version',
        'current_schedule_version',
        'on_expiry',
        'labels',
        'closed_at',
        'closed_by'
    );

SELECT aegis.protect('aegis.project_target_version'::regclass, true);
SELECT aegis.protect('aegis.project_target'::regclass, true);
SELECT aegis.protect('aegis.project_policy'::regclass, true);
SELECT aegis.protect('aegis.project_schedule'::regclass, true);
SELECT aegis.protect('aegis.project_status_change'::regclass, true);
SELECT aegis.protect('aegis.project_fire'::regclass, true);

ALTER TABLE aegis.campaign
    ADD COLUMN project_id uuid REFERENCES aegis.project(project_id),
    ADD COLUMN project_target_version integer CHECK (project_target_version IS NULL OR project_target_version >= 1),
    ADD COLUMN trigger text CHECK (trigger IS NULL OR trigger IN ('manual', 'schedule')),
    ADD COLUMN scheduled_for timestamptz,
    ADD CONSTRAINT campaign_project_campaign_unique UNIQUE (project_id, campaign_id),
    ADD CONSTRAINT campaign_project_target_version_fk
        FOREIGN KEY (project_id, project_target_version)
        REFERENCES aegis.project_target_version(project_id, version);

ALTER TABLE aegis.project_fire
    ADD CONSTRAINT project_fire_schedule_fk
        FOREIGN KEY (project_id, schedule_version)
        REFERENCES aegis.project_schedule(project_id, version),
    ADD CONSTRAINT project_fire_campaign_project_fk
        FOREIGN KEY (project_id, campaign_id)
        REFERENCES aegis.campaign(project_id, campaign_id);

CREATE UNIQUE INDEX campaign_one_open_per_project
    ON aegis.campaign (project_id)
    WHERE project_id IS NOT NULL AND status IN ('CREATED', 'RUNNING', 'WAITING', 'PAUSED');

CREATE INDEX campaign_project_created_idx
    ON aegis.campaign (project_id, created_at, campaign_id)
    WHERE project_id IS NOT NULL;

COMMIT;

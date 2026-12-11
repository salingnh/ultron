BEGIN;

-- Match the application lock order. Stabilize current pointers before evaluating the preflight.
LOCK TABLE aegis.project, aegis.campaign IN SHARE ROW EXCLUSIVE MODE;

CREATE TEMP TABLE roe_host_cutover_plan ON COMMIT DROP AS
-- BEGIN READ-ONLY PREFLIGHT
WITH policies AS (
    SELECT 'project' AS owner_kind, p.project_id AS owner_id, pp.version::text AS old_version,
           pp.policy
      FROM aegis.project p
      JOIN aegis.project_policy pp
        ON pp.project_id = p.project_id AND pp.version = p.current_policy_version
     WHERE pp.policy ? 'target_denylist'
    UNION ALL
    SELECT 'campaign', c.campaign_id, ps.policy_version, ps.policy
      FROM aegis.campaign c
      JOIN aegis.policy_snapshot ps ON ps.policy_version = c.current_policy_version
     WHERE c.status IN ('CREATED', 'RUNNING', 'WAITING', 'PAUSED')
       AND ps.policy ? 'target_denylist'
),
entries AS (
    SELECT p.owner_kind, p.owner_id, p.old_version, e.*
      FROM policies p
     CROSS JOIN LATERAL (
         SELECT raw, true AS legacy
           FROM jsonb_array_elements_text(p.policy->'target_denylist') AS legacy(raw)
         UNION ALL
         SELECT raw, false
           FROM jsonb_array_elements_text(coalesce(p.policy #> '{scope_exclusions,hosts}', '[]'))
                AS structured(raw)
     ) e
),
-- Reuse each parsed value. Inlining nested casts and CASE expressions into both aggregate
-- branches greatly increases planner/JIT work even on a tiny policy set.
spellings AS MATERIALIZED (
    SELECT *, CASE WHEN legacy THEN
        rtrim(lower(regexp_replace(raw, '^[[:space:]]+|[[:space:]]+$', '', 'g') COLLATE "C"), '.')
        ELSE rtrim(lower(raw COLLATE "C"), '.') END AS name
      FROM entries
),
addresses AS (
    SELECT *, CASE WHEN legacy AND left(name, 3) = 'ip:' AND position('/' IN name) = 0
                   THEN substr(name, 4) ELSE name END AS address
      FROM spellings
),
dotted_masks AS MATERIALIZED (
    SELECT *, CASE
        WHEN address ~ '^([0-9]|[1-9][0-9]{1,2})(\.([0-9]|[1-9][0-9]{1,2})){3}/([0-9]|[1-9][0-9]{1,2})(\.([0-9]|[1-9][0-9]{1,2})){3}$'
         AND pg_input_is_valid(split_part(address, '/', 2), 'inet')
        THEN ((split_part(address, '/', 2)::inet - '0.0.0.0'::inet)::bit(32))::text
        END AS mask_bits
      FROM addresses
),
numeric_prefixes AS MATERIALIZED (
    SELECT *, CASE
        WHEN mask_bits ~ '^1*0*$' THEN split_part(address, '/', 1) || '/' ||
                                      length(rtrim(mask_bits, '0'))
        WHEN mask_bits ~ '^0+1+$' THEN split_part(address, '/', 1) || '/' ||
                                      length(rtrim(mask_bits, '1'))
        ELSE address END AS numeric_address
      FROM dotted_masks
),
parsed AS MATERIALIZED (
    SELECT *, CASE
        WHEN numeric_address ~ '^([0-9]|[1-9][0-9]{1,2})(\.([0-9]|[1-9][0-9]{1,2})){3}(/[0-9]+)?$'
          OR (numeric_address ~ '^[a-f0-9:.]+(/[0-9]+)?$' AND position(':' IN numeric_address) > 0)
        THEN CASE WHEN pg_input_is_valid(numeric_address, 'inet') THEN numeric_address::inet END
        END AS ip
      FROM numeric_prefixes
),
normalized AS MATERIALIZED (
    SELECT *, CASE WHEN family(ip) = 6 AND ip <<= '::ffff:0:0/96'::inet
                   THEN set_masklen(
                       '0.0.0.0'::inet + (network(ip)::inet - '::ffff:0:0'::inet),
                       masklen(ip) - 96
                   )
                   ELSE ip END AS normalized_ip,
           name ~ '^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'
               AND length(name) <= 253 AS ascii_domain
      FROM parsed
),
rules AS MATERIALIZED (
    SELECT *, CASE
        WHEN normalized_ip IS NOT NULL THEN ARRAY[
            CASE WHEN masklen(normalized_ip) = CASE family(normalized_ip) WHEN 4 THEN 32 ELSE 128 END
                 THEN host(normalized_ip) ELSE network(normalized_ip)::text END]
        -- Existing structured entries already went through the contract validator. Keep their
        -- meaning, including accepted IDNA inputs, when no numeric normalization applies.
        WHEN NOT legacy AND octet_length(raw) = length(raw) THEN ARRAY[name]
        WHEN NOT legacy THEN ARRAY[raw]
        WHEN ascii_domain THEN ARRAY[name, '*.' || name]
        ELSE ARRAY[]::text[]
        END AS hosts
      FROM normalized
),
converted AS (
    SELECT owner_kind, owner_id, old_version,
           coalesce(array_agg(DISTINCT entry COLLATE "C" ORDER BY entry COLLATE "C")
                    FILTER (WHERE entry IS NOT NULL), ARRAY[]::text[]) AS hosts,
           coalesce(jsonb_agg(DISTINCT jsonb_build_object(
               'entry', raw,
               'reason', CASE WHEN octet_length(raw) <> length(raw)
                              THEN 'legacy_unicode_requires_ascii_a_label'
                              ELSE 'unrepresentable_legacy_entry' END
           )) FILTER (WHERE cardinality(rules.hosts) = 0), '[]') AS issues
      FROM rules
      LEFT JOIN LATERAL unnest(rules.hosts) AS host(entry) ON true
     GROUP BY owner_kind, owner_id, old_version
)
SELECT p.owner_kind, p.owner_id, p.old_version,
       (p.policy - 'target_denylist') || jsonb_build_object(
           'scope_exclusions', coalesce(p.policy->'scope_exclusions', '{}')
               || jsonb_build_object('hosts', to_jsonb(coalesce(c.hosts, ARRAY[]::text[])))
       ) AS new_policy,
       coalesce(c.issues, '[]') ||
       CASE WHEN cardinality(c.hosts) > 1000 THEN
           jsonb_build_array(jsonb_build_object('reason', 'hosts_cap_exceeded',
                                                'count', cardinality(c.hosts), 'limit', 1000))
           ELSE '[]' END AS issues
  FROM policies p
  LEFT JOIN converted c USING (owner_kind, owner_id, old_version)
-- END READ-ONLY PREFLIGHT
;

DO $$
DECLARE problems jsonb;
BEGIN
  SELECT jsonb_agg(jsonb_build_object(
      'kind', owner_kind, 'id', owner_id, 'policy_version', old_version, 'issues', issues
  ) ORDER BY owner_kind, owner_id)
    INTO problems
    FROM pg_temp.roe_host_cutover_plan WHERE issues <> '[]';
  IF problems IS NOT NULL THEN
      RAISE EXCEPTION '0027 RoE host exclusion preflight failed'
          USING ERRCODE = 'check_violation', DETAIL = problems::text;
  END IF;
END $$;

-- Keep the historical structural predicate for stored snapshots and signed/replayed jobs.
-- Reject the retired field on every newly inserted policy version.
CREATE FUNCTION aegis.require_writable_roe_policy() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'aegis', 'pg_temp'
    AS $$
BEGIN
  IF NEW.policy ? 'target_denylist' OR NOT aegis.is_roe_policy_v2(NEW.policy) THEN
      RAISE EXCEPTION 'new RoE policy must use scope_exclusions for host exclusions'
          USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER writable_roe_policy BEFORE INSERT ON aegis.project_policy
    FOR EACH ROW EXECUTE FUNCTION aegis.require_writable_roe_policy();
CREATE TRIGGER writable_roe_policy BEFORE INSERT ON aegis.policy_snapshot
    FOR EACH ROW EXECUTE FUNCTION aegis.require_writable_roe_policy();

-- Project policy hashes use compact, sorted, UTF-8 JSON; campaign hashes use JSONB text.
-- Scale in JSONB text determines whether the application decodes a stored number as a float.
CREATE FUNCTION pg_temp.project_policy_canonical_json(value jsonb) RETURNS text
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'aegis', 'pg_temp'
    SET extra_float_digits TO '3'
    AS $$
  SELECT CASE jsonb_typeof(value)
    WHEN 'object' THEN (
        SELECT '{' || coalesce(string_agg(to_json(key)::text || ':' ||
            pg_temp.project_policy_canonical_json(obj.value), ',' ORDER BY key COLLATE "C"), '') || '}'
        FROM jsonb_each(value) AS obj
    )
    WHEN 'array' THEN (
        SELECT '[' || coalesce(string_agg(pg_temp.project_policy_canonical_json(elem.value), ','
                       ORDER BY ord), '') || ']'
        FROM jsonb_array_elements(value) WITH ORDINALITY AS elem(value, ord)
    )
    WHEN 'number' THEN CASE WHEN position('.' IN value::text) > 0 THEN (
        SELECT CASE WHEN rendered ~ '[.e]' THEN rendered ELSE rendered || '.0' END
          FROM (SELECT (value::text::double precision)::text AS rendered) n
    ) ELSE value::text END
    ELSE value::text
  END
$$;

DO $$
DECLARE entry record;
DECLARE next_version text;
DECLARE project_version integer;
DECLARE actor constant jsonb := '{"kind":"module","id":"M01"}';
BEGIN
  FOR entry IN SELECT * FROM pg_temp.roe_host_cutover_plan ORDER BY owner_kind DESC, owner_id LOOP
    IF entry.owner_kind = 'project' THEN
      SELECT max(version) + 1 INTO project_version
        FROM aegis.project_policy WHERE project_id = entry.owner_id;
      INSERT INTO aegis.project_policy (project_id, version, policy, policy_hash, created_by)
        VALUES (entry.owner_id, project_version, entry.new_policy,
                encode(sha256(convert_to(pg_temp.project_policy_canonical_json(entry.new_policy),
                                         'UTF8')), 'hex'), actor);
      UPDATE aegis.project SET current_policy_version = project_version
       WHERE project_id = entry.owner_id;
      INSERT INTO aegis.audit_log (actor, action, details, trace_id)
        VALUES (actor, 'project.policy.update', jsonb_build_object(
                  'project_id', entry.owner_id, 'previous_policy_version', entry.old_version::int,
                  'policy_version', project_version, 'reason', '0027_roe_host_cutover'
                ), replace(gen_random_uuid()::text, '-', ''));
    ELSE
      next_version := aegis.next_policy_version();
      INSERT INTO aegis.policy_snapshot (policy_version, campaign_id, policy, policy_hash, created_by)
        VALUES (next_version, entry.owner_id, entry.new_policy, aegis.policy_hash(entry.new_policy),
                actor);
      UPDATE aegis.campaign SET current_policy_version = next_version
       WHERE campaign_id = entry.owner_id;
      INSERT INTO aegis.audit_log (actor, action, campaign_id, policy_version, details, trace_id)
        VALUES (actor, 'campaign.policy_adopt', entry.owner_id, next_version, jsonb_build_object(
                  'previous_policy_version', entry.old_version, 'policy_version', next_version,
                  'reason', '0027_roe_host_cutover'
                ), replace(gen_random_uuid()::text, '-', ''));
    END IF;
  END LOOP;
END $$;

DROP FUNCTION pg_temp.project_policy_canonical_json(jsonb);

COMMIT;

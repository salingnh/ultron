BEGIN;

-- The database checks structure; contracts/validation.py validates host and path syntax.
CREATE FUNCTION aegis.is_scope_exclusions(rules jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'aegis', 'pg_temp'
    AS $$
  SELECT CASE
    WHEN jsonb_typeof(rules) <> 'object' THEN false
    WHEN (rules - 'hosts' - 'url_paths') <> '{}'::jsonb THEN false
    WHEN rules ? 'hosts'
         AND NOT aegis.is_json_strings(rules->'hosts', 1000, NULL, 1) THEN false
    WHEN NOT rules ? 'url_paths' THEN true
    WHEN jsonb_typeof(rules->'url_paths') <> 'array' THEN false
    WHEN jsonb_array_length(rules->'url_paths') > 1000 THEN false
    ELSE NOT EXISTS (
      SELECT 1 FROM jsonb_array_elements(rules->'url_paths') AS path(rule)
      WHERE jsonb_typeof(rule) <> 'object'
         OR (rule - 'host' - 'prefix') <> '{}'::jsonb
         OR jsonb_typeof(rule->'prefix') IS DISTINCT FROM 'string'
         OR rule->>'prefix' NOT LIKE '/%'
         OR length(rule->>'prefix') > 2048
         OR (rule ? 'host' AND (jsonb_typeof(rule->'host') <> 'string'
                                OR length(rule->>'host') NOT BETWEEN 1 AND 253))
    )
  END
$$;

CREATE OR REPLACE FUNCTION aegis.is_roe_policy_v2(policy jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'aegis', 'pg_temp'
    AS $_$
  SELECT CASE
    WHEN jsonb_typeof(policy) <> 'object' THEN false
    WHEN EXISTS (SELECT 1 FROM jsonb_object_keys(policy) k WHERE k NOT IN (
      'target_denylist','max_parallel_jobs','max_duration_hours','rate_limits',
      'budget','capability_denylist','network_profile','authorization','scope_exclusions')) THEN false
    WHEN NOT aegis.is_json_int(policy->'max_parallel_jobs', 1, 50) THEN false
    WHEN NOT aegis.is_json_int(policy->'max_duration_hours', 1, 168) THEN false
    WHEN policy ? 'network_profile'
         AND NOT (jsonb_typeof(policy->'network_profile') = 'string'
                  AND policy->>'network_profile' IN ('lab', 'internet')) THEN false
    WHEN policy ? 'authorization'
         AND NOT aegis.is_roe_authorization(policy->'authorization') THEN false
    WHEN (NOT policy ? 'network_profile' OR policy->>'network_profile' = 'internet')
         AND NOT policy ? 'authorization' THEN false
    WHEN policy ? 'target_denylist'
         AND NOT aegis.is_json_strings(policy->'target_denylist', 10000, NULL, 1) THEN false
    WHEN policy ? 'scope_exclusions'
         AND NOT aegis.is_scope_exclusions(policy->'scope_exclusions') THEN false
    WHEN policy ? 'rate_limits' AND NOT aegis.is_rate_limits(policy->'rate_limits') THEN false
    WHEN policy ? 'budget' AND NOT aegis.is_budget(policy->'budget') THEN false
    WHEN policy ? 'capability_denylist'
         AND NOT aegis.is_json_strings(policy->'capability_denylist', NULL,
                                       '^[a-z][a-z0-9]*\.[a-z][a-z0-9_]*$', 1) THEN false
    ELSE true
  END
$_$;

-- Keep discovery scope as historical evidence for each campaign/asset/policy tuple.
CREATE TABLE aegis.asset_scope_exclusion (
    asset_id uuid NOT NULL,
    campaign_id uuid NOT NULL,
    policy_version text NOT NULL REFERENCES aegis.policy_snapshot(policy_version),
    job_id uuid NOT NULL REFERENCES aegis.scan_job(job_id),
    reason text NOT NULL CHECK (reason = 'TARGET_EXCLUDED'),
    PRIMARY KEY (asset_id, campaign_id, policy_version),
    FOREIGN KEY (asset_id, campaign_id) REFERENCES aegis.asset_campaign(asset_id, campaign_id)
);

SELECT aegis.protect('aegis.asset_scope_exclusion'::regclass, true);

COMMIT;

-- 0017_agent_session_stop_reason.sql: the stop-reason vocabulary is a database rule, not a
-- convention a writer may miss. Everything is rolled back.
SET search_path = aegis, public;
BEGIN;
DO $$
DECLARE
  scope uuid := '01900000-0000-7000-8000-000000170001';
  camp  uuid := '01900000-0000-7000-8000-000000170002';
  allowed text[] := ARRAY['objective_met', 'no_new_evidence', 'budget_exhausted',
                          'step_limit', 'blocked', 'operator'];
  value text;
  refused int := 0;
BEGIN
  INSERT INTO project (project_id, name, objective, status, on_expiry, created_by)
    VALUES (camp, 'Session stop reason', '0017 fixture', 'ACTIVE', 'skip_new_runs', '{"kind":"operator","id":"fixture"}');
  INSERT INTO project_target_version (project_id, version, targets, targets_hash, created_by)
    VALUES (camp, 1, '{"domains":["stop-reason.example"]}', repeat('6', 64), '{"kind":"operator","id":"fixture"}');
  INSERT INTO project_policy (project_id, version, policy, policy_hash, created_by)
    VALUES (camp, 1, '{"network_profile":"lab","max_parallel_jobs":10,"max_duration_hours":168}', repeat('6', 64), '{"kind":"operator","id":"fixture"}');
  INSERT INTO policy_snapshot
    VALUES ('roe-17', camp, '{"network_profile":"lab","max_parallel_jobs":10,"max_duration_hours":168}',
            repeat('6', 64), '{"kind":"operator","id":"fixture"}');
  INSERT INTO scope_snapshot VALUES (scope, camp, '{"domains":["stop-reason.example"]}');
  INSERT INTO campaign (campaign_id, name, objective, current_policy_version, scope_id, created_by, project_id, project_target_version, trigger)
    VALUES (camp, 'Session stop reason', '0017 fixture', 'roe-17', scope,
            '{"kind":"operator","id":"fixture"}', camp, 1, 'manual');

  -- 1. Every value of the contract's enum is accepted.
  FOREACH value IN ARRAY allowed LOOP
    INSERT INTO agent_session
      (session_id, campaign_id, policy_version, revision_from, status, decision, stop_reason)
      VALUES (gen_random_uuid(), camp, 'roe-17', 0, 'FAILED', 'stop', value);
  END LOOP;
  IF (SELECT count(*) FROM agent_session WHERE campaign_id = camp) <> 6 THEN
    RAISE EXCEPTION 'the enum values were not all stored';
  END IF;

  -- 2. NULL stays valid: a running or waiting session has no stop reason yet.
  INSERT INTO agent_session
    (session_id, campaign_id, policy_version, revision_from, status)
    VALUES (gen_random_uuid(), camp, 'roe-17', 0, 'RUNNING');

  -- 3. The raw failure codes M20 used to write are refused now; the code belongs in
  --    severity_assessment, not in this column.
  FOREACH value IN ARRAY ARRAY['OUTPUT_INVALID', 'POLICY_DENIED', 'INTERNAL_ERROR',
                               'RATE_LIMITED', 'unexpected'] LOOP
    BEGIN
      INSERT INTO agent_session
        (session_id, campaign_id, policy_version, revision_from, status, decision, stop_reason)
        VALUES (gen_random_uuid(), camp, 'roe-17', 0, 'FAILED', 'stop', value);
    EXCEPTION WHEN check_violation THEN refused := refused + 1;
    END;
  END LOOP;
  IF refused <> 5 THEN
    RAISE EXCEPTION 'the stop-reason check accepted % of 5 off-vocabulary values', 5 - refused;
  END IF;

  RAISE NOTICE 'agent_session.stop_reason: contract vocabulary enforced, NULL allowed';
END $$;
ROLLBACK;

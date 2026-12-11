-- 0016_job_result_summary.sql: the summary is written with the receipt, is immutable after it, and
-- its shape is enforced by the column. Everything is rolled back.
SET search_path = aegis, public;
BEGIN;
DO $$
DECLARE
  scope uuid := '01900000-0000-7000-8000-0000000a0001';
  camp  uuid := '01900000-0000-7000-8000-0000000a0002';
  seed  uuid := '01900000-0000-7000-8000-0000000a0003';
  job   uuid := '01900000-0000-7000-8000-0000000a0004';
  first uuid := '01900000-0000-7000-8000-0000000a0005';
  second uuid := '01900000-0000-7000-8000-0000000a0006';
  summary jsonb := '{"counts":{"net.port_state":2,"http.technology":3},'
                   '"new_assets":{"service":2,"application":1},'
                   '"coverage":{"complete":true,"limitations":0},"quarantined":0}';
  refused int := 0;
BEGIN
  INSERT INTO project (project_id, name, objective, status, on_expiry, created_by)
    VALUES (camp, 'Result summary', '0016 fixture', 'ACTIVE', 'skip_new_runs', '{"kind":"operator","id":"fixture"}');
  INSERT INTO project_target_version (project_id, version, targets, targets_hash, created_by)
    VALUES (camp, 1, '{"domains":["summary.example"]}', repeat('6', 64), '{"kind":"operator","id":"fixture"}');
  INSERT INTO project_policy (project_id, version, policy, policy_hash, created_by)
    VALUES (camp, 1, '{"network_profile":"lab","max_parallel_jobs":10,"max_duration_hours":168}', repeat('6', 64), '{"kind":"operator","id":"fixture"}');
  INSERT INTO policy_snapshot
    VALUES ('roe-16', camp, '{"network_profile":"lab","max_parallel_jobs":10,"max_duration_hours":168}',
            repeat('6', 64), '{"kind":"operator","id":"fixture"}');
  INSERT INTO scope_snapshot VALUES (scope, camp, '{"domains":["summary.example"]}');
  INSERT INTO campaign (campaign_id, name, objective, current_policy_version, scope_id, created_by, project_id, project_target_version, trigger)
    VALUES (camp, 'Result summary', '0016 fixture', 'roe-16', scope,
            '{"kind":"operator","id":"fixture"}', camp, 1, 'manual');
  INSERT INTO campaign_target VALUES (seed, scope, 'domain', 'summary.example',
                                      'dns:summary.example');
  INSERT INTO policy_decision (decision_id, campaign_id, capability, provider, targets, input,
                               decision, rationale, requested_by, target_refs, policy_version,
                               scope_id, idempotency_key, trace_id)
    VALUES ('01900000-0000-7000-8000-0000000a0007', camp, 'dns.enumerate_subdomains', 'subfinder',
            '{dns:summary.example}', '{"targets":["summary.example"]}', 'approved',
            '0016 job', '{"kind":"operator","id":"fixture"}',
            jsonb_build_array(jsonb_build_object('seed_id', seed),
                              jsonb_build_object('canonical_key', 'dns:summary.example')),
            'roe-16', scope, '0016:1', repeat('6', 32));
  INSERT INTO scan_job (job_id, campaign_id, decision_id, capability, provider, provider_version,
                        adapter_version, image_digest, manifest_sha256, scan_cycle, job_fingerprint,
                        policy_version, scope_id, input, targets, target_refs, requested_by,
                        rationale, trace_id)
    VALUES (job, camp, '01900000-0000-7000-8000-0000000a0007', 'dns.enumerate_subdomains',
            'subfinder', 'v2.17.0', '1.0.2', 'sha256:' || repeat('5', 64), repeat('6', 64),
            '01900000-0000-7000-8000-0000000a0008', repeat('7', 64), 'roe-16', scope,
            '{"targets":["summary.example"]}', '{dns:summary.example}',
            jsonb_build_array(jsonb_build_object('seed_id', seed),
                              jsonb_build_object('canonical_key', 'dns:summary.example')),
            '{"kind":"operator","id":"fixture"}', '0016 job', repeat('6', 32));

  -- 1. A valid summary is written together with the accepted receipt.
  INSERT INTO ingestion_inbox
    (event_id, dedup_key, job_id, payload_hash, hash_version, status, receipt, result_summary)
    VALUES (first, 'job:' || job || ':envelope', job, repeat('a', 64), 'aegis-c14n/1', 'accepted',
            jsonb_build_object('event_id', first::text, 'payload_hash', repeat('a', 64),
                               'hash_version', 'aegis-c14n/1'),
            summary);
  IF (SELECT result_summary FROM ingestion_inbox WHERE event_id = first) IS DISTINCT FROM summary
  THEN
    RAISE EXCEPTION 'the stored result summary changed';
  END IF;

  -- 2. Once the receipt is committed, the summary can never change.
  BEGIN
    UPDATE ingestion_inbox SET result_summary = '{}'::jsonb WHERE event_id = first;
  EXCEPTION WHEN insufficient_privilege THEN refused := refused + 1;
  END;

  -- 3. NULL stays valid: a row written before 0016 is not given a guessed summary.
  INSERT INTO ingestion_inbox
    (event_id, dedup_key, job_id, payload_hash, hash_version, status)
    VALUES ('01900000-0000-7000-8000-0000000a0009', 'job:' || job || ':legacy', job,
            repeat('b', 64), 'aegis-c14n/1', 'received');

  -- 4. A summary without the accepted receipt is refused.
  BEGIN
    INSERT INTO ingestion_inbox
      (event_id, dedup_key, job_id, payload_hash, hash_version, status, result_summary)
      VALUES ('01900000-0000-7000-8000-0000000a000a', 'job:' || job || ':no-receipt', job,
              repeat('c', 64), 'aegis-c14n/1', 'received', summary);
  EXCEPTION WHEN check_violation THEN refused := refused + 1;
  END;

  -- 5. Four malformed documents, each refused by the shape check (not by the receipt guard).
  BEGIN
    INSERT INTO ingestion_inbox
      (event_id, dedup_key, job_id, payload_hash, hash_version, status, receipt, result_summary)
      VALUES ('01900000-0000-7000-8000-0000000a000b', 'job:' || job || ':bad:1', job,
              repeat('d', 64), 'aegis-c14n/1', 'accepted',
              jsonb_build_object('event_id', '01900000-0000-7000-8000-0000000a000b',
                                 'payload_hash', repeat('d', 64),
                                 'hash_version', 'aegis-c14n/1'),
              '[]'::jsonb);
  EXCEPTION WHEN check_violation THEN refused := refused + 1;
  END;
  BEGIN
    INSERT INTO ingestion_inbox
      (event_id, dedup_key, job_id, payload_hash, hash_version, status, receipt, result_summary)
      VALUES ('01900000-0000-7000-8000-0000000a000c', 'job:' || job || ':bad:2', job,
              repeat('e', 64), 'aegis-c14n/1', 'accepted',
              jsonb_build_object('event_id', '01900000-0000-7000-8000-0000000a000c',
                                 'payload_hash', repeat('e', 64),
                                 'hash_version', 'aegis-c14n/1'),
              '{"counts":{},"new_assets":{},"coverage":{"complete":true,"limitations":0}}'::jsonb);
  EXCEPTION WHEN check_violation THEN refused := refused + 1;
  END;
  BEGIN
    INSERT INTO ingestion_inbox
      (event_id, dedup_key, job_id, payload_hash, hash_version, status, receipt, result_summary)
      VALUES ('01900000-0000-7000-8000-0000000a000d', 'job:' || job || ':bad:3', job,
              repeat('f', 64), 'aegis-c14n/1', 'accepted',
              jsonb_build_object('event_id', '01900000-0000-7000-8000-0000000a000d',
                                 'payload_hash', repeat('f', 64),
                                 'hash_version', 'aegis-c14n/1'),
              '{"counts":{"net.port_state":-1},"new_assets":{},"coverage":{"complete":true,"limitations":0},"quarantined":0}'::jsonb);
  EXCEPTION WHEN check_violation THEN refused := refused + 1;
  END;
  BEGIN
    INSERT INTO ingestion_inbox
      (event_id, dedup_key, job_id, payload_hash, hash_version, status, receipt, result_summary)
      VALUES ('01900000-0000-7000-8000-0000000a000e', 'job:' || job || ':bad:4', job,
              repeat('1', 64), 'aegis-c14n/1', 'accepted',
              jsonb_build_object('event_id', '01900000-0000-7000-8000-0000000a000e',
                                 'payload_hash', repeat('1', 64),
                                 'hash_version', 'aegis-c14n/1'),
              '{"counts":{},"new_assets":{"service":1.5},"coverage":{"complete":"yes","limitations":0},"quarantined":0}'::jsonb);
  EXCEPTION WHEN check_violation THEN refused := refused + 1;
  END;
  IF refused <> 6 THEN
    RAISE EXCEPTION 'the result summary checks accepted % of 6 malformed operations', 6 - refused;
  END IF;

  -- 6. A re-run's new envelope gets its own row and the current envelope selects the summary.
  INSERT INTO ingestion_inbox
    (event_id, dedup_key, job_id, payload_hash, hash_version, status, receipt, result_summary)
    VALUES (second, 'job:' || job || ':envelope:2', job, repeat('2', 64), 'aegis-c14n/1',
            'accepted',
            jsonb_build_object('event_id', second::text, 'payload_hash', repeat('2', 64),
                               'hash_version', 'aegis-c14n/1'),
            '{"counts":{},"new_assets":{},"coverage":{"complete":false,"limitations":1},"quarantined":1}'::jsonb);
  UPDATE scan_job SET envelope_event_id = second WHERE job_id = job;
  IF (SELECT i.result_summary->'coverage'->>'complete'
        FROM scan_job j JOIN ingestion_inbox i ON i.event_id = j.envelope_event_id
       WHERE j.job_id = job) <> 'false' THEN
    RAISE EXCEPTION 'the current envelope did not select the re-run summary';
  END IF;

  RAISE NOTICE 'result summary: shape enforced, write-once with the receipt, current envelope only';
END $$;
ROLLBACK;

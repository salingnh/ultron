-- 0017_agent_session_stop_reason.sql (item 139, 2026-12-02)
--
-- `agent_session.stop_reason` has one vocabulary: session-result.v2 and activity.v2 define
-- [objective_met, no_new_evidence, budget_exhausted, step_limit, blocked, operator]. M20's severity
-- assessment sessions wrote the raw failure code instead (OUTPUT_INVALID, POLICY_DENIED,
-- INTERNAL_ERROR, a provider code), and M26's activity projection validates the column against that
-- enum - so one failed assessment made GET /campaigns/{id}/activity answer 500 for the whole
-- campaign.
--
-- The writer now records a vocabulary value and keeps the precise code in the same session's
-- `severity_assessment` record (`severity_assessment.session_id` -> `assessment->'failure'->>'code'`,
-- plus its message), which every failed assessment already stores. Existing rows are mapped the
-- same way, so no code is lost:
--
--   * POLICY_DENIED -> budget_exhausted (the campaign budget/policy refused the call; the fallback
--     record carries code POLICY_DENIED and the budget message);
--   * every other off-vocabulary value (OUTPUT_INVALID, INTERNAL_ERROR, provider codes such as
--     RATE_LIMITED/DEPENDENCY_MISSING/TIMEOUT) -> blocked (the assessment could not be produced;
--     the fallback record carries the original code);
--   * the six vocabulary values are untouched.
--
-- The CHECK makes the vocabulary a database rule, so a writer in any module cannot drift again
-- (M03 already writes the enum through the generated `StopReason`).

BEGIN;

UPDATE aegis.agent_session
   SET stop_reason = 'budget_exhausted'
 WHERE stop_reason = 'POLICY_DENIED';

UPDATE aegis.agent_session
   SET stop_reason = 'blocked'
 WHERE stop_reason IS NOT NULL
   AND stop_reason NOT IN (
       'objective_met',
       'no_new_evidence',
       'budget_exhausted',
       'step_limit',
       'blocked',
       'operator'
   );

ALTER TABLE aegis.agent_session
    ADD CONSTRAINT agent_session_stop_reason_check CHECK (
        stop_reason IS NULL
        OR stop_reason IN (
            'objective_met',
            'no_new_evidence',
            'budget_exhausted',
            'step_limit',
            'blocked',
            'operator'
        )
    );

COMMENT ON COLUMN aegis.agent_session.stop_reason IS
    'session-result.v2/activity.v2 stop reason enum, or NULL while running/waiting: objective_met, no_new_evidence, budget_exhausted, step_limit, blocked, operator. A failed severity assessment records budget_exhausted (budget refusal) or blocked (anything else); its precise failure code stays in severity_assessment.assessment->''failure''.';

COMMIT;

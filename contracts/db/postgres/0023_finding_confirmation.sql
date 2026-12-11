BEGIN;

ALTER TABLE aegis.project
    ADD COLUMN severity_min_report text
        CHECK (severity_min_report IN ('UNRATED', 'INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    ADD COLUMN ai_confirm_min_confidence double precision
        CHECK (ai_confirm_min_confidence BETWEEN 0 AND 1);

DROP TRIGGER cols_only ON aegis.project;
CREATE TRIGGER cols_only BEFORE UPDATE ON aegis.project FOR EACH ROW
    EXECUTE FUNCTION aegis.forbid_value_update(
        'name', 'status', 'status_reason', 'current_target_version', 'current_policy_version',
        'current_schedule_version', 'on_expiry', 'labels', 'closed_at', 'closed_by',
        'severity_min_report', 'ai_confirm_min_confidence'
    );

ALTER TABLE aegis.finding
    DROP CONSTRAINT finding_status_check,
    ADD CONSTRAINT finding_status_check CHECK (status IN (
        'CANDIDATE', 'CORROBORATED', 'CONFIRMED', 'VERIFIED', 'FALSE_POSITIVE',
        'ACCEPTED_RISK', 'FIXED', 'REGRESSED'
    ));

ALTER TABLE aegis.finding_transition
    ADD COLUMN confirmed_by text,
    ADD COLUMN evidence_ids uuid[],
    DROP CONSTRAINT finding_transition_cause_check,
    ADD CONSTRAINT finding_transition_cause_check
        CHECK (cause IN ('scan', 'intel_revision', 'verification', 'operator',
                         'regression_check', 'assessment')),
    ADD CONSTRAINT finding_transition_confirmation_check CHECK (
        CASE WHEN to_status = 'CONFIRMED' THEN
            confirmed_by IS NOT NULL AND confirmed_by IN ('operator', 'ai')
            AND evidence_id IS NOT NULL AND coalesce(cardinality(evidence_ids), 0) > 0
            AND evidence_ids[1] IS NOT DISTINCT FROM evidence_id
            AND btrim(reason) <> ''
        ELSE confirmed_by IS NULL AND evidence_ids IS NULL END
    );

COMMIT;

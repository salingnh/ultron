-- Read-only Q&A about one campaign (item 343 phase 3).
--
-- `campaign_chat` is the audit transcript: one immutable row per question that reached the model,
-- answered or not. Its cost lives here and only here: `model_usage` counts against the campaign's
-- run budget, and asking about a campaign must not change what the running agent may spend.
-- The daily limit of that cost is a visible project setting; 0 turns the chat off.

BEGIN;

ALTER TABLE aegis.project
    ADD COLUMN chat_max_cost_usd_per_day numeric(12,6) NOT NULL DEFAULT 1.0
        CONSTRAINT project_chat_cost_cap_check CHECK (chat_max_cost_usd_per_day >= 0);

DROP TRIGGER cols_only ON aegis.project;
CREATE TRIGGER cols_only BEFORE UPDATE ON aegis.project FOR EACH ROW
    EXECUTE FUNCTION aegis.forbid_value_update(
        'name', 'status', 'status_reason', 'current_target_version', 'current_policy_version',
        'current_schedule_version', 'on_expiry', 'labels', 'closed_at', 'closed_by',
        'severity_min_report', 'ai_confirm_min_confidence', 'chat_max_cost_usd_per_day'
    );

CREATE TABLE aegis.campaign_chat (
    chat_id uuid PRIMARY KEY,
    campaign_id uuid NOT NULL REFERENCES aegis.campaign(campaign_id),
    status text NOT NULL CHECK (status IN ('answered', 'no_data', 'failed')),
    question text NOT NULL CHECK (length(question) BETWEEN 1 AND 2000),
    answer text NOT NULL CHECK (length(answer) BETWEEN 1 AND 16000),
    citations jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(citations) = 'array'),
    model text NOT NULL CHECK (length(model) BETWEEN 1 AND 200),
    served_model text CHECK (served_model IS NULL OR length(served_model) BETWEEN 1 AND 200),
    input_tokens integer NOT NULL CHECK (input_tokens >= 0),
    output_tokens integer NOT NULL CHECK (output_tokens >= 0),
    cost_usd numeric(12,6) NOT NULL CHECK (cost_usd >= 0),
    actor jsonb NOT NULL CHECK (aegis.is_actor(actor)),
    trace_id character(32) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX campaign_chat_campaign_idx ON aegis.campaign_chat (campaign_id, created_at DESC);
CREATE INDEX campaign_chat_created_idx ON aegis.campaign_chat (created_at);

SELECT aegis.protect('aegis.campaign_chat'::regclass, true);

COMMIT;

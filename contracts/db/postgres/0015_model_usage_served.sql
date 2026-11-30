-- 0015_model_usage_served.sql (item 95, 2026-11-30)
--
-- `aegis.model_usage.model` records the routing group the deployment asked for (`aegis-smart`,
-- `opencode-go`), which is not the model that answered: behind the owner's LiteLLM gateway the
-- group fans out to one of several upstream endpoints, and a rotation is exactly the situation an
-- operator has to be able to explain afterwards.
--
-- Two nullable columns record what the gateway answered with (`x-litellm-model-name` and
-- `x-litellm-model-id`): the served upstream model and the configured endpoint id. They stay NULL
-- for a direct provider call and for rows written before this migration - NULL means "not
-- recorded", never "the group". `served_endpoint` is an identifier from the gateway's own
-- configuration; no URL, base API or credential-bearing value is stored (and the contract's
-- provider_meta says so too).
--
-- The table is append-only (0001 protects it), so an ALTER TABLE ... ADD COLUMN is the only shape
-- history can take: earlier rows keep NULL and no backfill invents an endpoint.

BEGIN;

ALTER TABLE aegis.model_usage
    ADD COLUMN served_model text,
    ADD COLUMN served_endpoint text;

-- The contract caps both at 200 characters; refuse a value that could not be re-read as one.
ALTER TABLE aegis.model_usage
    ADD CONSTRAINT model_usage_served_model_length_check
        CHECK (served_model IS NULL OR length(served_model) BETWEEN 1 AND 200),
    ADD CONSTRAINT model_usage_served_endpoint_length_check
        CHECK (served_endpoint IS NULL OR length(served_endpoint) BETWEEN 1 AND 200);

COMMENT ON COLUMN aegis.model_usage.served_model IS
    'Model upstream đã trả lời (x-litellm-model-name), NULL khi gọi trực tiếp hoặc gateway không khai báo.';
COMMENT ON COLUMN aegis.model_usage.served_endpoint IS
    'Id endpoint cấu hình của gateway đã trả lời (x-litellm-model-id); không bao giờ là URL hay credential.';

COMMIT;

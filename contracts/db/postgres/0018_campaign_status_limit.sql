-- 0018_campaign_status_limit.sql (item 265)
--
-- A campaign the platform pauses because it exceeded a cap (today the target address budget) told
-- the operator only through `status_reason` free text. `status_limit` is the same fact as
-- campaign.v2 `status_limit`: the code plus the measured and allowed numbers. It describes the
-- current status exactly like `status_reason`, so the next transition replaces or clears it.
-- Existing rows keep NULL (not recorded), never a value parsed back out of the text.

BEGIN;

ALTER TABLE aegis.campaign
    ADD COLUMN status_limit jsonb
        CONSTRAINT campaign_status_limit_check CHECK (
            status_limit IS NULL
            OR (jsonb_typeof(status_limit) = 'object' AND status_limit ? 'code')
        );

COMMENT ON COLUMN aegis.campaign.status_limit IS
    'M01. Giới hạn nền tảng đã đưa chiến dịch vào trạng thái hiện tại (campaign.v2 status_limit); NULL khi trạng thái không do giới hạn.';

-- The 0001 allow-list did not name the new column.
DROP TRIGGER cols_only ON aegis.campaign;
CREATE TRIGGER cols_only BEFORE UPDATE ON aegis.campaign
    FOR EACH ROW EXECUTE FUNCTION aegis.forbid_value_update(
        'status', 'status_reason', 'status_limit', 'current_policy_version', 'labels',
        'started_at', 'ended_at'
    );

COMMIT;

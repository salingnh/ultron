-- 0016_job_result_summary.sql (item 128, 2026-12-02)
--
-- The flow screen needs one result line per job card ("3 dịch vụ mở", "2 công nghệ", "1 chứng chỉ
-- TLS") and `capability/job.v2` had no result field. The summary is a projection of the records the
-- envelope actually got accepted, so it is stored once with the accepted result instead of being
-- re-derived by every reader:
--
--   * `counts` - accepted Observation facts per predicate (a `string_list` value contributes one
--     per element); a G7 duplicate or a quarantined record is not a new fact;
--   * `new_assets` - assets this envelope inserted for the first time (`asset.first_job_id`), per
--     kind; a re-scan of a known asset adds nothing here;
--   * `coverage` - the envelope's own verdict: `complete` plus how many limitations it reported;
--   * `quarantined` - how many records of the envelope the G1-G7 gates refused.
--
-- The column lives on the accepted result row, not on `scan_job`: the same transaction that writes
-- the receipt writes it once, and a generation+1 re-run gets a new envelope (hence a new inbox row),
-- so the join on `scan_job.envelope_event_id` always reads the current result. A later UPDATE can
-- never change a summary: `result_summary_once` refuses it, exactly like `receipt_once` for the
-- receipt. Existing rows keep NULL (not recorded), never a guessed document.
--
-- Shape enforcement mirrors 0011's coverage CHECK: top-level shape and non-negative integer values
-- are enforced by the column itself, so a hand-built row cannot publish a summary no contract can
-- read.

BEGIN;

ALTER TABLE aegis.ingestion_inbox
    ADD COLUMN result_summary jsonb;

CREATE FUNCTION aegis.is_result_summary(document jsonb) RETURNS boolean
    LANGUAGE sql
    IMMUTABLE
    SET search_path TO 'aegis', 'pg_temp'
    AS $$
  SELECT CASE
    WHEN jsonb_typeof(document) <> 'object' THEN false
    WHEN (SELECT count(*) FROM jsonb_object_keys(document)) <> 4 THEN false
    WHEN NOT (document ?& ARRAY['counts', 'new_assets', 'coverage', 'quarantined']) THEN false
    WHEN jsonb_typeof(document->'counts') <> 'object' THEN false
    WHEN jsonb_typeof(document->'new_assets') <> 'object' THEN false
    WHEN jsonb_typeof(document->'coverage') <> 'object' THEN false
    WHEN (SELECT count(*) FROM jsonb_object_keys(document->'coverage')) <> 2 THEN false
    WHEN NOT (document->'coverage' ?& ARRAY['complete', 'limitations']) THEN false
    WHEN jsonb_typeof(document->'coverage'->'complete') <> 'boolean' THEN false
    WHEN jsonb_typeof(document->'coverage'->'limitations') <> 'number' THEN false
    WHEN (document->'coverage'->>'limitations') !~ '^[0-9]+$' THEN false
    WHEN jsonb_typeof(document->'quarantined') <> 'number' THEN false
    WHEN (document->>'quarantined') !~ '^[0-9]+$' THEN false
    WHEN EXISTS (
      SELECT 1 FROM jsonb_each(document->'counts') AS entry
       WHERE entry.key = ''
          OR jsonb_typeof(entry.value) <> 'number'
          OR (entry.value #>> '{}') !~ '^[0-9]+$'
    ) THEN false
    WHEN EXISTS (
      SELECT 1 FROM jsonb_each(document->'new_assets') AS entry
       WHERE entry.key = ''
          OR jsonb_typeof(entry.value) <> 'number'
          OR (entry.value #>> '{}') !~ '^[0-9]+$'
    ) THEN false
    ELSE true
  END
$$;

ALTER TABLE aegis.ingestion_inbox
    ADD CONSTRAINT ingestion_inbox_result_summary_shape_check
        CHECK (result_summary IS NULL OR aegis.is_result_summary(result_summary));

COMMENT ON COLUMN aegis.ingestion_inbox.result_summary IS
    'M27. Tổng kết kết quả của envelope đã nhận (item 128): counts theo predicate, new_assets theo kind, coverage, quarantined. Ghi một lần cùng receipt; NULL = envelope cũ chưa ghi.';

CREATE FUNCTION aegis.result_summary_once() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'aegis', 'pg_temp'
    AS $$
BEGIN
  IF NEW.result_summary IS NOT NULL AND NEW.receipt IS NULL THEN
    RAISE EXCEPTION 'result summary must be written together with the accepted receipt'
      USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.receipt IS NOT NULL
     AND NEW.result_summary IS DISTINCT FROM OLD.result_summary THEN
    RAISE EXCEPTION 'result summary is written once, in the receipt transaction'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;

-- The 0001 allow-list did not name the new column; extend it and keep the write-once guard above.
DROP TRIGGER cols_only ON aegis.ingestion_inbox;
CREATE TRIGGER cols_only BEFORE UPDATE ON aegis.ingestion_inbox
    FOR EACH ROW EXECUTE FUNCTION aegis.forbid_value_update(
        'status', 'receipt', 'revision', 'processed_at', 'result_summary'
    );

CREATE TRIGGER result_summary_once BEFORE INSERT OR UPDATE ON aegis.ingestion_inbox
    FOR EACH ROW EXECUTE FUNCTION aegis.result_summary_once();

COMMIT;

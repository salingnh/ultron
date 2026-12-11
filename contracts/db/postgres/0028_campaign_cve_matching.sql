-- 0028_campaign_cve_matching.sql (item 343)
--
-- CVE matching is not a capability job: M02 runs the M20 matcher and both finding engines when a
-- campaign finalizes. The step bar read only `scan_job`, so a run that matched CVEs and raised
-- findings showed the "vuln_match" stage as skipped with 0 jobs. The outcome of that finalize step
-- lived only in the `FinalCampaign` the workflow held and, on a downgrade, in the free text of
-- `campaign.status_reason`.
--
-- `campaign_cve_matching` is that outcome as data: one append-only row per finalize pass that
-- recorded something new. A pass is written unless the campaign already has a row with neither
-- engine failed, so a retried or Continue-As-New finalize (which re-reports zero new candidates
-- because the engines are idempotent) never replaces the real counts. The newest row is the
-- campaign's current record. A campaign with no row has no record (finished before this migration,
-- or not finalized yet): there is no backfill and nothing is parsed back out of `status_reason`.
-- Error codes are the exception class name only; the message stays in `status_reason`.

BEGIN;

CREATE TABLE aegis.campaign_cve_matching (
    record_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    campaign_id uuid NOT NULL REFERENCES aegis.campaign(campaign_id),
    matching_error_code text
        CONSTRAINT campaign_cve_matching_matching_code CHECK (
            matching_error_code IS NULL OR matching_error_code ~ '^[A-Za-z_][A-Za-z0-9_.]{0,79}$'
        ),
    findings_error_code text
        CONSTRAINT campaign_cve_matching_findings_code CHECK (
            findings_error_code IS NULL OR findings_error_code ~ '^[A-Za-z_][A-Za-z0-9_.]{0,79}$'
        ),
    candidates integer NOT NULL CHECK (candidates >= 0),
    retractions integer NOT NULL CHECK (retractions >= 0),
    findings_created integer NOT NULL CHECK (findings_created >= 0),
    recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX campaign_cve_matching_campaign_idx
    ON aegis.campaign_cve_matching (campaign_id, record_id DESC);

COMMENT ON TABLE aegis.campaign_cve_matching IS
    'M02/M20. Kết quả bước đối chiếu CVE lúc finalize (matcher + engine finding); dòng mới nhất là bản ghi hiện hành. Không có dòng = chưa có bản ghi.';
COMMENT ON COLUMN aegis.campaign_cve_matching.candidates IS
    'Ứng viên mới matcher ghi ở lần chạy này (lần retry idempotent báo 0 nên không ghi đè bản ghi sạch).';

SELECT aegis.protect('aegis.campaign_cve_matching'::regclass, true);

COMMIT;

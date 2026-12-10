import React, { useEffect, useRef, useState } from 'react';
import { Play, RefreshCw, ShieldCheck } from 'lucide-react';
import { ApiError, apiClient, generateIdempotencyKey, toUiError } from '../api/client';
import type {
  Finding,
  ScanJob,
  UiError,
  VerificationCheckId,
  VerificationCheckItem,
  VerificationRun,
} from '../api/types';
import { VERIFICATION_OUTCOME_META } from '../utils/findings';
import { CopyableId } from './CopyableId';
import { ErrorDisplay } from './ErrorDisplay';

interface VerificationSectionProps {
  finding: Finding;
  currentSeq: number;
  historyLoading: boolean;
  historyError: UiError | null;
  checks: VerificationCheckItem[];
  checksLoading: boolean;
  checksError: UiError | null;
  runs: VerificationRun[];
  runsLoading: boolean;
  runsError: UiError | null;
  onRefreshAll: () => void;
}

export const VerificationSection: React.FC<VerificationSectionProps> = ({
  finding,
  currentSeq,
  historyLoading,
  historyError,
  checks,
  checksLoading,
  checksError,
  runs,
  runsLoading,
  runsError,
  onRefreshAll,
}) => {
  const [dialogOpen, setDialogOpen] = useState(false);
  const [selectedCheckId, setSelectedCheckId] = useState<string>('');
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<UiError | null>(null);
  const [staleSeqConflict, setStaleSeqConflict] = useState(false);
  const [submittedJob, setSubmittedJob] = useState<ScanJob | null>(null);
  const idempotencyKeyRef = useRef<{ signature: string; key: string } | null>(null);

  const isCampaignNotActive =
    !checksLoading &&
    !checksError &&
    checks.length > 0 &&
    checks.every((chk) => !chk.available && chk.unavailable_reason === 'CAMPAIGN_NOT_ACTIVE');

  useEffect(() => {
    setDialogOpen(false);
    setSubmitError(null);
    setStaleSeqConflict(false);
    setSubmittedJob(null);
    idempotencyKeyRef.current = null;
  }, [finding.finding_id]);

  useEffect(() => {
    if (isCampaignNotActive && dialogOpen) {
      setDialogOpen(false);
    }
  }, [isCampaignNotActive, dialogOpen]);

  useEffect(() => {
    if (checks.length === 0) {
      setSelectedCheckId('');
      return;
    }
    const stillExists = checks.some((c) => c.check_id === selectedCheckId);
    if (!stillExists) {
      const firstAvailable = checks.find((c) => c.available);
      setSelectedCheckId(firstAvailable ? firstAvailable.check_id : checks[0].check_id);
    }
  }, [checks, selectedCheckId]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedCheckId || historyLoading || historyError || currentSeq <= 0 || submitting) return;

    setSubmitError(null);
    setStaleSeqConflict(false);
    setSubmittedJob(null);

    const signature = `${finding.finding_id}|${selectedCheckId}|${currentSeq}`;
    if (!idempotencyKeyRef.current || idempotencyKeyRef.current.signature !== signature) {
      idempotencyKeyRef.current = {
        signature,
        key: generateIdempotencyKey(),
      };
    }

    try {
      setSubmitting(true);
      const job = await apiClient.requestVerification(
        finding.finding_id,
        {
          check_id: selectedCheckId as VerificationCheckId,
          expected_seq: currentSeq,
        },
        { idempotencyKey: idempotencyKeyRef.current.key }
      );
      idempotencyKeyRef.current = null;
      setSubmittedJob(job);
      onRefreshAll();
    } catch (err: unknown) {
      const uiErr = toUiError(err, `/findings/${finding.finding_id}/verifications`);
      setSubmitError(uiErr);
      if (err instanceof ApiError && err.status === 409) {
        const isStale =
          err.code !== 'IDEMPOTENCY_CONFLICT' ||
          /expected_seq|transition_seq|stale/i.test(err.message);
        if (isStale) {
          setStaleSeqConflict(true);
        }
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className="detail-section" aria-label="Xác minh động">
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
        <span className="provenance-label" style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
          <ShieldCheck size={13} style={{ color: 'var(--accent)' }} />
          Xác minh động (M21 · {runs.length})
        </span>
        <button
          type="button"
          className={`btn btn-sm ${dialogOpen ? '' : 'btn-primary'}`}
          disabled={historyLoading || !!historyError || isCampaignNotActive}
          aria-describedby={isCampaignNotActive ? `verify-disabled-reason-${finding.finding_id}` : undefined}
          title={isCampaignNotActive ? 'Campaign đã kết thúc; không thể yêu cầu xác minh' : undefined}
          onClick={() => {
            setDialogOpen((prev) => !prev);
            setSubmitError(null);
            setStaleSeqConflict(false);
          }}
        >
          <Play size={12} /> {dialogOpen ? 'Đóng' : 'Yêu cầu xác minh'}
        </button>
      </div>

      {isCampaignNotActive && (
        <div
          id={`verify-disabled-reason-${finding.finding_id}`}
          role="status"
          style={{
            padding: '6px 8px',
            borderRadius: 'var(--radius-sm)',
            backgroundColor: 'var(--subtle)',
            border: '1px solid var(--line)',
            color: 'var(--muted)',
            fontSize: 'var(--text-xs)',
          }}
        >
          Campaign đã kết thúc; không thể yêu cầu xác minh
        </div>
      )}

      {dialogOpen && (
        <form
          onSubmit={handleSubmit}
          aria-label="Hộp thoại yêu cầu xác minh"
          style={{
            padding: '10px',
            borderRadius: 'var(--radius-md)',
            border: '1px solid var(--line)',
            backgroundColor: 'var(--subtle)',
            display: 'flex',
            flexDirection: 'column',
            gap: 8,
          }}
        >
          <div style={{ fontSize: 'var(--text-xs)', fontWeight: 600, color: 'var(--ink)' }}>
            Chọn check xác minh được phép (chỉ chọn theo check_id):
          </div>

          {checksLoading ? (
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
              Đang nạp danh sách check khả dụng...
            </div>
          ) : checksError ? (
            <ErrorDisplay error={checksError} onRetry={onRefreshAll} />
          ) : checks.length === 0 ? (
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
              Không có check xác minh nào áp dụng cho rule <span className="mono">{finding.rule_id}</span>.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {checks.map((chk) => (
                <label
                  key={chk.check_id}
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 3,
                    padding: '6px 8px',
                    borderRadius: 'var(--radius-sm)',
                    border:
                      selectedCheckId === chk.check_id
                        ? '1px solid var(--accent)'
                        : '1px solid var(--line)',
                    backgroundColor: 'var(--surface)',
                    cursor: 'pointer',
                    fontSize: 'var(--text-xs)',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <input
                      type="radio"
                      name="verification-check-id"
                      value={chk.check_id}
                      checked={selectedCheckId === chk.check_id}
                      onChange={() => setSelectedCheckId(chk.check_id)}
                    />
                    <span className="mono" style={{ fontWeight: 600, color: 'var(--ink)' }}>
                      {chk.check_id}
                    </span>
                    <span className="brand-badge">{chk.class}</span>
                    {chk.lab_only && <span className="brand-badge">Lab-only</span>}
                    <span className={`status-chip ${chk.available ? 'success' : 'neutral'}`}>
                      {chk.available ? 'Khả dụng' : 'Không khả dụng'}
                    </span>
                  </div>
                  <div style={{ color: 'var(--ink)', paddingLeft: 20 }}>{chk.title}</div>
                  {!chk.available && chk.unavailable_reason && (
                    <div style={{ color: 'var(--warning)', paddingLeft: 20 }}>
                      Lý do: {chk.unavailable_reason}
                    </div>
                  )}
                </label>
              ))}
            </div>
          )}

          {staleSeqConflict && (
            <div
              role="alert"
              style={{
                padding: '8px 10px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--warning-bg)',
                border: '1px solid var(--warning)',
                fontSize: 'var(--text-xs)',
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
              }}
            >
              <div style={{ fontWeight: 700, color: 'var(--warning)' }}>
                Xung đột expected_seq (HTTP 409) — cần tải lại trạng thái mới nhất.
              </div>
              <div>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => {
                    setStaleSeqConflict(false);
                    setSubmitError(null);
                    onRefreshAll();
                  }}
                >
                  <RefreshCw size={12} /> Tải lại trạng thái &amp; seq mới nhất
                </button>
              </div>
            </div>
          )}

          {submitError && <ErrorDisplay error={submitError} />}

          {submittedJob && (
            <div
              role="status"
              style={{
                padding: '8px 10px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--success-bg)',
                border: '1px solid var(--success)',
                color: 'var(--success)',
                fontSize: 'var(--text-xs)',
                display: 'flex',
                flexDirection: 'column',
                gap: 4,
              }}
            >
              <strong>Đã gửi job xác minh ({submittedJob.status})</strong>
              <span className="mono">
                job_id: {submittedJob.job_id} · capability: {submittedJob.capability}
              </span>
            </div>
          )}

          {!historyLoading && !historyError && currentSeq <= 0 && (
            <div
              role="status"
              style={{
                padding: '8px 10px',
                borderRadius: 'var(--radius-sm)',
                backgroundColor: 'var(--warning-bg)',
                border: '1px solid var(--warning)',
                color: 'var(--warning)',
                fontSize: 'var(--text-xs)',
                fontWeight: 600,
              }}
            >
              Không đọc được seq của finding (lịch sử chưa có transition nào).
            </div>
          )}

          {checks.length > 0 && (
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 6 }}>
              <button
                type="submit"
                className="btn btn-sm btn-primary"
                disabled={!selectedCheckId || historyLoading || Boolean(historyError) || currentSeq <= 0 || submitting}
              >
                {submitting ? 'Đang gửi...' : 'Gửi yêu cầu xác minh'}
              </button>
            </div>
          )}
        </form>
      )}

      {/* Verification Runs */}
      {runsLoading && runs.length === 0 ? (
        <div className="skeleton-line" style={{ width: '90%' }} />
      ) : runsError ? (
        <ErrorDisplay error={runsError} onRetry={onRefreshAll} />
      ) : runs.length === 0 ? (
        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
          Chưa có lần xác minh động nào.
        </div>
      ) : (
        <div className="timeline-list">
          {runs.map((run) => {
            const meta = VERIFICATION_OUTCOME_META[run.outcome];
            const ctrlA = run.controls[0];
            const ctrlB = run.controls[1];
            return (
              <div
                key={run.verification_id}
                className="timeline-item"
                style={{ display: 'flex', flexDirection: 'column', gap: 6 }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6, flexWrap: 'wrap' }}>
                  <span className={`status-chip ${meta.variant}`}>{meta.label}</span>
                  <span className="mono" style={{ fontSize: '11px', color: 'var(--muted)' }}>
                    {new Date(run.finished_at).toLocaleString('vi-VN')}
                  </span>
                </div>

                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', fontSize: '11px' }}>
                  <span className="brand-badge">{run.check_id}</span>
                  <span className="brand-badge">{run.check_class}</span>
                  <span className="brand-badge">{run.network_profile}</span>
                  <span className="brand-badge">
                    {run.requests_sent}/{run.request_cap} req
                  </span>
                  {run.transition_seq !== null && (
                    <span className="brand-badge">seq #{run.transition_seq}</span>
                  )}
                </div>

                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--ink)', wordBreak: 'break-word' }}>
                  <strong>Quyết định M21:</strong> {run.matched.reason}
                  {' · '}
                  <span style={{ color: 'var(--muted)' }}>
                    Phân biệt đối chứng: {run.matched.discriminating ? 'Có' : 'Không'}
                  </span>
                </div>

                {/* Positive & Control evidence side by side */}
                <div className="verify-evidence-grid">
                  <div
                    style={{
                      padding: '6px 8px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--line)',
                      backgroundColor: 'var(--surface)',
                      fontSize: '11px',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 4,
                    }}
                  >
                    <div style={{ fontWeight: 700, color: 'var(--ink)' }}>
                      Mục tiêu (Positive) · {run.matched.positive ? 'Khớp' : 'Không khớp'}
                    </div>
                    <div className="mono" style={{ color: 'var(--muted)', wordBreak: 'break-all' }}>
                      {String(run.target.address)}:{run.target.port}
                    </div>
                    <CopyableId value={run.evidence.positive} prefix="EV" />
                  </div>

                  <div
                    style={{
                      padding: '6px 8px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--line)',
                      backgroundColor: 'var(--surface)',
                      fontSize: '11px',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 4,
                    }}
                  >
                    <div style={{ fontWeight: 700, color: 'var(--ink)' }}>
                      Đối chứng âm (Controls)
                    </div>
                    {run.controls.length === 0 ? (
                      <div style={{ color: 'var(--muted)' }}>Không có đối chứng (internet E1)</div>
                    ) : (
                      <>
                        {ctrlA && (
                          <div>
                            <div className="mono" style={{ color: 'var(--muted)' }}>
                              {ctrlA.role}: {String(ctrlA.address)}:{ctrlA.port} ·{' '}
                              {run.matched.control_a ? 'Khớp' : 'Không khớp'}
                            </div>
                            {run.evidence.control_a && (
                              <CopyableId value={run.evidence.control_a} prefix="EV-A" />
                            )}
                          </div>
                        )}
                        {ctrlB && (
                          <div>
                            <div className="mono" style={{ color: 'var(--muted)' }}>
                              {ctrlB.role}: {String(ctrlB.address)}:{ctrlB.port} ·{' '}
                              {run.matched.control_b ? 'Khớp' : 'Không khớp'}
                            </div>
                            {run.evidence.control_b && (
                              <CopyableId value={run.evidence.control_b} prefix="EV-B" />
                            )}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                </div>

                <div className="mono" style={{ fontSize: '11px', color: 'var(--muted)', wordBreak: 'break-all' }}>
                  {run.requested_by.kind}:{run.requested_by.id} → {run.decided_by.kind}:{run.decided_by.id}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};

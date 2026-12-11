import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Rocket } from 'lucide-react';
import { apiClient, toUiError } from '../../api/client';
import type { ProjectRunItem, UiError } from '../../api/types';
import { ErrorDisplay } from '../../components/ErrorDisplay';
import { StatusChip } from '../../components/StatusChip';
import { useProjectContext } from '../../utils/outlet';
import { formatFireSkipReason, formatIsoDateTime } from '../../utils/projectFormat';
import { campaignPath } from '../../utils/routes';

export const ProjectRunsTab: React.FC = () => {
  const { project } = useProjectContext();
  const projectId = project.project_id;

  const [runs, setRuns] = useState<ProjectRunItem[]>([]);
  const [runsCursor, setRunsCursor] = useState<string | undefined>(undefined);
  const [includeSkipped, setIncludeSkipped] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<UiError | null>(null);

  const loadRuns = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const page = await apiClient.listProjectCampaigns(projectId, {
        limit: 30,
        include_skipped: includeSkipped,
      });
      setRuns(page.items);
      setRunsCursor(page.next_cursor);
    } catch (err: unknown) {
      setError(toUiError(err, `/projects/${projectId}/campaigns`));
    } finally {
      setLoading(false);
    }
  }, [projectId, includeSkipped]);

  useEffect(() => {
    void loadRuns();
  }, [loadRuns]);

  const handleLoadMoreRuns = async () => {
    if (!runsCursor) return;
    try {
      const more = await apiClient.listProjectCampaigns(projectId, {
        cursor: runsCursor,
        limit: 30,
        include_skipped: includeSkipped,
      });
      setRuns((prev) => [...prev, ...more.items]);
      setRunsCursor(more.next_cursor);
    } catch (err: unknown) {
      setError(toUiError(err, `/projects/${projectId}/campaigns`));
    }
  };

  return (
    <div>
      {error && (
        <div style={{ marginBottom: 16 }}>
          <ErrorDisplay error={error} onRetry={() => void loadRuns()} />
        </div>
      )}
      {/* Runs & skipped fires */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: 10,
            marginBottom: 12,
          }}
        >
          <div className="card-title">
            <Rocket size={16} style={{ color: 'var(--accent)' }} />
            <span>Lịch sử lượt chạy &amp; Lần kích hoạt bỏ qua</span>
          </div>
          <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 'var(--text-xs)' }}>
              <input
                type="checkbox"
                checked={includeSkipped}
                onChange={(e) => setIncludeSkipped(e.target.checked)}
              />
              <span>Hiện lần bỏ qua (skipped_fire)</span>
            </label>
            <button type="button" className="btn btn-sm" onClick={() => void loadRuns()}>
              Làm mới
            </button>
          </div>
        </div>

        {loading ? (
          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--muted)' }}>Đang tải lượt chạy...</div>
        ) : runs.length === 0 ? (
          <div style={{ fontSize: 'var(--text-sm)', color: 'var(--muted)' }}>
            Chưa có lượt chạy nào. Bấm <strong>Chạy ngay</strong> hoặc chờ lịch kích hoạt.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {runs.map((item, idx) => {
              if (item.kind === 'campaign' && item.campaign) {
                const c = item.campaign;
                return (
                  <div
                    key={c.campaign_id}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      flexWrap: 'wrap',
                      gap: 10,
                      padding: '10px 12px',
                      border: '1px solid var(--line)',
                      borderRadius: 'var(--radius-md)',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className="mono tabular" style={{ fontWeight: 700 }}>#{c.run_no}</span>
                      <Link
                        to={campaignPath(projectId, c.campaign_id)}
                        style={{ fontWeight: 600, color: 'var(--ink)' }}
                      >
                        {c.name}
                      </Link>
                      <StatusChip status={c.status} size="sm" />
                      {c.trigger && <span className="brand-badge">{c.trigger}</span>}
                      {c.project_target_version !== undefined && (
                        <span className="brand-badge">Mục tiêu v{c.project_target_version}</span>
                      )}
                    </div>
                    <div className="mono tabular" style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
                      {formatIsoDateTime(c.created_at)}
                    </div>
                  </div>
                );
              }
              if (item.kind === 'skipped_fire' && item.fire) {
                const f = item.fire;
                return (
                  <div
                    key={`skip-${f.scheduled_for}-${idx}`}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      flexWrap: 'wrap',
                      gap: 10,
                      padding: '10px 12px',
                      border: '1px dashed var(--warning)',
                      backgroundColor: 'var(--warning-bg)',
                      borderRadius: 'var(--radius-md)',
                      fontSize: 'var(--text-xs)',
                    }}
                  >
                    <div>
                      <strong>Lịch bỏ qua (v{f.schedule_version}):</strong>{' '}
                      {formatFireSkipReason(f.reason)}
                      {f.blocking_campaign_id && (
                        <>
                          {' · '}
                          <Link to={campaignPath(projectId, f.blocking_campaign_id)}>Xem chiến dịch đang chặn</Link>
                        </>
                      )}
                    </div>
                    <div className="mono tabular">{formatIsoDateTime(f.scheduled_for)}</div>
                  </div>
                );
              }
              return null;
            })}
            {runsCursor && (
              <button type="button" className="btn btn-sm" onClick={() => void handleLoadMoreRuns()}>
                Tải thêm lượt
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

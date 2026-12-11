import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { apiClient, toUiError } from '../api/client';
import type { IntelStatus, UiError } from '../api/types';
import { ErrorDisplay } from '../components/ErrorDisplay';
import { formatIsoDateTime } from '../utils/projectFormat';

const FEED_LABELS: Record<string, string> = { nvd: 'NVD', kev: 'CISA KEV', epss: 'EPSS' };

function formatAge(seconds: number | null): string {
  if (seconds === null) return 'Chưa có dữ liệu';
  if (seconds < 3600) return `${Math.floor(seconds / 60)} phút`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} giờ`;
  return `${Math.floor(seconds / 86400)} ngày`;
}

export const IntelStatusScreen: React.FC = () => {
  const [status, setStatus] = useState<IntelStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<UiError | null>(null);

  const load = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      setStatus(await apiClient.getIntelStatus());
    } catch (err: unknown) {
      setError(toUiError(err, '/intel/status'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const run = status?.last_run;

  return (
    <div>
      <div className="filter-bar">
        <div>
          <h1 style={{ fontSize: 'var(--text-xl)', fontWeight: 700, color: 'var(--ink)' }}>Tình báo CVE</h1>
          <p style={{ fontSize: 'var(--text-sm)', color: 'var(--muted)', marginTop: 2 }}>
            Độ mới của dữ liệu NVD, CISA KEV, EPSS và lần đồng bộ gần nhất.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void load()} disabled={loading}>
          <RefreshCw size={14} /> Làm mới
        </button>
      </div>

      {error && (
        <div style={{ marginBottom: 16 }}>
          <ErrorDisplay error={error} onRetry={() => void load()} />
        </div>
      )}

      {loading ? (
        <div className="state-box">
          <div className="state-title">Đang nạp trạng thái tình báo...</div>
        </div>
      ) : status ? (
        <>
          <div className="fact-grid" style={{ marginBottom: 16 }}>
            {status.feeds.map((feed) => (
              <section key={feed.feed} className="card" aria-label={`Feed ${feed.feed}`} style={{ marginBottom: 0 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 8 }}>
                  <strong>{FEED_LABELS[feed.feed] ?? feed.feed}</strong>
                  <span className={`status-chip ${feed.stale ? 'warning' : 'success'}`}>
                    {feed.stale ? 'Quá hạn' : 'Còn mới'}
                  </span>
                </div>
                <div className="fact-label">Tuổi dữ liệu</div>
                <div className="fact-value tabular">{formatAge(feed.age_seconds)}</div>
                {feed.snapshot ? (
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)', marginTop: 8 }}>
                    <div className="tabular">{feed.snapshot.record_count.toLocaleString('vi-VN')} bản ghi</div>
                    <div className="mono">{feed.snapshot.version}</div>
                    <div>Tải về: {formatIsoDateTime(feed.snapshot.fetched_at)}</div>
                  </div>
                ) : (
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)', marginTop: 8 }}>
                    Feed này chưa có bản chụp nào.
                  </div>
                )}
              </section>
            ))}
          </div>

          <section className="card" aria-label="Lần đồng bộ gần nhất">
            <div className="card-title" style={{ marginBottom: 8 }}>Lần đồng bộ gần nhất</div>
            {run ? (
              <div style={{ fontSize: 'var(--text-sm)', display: 'flex', flexDirection: 'column', gap: 4 }}>
                <div>
                  <span
                    className={`status-chip ${
                      run.status === 'SUCCEEDED' ? 'success' : run.status === 'FAILED' ? 'danger' : 'accent'
                    }`}
                  >
                    {run.status === 'SUCCEEDED' ? 'Thành công' : run.status === 'FAILED' ? 'Thất bại' : 'Đang chạy'}
                  </span>{' '}
                  {run.trigger === 'schedule' ? 'theo lịch' : 'chạy tay'}
                </div>
                <div>Bắt đầu: {formatIsoDateTime(run.started_at)}</div>
                <div>Kết thúc: {formatIsoDateTime(run.finished_at)}</div>
                {run.error && (
                  <div className="mono" style={{ color: 'var(--danger)', overflowWrap: 'anywhere' }}>{run.error}</div>
                )}
              </div>
            ) : (
              <div style={{ fontSize: 'var(--text-sm)', color: 'var(--muted)' }}>Chưa có lần đồng bộ nào.</div>
            )}
          </section>
        </>
      ) : null}
    </div>
  );
};

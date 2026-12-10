import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { CalendarClock, ChevronRight, FolderKanban, GitCompare, Plus, RefreshCw } from 'lucide-react';
import { apiClient, toUiError } from '../api/client';
import type { Project, ProjectStatus, UiError } from '../api/types';
import { CopyableId } from '../components/CopyableId';
import { ErrorDisplay } from '../components/ErrorDisplay';
import { StatusChip } from '../components/StatusChip';
import { formatIsoDateTime, formatScheduleSummary } from '../utils/projectFormat';

export const ProjectListScreen: React.FC = () => {
  const [projects, setProjects] = useState<Project[]>([]);
  const [nextCursor, setNextCursor] = useState<string | undefined>(undefined);
  const [statusFilter, setStatusFilter] = useState<ProjectStatus | ''>('');
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<UiError | null>(null);

  const loadProjects = useCallback(async (status: ProjectStatus | '') => {
    try {
      setLoading(true);
      setError(null);
      const res = await apiClient.listProjects({
        limit: 50,
        ...(status ? { status } : {}),
      });
      setProjects(res.items);
      setNextCursor(res.next_cursor);
    } catch (err: unknown) {
      setError(toUiError(err, '/projects'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadProjects(statusFilter);
  }, [statusFilter, loadProjects]);

  const handleLoadMore = async () => {
    if (!nextCursor || loadingMore) return;
    try {
      setLoadingMore(true);
      const res = await apiClient.listProjects({
        limit: 50,
        cursor: nextCursor,
        ...(statusFilter ? { status: statusFilter } : {}),
      });
      setProjects((prev) => [...prev, ...res.items]);
      setNextCursor(res.next_cursor);
    } catch (err: unknown) {
      setError(toUiError(err, '/projects'));
    } finally {
      setLoadingMore(false);
    }
  };

  return (
    <div>
      <div className="filter-bar">
        <div>
          <h1 style={{ fontSize: 'var(--text-xl)', fontWeight: 700, color: 'var(--ink)' }}>
            Dự án Giám sát &amp; Lịch chạy (Projects)
          </h1>
          <p style={{ fontSize: 'var(--text-sm)', color: 'var(--muted)', marginTop: 2 }}>
            Quản lý tập mục tiêu theo phiên bản, chính sách RoE, lịch quét định kỳ và so sánh các lượt chạy.
          </p>
        </div>

        <div className="filter-group">
          <select
            className="form-select"
            aria-label="Lọc theo trạng thái dự án"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as ProjectStatus | '')}
          >
            <option value="">Tất cả trạng thái</option>
            <option value="ACTIVE">Đang hoạt động (ACTIVE)</option>
            <option value="PAUSED">Tạm dừng (PAUSED)</option>
            <option value="CLOSED">Đã đóng (CLOSED)</option>
          </select>

          <button
            type="button"
            className="btn"
            onClick={() => void loadProjects(statusFilter)}
            disabled={loading}
          >
            <RefreshCw size={14} /> Làm mới
          </button>

          <Link to="/projects/new" className="btn btn-primary">
            <Plus size={15} /> Tạo dự án
          </Link>
        </div>
      </div>

      {error && (
        <div style={{ marginBottom: 16 }}>
          <ErrorDisplay error={error} />
        </div>
      )}

      {loading ? (
        <div className="card" style={{ padding: 32, textAlign: 'center', color: 'var(--muted)' }}>
          Đang tải danh sách dự án...
        </div>
      ) : projects.length === 0 ? (
        <div className="card empty-state">
          <FolderKanban size={36} style={{ color: 'var(--muted)', marginBottom: 10 }} />
          <div style={{ fontWeight: 600, color: 'var(--ink)', marginBottom: 6 }}>
            Chưa có dự án nào
          </div>
          <p style={{ fontSize: 'var(--text-sm)', color: 'var(--muted)', marginBottom: 14 }}>
            Tạo dự án mới để định nghĩa mục tiêu, chính sách RoE và lịch chạy định kỳ.
          </p>
          <Link to="/projects/new" className="btn btn-primary">
            <Plus size={15} /> Tạo dự án đầu tiên
          </Link>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {projects.map((p) => {
            const latest = p.open_campaign ?? p.latest_campaign;
            return (
              <div key={p.project_id} className="card">
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'flex-start',
                    flexWrap: 'wrap',
                    gap: 12,
                  }}
                >
                  <div style={{ flex: '1 1 320px', minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <Link
                        to={`/projects/${p.project_id}`}
                        style={{
                          fontSize: 'var(--text-base)',
                          fontWeight: 700,
                          color: 'var(--ink)',
                          textDecoration: 'none',
                        }}
                      >
                        {p.name}
                      </Link>
                      <StatusChip status={p.status} size="sm" />
                      <span className="brand-badge">Mục tiêu v{p.target_version}</span>
                      <span className="brand-badge">RoE v{p.policy_version}</span>
                      <span className="brand-badge">{p.policy.network_profile}</span>
                    </div>

                    <p
                      style={{
                        fontSize: 'var(--text-sm)',
                        color: 'var(--muted)',
                        marginTop: 6,
                        marginBottom: 8,
                      }}
                    >
                      {p.objective}
                    </p>

                    <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
                      <CopyableId value={p.project_id} prefix="Project" />
                      <span
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 4,
                          fontSize: 'var(--text-xs)',
                          color: 'var(--muted)',
                        }}
                      >
                        <CalendarClock size={13} />
                        {formatScheduleSummary(p.schedule)}
                      </span>
                      {p.next_fire_at && (
                        <span className="mono tabular" style={{ fontSize: 'var(--text-xs)', color: 'var(--ink)' }}>
                          Lượt kế: {formatIsoDateTime(p.next_fire_at)}
                        </span>
                      )}
                    </div>
                  </div>

                  <div
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      alignItems: 'flex-end',
                      gap: 8,
                    }}
                  >
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                      <span className="mono tabular" style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
                        {p.campaigns_total} lượt · ${p.spend_to_date.llm_cost_usd.toFixed(4)}
                        {p.max_cost_per_day_usd !== null ? ` / $${p.max_cost_per_day_usd}/ngày` : ''}
                      </span>
                      {latest && (
                        <Link
                          to={`/campaigns/${latest.campaign_id}`}
                          className="btn btn-sm"
                          title={latest.name}
                        >
                          Lượt #{latest.run_no}: <StatusChip status={latest.status} size="sm" />
                        </Link>
                      )}
                    </div>

                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      {p.campaigns_total >= 2 && (
                        <Link to={`/projects/${p.project_id}/diff`} className="btn btn-sm">
                          <GitCompare size={13} /> So sánh lượt
                        </Link>
                      )}
                      <Link to={`/projects/${p.project_id}`} className="btn btn-sm btn-primary">
                        Chi tiết dự án <ChevronRight size={14} />
                      </Link>
                    </div>
                  </div>
                </div>
              </div>
            );
          })}

          {nextCursor && (
            <div style={{ display: 'flex', justifyContent: 'center', marginTop: 4 }}>
              <button
                type="button"
                className="btn"
                onClick={handleLoadMore}
                disabled={loadingMore}
              >
                {loadingMore ? 'Đang tải...' : 'Tải thêm dự án'}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

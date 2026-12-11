import React, { useCallback, useEffect, useState } from 'react';
import { Link, Outlet, useNavigate, useParams } from 'react-router-dom';
import { AlertTriangle, Rocket } from 'lucide-react';
import { apiClient, generateIdempotencyKey, toUiError } from '../../api/client';
import type { Project, UiError } from '../../api/types';
import { CopyableId } from '../../components/CopyableId';
import { ErrorDisplay } from '../../components/ErrorDisplay';
import { StatusChip } from '../../components/StatusChip';
import { Breadcrumb, TabNav } from '../../components/TabNav';
import type { ProjectContext } from '../../utils/outlet';
import { formatIsoDateTime } from '../../utils/projectFormat';
import { PROJECT_TABS, campaignPath, projectPath } from '../../utils/routes';

export const ProjectLayout: React.FC = () => {
  const { pid = '' } = useParams<{ pid: string }>();
  const navigate = useNavigate();

  const [project, setProject] = useState<Project | null>(null);
  const [error, setError] = useState<UiError | null>(null);
  const [actionError, setActionError] = useState<UiError | null>(null);
  const [starting, setStarting] = useState(false);
  const [startIdempKey, setStartIdempKey] = useState<string>(() => generateIdempotencyKey());

  const loadProject = useCallback(async () => {
    try {
      setError(null);
      setProject(await apiClient.getProject(pid));
    } catch (err: unknown) {
      setError(toUiError(err, `/projects/${pid}`));
    }
  }, [pid]);

  useEffect(() => {
    setProject(null);
    setActionError(null);
    void loadProject();
  }, [loadProject]);

  const handleStartNow = async () => {
    if (!project) return;
    try {
      setStarting(true);
      setActionError(null);
      const created = await apiClient.startProjectCampaign(project.project_id, {
        idempotencyKey: startIdempKey,
      });
      setStartIdempKey(generateIdempotencyKey());
      navigate(campaignPath(project.project_id, created.campaign_id));
    } catch (err: unknown) {
      setActionError(toUiError(err, `/projects/${project.project_id}/campaigns`));
    } finally {
      setStarting(false);
    }
  };

  if (error) {
    return (
      <div>
        <Breadcrumb items={[{ label: 'Dự án', to: '/projects' }, { label: 'Không tải được' }]} />
        <ErrorDisplay error={error} onRetry={() => void loadProject()} />
      </div>
    );
  }

  if (!project || project.project_id !== pid) {
    return (
      <div className="card" style={{ padding: 32, textAlign: 'center', color: 'var(--muted)' }}>
        Đang tải chi tiết dự án...
      </div>
    );
  }

  const isClosed = project.status === 'CLOSED';
  const canStartNow = project.status === 'ACTIVE' && !project.open_campaign;
  const context: ProjectContext = { project, setProject };

  return (
    <div>
      <Breadcrumb items={[{ label: 'Dự án', to: '/projects' }, { label: project.name }]} />
      <div className="filter-bar">
        <div style={{ flex: '1 1 360px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <h1 style={{ fontSize: 'var(--text-xl)', fontWeight: 700, color: 'var(--ink)' }}>
              {project.name}
            </h1>
            <StatusChip status={project.status} size="md" />
            <span className="brand-badge">Mục tiêu v{project.target_version}</span>
            <span className="brand-badge">RoE v{project.policy_version}</span>
            {project.schedule_version !== null && project.schedule_version !== undefined && (
              <span className="brand-badge">Lịch v{project.schedule_version}</span>
            )}
          </div>
          <p style={{ color: 'var(--muted)', marginTop: 4, fontSize: 'var(--text-sm)' }}>
            {project.objective}
          </p>
          <div style={{ display: 'flex', gap: 12, marginTop: 8, flexWrap: 'wrap' }}>
            <CopyableId value={project.project_id} prefix="Project ID" />
          </div>
        </div>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'flex-start' }}>
          {project.open_campaign && (
            <Link to={campaignPath(pid, project.open_campaign.campaign_id)} className="btn">
              Xem lượt #{project.open_campaign.run_no} đang chạy
            </Link>
          )}
          <button
            type="button"
            className="btn btn-primary"
            disabled={starting || !canStartNow}
            title={
              isClosed
                ? 'Dự án đã đóng vĩnh viễn'
                : project.status !== 'ACTIVE'
                ? 'Dự án đang tạm dừng'
                : project.open_campaign
                ? `Đang có lượt #${project.open_campaign.run_no} chưa kết thúc`
                : 'Khởi chạy chiến dịch mới ngay'
            }
            onClick={() => void handleStartNow()}
          >
            <Rocket size={14} /> Chạy ngay
          </button>
        </div>
      </div>

      {isClosed && (
        <div
          className="card"
          role="note"
          style={{
            marginBottom: 16,
            backgroundColor: 'var(--subtle)',
            borderColor: 'var(--line)',
            fontSize: 'var(--text-sm)',
          }}
        >
          <strong>Dự án đã đóng vĩnh viễn ({formatIsoDateTime(project.closed_at)}):</strong> Mọi thao tác
          chỉnh sửa mục tiêu, RoE, lịch chạy hoặc khởi chạy lượt mới đều bị khóa.
        </div>
      )}

      {!isClosed && project.last_fire_failure && (
        <div
          className="card"
          role="alert"
          style={{
            marginBottom: 16,
            backgroundColor: 'var(--warning-bg)',
            borderColor: 'var(--warning)',
            color: 'var(--warning)',
            fontSize: 'var(--text-sm)',
            overflowWrap: 'anywhere',
          }}
        >
          <strong style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <AlertTriangle size={16} /> Lịch chạy của dự án đang bị lỗi
          </strong>
          <p style={{ marginTop: 4 }}>
            {project.last_fire_failure.message} Lỗi liên tiếp{' '}
            {project.last_fire_failure.consecutive_failures} lần, gần nhất lúc{' '}
            {formatIsoDateTime(project.last_fire_failure.failed_at)} (mã lỗi{' '}
            <span className="mono">{project.last_fire_failure.error_class}</span>).
          </p>
          <p style={{ marginTop: 4 }}>
            {project.status === 'PAUSED'
              ? 'Dự án đang tạm dừng nên hệ thống không thử lại. Bấm "Kích hoạt lại" để thử.'
              : 'Hệ thống tự thử lại. Cảnh báo tự tắt khi lịch tạo được lượt chạy mới.'}
          </p>
          <p style={{ marginTop: 4, fontWeight: 600 }}>Bạn có thể:</p>
          <ul style={{ margin: '4px 0 0', paddingLeft: 20 }}>
            <li>Kiểm tra mục tiêu, chính sách RoE và lịch chạy trong tab Cài đặt.</li>
            <li>Gửi Project ID và mã lỗi cho quản trị hệ thống để xem log của worker.</li>
            {project.status === 'ACTIVE' && (
              <li>Bấm "Tạm dừng" trong tab Cài đặt nếu muốn ngừng thử lại trong lúc xử lý.</li>
            )}
          </ul>
        </div>
      )}

      {actionError && (
        <div style={{ marginBottom: 16 }}>
          <ErrorDisplay error={actionError} />
        </div>
      )}

      <TabNav
        label="Các tab của dự án"
        tabs={PROJECT_TABS.map(([tab, label]) => ({ to: projectPath(pid, tab), label }))}
      />
      <Outlet context={context} />
    </div>
  );
};

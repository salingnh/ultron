import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  CalendarClock,
  ChevronLeft,
  Edit3,
  GitCompare,
  Lock,
  Pause,
  Play,
  Rocket,
  Shield,
  Target,
} from 'lucide-react';
import { ApiError, apiClient, generateIdempotencyKey, toUiError } from '../api/client';
import type {
  AppError,
  CapabilityItem,
  PlatformLimits,
  Project,
  ProjectRunItem,
  RoEPolicy,
  Targets,
  UiError,
} from '../api/types';
import { CopyableId } from '../components/CopyableId';
import { ErrorDisplay, InlineFieldError } from '../components/ErrorDisplay';
import { InternetConfirmModal } from '../components/InternetConfirmModal';
import { RoEPolicyFields } from '../components/RoEPolicyFields';
import { ScheduleFields } from '../components/ScheduleFields';
import { StatusChip } from '../components/StatusChip';
import {
  findDuplicates,
  isValidDomainSeed,
  isValidIpOrCidr,
  mapServerFieldToKey,
  parseLines,
  policyToFormValues,
  scheduleToFormValues,
  validatePolicyForm,
  validateScheduleForm,
  type PolicyFormValues,
  type ScheduleFormValues,
} from '../utils/campaignValidation';
import {
  formatFireSkipReason,
  formatIsoDateTime,
  formatOnExpiryLabel,
  formatScheduleSummary,
  targetsToTextFields,
} from '../utils/projectFormat';

export const ProjectDetailScreen: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [project, setProject] = useState<Project | null>(null);
  const [runs, setRuns] = useState<ProjectRunItem[]>([]);
  const [runsCursor, setRunsCursor] = useState<string | undefined>(undefined);
  const [includeSkipped, setIncludeSkipped] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<UiError | null>(null);

  const [actionError, setActionError] = useState<UiError | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [actionLoading, setActionLoading] = useState(false);
  const [startIdempKey, setStartIdempKey] = useState<string>(() => generateIdempotencyKey());
  const [lifecycleModal, setLifecycleModal] = useState<'pause' | 'resume' | 'close' | null>(null);
  const [lifecycleReason, setLifecycleReason] = useState('');

  // Metadata / on_expiry editor
  const [editingMeta, setEditingMeta] = useState(false);
  const [metaName, setMetaName] = useState('');
  const [metaOnExpiry, setMetaOnExpiry] = useState<'skip_new_runs' | 'cancel_active'>('skip_new_runs');

  // Targets editor
  const [editingTargets, setEditingTargets] = useState(false);
  const [domainsText, setDomainsText] = useState('');
  const [ipsText, setIpsText] = useState('');
  const [keywordsText, setKeywordsText] = useState('');
  const [targetErrors, setTargetErrors] = useState<Record<string, string>>({});
  const [targetsIdempKey, setTargetsIdempKey] = useState<string>(() => generateIdempotencyKey());

  // Schedule editor & preview
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleValues, setScheduleValues] = useState<ScheduleFormValues>(() =>
    scheduleToFormValues(null)
  );
  const [scheduleErrors, setScheduleErrors] = useState<Record<string, string>>({});
  const [scheduleIdempKey, setScheduleIdempKey] = useState<string>(() => generateIdempotencyKey());
  const [previewFires, setPreviewFires] = useState<string[] | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);

  // Policy editor
  const [editingPolicy, setEditingPolicy] = useState(false);
  const [policyValues, setPolicyValues] = useState<PolicyFormValues>(() => policyToFormValues());
  const [applyToOpenCampaign, setApplyToOpenCampaign] = useState(true);
  const [policyClientErrors, setPolicyClientErrors] = useState<Record<string, string>>({});
  const [policyServerErrors, setPolicyServerErrors] = useState<Record<string, AppError | undefined>>({});
  const [policyIdempKey, setPolicyIdempKey] = useState<string>(() => generateIdempotencyKey());
  const [pendingInternetPolicy, setPendingInternetPolicy] = useState<RoEPolicy | null>(null);
  const [capabilities, setCapabilities] = useState<CapabilityItem[]>([]);
  const [limits, setLimits] = useState<PlatformLimits | null>(null);

  const loadProjectAndRuns = useCallback(
    async (projectId: string, showSkipped: boolean, showLoading: boolean = true) => {
      try {
        if (showLoading) setLoading(true);
        setError(null);
        const [projData, runsData] = await Promise.all([
          apiClient.getProject(projectId),
          apiClient.listProjectCampaigns(projectId, { limit: 30, include_skipped: showSkipped }),
        ]);
        setProject(projData);
        setRuns(runsData.items);
        setRunsCursor(runsData.next_cursor);
      } catch (err: unknown) {
        setError(toUiError(err, `/projects/${projectId}`));
      } finally {
        if (showLoading) setLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    if (id) void loadProjectAndRuns(id, includeSkipped);
  }, [id, includeSkipped, loadProjectAndRuns]);

  useEffect(() => {
    apiClient.listCapabilities().then((r) => setCapabilities(r.items)).catch(() => {});
    apiClient.getPlatformLimits().then(setLimits).catch(() => {});
  }, []);

  const refreshAll = async () => {
    if (!id) return;
    await loadProjectAndRuns(id, includeSkipped);
  };

  const handleLoadMoreRuns = async () => {
    if (!id || !runsCursor) return;
    try {
      const more = await apiClient.listProjectCampaigns(id, {
        cursor: runsCursor,
        limit: 30,
        include_skipped: includeSkipped,
      });
      setRuns((prev) => [...prev, ...more.items]);
      setRunsCursor(more.next_cursor);
    } catch (err: unknown) {
      setActionError(toUiError(err, `/projects/${id}/campaigns`));
    }
  };

  const handleStartNow = async () => {
    if (!project) return;
    try {
      setActionLoading(true);
      setActionError(null);
      setActionSuccess(null);
      const created = await apiClient.startProjectCampaign(project.project_id, {
        idempotencyKey: startIdempKey,
      });
      setStartIdempKey(generateIdempotencyKey());
      navigate(`/campaigns/${created.campaign_id}`);
    } catch (err: unknown) {
      setActionError(toUiError(err, `/projects/${project.project_id}/campaigns`));
    } finally {
      setActionLoading(false);
    }
  };

  const handleLifecycleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!project || !lifecycleModal) return;
    try {
      setActionLoading(true);
      setActionError(null);
      setActionSuccess(null);
      let updated: Project;
      if (lifecycleModal === 'pause') {
        updated = await apiClient.pauseProject(project.project_id, lifecycleReason.trim() || undefined);
      } else if (lifecycleModal === 'resume') {
        updated = await apiClient.resumeProject(project.project_id, lifecycleReason.trim() || undefined);
      } else {
        updated = await apiClient.closeProject(project.project_id, lifecycleReason.trim() || undefined);
      }
      setProject(updated);
      setLifecycleModal(null);
      setActionSuccess(`Đã cập nhật trạng thái dự án thành ${updated.status}.`);
      // Closing cancels the open run server-side, so the run history on screen is stale.
      await loadProjectAndRuns(project.project_id, includeSkipped, false);
    } catch (err: unknown) {
      setActionError(toUiError(err, `/projects/${project.project_id}/${lifecycleModal}`));
    } finally {
      setActionLoading(false);
    }
  };

  const handleSaveMeta = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!project) return;
    const trimmed = metaName.trim();
    if (!trimmed) {
      setActionError({ code: 'INPUT_INVALID', message: 'Tên dự án không được để trống.' });
      return;
    }
    try {
      setActionLoading(true);
      setActionError(null);
      const updated = await apiClient.updateProject(project.project_id, {
        name: trimmed,
        on_expiry: metaOnExpiry,
      });
      setProject(updated);
      setEditingMeta(false);
      setActionSuccess('Đã cập nhật thông tin & chính sách hết hạn dự án.');
    } catch (err: unknown) {
      setActionError(toUiError(err, `/projects/${project.project_id}`));
    } finally {
      setActionLoading(false);
    }
  };

  const handleSaveTargets = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!project) return;
    const domains = parseLines(domainsText);
    const ips = parseLines(ipsText);
    const keywords = parseLines(keywordsText);
    const errs: Record<string, string> = {};

    if (domains.length === 0 && ips.length === 0 && keywords.length === 0) {
      errs.targets = 'Cần ít nhất một tên miền, IP/CIDR hoặc từ khóa.';
    }
    const domDups = findDuplicates(domains);
    if (domDups.length > 0) errs.domainsText = `Tên miền lặp: ${domDups.join(', ')}`;
    else if (domains.some((d) => !isValidDomainSeed(d))) {
      errs.domainsText = 'Có tên miền không hợp lệ.';
    }
    const ipDups = findDuplicates(ips);
    if (ipDups.length > 0) errs.ipsText = `IP/CIDR lặp: ${ipDups.join(', ')}`;
    else if (ips.some((ip) => !isValidIpOrCidr(ip))) {
      errs.ipsText = 'Có IP/CIDR không hợp lệ.';
    }
    const kwDups = findDuplicates(keywords);
    if (kwDups.length > 0) errs.keywordsText = `Từ khóa lặp: ${kwDups.join(', ')}`;

    setTargetErrors(errs);
    if (Object.keys(errs).length > 0) return;

    const nextTargets: { domains?: string[]; ips?: string[]; keywords?: string[] } = {};
    if (domains.length > 0) nextTargets.domains = domains;
    if (ips.length > 0) nextTargets.ips = ips;
    if (keywords.length > 0) nextTargets.keywords = keywords;

    try {
      setActionLoading(true);
      setActionError(null);
      const updated = await apiClient.updateProjectTargets(
        project.project_id,
        { targets: nextTargets as Targets },
        { idempotencyKey: targetsIdempKey }
      );
      setProject(updated);
      setEditingTargets(false);
      setTargetsIdempKey(generateIdempotencyKey());
      setActionSuccess(`Đã lưu mục tiêu phiên bản v${updated.target_version}.`);
    } catch (err: unknown) {
      setActionError(toUiError(err, `/projects/${project.project_id}/targets`));
    } finally {
      setActionLoading(false);
    }
  };

  const handleSaveSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!project) return;
    const { errors: errs, schedule } = validateScheduleForm(scheduleValues);
    setScheduleErrors(errs);
    if (Object.keys(errs).length > 0) return;

    try {
      setActionLoading(true);
      setActionError(null);
      const updated = await apiClient.updateProjectSchedule(
        project.project_id,
        { spec: schedule },
        { idempotencyKey: scheduleIdempKey }
      );
      setProject(updated);
      setEditingSchedule(false);
      setPreviewFires(null);
      setScheduleIdempKey(generateIdempotencyKey());
      setActionSuccess(
        updated.schedule
          ? `Đã cập nhật lịch chạy (v${updated.schedule_version ?? 1}).`
          : 'Đã gỡ lịch chạy định kỳ.'
      );
    } catch (err: unknown) {
      setActionError(toUiError(err, `/projects/${project.project_id}/schedule`));
    } finally {
      setActionLoading(false);
    }
  };

  const handlePreviewSchedule = async () => {
    if (!project) return;
    try {
      setPreviewLoading(true);
      setActionError(null);
      const res = await apiClient.previewProjectSchedule(project.project_id);
      setPreviewFires(res.next_fires);
    } catch (err: unknown) {
      setActionError(toUiError(err, `/projects/${project.project_id}/schedule/preview`));
    } finally {
      setPreviewLoading(false);
    }
  };

  const executeSavePolicy = async (policy: RoEPolicy) => {
    if (!project) return;
    try {
      setActionLoading(true);
      setActionError(null);
      setPolicyServerErrors({});
      const updated = await apiClient.updateProjectPolicy(
        project.project_id,
        { policy, apply_to_open_campaign: applyToOpenCampaign },
        { idempotencyKey: policyIdempKey }
      );
      setProject(updated);
      setEditingPolicy(false);
      setPendingInternetPolicy(null);
      setPolicyIdempKey(generateIdempotencyKey());
      setActionSuccess(`Đã cập nhật chính sách RoE (v${updated.policy_version}).`);
    } catch (err: unknown) {
      setPendingInternetPolicy(null);
      setActionError(toUiError(err, `/projects/${project.project_id}/policy`));
      if (err instanceof ApiError && err.appError) {
        const mappedKey = mapServerFieldToKey(err.appError.field);
        if (mappedKey) setPolicyServerErrors({ [mappedKey]: err.appError });
      }
    } finally {
      setActionLoading(false);
    }
  };

  const handleSavePolicySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const { errors: errs, policy } = validatePolicyForm(policyValues);
    setPolicyClientErrors(errs);
    setPolicyServerErrors({});
    if (Object.keys(errs).length > 0 || !policy) return;
    if (policy.network_profile === 'internet') {
      setPendingInternetPolicy(policy);
      return;
    }
    await executeSavePolicy(policy);
  };

  if (loading) {
    return (
      <div className="card" style={{ padding: 32, textAlign: 'center', color: 'var(--muted)' }}>
        Đang tải chi tiết dự án...
      </div>
    );
  }

  if (error || !project) {
    return (
      <div>
        <Link to="/projects" className="btn btn-sm" style={{ marginBottom: 12 }}>
          <ChevronLeft size={14} /> Quay lại danh sách dự án
        </Link>
        {error && <ErrorDisplay error={error} />}
      </div>
    );
  }

  const isClosed = project.status === 'CLOSED';
  const canStartNow = project.status === 'ACTIVE' && !project.open_campaign;
  const parsedTargets = targetsToTextFields(project.targets);

  return (
    <div>
      {/* Header */}
      <div className="filter-bar">
        <div style={{ flex: '1 1 360px' }}>
          <div style={{ marginBottom: 8 }}>
            <Link to="/projects" className="btn btn-sm" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
              <ChevronLeft size={14} /> Danh sách dự án
            </Link>
          </div>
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
          <button
            type="button"
            className="btn btn-primary"
            disabled={actionLoading || !canStartNow}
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

          <Link to={`/projects/${project.project_id}/diff`} className="btn">
            <GitCompare size={14} /> So sánh lượt
          </Link>

          {project.status === 'ACTIVE' && (
            <button
              type="button"
              className="btn btn-warning"
              disabled={actionLoading}
              onClick={() => {
                setLifecycleReason('Tạm dừng dự án theo yêu cầu điều độ');
                setLifecycleModal('pause');
              }}
            >
              <Pause size={14} /> Tạm dừng
            </button>
          )}

          {project.status === 'PAUSED' && (
            <button
              type="button"
              className="btn btn-primary"
              disabled={actionLoading}
              onClick={() => {
                setLifecycleReason('Kích hoạt lại dự án');
                setLifecycleModal('resume');
              }}
            >
              <Play size={14} /> Kích hoạt lại
            </button>
          )}

          {!isClosed && (
            <button
              type="button"
              className="btn btn-danger"
              disabled={actionLoading}
              onClick={() => {
                setLifecycleReason('Đóng dự án vĩnh viễn');
                setLifecycleModal('close');
              }}
            >
              <Lock size={14} /> Đóng vĩnh viễn
            </button>
          )}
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
            <li>Kiểm tra mục tiêu, chính sách RoE và lịch chạy của dự án bên dưới.</li>
            <li>Gửi Project ID và mã lỗi cho quản trị hệ thống để xem log của worker.</li>
            {project.status === 'ACTIVE' && (
              <li>Bấm "Tạm dừng" nếu muốn ngừng thử lại trong lúc xử lý.</li>
            )}
          </ul>
        </div>
      )}

      {actionSuccess && (
        <div
          className="card"
          role="status"
          style={{
            marginBottom: 16,
            backgroundColor: 'var(--success-bg)',
            borderColor: 'var(--success)',
            color: 'var(--success)',
            fontSize: 'var(--text-sm)',
            fontWeight: 600,
          }}
        >
          {actionSuccess}
        </div>
      )}

      {actionError && (
        <div style={{ marginBottom: 16 }}>
          <ErrorDisplay error={actionError} />
        </div>
      )}

      {/* Summary metrics */}
      <div
        className="card"
        style={{
          marginBottom: 16,
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
          gap: 12,
        }}
      >
        <div>
          <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>Tổng số lượt chạy</div>
          <div className="mono tabular" style={{ fontSize: 'var(--text-lg)', fontWeight: 700 }}>
            {project.campaigns_total}
          </div>
        </div>
        <div>
          <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>Chi phí tích lũy</div>
          <div className="mono tabular" style={{ fontSize: 'var(--text-lg)', fontWeight: 700 }}>
            ${project.spend_to_date.llm_cost_usd.toFixed(4)}
          </div>
          <div className="mono tabular" style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
            {project.spend_to_date.llm_tokens.toLocaleString('vi-VN')} tokens · {project.spend_to_date.jobs} jobs
          </div>
        </div>
        <div>
          <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>Trần theo ngày (lịch)</div>
          <div className="mono tabular" style={{ fontSize: 'var(--text-sm)', fontWeight: 600 }}>
            {project.max_cost_per_day_usd !== null
              ? `$${project.max_cost_per_day_usd}/ngày`
              : 'Không áp dụng'}
          </div>
          <div className="mono tabular" style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
            {project.max_tokens_per_day !== null
              ? `${project.max_tokens_per_day.toLocaleString('vi-VN')} tokens/ngày`
              : '—'}
          </div>
        </div>
        <div>
          <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>Khi hết hạn ủy quyền</div>
          <div style={{ fontSize: 'var(--text-sm)', fontWeight: 600, marginTop: 2 }}>
            {formatOnExpiryLabel(project.on_expiry)}
          </div>
        </div>
      </div>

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
            <button type="button" className="btn btn-sm" onClick={() => void refreshAll()}>
              Làm mới
            </button>
          </div>
        </div>

        {runs.length === 0 ? (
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
                        to={`/campaigns/${c.campaign_id}`}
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
                          <Link to={`/campaigns/${f.blocking_campaign_id}`}>Xem chiến dịch đang chặn</Link>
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

      {/* 2-column grid: Targets + Schedule + Metadata on left, Policy on right */}
      <div className="form-layout-2col">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {/* Targets */}
          <div className="card">
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                marginBottom: 10,
              }}
            >
              <div className="card-title">
                <Target size={16} style={{ color: 'var(--accent)' }} />
                <span>Mục tiêu (v{project.target_version})</span>
              </div>
              {!isClosed && !editingTargets && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setDomainsText(parsedTargets.domainsText);
                    setIpsText(parsedTargets.ipsText);
                    setKeywordsText(parsedTargets.keywordsText);
                    setTargetErrors({});
                    setTargetsIdempKey(generateIdempotencyKey());
                    setEditingTargets(true);
                  }}
                >
                  <Edit3 size={13} /> Sửa mục tiêu
                </button>
              )}
            </div>

            {editingTargets ? (
              <form onSubmit={handleSaveTargets}>
                {targetErrors.targets && (
                  <div style={{ color: 'var(--danger)', fontSize: 'var(--text-xs)', marginBottom: 8 }}>
                    {targetErrors.targets}
                  </div>
                )}
                <div className="form-field">
                  <label className="form-label" htmlFor="edit-targets-domains">
                    Tên miền (domains)
                  </label>
                  <textarea
                    id="edit-targets-domains"
                    className="form-textarea"
                    value={domainsText}
                    onChange={(e) => {
                      setDomainsText(e.target.value);
                      setTargetsIdempKey(generateIdempotencyKey());
                    }}
                  />
                  <InlineFieldError clientError={targetErrors.domainsText} />
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="edit-targets-ips">
                    IP / CIDR (ips)
                  </label>
                  <textarea
                    id="edit-targets-ips"
                    className="form-textarea"
                    value={ipsText}
                    onChange={(e) => {
                      setIpsText(e.target.value);
                      setTargetsIdempKey(generateIdempotencyKey());
                    }}
                  />
                  <InlineFieldError clientError={targetErrors.ipsText} />
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="edit-targets-keywords">
                    Từ khóa (keywords)
                  </label>
                  <textarea
                    id="edit-targets-keywords"
                    className="form-textarea"
                    value={keywordsText}
                    onChange={(e) => {
                      setKeywordsText(e.target.value);
                      setTargetsIdempKey(generateIdempotencyKey());
                    }}
                  />
                  <InlineFieldError clientError={targetErrors.keywordsText} />
                </div>
                <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setEditingTargets(false)}
                    disabled={actionLoading}
                  >
                    Hủy
                  </button>
                  <button type="submit" className="btn btn-sm btn-primary" disabled={actionLoading}>
                    Lưu phiên bản mục tiêu mới
                  </button>
                </div>
              </form>
            ) : (
              <div style={{ fontSize: 'var(--text-xs)', display: 'flex', flexDirection: 'column', gap: 6 }}>
                <div>
                  <strong>Domains:</strong>{' '}
                  <span className="mono">{parsedTargets.domainsText.replace(/\n/g, ', ') || '—'}</span>
                </div>
                <div>
                  <strong>IP / CIDR:</strong>{' '}
                  <span className="mono">{parsedTargets.ipsText.replace(/\n/g, ', ') || '—'}</span>
                </div>
                <div>
                  <strong>Keywords:</strong>{' '}
                  <span className="mono">{parsedTargets.keywordsText.replace(/\n/g, ', ') || '—'}</span>
                </div>
              </div>
            )}
          </div>

          {/* Schedule */}
          <div className="card">
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                marginBottom: 10,
                flexWrap: 'wrap',
                gap: 8,
              }}
            >
              <div className="card-title">
                <CalendarClock size={16} style={{ color: 'var(--accent)' }} />
                <span>Lịch chạy định kỳ</span>
              </div>
              <div style={{ display: 'flex', gap: 6 }}>
                {project.schedule && !editingSchedule && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={previewLoading}
                    onClick={() => void handlePreviewSchedule()}
                  >
                    {previewLoading ? 'Đang tính...' : 'Xem 5 lượt kế'}
                  </button>
                )}
                {!isClosed && !editingSchedule && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      setScheduleValues(scheduleToFormValues(project.schedule));
                      setScheduleErrors({});
                      setScheduleIdempKey(generateIdempotencyKey());
                      setEditingSchedule(true);
                    }}
                  >
                    <Edit3 size={13} /> Sửa lịch
                  </button>
                )}
              </div>
            </div>

            {editingSchedule ? (
              <form onSubmit={handleSaveSchedule}>
                <ScheduleFields
                  idPrefix="edit-schedule"
                  values={scheduleValues}
                  onChange={(patch) => {
                    setScheduleValues((prev) => ({ ...prev, ...patch }));
                    setScheduleIdempKey(generateIdempotencyKey());
                  }}
                  clientErrors={scheduleErrors}
                  disabled={actionLoading}
                />
                <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setEditingSchedule(false)}
                    disabled={actionLoading}
                  >
                    Hủy
                  </button>
                  <button type="submit" className="btn btn-sm btn-primary" disabled={actionLoading}>
                    Lưu lịch chạy
                  </button>
                </div>
              </form>
            ) : (
              <div style={{ fontSize: 'var(--text-xs)', display: 'flex', flexDirection: 'column', gap: 6 }}>
                <div>{formatScheduleSummary(project.schedule)}</div>
                <div>
                  <strong>Lượt kế tiếp:</strong>{' '}
                  <span className="mono tabular">{formatIsoDateTime(project.next_fire_at)}</span>
                </div>
                {previewFires && (
                  <div style={{ marginTop: 6, padding: 8, backgroundColor: 'var(--subtle)', borderRadius: 'var(--radius-sm)' }}>
                    <strong>5 lượt dự kiến:</strong>
                    <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                      {previewFires.length === 0 ? (
                        <li>Không có lượt nào.</li>
                      ) : (
                        previewFires.map((ts) => (
                          <li key={ts} className="mono tabular">
                            {formatIsoDateTime(ts)}
                          </li>
                        ))
                      )}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Metadata / on_expiry */}
          <div className="card">
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                marginBottom: 10,
              }}
            >
              <div className="card-title">
                <span>Thông tin &amp; Hết hạn ủy quyền</span>
              </div>
              {!isClosed && !editingMeta && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setMetaName(project.name);
                    setMetaOnExpiry(project.on_expiry);
                    setEditingMeta(true);
                  }}
                >
                  <Edit3 size={13} /> Sửa thông tin
                </button>
              )}
            </div>

            {editingMeta ? (
              <form onSubmit={handleSaveMeta}>
                <div className="form-field">
                  <label className="form-label" htmlFor="edit-meta-name">
                    Tên dự án *
                  </label>
                  <input
                    id="edit-meta-name"
                    type="text"
                    className="form-input"
                    value={metaName}
                    onChange={(e) => setMetaName(e.target.value)}
                  />
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="edit-meta-expiry">
                    Khi ủy quyền hết hạn (on_expiry)
                  </label>
                  <select
                    id="edit-meta-expiry"
                    className="form-select"
                    value={metaOnExpiry}
                    onChange={(e) =>
                      setMetaOnExpiry(e.target.value as 'skip_new_runs' | 'cancel_active')
                    }
                  >
                    <option value="skip_new_runs">Bỏ qua lượt chạy mới (skip_new_runs)</option>
                    <option value="cancel_active">Hủy chiến dịch đang mở (cancel_active)</option>
                  </select>
                </div>
                <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setEditingMeta(false)}
                    disabled={actionLoading}
                  >
                    Hủy
                  </button>
                  <button type="submit" className="btn btn-sm btn-primary" disabled={actionLoading}>
                    Lưu thay đổi
                  </button>
                </div>
              </form>
            ) : (
              <div style={{ fontSize: 'var(--text-xs)', display: 'flex', flexDirection: 'column', gap: 4 }}>
                <div>
                  <strong>Tên dự án:</strong> {project.name}
                </div>
                <div>
                  <strong>Hết hạn ủy quyền:</strong> {formatOnExpiryLabel(project.on_expiry)}
                </div>
                {project.policy.authorization?.valid_until && (
                  <div>
                    <strong>valid_until:</strong>{' '}
                    <span className="mono">{project.policy.authorization.valid_until}</span>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Right column: RoE Policy */}
        <div className="card">
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: 10,
            }}
          >
            <div className="card-title">
              <Shield size={16} style={{ color: 'var(--accent)' }} />
              <span>Chính sách RoE (v{project.policy_version})</span>
            </div>
            {!isClosed && !editingPolicy && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setPolicyValues(policyToFormValues(project.policy));
                  setPolicyClientErrors({});
                  setPolicyServerErrors({});
                  setPolicyIdempKey(generateIdempotencyKey());
                  setEditingPolicy(true);
                }}
              >
                <Edit3 size={13} /> Sửa RoE
              </button>
            )}
          </div>

          {editingPolicy ? (
            <form onSubmit={handleSavePolicySubmit}>
              <RoEPolicyFields
                idPrefix="edit-proj-policy"
                values={policyValues}
                onChange={(patch) => {
                  setPolicyValues((prev) => ({ ...prev, ...patch }));
                  setPolicyIdempKey(generateIdempotencyKey());
                }}
                clientErrors={policyClientErrors}
                serverErrors={policyServerErrors}
                capabilities={capabilities}
                limits={limits}
                disabled={actionLoading}
              />
              {project.open_campaign && (
                <label
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 8,
                    fontSize: 'var(--text-xs)',
                    marginBottom: 12,
                  }}
                >
                  <input
                    type="checkbox"
                    checked={applyToOpenCampaign}
                    onChange={(e) => setApplyToOpenCampaign(e.target.checked)}
                  />
                  <span>Áp dụng ngay cho chiến dịch đang mở (#{project.open_campaign.run_no})</span>
                </label>
              )}
              <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setEditingPolicy(false)}
                  disabled={actionLoading}
                >
                  Hủy
                </button>
                <button type="submit" className="btn btn-sm btn-primary" disabled={actionLoading}>
                  Lưu phiên bản RoE mới
                </button>
              </div>
            </form>
          ) : (
            <div style={{ fontSize: 'var(--text-xs)', display: 'flex', flexDirection: 'column', gap: 6 }}>
              <div>
                <strong>Profile:</strong> <span className="mono">{project.policy.network_profile}</span> ·{' '}
                <strong>Song song:</strong> {project.policy.max_parallel_jobs} ·{' '}
                <strong>Thời lượng:</strong> {project.policy.max_duration_hours}h
              </div>
              {project.policy.budget && (
                <div>
                  <strong>Ngân sách/lượt:</strong>{' '}
                  {project.policy.budget.max_llm_cost_usd !== undefined
                    ? `$${project.policy.budget.max_llm_cost_usd}`
                    : '—'}{' '}
                  · {project.policy.budget.max_jobs ?? '—'} jobs ·{' '}
                  {project.policy.budget.max_agent_sessions ?? '—'} phiên ·{' '}
                  idle {project.policy.budget.idle_cycles_before_pause}
                </div>
              )}
              {project.policy.authorization && (
                <div>
                  <strong>Ủy quyền:</strong> {project.policy.authorization.owner} ({project.policy.authorization.reference},{' '}
                  {project.policy.authorization.date}
                  {project.policy.authorization.valid_until
                    ? ` → ${project.policy.authorization.valid_until}`
                    : ''}
                  )
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Lifecycle modal */}
      {lifecycleModal && (
        <div
          role="dialog"
          aria-modal="true"
          style={{
            position: 'fixed',
            inset: 0,
            backgroundColor: 'rgba(15, 23, 42, 0.45)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: 16,
            zIndex: 60,
          }}
        >
          <form
            onSubmit={handleLifecycleSubmit}
            className="card"
            style={{ width: '100%', maxWidth: 440 }}
          >
            <h2 style={{ fontSize: 'var(--text-base)', fontWeight: 700, marginBottom: 8 }}>
              {lifecycleModal === 'pause'
                ? 'Tạm dừng dự án'
                : lifecycleModal === 'resume'
                ? 'Kích hoạt lại dự án'
                : 'Đóng dự án vĩnh viễn (CLOSED)'}
            </h2>
            {lifecycleModal === 'close' && (
              <p style={{ fontSize: 'var(--text-xs)', color: 'var(--danger)', marginBottom: 10 }}>
                Cảnh báo: trạng thái CLOSED là vĩnh viễn và không thể mở lại.
              </p>
            )}
            <div className="form-field">
              <label className="form-label" htmlFor="lifecycle-reason">
                Lý do
              </label>
              <input
                id="lifecycle-reason"
                type="text"
                className="form-input"
                value={lifecycleReason}
                onChange={(e) => setLifecycleReason(e.target.value)}
              />
            </div>
            <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setLifecycleModal(null)}
                disabled={actionLoading}
              >
                Hủy
              </button>
              <button
                type="submit"
                className={`btn btn-sm ${lifecycleModal === 'close' ? 'btn-danger' : 'btn-primary'}`}
                disabled={actionLoading}
              >
                Xác nhận
              </button>
            </div>
          </form>
        </div>
      )}

      <InternetConfirmModal
        isOpen={pendingInternetPolicy !== null}
        policy={pendingInternetPolicy}
        targets={project.targets}
        submitting={actionLoading}
        onCancel={() => setPendingInternetPolicy(null)}
        onConfirm={() => pendingInternetPolicy && void executeSavePolicy(pendingInternetPolicy)}
      />
    </div>
  );
};

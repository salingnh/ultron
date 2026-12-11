import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Outlet, useParams } from 'react-router-dom';
import { Pause, Play, XCircle } from 'lucide-react';
import { apiClient, toUiError } from '../../api/client';
import { createCoalescedRefresh } from '../../api/sse';
import type { Campaign, UiError } from '../../api/types';
import { StatusChip } from '../../components/StatusChip';
import { CopyableId } from '../../components/CopyableId';
import { ErrorDisplay } from '../../components/ErrorDisplay';
import { Breadcrumb, TabNav } from '../../components/TabNav';
import type { CampaignContext } from '../../utils/outlet';
import { CAMPAIGN_TABS, campaignPath, projectPath } from '../../utils/routes';

const CAMPAIGN_DETAIL_SSE_TYPES = [
  'job.started.v2',
  'job.completed.v2',
  'policy.denied.v2',
  'asset.discovered.v2',
  'knowledge.delta.v2',
];
const CAMPAIGN_DETAIL_SSE_TYPE_SET = new Set(CAMPAIGN_DETAIL_SSE_TYPES);

export const CampaignLayout: React.FC = () => {
  const { pid = '', cid: id = '' } = useParams<{ pid: string; cid: string }>();
  const [campaign, setCampaign] = useState<Campaign | null>(null);
  const [projectName, setProjectName] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<UiError | null>(null);
  const [actionLoading, setActionLoading] = useState(false);
  const [actionError, setActionError] = useState<UiError | null>(null);
  const [modalAction, setModalAction] = useState<'pause' | 'resume' | 'cancel' | null>(null);
  const [actionReason, setActionReason] = useState('');

  const loadCampaign = useCallback(async (campaignId: string, showLoading: boolean = true) => {
    try {
      if (showLoading) setLoading(true);
      setError(null);
      const data = await apiClient.getCampaign(campaignId);
      setCampaign(data);
    } catch (err: unknown) {
      setError(toUiError(err, `/campaigns/${campaignId}`));
    } finally {
      if (showLoading) setLoading(false);
    }
  }, []);

  const loadCampaignRef = useRef(loadCampaign);
  loadCampaignRef.current = loadCampaign;

  useEffect(() => {
    if (id) loadCampaign(id, true);
  }, [id, loadCampaign]);

  useEffect(() => {
    let active = true;
    setProjectName(null);
    apiClient.getProject(pid).then(
      (project) => { if (active) setProjectName(project.name); },
      // The breadcrumb falls back to the project id; the campaign itself is loaded separately.
      () => {},
    );
    return () => { active = false; };
  }, [pid]);

  // Subscribe to SSE events for real-time live updates (<2s), coalescing historical bursts into O(1) GETs
  useEffect(() => {
    if (!id) return;

    const refresher = createCoalescedRefresh(() => loadCampaignRef.current(id, false), 250);
    const sub = apiClient.subscribeCampaignEvents({
      campaignId: id,
      types: CAMPAIGN_DETAIL_SSE_TYPES,
      onEvent: (event) => {
        const payload = (event.data as { payload?: Record<string, unknown> })?.payload;
        if (payload && typeof payload === 'object') {
          const newStatus = payload.status as Campaign['status'] | undefined;
          const statusReason = payload.status_reason as string | undefined;

          if (newStatus) {
            setCampaign((prev) =>
              prev ? { ...prev, status: newStatus, status_reason: statusReason ?? prev.status_reason } : null
            );
          }
        }

        if (CAMPAIGN_DETAIL_SSE_TYPE_SET.has(event.type)) {
          refresher.trigger();
        }
      },
    });

    return () => {
      refresher.cancel();
      sub.close();
    };
  }, [id]);

  // Poll every 3s while campaign is non-terminal because campaign.status transitions
  // (e.g. RUNNING -> COMPLETED after final M03 session) emit no dedicated outbox SSE event.
  const campaignStatus = campaign?.status;
  useEffect(() => {
    if (!id || !campaignStatus) return;
    const isActive =
      campaignStatus === 'CREATED' ||
      campaignStatus === 'RUNNING' ||
      campaignStatus === 'WAITING';
    if (!isActive) return;

    const timer = setInterval(() => {
      loadCampaign(id, false);
    }, 3000);
    return () => clearInterval(timer);
  }, [id, campaignStatus, loadCampaign]);

  const handleExecuteAction = async () => {
    if (!campaign || !modalAction) return;
    try {
      setActionLoading(true);
      setActionError(null);
      let updated: Campaign;
      const reason = actionReason || (
        modalAction === 'pause'
          ? 'Tạm dừng tác chiến theo yêu cầu điều độ'
          : modalAction === 'resume'
          ? 'Tiếp tục lượt chạy'
          : 'Hủy toàn bộ job và dừng lượt chạy'
      );
      if (modalAction === 'pause') {
        updated = await apiClient.pauseCampaign(campaign.campaign_id, reason);
      } else if (modalAction === 'resume') {
        updated = await apiClient.resumeCampaign(campaign.campaign_id, reason);
      } else {
        updated = await apiClient.cancelCampaign(campaign.campaign_id, reason);
      }
      setCampaign(updated);
      setModalAction(null);
      setActionReason('');
      // Action responses carry no `progress`; only GET /campaigns/{id} does.
      void loadCampaign(campaign.campaign_id, false);
    } catch (err: unknown) {
      setActionError(
        toUiError(err, `/campaigns/${campaign.campaign_id}/${modalAction}`)
      );
    } finally {
      setActionLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="state-box">
        <div className="state-title">Đang nạp chi tiết lượt chạy...</div>
      </div>
    );
  }

  if (error || !campaign || campaign.project_id !== pid) {
    return (
      <div>
        <Breadcrumb
          items={[
            { label: 'Dự án', to: '/projects' },
            { label: projectName ?? pid, to: projectPath(pid, 'campaigns') },
            { label: 'Không tải được' },
          ]}
        />
        <ErrorDisplay
          error={error || (campaign ? 'Lượt chạy này không thuộc dự án trên đường dẫn' : 'Không tìm thấy lượt chạy')}
          onRetry={() => void loadCampaign(id)}
        />
      </div>
    );
  }

  const canPause =
    campaign.status === 'CREATED' ||
    campaign.status === 'RUNNING' ||
    campaign.status === 'WAITING';
  const canCancel = canPause || campaign.status === 'PAUSED';
  const context: CampaignContext = {
    campaign,
    setCampaign,
    reload: () => loadCampaign(id, false),
  };

  return (
    <div>
      <Breadcrumb
        items={[
          { label: 'Dự án', to: '/projects' },
          { label: projectName ?? pid, to: projectPath(pid) },
          { label: campaign.run_no ? `Lượt #${campaign.run_no}` : campaign.name },
        ]}
      />

      {/* Top Header Card */}
      <div className="card">
        <div className="card-header" style={{ alignItems: 'flex-start' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <h1 style={{ fontSize: 'var(--text-xl)', fontWeight: 700, color: 'var(--ink)' }}>
                {campaign.name}
              </h1>
              <StatusChip status={campaign.status} size="md" />
              <span className="brand-badge">RoE: {campaign.policy_version}</span>
            </div>
            <p style={{ color: 'var(--muted)', marginTop: 4, fontSize: 'var(--text-sm)' }}>
              {campaign.objective || 'Chưa thiết lập mục tiêu'}
            </p>
            <div style={{ display: 'flex', gap: 12, marginTop: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <CopyableId value={campaign.campaign_id} prefix="Campaign ID" />
              {campaign.scope_id && <CopyableId value={campaign.scope_id} prefix="Scope ID" />}
            </div>
          </div>

          {/* Action buttons with disable during submitting */}
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {canPause && (
              <button
                type="button"
                className="btn btn-warning"
                disabled={actionLoading}
                onClick={() => {
                  setActionError(null);
                  setActionReason('Tạm dừng tác chiến theo yêu cầu điều độ');
                  setModalAction('pause');
                }}
              >
                <Pause size={14} /> Tạm dừng (Pause)
              </button>
            )}

            {campaign.status === 'PAUSED' && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={actionLoading}
                onClick={() => {
                  setActionError(null);
                  setActionReason('Tiếp tục lượt chạy');
                  setModalAction('resume');
                }}
              >
                <Play size={14} /> Tiếp tục (Resume)
              </button>
            )}

            {canCancel && (
              <button
                type="button"
                className="btn btn-danger"
                disabled={actionLoading}
                onClick={() => {
                  setActionError(null);
                  setActionReason('Hủy toàn bộ job và dừng lượt chạy');
                  setModalAction('cancel');
                }}
              >
                <XCircle size={14} /> Hủy lượt chạy (Cancel)
              </button>
            )}
          </div>
        </div>

        {(campaign.status_reason || campaign.status_limit) && (
          <div
            style={{
              padding: '8px 12px',
              backgroundColor: 'var(--subtle)',
              borderLeft: '3px solid var(--warning)',
              borderRadius: 'var(--radius-sm)',
              fontSize: 'var(--text-xs)',
              marginTop: 10,
              display: 'flex',
              flexDirection: 'column',
              gap: 4,
            }}
          >
            {campaign.status_reason && (
              <div>
                <strong>Lý do trạng thái:</strong> {campaign.status_reason}
              </div>
            )}
            {campaign.status_limit && (
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                <span className="brand-badge mono" style={{ fontSize: '10.5px' }}>
                  {campaign.status_limit.code}
                </span>
                <span>
                  Tự động tạm dừng vượt ngân sách: Địa chỉ{' '}
                  <strong className="mono tabular">
                    {campaign.status_limit.addresses}/{campaign.status_limit.max_addresses}
                  </strong>
                  {' · '}
                  Prefix{' '}
                  <strong className="mono tabular">
                    {campaign.status_limit.prefixes}/{campaign.status_limit.max_prefixes}
                  </strong>
                </span>
              </div>
            )}
          </div>
        )}

        {actionError && (
          <div style={{ marginTop: 10 }}>
            <ErrorDisplay error={actionError} />
          </div>
        )}
      </div>

      <TabNav
        label="Các tab của lượt chạy"
        tabs={CAMPAIGN_TABS.map(([tab, label]) => ({ to: campaignPath(pid, id, tab), label }))}
      />
      <Outlet context={context} />

      {/* Confirmation Modal */}
      {modalAction && (
        <div className="modal-overlay" role="dialog" aria-modal="true">
          <div className="modal-content">
            <h3 style={{ fontSize: 'var(--text-lg)', fontWeight: 600, color: 'var(--ink)', marginBottom: 8 }}>
              Xác nhận {modalAction === 'pause' ? 'Tạm dừng' : modalAction === 'resume' ? 'Tiếp tục' : 'Hủy'} lượt chạy
            </h3>
            <p style={{ fontSize: 'var(--text-sm)', color: 'var(--muted)', marginBottom: 12 }}>
              Vui lòng nhập lý do vận hành. Thao tác sẽ được kiểm định và gửi tín hiệu điều khiển tới Temporal Workflow.
            </p>

            <textarea
              className="input-search"
              style={{ width: '100%', minHeight: 80, padding: 8, resize: 'vertical', marginBottom: 14 }}
              placeholder="Nhập lý do thực hiện..."
              value={actionReason}
              onChange={(e) => setActionReason(e.target.value)}
              aria-label="Lý do thao tác"
            />

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button
                type="button"
                className="btn"
                disabled={actionLoading}
                onClick={() => setModalAction(null)}
              >
                Đóng
              </button>
              <button
                type="button"
                className={`btn ${modalAction === 'cancel' ? 'btn-danger' : modalAction === 'pause' ? 'btn-warning' : 'btn-primary'}`}
                disabled={actionLoading}
                onClick={handleExecuteAction}
              >
                {actionLoading ? 'Đang gửi tín hiệu...' : 'Xác nhận thực hiện'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

import React, { useEffect, useState, useMemo, useCallback, useRef } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Filter,
  Clock,
  XCircle,
  Radio,
} from 'lucide-react';
import { apiClient, toUiError } from '../api/client';
import { createCoalescedRefresh } from '../api/sse';
import type { ActivityEntry, ScanJob, JobStatus, CampaignFlow, UiError } from '../api/types';
import { StatusChip } from '../components/StatusChip';
import { CopyableId } from '../components/CopyableId';
import { ErrorDisplay } from '../components/ErrorDisplay';
import { ExecutionFlowGraph } from '../components/ExecutionFlowGraph';
import { JobLimitsAndCoverage } from '../components/JobLimitsAndCoverage';
import { buildExecutionFlowModel } from '../utils/executionFlow';
import { useCampaignContext } from '../utils/outlet';
import { formatResultSummaryLine, getResultSummaryBadges } from '../utils/resultSummary';

// Human readable translations for WaitReason codes
const waitReasonLabels: Record<string, string> = {
  DEPENDENCY_PENDING: 'Chờ job tiền nhiệm (Pending)',
  DEPENDENCY_FAILED: 'Job tiền nhiệm thất bại (Failed)',
  CAMPAIGN_PAUSED: 'Chiến dịch đang tạm dừng',
  BUDGET_EXHAUSTED: 'Hết hạn mức ngân sách',
  CONCURRENCY_LIMIT: 'Đạt trần job đồng thời',
  RATE_LIMITED: 'Giới hạn tốc độ yêu cầu',
  PROVIDER_UNAVAILABLE: 'Công cụ chưa sẵn sàng',
  MANUAL_HOLD: 'Giữ thủ công bởi vận hành',
};

const JOB_FLOW_SSE_TYPES = ['job.started.v2', 'job.completed.v2', 'policy.denied.v2'];
const JOB_FLOW_SSE_TYPE_SET = new Set(JOB_FLOW_SSE_TYPES);

/** The campaign's jobs tab (`table`) and agent flow tab (`flow`). */
export const JobTableFlowScreen: React.FC<{ view: 'table' | 'flow' }> = ({ view: viewMode }) => {
  const { campaign, reload } = useCampaignContext();
  const campaignId = campaign.campaign_id;
  const [searchParams] = useSearchParams();
  const urlJobId = searchParams.get('job_id');

  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [flowData, setFlowData] = useState<CampaignFlow | null>(null);
  const [activityItems, setActivityItems] = useState<ActivityEntry[]>([]);
  const [findingsCount, setFindingsCount] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [jobsError, setJobsError] = useState<UiError | null>(null);
  const [flowError, setFlowError] = useState<UiError | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [selectedJob, setSelectedJob] = useState<ScanJob | null>(null);

  // SSE Live indicator state
  const [sseConnected, setSseConnected] = useState(false);
  const [lastLiveEvent, setLastLiveEvent] = useState<{ type: string; time: string; id: string } | null>(null);

  const loadData = useCallback(async (showLoading: boolean = true) => {
    try {
      if (showLoading) setLoading(true);
      setJobsError(null);
      setFlowError(null);
      const params = {
        campaign_id: campaignId,
        status: statusFilter !== 'ALL' ? (statusFilter as JobStatus) : undefined,
      };
      const [jobsResult, flowResult, activityResult, findingsResult] = await Promise.allSettled([
        apiClient.listJobs(params),
        apiClient.getCampaignFlow(campaignId),
        apiClient.getCampaignActivity(campaignId, { limit: 100 }),
        apiClient.listFindings({ campaign_id: campaignId, limit: 100 }),
      ]);
      if (jobsResult.status === 'fulfilled') {
        setJobs(jobsResult.value.items);
        if (urlJobId) {
          const matched = jobsResult.value.items.find((j) => j.job_id === urlJobId);
          if (matched) setSelectedJob(matched);
        }
      } else {
        setJobsError(toUiError(jobsResult.reason, `/jobs?campaign_id=${campaignId}`));
      }
      if (flowResult.status === 'fulfilled') {
        setFlowData(flowResult.value);
      } else {
        setFlowError(toUiError(flowResult.reason, `/campaigns/${campaignId}/flow`));
      }
      if (activityResult.status === 'fulfilled') {
        setActivityItems(activityResult.value.items);
      }
      if (findingsResult.status === 'fulfilled') {
        setFindingsCount(findingsResult.value.items.length);
      }
    } finally {
      if (showLoading) setLoading(false);
    }
  }, [campaignId, statusFilter, urlJobId]);

  const loadDataRef = useRef(loadData);
  loadDataRef.current = loadData;
  const reloadRef = useRef(reload);
  reloadRef.current = reload;

  useEffect(() => {
    loadData(true);
  }, [loadData]);

  // Subscribe to SSE events for real-time live updates (<2s), coalescing bursts into O(1) GETs
  useEffect(() => {
    const refresher = createCoalescedRefresh(() => {
      void loadDataRef.current(false);
      void reloadRef.current();
    }, 250);
    const sub = apiClient.subscribeCampaignEvents({
      campaignId: campaignId,
      types: JOB_FLOW_SSE_TYPES,
      onEvent: (event) => {
        setLastLiveEvent({
          type: event.type,
          time: new Date().toLocaleTimeString('vi-VN'),
          id: event.id,
        });

        // Fast path: optimistic local updates from SSE payload
        const payload = (event.data as { payload?: Record<string, unknown> })?.payload;
        if (payload && typeof payload === 'object') {
          const jobId = payload.job_id as string | undefined;
          const newStatus = payload.status as JobStatus | undefined;

          if (jobId && newStatus) {
            setJobs((prevJobs) =>
              prevJobs.map((j) =>
                j.job_id === jobId
                  ? {
                      ...j,
                      status: newStatus,
                      finished_at: (payload.finished_at as string) || j.finished_at,
                      started_at: (payload.started_at as string) || j.started_at,
                      wait_reason: newStatus === 'RUNNING' || newStatus === 'SUCCEEDED' ? undefined : j.wait_reason,
                    }
                  : j
              )
            );

            setFlowData((prevFlow) => {
              if (!prevFlow) return null;
              return {
                ...prevFlow,
                nodes: prevFlow.nodes.map((node) =>
                  node.id === jobId
                    ? {
                        ...node,
                        status: newStatus,
                        wait_reason: newStatus === 'RUNNING' || newStatus === 'SUCCEEDED' ? undefined : node.wait_reason,
                      }
                    : node
                ),
              };
            });
          }
        }

        if (JOB_FLOW_SSE_TYPE_SET.has(event.type)) {
          refresher.trigger();
        }
      },
      onStatusChange: (status) => {
        setSseConnected(status === 'connected');
      },
    });

    return () => {
      refresher.cancel();
      sub.close();
    };
  }, [campaignId]);

  const handleCancelJob = async (jobId: string) => {
    const reason = prompt('Nhập lý do hủy job:', 'Hủy thủ công qua giao diện');
    if (!reason) return;
    try {
      await apiClient.cancelJob(jobId, reason);
      loadData(false);
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : 'Hủy job thất bại');
    }
  };

  const executionFlowModel = useMemo(
    () => buildExecutionFlowModel(activityItems, jobs, flowData, findingsCount),
    [activityItems, jobs, flowData, findingsCount]
  );

  return (
    <div>
      <div className="filter-bar">
        <div>
          <h2 style={{ fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--ink)' }}>
            {viewMode === 'table' ? 'Kế hoạch & Job' : 'Luồng agent: hành động và lý do'}
          </h2>
          <p style={{ fontSize: 'var(--text-sm)', color: 'var(--muted)', marginTop: 2 }}>
            {viewMode === 'table'
              ? 'Trạng thái, chuỗi phụ thuộc (depends_on), lý do chờ (wait_reason), cập nhật trực tiếp qua SSE.'
              : 'Agent chọn công cụ nào, vì sao và kết quả của từng bước.'}
          </p>
        </div>

        <div className="filter-group">
          {/* SSE Live Status indicator */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 6,
              padding: '4px 8px',
              borderRadius: 'var(--radius-sm)',
              backgroundColor: sseConnected ? 'var(--success-bg)' : 'var(--subtle)',
              color: sseConnected ? 'var(--success)' : 'var(--muted)',
              border: `1px solid ${sseConnected ? 'var(--success)' : 'var(--line)'}`,
              fontSize: 'var(--text-xs)',
            }}
          >
            <Radio size={12} className={sseConnected ? 'pulse-icon' : ''} />
            <span style={{ fontWeight: 600 }}>{sseConnected ? 'SSE Live' : 'SSE Đang kết nối'}</span>
            {lastLiveEvent && (
              <span style={{ fontSize: '11px', color: 'var(--ink)' }}>
                ({lastLiveEvent.type})
              </span>
            )}
          </div>

          {viewMode === 'table' && <>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
            <Filter size={14} />
            <span>Lọc:</span>
          </div>
          <select
            className="input-search"
            style={{ minWidth: 160 }}
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Lọc trạng thái job"
          >
            <option value="ALL">Tất cả trạng thái</option>
            <option value="QUEUED">Đang chờ (QUEUED)</option>
            <option value="RUNNING">Đang chạy (RUNNING)</option>
            <option value="SUCCEEDED">Thành công (SUCCEEDED)</option>
            <option value="FAILED">Thất bại (FAILED)</option>
            <option value="CANCELLED">Đã hủy (CANCELLED)</option>
          </select>
          </>}
        </div>
      </div>

      {viewMode === 'table' && jobsError && (
        <div style={{ marginBottom: 16 }}>
          <ErrorDisplay error={jobsError} onRetry={() => loadData(true)} />
        </div>
      )}
      {viewMode === 'flow' && flowError && (
        <div style={{ marginBottom: 16 }}>
          <ErrorDisplay error={flowError} onRetry={() => loadData(true)} />
        </div>
      )}

      {loading ? (
        <div className="state-box">
          <div className="state-title">Đang nạp danh sách job...</div>
        </div>
      ) : viewMode === 'flow' ? (
        <ExecutionFlowGraph model={executionFlowModel} />
      ) : (
        <div className="table-container">
          <table className="data-table jobs-table" aria-label="Bảng chi tiết Job">
            <thead>
              <tr>
                <th>Job & Công cụ</th>
                <th>Trạng thái</th>
                <th>Ưu tiên & Fencing</th>
                <th>Lý do chờ / Chặn điều phối</th>
                <th>Phụ thuộc (depends_on)</th>
                <th>Thời điểm</th>
                <th style={{ textAlign: 'right' }}>Thao tác</th>
              </tr>
            </thead>
            <tbody>
              {jobs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="jobs-empty-cell" style={{ textAlign: 'center', padding: 24, color: 'var(--muted)' }}>
                    Chưa có job nào trong chiến dịch này.
                  </td>
                </tr>
              ) : (
                jobs.map((job) => (
                  <tr key={job.job_id}>
                    <td data-label="Job & Công cụ" className="jobs-cell-primary">
                      <div style={{ fontWeight: 600, color: 'var(--ink)' }}>{job.capability}</div>
                      <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
                        Công cụ: <strong>{job.provider}</strong> ({job.provider_version || 'n/a'})
                      </div>
                      {(() => {
                        const resultLine = formatResultSummaryLine(job.result_summary);
                        const badges = getResultSummaryBadges(job.result_summary);
                        if (!resultLine && !badges.coverageIncomplete && badges.quarantinedCount === 0) {
                          return null;
                        }
                        return (
                          <div style={{ marginTop: 4 }}>
                            {resultLine && (
                              <div style={{ fontSize: 'var(--text-xs)', color: 'var(--ink)' }}>
                                {resultLine}
                              </div>
                            )}
                            {(badges.coverageIncomplete || badges.quarantinedCount > 0) && (
                              <div style={{ display: 'flex', gap: 4, marginTop: 3, flexWrap: 'wrap' }}>
                                {badges.coverageIncomplete && (
                                  <span className="status-chip warning" style={{ fontSize: '10.5px', padding: '1px 6px' }}>
                                    Phủ sóng chưa đầy đủ ({badges.limitationsCount})
                                  </span>
                                )}
                                {badges.quarantinedCount > 0 && (
                                  <span className="status-chip warning" style={{ fontSize: '10.5px', padding: '1px 6px' }}>
                                    {badges.quarantinedCount} mục bị cách ly
                                  </span>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })()}
                      <div style={{ marginTop: 4 }}>
                        <CopyableId value={job.job_id} prefix="Job ID" />
                      </div>
                    </td>
                    <td data-label="Trạng thái">
                      <StatusChip status={job.status} kind="job" />
                      {job.error && (
                        <div style={{ marginTop: 4 }}>
                          <span className="brand-badge" style={{ color: 'var(--danger)', borderColor: 'var(--danger)' }}>
                            Lỗi: {job.error.code}
                          </span>
                          <div style={{ fontSize: '11px', color: 'var(--muted)', marginTop: 2 }}>
                            {job.error.next_action}
                          </div>
                        </div>
                      )}
                      {job.cancel && (
                        <div style={{ marginTop: 4, fontSize: '11px', color: 'var(--warning)' }}>
                          Ý định hủy: {job.cancel.reason}
                        </div>
                      )}
                    </td>
                    <td data-label="Ưu tiên & Fencing">
                      <div style={{ fontSize: 'var(--text-xs)' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                          <span style={{ color: 'var(--muted)' }}>Ưu tiên:</span>
                          <strong className="tabular">{job.priority} / 100</strong>
                        </div>
                        <div style={{ display: 'flex', gap: 4, marginTop: 4, flexWrap: 'wrap' }}>
                          <span className="brand-badge">Lần thử: #{job.attempt}</span>
                          <span className="brand-badge">Gen: G{job.generation}</span>
                        </div>
                      </div>
                    </td>
                    <td data-label="Lý do chờ / Chặn điều phối">
                      {/* Reason text only for a QUEUED job with a wait_reason; show '—' otherwise */}
                      {job.status === 'QUEUED' && job.wait_reason ? (
                        <div>
                          {job.wait_reason ? (
                            <div
                              style={{
                                padding: '6px 8px',
                                backgroundColor: 'var(--warning-bg)',
                                border: '1px solid var(--warning)',
                                borderRadius: 'var(--radius-sm)',
                                fontSize: 'var(--text-xs)',
                                maxWidth: 280,
                              }}
                            >
                              <div style={{ fontWeight: 600, color: 'var(--warning)', display: 'flex', alignItems: 'center', gap: 4 }}>
                                <Clock size={12} />
                                <span>{waitReasonLabels[job.wait_reason.code] || job.wait_reason.code}</span>
                              </div>
                              {job.wait_reason.detail && (
                                <div style={{ fontSize: '11px', color: 'var(--ink)', marginTop: 2 }}>
                                  {job.wait_reason.detail}
                                </div>
                              )}
                              {job.wait_reason.blocking_job_ids?.length ? (
                                <div style={{ marginTop: 4, fontSize: '10.5px', color: 'var(--muted)', wordBreak: 'break-all' }}>
                                  Chặn bởi: {job.wait_reason.blocking_job_ids.join(', ')}
                                </div>
                              ) : null}
                            </div>
                          ) : null}


                        </div>
                      ) : (
                        <span style={{ color: 'var(--muted)', fontSize: 'var(--text-xs)' }}>—</span>
                      )}
                    </td>
                    <td data-label="Phụ thuộc (depends_on)">
                      {job.depends_on?.length ? (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                          {job.depends_on.map((depId, idx) => (
                            <CopyableId key={idx} value={depId} prefix="Dep" />
                          ))}
                        </div>
                      ) : (
                        <span style={{ color: 'var(--muted)', fontSize: 'var(--text-xs)' }}>Không phụ thuộc</span>
                      )}
                    </td>
                    <td data-label="Thời điểm">
                      <span className="mono" style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
                        Tạo: {new Date(job.created_at).toLocaleTimeString('vi-VN')}
                      </span>
                      {job.finished_at && (
                        <div className="mono" style={{ fontSize: '11px', color: 'var(--success)' }}>
                          Xong: {new Date(job.finished_at).toLocaleTimeString('vi-VN')}
                        </div>
                      )}
                    </td>
                    <td className="jobs-cell-actions" style={{ textAlign: 'right' }}>
                      <div style={{ display: 'inline-flex', gap: 6, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setSelectedJob(job)}
                          title="Xem chi tiết job, giới hạn và độ phủ"
                        >
                          Chi tiết
                        </button>
                        {(job.status === 'QUEUED' || job.status === 'RUNNING') && (
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            onClick={() => handleCancelJob(job.job_id)}
                            title="Hủy job này"
                          >
                            <XCircle size={13} /> Hủy Job
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Selected Job Drawer if clicked in Flow view */}
      {selectedJob && (
        <div className="modal-overlay" onClick={() => setSelectedJob(null)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 540 }}>
            <h3 style={{ fontSize: 'var(--text-lg)', fontWeight: 600, marginBottom: 8, display: 'flex', alignItems: 'center', gap: 8 }}>
              <span>Chi tiết Job: {selectedJob.capability}</span>
              <StatusChip status={selectedJob.status} />
            </h3>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 'var(--text-sm)', margin: '14px 0' }}>
              <div>
                <span style={{ color: 'var(--muted)' }}>Job ID:</span>
                <CopyableId value={selectedJob.job_id} truncate={false} />
              </div>
              <div>
                <span style={{ color: 'var(--muted)' }}>Fingerprint SHA-256:</span>
                <CopyableId value={selectedJob.job_fingerprint} truncate={false} />
              </div>
              <div>
                <span style={{ color: 'var(--muted)' }}>Công cụ:</span>{' '}
                <strong>{selectedJob.provider}</strong> (phiên bản {selectedJob.provider_version || 'n/a'}, adapter {selectedJob.adapter_version})
              </div>
              <div>
                <span style={{ color: 'var(--muted)' }}>Fencing token:</span> Lần thử #{selectedJob.attempt}, Thế hệ G{selectedJob.generation}
              </div>
              {selectedJob.status === 'QUEUED' && selectedJob.wait_reason && (
                <div style={{ padding: 10, backgroundColor: 'var(--warning-bg)', borderRadius: 'var(--radius-sm)' }}>
                  <div style={{ fontWeight: 600, color: 'var(--warning)' }}>
                    Lý do chờ: {waitReasonLabels[selectedJob.wait_reason.code] || selectedJob.wait_reason.code}
                  </div>
                  <div style={{ fontSize: 'var(--text-xs)', marginTop: 4 }}>
                    {selectedJob.wait_reason.detail}
                  </div>
                </div>
              )}
              <JobLimitsAndCoverage job={selectedJob} />
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button type="button" className="btn" onClick={() => setSelectedJob(null)}>
                Đóng
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

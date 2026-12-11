import React from 'react';
import type { CampaignProgress } from '../api/types';

type Stage = CampaignProgress['stages'][number];

const STAGE_LABELS: Record<Stage['stage'], string> = {
  recon: 'Trinh sát',
  port_service: 'Cổng & dịch vụ',
  fingerprint: 'Nhận diện',
  vuln_match: 'Đối chiếu lỗ hổng',
  verification: 'Xác minh',
  other: 'Khác',
};

const STATUS_META: Record<Stage['status'], { label: string; variant: 'success' | 'accent' | 'danger' | 'neutral' }> = {
  pending: { label: 'Chờ', variant: 'neutral' },
  running: { label: 'Đang chạy', variant: 'accent' },
  done: { label: 'Xong', variant: 'success' },
  failed: { label: 'Lỗi', variant: 'danger' },
  skipped: { label: 'Bỏ qua', variant: 'neutral' },
};

function jobCounts(stage: Stage): string {
  if (stage.jobs_total === 0) return '0 job';
  const done = `${stage.jobs_done}/${stage.jobs_total} job`;
  return stage.jobs_failed > 0 ? `${done} · ${stage.jobs_failed} lỗi` : done;
}

/** Where the run stands: its stages, the latest agent activity and the run totals. */
export const RunStepBar: React.FC<{ progress: CampaignProgress }> = ({ progress }) => {
  const activity = progress.current_activity;
  return (
    <section className="card" aria-label="Các bước của lượt chạy">
      <ol className="step-bar">
        {progress.stages.map((stage) => (
          <li key={stage.stage} className={`step-item ${stage.status}`}>
            <div className="step-name">{STAGE_LABELS[stage.stage]}</div>
            <span className={`status-chip ${STATUS_META[stage.status].variant}`}>
              {STATUS_META[stage.status].label}
            </span>
            <div className="fact-label tabular">{jobCounts(stage)}</div>
          </li>
        ))}
      </ol>
      <div className="step-activity">
        {activity ? (
          <>
            <span className="fact-label">Hoạt động gần nhất:</span>
            <span className="mono">{activity.summary}</span>
            <span className="fact-label tabular">{new Date(activity.at).toLocaleString('vi-VN')}</span>
          </>
        ) : (
          <span className="fact-label">Chưa có hoạt động</span>
        )}
      </div>
      <div className="step-totals tabular">
        <span>Tài sản mới: {progress.new_assets}</span>
        <span>Finding mới: {progress.new_findings}</span>
        <span>Bị policy từ chối: {progress.policy_denied}</span>
        <span>Trở ngại: {progress.blockers_total}</span>
      </div>
    </section>
  );
};

import React from 'react';
import { Link } from 'react-router-dom';
import type { Project } from '../api/types';
import { campaignPath } from '../utils/routes';
import { formatIsoDateTime, formatScheduleSummary, targetsToTextFields } from '../utils/projectFormat';
import { StatusChip } from './StatusChip';

export const Fact: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => (
  <div>
    <div className="fact-label">{label}</div>
    <div className="fact-value">{children}</div>
  </div>
);

export const Absent: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <span style={{ color: 'var(--muted)' }}>{children}</span>
);

/** The project fields GET /projects returns today. A field the API omits is shown as absent. */
export const ProjectFacts: React.FC<{ project: Project }> = ({ project }) => {
  const run = project.open_campaign ?? project.latest_campaign;
  const targets = targetsToTextFields(project.targets);
  const targetList = [targets.domainsText, targets.ipsText, targets.keywordsText]
    .flatMap((text) => text.split('\n'))
    .filter(Boolean);
  const labels = Object.entries(project.labels ?? {});
  const authorization = project.policy.authorization;
  const runCostLimit = project.policy.budget?.max_llm_cost_usd;

  return (
    <div className="fact-grid">
      <Fact label={project.open_campaign ? 'Lượt đang chạy' : 'Lượt gần nhất'}>
        {run ? (
          <>
            <Link to={campaignPath(project.project_id, run.campaign_id)}>Lượt #{run.run_no}</Link>{' '}
            <StatusChip status={run.status} size="sm" />
            <div className="mono tabular" style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
              {formatIsoDateTime(run.created_at)}
            </div>
          </>
        ) : (
          <Absent>Chưa có lượt chạy</Absent>
        )}
      </Fact>
      <Fact label="Lượt kế tiếp">
        {project.next_fire_at ? (
          <span className="mono tabular">{formatIsoDateTime(project.next_fire_at)}</span>
        ) : (
          <Absent>Chưa lên lịch</Absent>
        )}
        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
          {formatScheduleSummary(project.schedule)}
        </div>
      </Fact>
      <Fact label="Tổng số lượt chạy">
        <span className="mono tabular">{project.campaigns_total}</span>
      </Fact>
      <Fact label="Chi phí tích lũy">
        <span className="mono tabular">${project.spend_to_date.llm_cost_usd.toFixed(4)}</span>
        <div className="tabular" style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
          <div>
            {runCostLimit !== undefined
              ? `Giới hạn chi phí mỗi lượt: $${runCostLimit}`
              : 'Không đặt giới hạn chi phí mỗi lượt'}
          </div>
          {/* A projection (per-run limit x scheduled runs per day); the API enforces nothing daily. */}
          <div>
            {project.max_cost_per_day_usd !== null
              ? `Chi phí ước tính/ngày: $${project.max_cost_per_day_usd}`
              : 'Chưa ước tính được chi phí ngày'}
          </div>
        </div>
      </Fact>
      <Fact label={`Mục tiêu (v${project.target_version}) · ${targetList.length}`}>
        <span className="mono">
          {targetList.slice(0, 5).join(', ') || <Absent>Không có</Absent>}
          {targetList.length > 5 ? ` (+${targetList.length - 5})` : ''}
        </span>
      </Fact>
      <Fact label="Ủy quyền">
        {authorization ? (
          <>
            {authorization.owner} · {authorization.reference} · {authorization.date}
            {authorization.valid_until ? ` → ${authorization.valid_until}` : ''}
            <div className="mono" style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)' }}>
              {authorization.authorized_suffixes.join(', ')}
            </div>
          </>
        ) : (
          <Absent>Không có hồ sơ ủy quyền</Absent>
        )}
      </Fact>
      <Fact label="Nhãn">
        {labels.length ? (
          <span style={{ display: 'inline-flex', gap: 4, flexWrap: 'wrap' }}>
            {labels.map(([key, value]) => (
              <span key={key} className="brand-badge">
                {key}: {value}
              </span>
            ))}
          </span>
        ) : (
          <Absent>Chưa gắn nhãn</Absent>
        )}
      </Fact>
    </div>
  );
};

export const FireFailureNotice: React.FC<{ project: Project }> = ({ project }) =>
  project.status !== 'CLOSED' && project.last_fire_failure ? (
    <span className="status-chip warning" title={project.last_fire_failure.message}>
      Lịch lỗi {project.last_fire_failure.consecutive_failures} lần liên tiếp
    </span>
  ) : null;

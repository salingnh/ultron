import React from 'react';
import { formatOnExpiryLabel } from '../../utils/projectFormat';
import { ProjectFacts } from '../../components/ProjectFacts';
import { ProjectStatsBlock } from '../../components/ProjectStatsBlock';
import { useProjectContext } from '../../utils/outlet';

export const ProjectOverviewTab: React.FC = () => {
  const { project } = useProjectContext();

  return (
    <div>
      <section className="card" aria-label="Thông tin dự án" style={{ marginBottom: 16 }}>
        <div className="card-title" style={{ marginBottom: 12 }}>Thông tin dự án</div>
        <ProjectFacts project={project} />
        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)', marginTop: 12 }}>
          Hồ sơ mạng: <span className="mono">{project.policy.network_profile}</span> · Đã dùng{' '}
          {project.spend_to_date.llm_tokens.toLocaleString('vi-VN')} tokens, {project.spend_to_date.jobs} jobs ·
          Giới hạn token mỗi lượt: {project.policy.budget?.max_llm_tokens?.toLocaleString('vi-VN') ?? 'không đặt'} ·
          Token ước tính/ngày:{' '}
          {project.max_tokens_per_day !== null ? project.max_tokens_per_day.toLocaleString('vi-VN') : 'chưa ước tính được'} ·
          Khi hết hạn ủy quyền: {formatOnExpiryLabel(project.on_expiry)}
        </div>
      </section>

      <section className="card" aria-label="Thống kê rủi ro">
        <div className="card-title" style={{ marginBottom: 12 }}>Thống kê rủi ro</div>
        <ProjectStatsBlock stats={project.stats} />
      </section>
    </div>
  );
};

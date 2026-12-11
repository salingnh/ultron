import React from 'react';
import type { ProjectStats } from '../api/types';
import { formatIsoDateTime } from '../utils/projectFormat';
import { Absent, Fact } from './ProjectFacts';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unrated'] as const;

const NoData: React.FC<{ reason: string }> = ({ reason }) => <Absent>chưa có dữ liệu — {reason}</Absent>;

const Count: React.FC<{ value: number }> = ({ value }) => <span className="mono tabular">{value}</span>;

/** Project.stats as the API returns it. A null value says why it is missing; it is never shown as 0. */
export const ProjectStatsBlock: React.FC<{ stats?: ProjectStats | null }> = ({ stats }) => {
  if (!stats) {
    return (
      <p style={{ fontSize: 'var(--text-sm)' }}>
        <NoData reason="API không trả thống kê cho dự án này." />
      </p>
    );
  }
  const assets = Object.entries(stats.assets_by_kind);
  const delta = stats.last_run_delta;
  const coverage = stats.coverage_last_run;

  return (
    <>
      <div className="fact-grid">
        <Fact label="Mục tiêu đã lưu">
          {stats.targets_total !== null ? (
            <Count value={stats.targets_total} />
          ) : (
            <NoData reason="phiên bản mục tiêu hiện hành chưa có bản ghi" />
          )}
        </Fact>
        <Fact label="Tài sản theo loại">
          {assets.length ? (
            <span className="tabular">{assets.map(([kind, total]) => `${kind}: ${total}`).join(' · ')}</span>
          ) : (
            <Absent>Chưa ghi nhận tài sản nào</Absent>
          )}
        </Fact>
        <Fact label="Dịch vụ đang mở cổng">
          <Count value={stats.exposed_services} />
        </Fact>
        <Fact label="Finding đang mở theo mức độ">
          <span className="tabular">
            {SEVERITIES.map((s) => `${s.toUpperCase()} ${stats.findings_open_by_severity[s]}`).join(' · ')}
          </span>
        </Fact>
        <Fact label="CVE đã xác minh (VERIFIED)">
          <Count value={stats.confirmed_cves} />
        </Fact>
        <Fact label="CVE đã đối chứng (CORROBORATED)">
          <Count value={stats.corroborated_cves} />
        </Fact>
        <Fact label="Finding đã xác nhận (CONFIRMED)">
          <span className="tabular">
            Người vận hành {stats.confirmed_findings.operator} · AI {stats.confirmed_findings.ai}
          </span>
        </Fact>
        <Fact label="Finding KEV đang mở">
          <Count value={stats.kev_open} />
        </Fact>
        <Fact label="Thay đổi ở lượt hoàn thành gần nhất">
          {delta ? (
            <span className="tabular">
              Mới {delta.new} · Đã khắc phục {delta.resolved} · Quay lại {delta.returned}
            </span>
          ) : (
            <NoData reason="cần ít nhất hai lượt chạy hoàn thành" />
          )}
        </Fact>
        <Fact label="Độ phủ lượt hoàn thành gần nhất">
          {coverage ? (
            <span className="tabular">
              {coverage.covered_targets}/{coverage.total_targets} mục tiêu
            </span>
          ) : (
            <NoData reason="chưa có lượt chạy hoàn thành, hoặc không còn bản chụp mục tiêu của lượt đó" />
          )}
        </Fact>
        <Fact label={`Tài sản không thấy lại quá ${stats.stale_assets.stale_after_days} ngày`}>
          <Count value={stats.stale_assets.count} />
        </Fact>
      </div>
      <div style={{ fontSize: 'var(--text-xs)', color: 'var(--muted)', marginTop: 8 }}>
        Số liệu tính lúc <span className="mono tabular">{formatIsoDateTime(stats.as_of)}</span>
      </div>
    </>
  );
};

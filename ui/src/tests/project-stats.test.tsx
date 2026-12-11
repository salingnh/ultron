import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ProjectStatsBlock } from '../components/ProjectStatsBlock';
import type { ProjectStats } from '../api/types';

const STATS: ProjectStats = {
  as_of: '2026-12-11T10:00:00Z',
  targets_total: 4,
  assets_by_kind: { domain: 12, service: 7 },
  exposed_services: 5,
  findings_open_by_severity: { critical: 1, high: 2, medium: 3, low: 0, info: 6, unrated: 2 },
  confirmed_cves: 8,
  corroborated_cves: 9,
  confirmed_findings: { operator: 2, ai: 3 },
  kev_open: 10,
  last_run_delta: {
    new: 11,
    resolved: 13,
    returned: 14,
    base_campaign_id: '019b0000-0000-7000-8000-000000000101',
    head_campaign_id: '019b0000-0000-7000-8000-000000000102',
  },
  coverage_last_run: { covered_targets: 3, total_targets: 4 },
  stale_assets: { count: 15, stale_after_days: 30 },
};

const fact = (label: string) => screen.getByText(label).parentElement;

describe('ProjectStatsBlock', () => {
  it('shows the project overview statistics', () => {
    render(<ProjectStatsBlock stats={STATS} />);

    expect(fact('Mục tiêu đã lưu')).toHaveTextContent('4');
    expect(fact('Tài sản theo loại')).toHaveTextContent('domain: 12 · service: 7');
    expect(fact('Dịch vụ đang mở cổng')).toHaveTextContent('5');
    expect(fact('Finding đang mở theo mức độ')).toHaveTextContent(
      'CRITICAL 1 · HIGH 2 · MEDIUM 3 · LOW 0 · INFO 6 · UNRATED 2'
    );
    expect(fact('CVE đã xác minh (VERIFIED)')).toHaveTextContent('8');
    expect(fact('CVE đã đối chứng (CORROBORATED)')).toHaveTextContent('9');
    expect(fact('Finding KEV đang mở')).toHaveTextContent('10');
    expect(fact('Thay đổi ở lượt hoàn thành gần nhất')).toHaveTextContent('Mới 11 · Đã khắc phục 13 · Quay lại 14');
    expect(fact('Độ phủ lượt hoàn thành gần nhất')).toHaveTextContent('3/4 mục tiêu');
    expect(fact('Tài sản không thấy lại quá 30 ngày')).toHaveTextContent('15');
  });

  it('says why a null value is missing instead of showing 0', () => {
    render(
      <ProjectStatsBlock stats={{ ...STATS, targets_total: null, last_run_delta: null, coverage_last_run: null }} />
    );

    expect(fact('Mục tiêu đã lưu')).toHaveTextContent(/chưa có dữ liệu.*phiên bản mục tiêu/);
    expect(fact('Thay đổi ở lượt hoàn thành gần nhất')).toHaveTextContent(
      /chưa có dữ liệu.*hai lượt chạy hoàn thành/
    );
    expect(fact('Độ phủ lượt hoàn thành gần nhất')).toHaveTextContent(/chưa có dữ liệu.*lượt chạy hoàn thành/);
    for (const label of ['Mục tiêu đã lưu', 'Thay đổi ở lượt hoàn thành gần nhất', 'Độ phủ lượt hoàn thành gần nhất']) {
      expect(fact(label)).not.toHaveTextContent('0');
    }
  });

  it.each([null, undefined])('says the statistics are missing when stats is %s', (stats) => {
    render(<ProjectStatsBlock stats={stats} />);
    expect(screen.getByText(/chưa có dữ liệu.*API không trả thống kê/)).toBeInTheDocument();
  });
});

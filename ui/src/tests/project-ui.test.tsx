import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { apiClient } from '../api/client';
import type { Project, ProjectDiff, ProjectRunPage } from '../api/types';
import { ProjectListScreen } from '../screens/ProjectListScreen';
import { App } from '../App';
import { summarizeOperatorError } from '../utils/errorSummary';
import {
  DEFAULT_SCHEDULE_FORM_VALUES,
  SAFE_LAB_POLICY_DEFAULTS,
  validateProjectForm,
} from '../utils/campaignValidation';

const SAMPLE_PROJECT: Project = {
  project_id: '019b0000-0000-7000-8000-000000000001',
  name: 'Lab Perimeter Monitor',
  objective: 'Giám sát bề mặt tấn công định kỳ',
  status: 'ACTIVE',
  target_version: 2,
  targets: { domains: ['lab.aegis.test'] },
  policy_version: 1,
  policy: {
    network_profile: 'lab',
    max_parallel_jobs: 2,
    max_duration_hours: 2,
  },
  schedule_version: 1,
  schedule: {
    kind: 'daily',
    timezone: 'Asia/Ho_Chi_Minh',
    at: '02:00',
  },
  on_expiry: 'skip_new_runs',
  next_fire_at: '2026-12-11T02:00:00Z',
  open_campaign: null,
  latest_campaign: {
    campaign_id: '019b0000-0000-7000-8000-000000000102',
    run_no: 2,
    name: 'Lab Perimeter Monitor · #2',
    status: 'COMPLETED',
    trigger: 'schedule',
    project_target_version: 2,
    created_at: '2026-12-10T02:00:00Z',
  },
  campaigns_total: 2,
  spend_to_date: { llm_cost_usd: 0.1234, llm_tokens: 1500, jobs: 4 },
  max_cost_per_day_usd: 5,
  max_tokens_per_day: 300000,
  chat_max_cost_usd_per_day: 1,
  created_at: '2026-12-09T00:00:00Z',
  closed_at: null,
};

const SAMPLE_RUNS: ProjectRunPage = {
  items: [
    {
      kind: 'campaign',
      at: '2026-12-10T02:00:00Z',
      campaign: SAMPLE_PROJECT.latest_campaign!,
    },
    {
      kind: 'skipped_fire',
      at: '2026-12-10T03:00:00Z',
      fire: {
        scheduled_for: '2026-12-10T03:00:00Z',
        schedule_version: 1,
        outcome: 'skipped',
        reason: 'overlap',
        blocking_campaign_id: '019b0000-0000-7000-8000-000000000101',
        created_at: '2026-12-10T03:00:01Z',
      },
    },
  ],
};

const SAMPLE_DIFF: ProjectDiff = {
  project_id: SAMPLE_PROJECT.project_id,
  campaign: {
    campaign_id: '019b0000-0000-7000-8000-000000000102',
    run_no: 2,
    status: 'COMPLETED',
    target_version: 2,
    created_at: '2026-12-10T02:00:00Z',
  },
  base: {
    campaign_id: '019b0000-0000-7000-8000-000000000101',
    run_no: 1,
    status: 'COMPLETED',
    target_version: 1,
    created_at: '2026-12-09T02:00:00Z',
  },
  coverage: {
    campaign: { jobs_succeeded: 4, jobs_incomplete: 0, subjects_covered: 3 },
    base: { jobs_succeeded: 3, jobs_incomplete: 1, subjects_covered: 2 },
  },
  assets: {
    new: [{ canonical_key: 'https://api.lab.aegis.test', kind: 'url', tag: 'first_time' }],
    base_uncovered: [
      { canonical_key: 'dns:base-unchecked.test', kind: 'domain' },
      { canonical_key: 'dns:also-base-unchecked.test', kind: 'domain' },
    ],
    gone: [],
    uncovered: [{ canonical_key: 'dns:current-unchecked.test', kind: 'domain' }],
    counts: { new: 1, base_uncovered: 2, gone: 0, uncovered: 1 },
  },
  services: {
    new: [],
    base_uncovered: [
      { canonical_key: 'service:192.0.2.1:80/tcp', kind: 'service' },
      { canonical_key: 'service:192.0.2.1:443/tcp', kind: 'service' },
      { canonical_key: 'service:192.0.2.1:22/tcp', kind: 'service' },
    ],
    gone: [],
    uncovered: [],
    counts: { new: 0, base_uncovered: 3, gone: 0, uncovered: 0 },
  },
  versions: {
    changed: [],
    base_uncovered: [
      { canonical_key: 'dns:version.test', predicate: 'service.product', previous: null, current: 'httpd' },
    ],
    counts: { changed: 0, base_uncovered: 1 },
  },
  findings: {
    new: [],
    base_uncovered: [
      {
        finding_id: '019b0000-0000-7000-8000-0000000000f1',
        rule_id: 'rule.base-unchecked',
        asset_key: 'dns:finding.test',
        title: 'Finding base did not check',
        severity: 'UNRATED',
        status: 'CANDIDATE',
      },
    ],
    open: [],
    fixed: [],
    regressed: [],
    unverified: [],
    counts: { new: 0, base_uncovered: 1, open: 0, fixed: 0, regressed: 0, unverified: 0 },
  },
  intel_between: { count: 1, link: '/projects/019b0000-0000-7000-8000-000000000001/diff' },
  truncated: true,
  limits_applied: { bucket_items: 200 },
};

const renderApp = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>
  );

describe('Project UI screens & validation', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('ProjectListScreen renders projects and diff link', async () => {
    vi.spyOn(apiClient, 'listProjects').mockResolvedValue({ items: [SAMPLE_PROJECT] });

    render(
      <MemoryRouter initialEntries={['/projects']}>
        <Routes>
          <Route path="/projects" element={<ProjectListScreen />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByText('Lab Perimeter Monitor')).toBeInTheDocument();
    expect(screen.getByText(/Mục tiêu \(v2\)/)).toBeInTheDocument();
    expect(screen.getByText('RoE v1')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /So sánh lượt/ })).toHaveAttribute(
      'href',
      `/projects/${SAMPLE_PROJECT.project_id}/diff`
    );
  });

  it('shows the daily cost as an estimate next to the enforced per-run budget', async () => {
    vi.spyOn(apiClient, 'getProject').mockResolvedValue({
      ...SAMPLE_PROJECT,
      policy: {
        ...SAMPLE_PROJECT.policy,
        budget: { max_llm_cost_usd: 2, max_llm_tokens: 100000, idle_cycles_before_pause: 3 },
      },
    });

    renderApp(`/projects/${SAMPLE_PROJECT.project_id}/overview`);

    const info = await screen.findByRole('region', { name: 'Thông tin dự án' });
    expect(info).toHaveTextContent('Giới hạn chi phí mỗi lượt: $2');
    expect(info).toHaveTextContent('Chi phí ước tính/ngày: $5');
    expect(info).toHaveTextContent('Giới hạn token mỗi lượt: 100.000');
    expect(info).toHaveTextContent('Token ước tính/ngày: 300.000');
    expect(info).not.toHaveTextContent(/Trần/);
  });

  it('project tabs render runs and skipped fires, then preview the schedule in settings', async () => {
    vi.spyOn(apiClient, 'getProject').mockResolvedValue(SAMPLE_PROJECT);
    vi.spyOn(apiClient, 'listProjectCampaigns').mockResolvedValue(SAMPLE_RUNS);
    vi.spyOn(apiClient, 'listCapabilities').mockResolvedValue({ items: [] });
    vi.spyOn(apiClient, 'getPlatformLimits').mockRejectedValue(new Error('skip'));
    const previewSpy = vi
      .spyOn(apiClient, 'previewProjectSchedule')
      .mockResolvedValue({ next_fires: ['2026-12-11T02:00:00Z', '2026-12-12T02:00:00Z'] });

    renderApp(`/projects/${SAMPLE_PROJECT.project_id}/campaigns`);

    expect(await screen.findByRole('heading', { name: 'Lab Perimeter Monitor' })).toBeInTheDocument();
    expect(await screen.findByText(/Bỏ qua vì còn chiến dịch trước đang mở/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('link', { name: 'Cài đặt' }));
    fireEvent.click(await screen.findByRole('button', { name: /Xem 5 lượt kế/ }));
    await waitFor(() => expect(previewSpy).toHaveBeenCalledTimes(1));
    expect(await screen.findByText('5 lượt dự kiến:')).toBeInTheDocument();
  });

  it.each([
    ['ACTIVE', /Hệ thống tự thử lại/],
    ['PAUSED', /Dự án đang tạm dừng nên hệ thống không thử lại/],
  ] as const)('project header warns about a failing schedule (%s)', async (status, advice) => {
    vi.spyOn(apiClient, 'getProject').mockResolvedValue({
      ...SAMPLE_PROJECT,
      status,
      last_fire_failure: {
        failed_at: '2026-12-10T05:00:00Z',
        error_class: 'OperationalError',
        message: 'Lỗi cơ sở dữ liệu khi xử lý lịch chạy.',
        consecutive_failures: 4,
      },
    });
    vi.spyOn(apiClient, 'listProjectCampaigns').mockResolvedValue({ items: [] });
    vi.spyOn(apiClient, 'listCapabilities').mockResolvedValue({ items: [] });
    vi.spyOn(apiClient, 'getPlatformLimits').mockRejectedValue(new Error('skip'));

    renderApp(`/projects/${SAMPLE_PROJECT.project_id}/overview`);

    const warning = await screen.findByRole('alert');
    expect(warning).toHaveTextContent('Lịch chạy của dự án đang bị lỗi');
    expect(warning).toHaveTextContent('Lỗi liên tiếp 4 lần');
    expect(warning).toHaveTextContent('OperationalError');
    expect(warning).toHaveTextContent(advice);
  });

  it('project settings lock edit controls when CLOSED', async () => {
    const closedProject: Project = {
      ...SAMPLE_PROJECT,
      status: 'CLOSED',
      closed_at: '2026-12-10T05:00:00Z',
    };
    vi.spyOn(apiClient, 'getProject').mockResolvedValue(closedProject);
    vi.spyOn(apiClient, 'listProjectCampaigns').mockResolvedValue({ items: [] });
    vi.spyOn(apiClient, 'listCapabilities').mockResolvedValue({ items: [] });
    vi.spyOn(apiClient, 'getPlatformLimits').mockRejectedValue(new Error('skip'));

    renderApp(`/projects/${closedProject.project_id}/settings`);

    expect(await screen.findByText(/Dự án đã đóng vĩnh viễn/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Sửa mục tiêu/ })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Chạy ngay/ })).toBeDisabled();
  });

  it.each([
    ['ACTIVE', /Đóng vĩnh viễn/, 'closeProject', 'CLOSED'],
    ['ACTIVE', /Tạm dừng/, 'pauseProject', 'PAUSED'],
    ['PAUSED', /Kích hoạt lại/, 'resumeProject', 'ACTIVE'],
  ] as const)('on %s, %s updates the header and the runs tab refetches', async (before, button, method, after) => {
    const openRun = { ...SAMPLE_PROJECT.latest_campaign!, status: 'PAUSED' as const };
    vi.spyOn(apiClient, 'getProject').mockResolvedValue({ ...SAMPLE_PROJECT, status: before });
    const listRuns = vi
      .spyOn(apiClient, 'listProjectCampaigns')
      .mockResolvedValueOnce({ items: [{ kind: 'campaign', at: openRun.created_at, campaign: openRun }] })
      .mockResolvedValue({
        items: [{ kind: 'campaign', at: openRun.created_at, campaign: { ...openRun, status: 'CANCELLED' } }],
      });
    vi.spyOn(apiClient, 'listCapabilities').mockResolvedValue({ items: [] });
    vi.spyOn(apiClient, 'getPlatformLimits').mockRejectedValue(new Error('skip'));
    vi.spyOn(apiClient, method).mockResolvedValue({ ...SAMPLE_PROJECT, status: after });

    renderApp(`/projects/${SAMPLE_PROJECT.project_id}/campaigns`);

    await waitFor(() => expect(listRuns).toHaveBeenCalledTimes(1));
    fireEvent.click(screen.getByRole('link', { name: 'Cài đặt' }));
    fireEvent.click(await screen.findByRole('button', { name: button }));
    fireEvent.click(screen.getByRole('button', { name: /Xác nhận/ }));

    expect(await screen.findByText(`Đã cập nhật trạng thái dự án thành ${after}.`)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('link', { name: 'Lượt chạy' }));
    expect(await screen.findByText('Đã hủy (Cancelled)')).toBeInTheDocument();
    expect(listRuns).toHaveBeenCalledTimes(2);
  });

  it('ProjectDiffScreen renders coverage, target_version, and truncated warning', async () => {
    vi.spyOn(apiClient, 'getProject').mockResolvedValue(SAMPLE_PROJECT);
    vi.spyOn(apiClient, 'listProjectCampaigns').mockResolvedValue(SAMPLE_RUNS);
    vi.spyOn(apiClient, 'diffProjectCampaigns').mockResolvedValue(SAMPLE_DIFF);

    renderApp(`/projects/${SAMPLE_PROJECT.project_id}/diff`);

    expect(await screen.findByText(/Lượt đang xem: #2/)).toBeInTheDocument();
    expect(screen.getByText(/Lượt gốc \(Base\): #1/)).toBeInTheDocument();
    expect(screen.getByText(/https:\/\/api\.lab\.aegis\.test/)).toBeInTheDocument();
    expect(screen.getByText('Chưa phủ ở lượt gốc (2)')).toBeInTheDocument();
    expect(screen.getByText('Chưa phủ ở lượt mới (1)')).toBeInTheDocument();
    expect(screen.getByText(/Kết quả đã bị cắt bớt/)).toBeInTheDocument();
  });

  it.each([
    ['assets', ['Chưa phủ ở lượt gốc (2)']],
    ['services', ['Chưa phủ ở lượt gốc (3)']],
    ['versions', [/Đổi: 0 · Chưa phủ ở lượt gốc: 1/, /\[Chưa phủ ở lượt gốc\] dns:version\.test/]],
    ['findings', ['Chưa phủ ở lượt gốc: 1', 'Chưa phủ ở lượt gốc (Base uncovered)']],
  ])('ProjectDiffScreen attributes %s base_uncovered to the base run', async (_bucket, labels) => {
    vi.spyOn(apiClient, 'getProject').mockResolvedValue(SAMPLE_PROJECT);
    vi.spyOn(apiClient, 'listProjectCampaigns').mockResolvedValue(SAMPLE_RUNS);
    vi.spyOn(apiClient, 'diffProjectCampaigns').mockResolvedValue(SAMPLE_DIFF);

    renderApp(`/projects/${SAMPLE_PROJECT.project_id}/diff`);

    await screen.findByText(/Lượt đang xem: #2/);
    for (const label of labels) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
  });

  it('summarizeOperatorError maps all ProjectRule codes to Vietnamese', () => {
    expect(summarizeOperatorError({ code: 'INPUT_INVALID', message: 'raw', rule: 'project_run_active' }).summary).toContain('chưa kết thúc');
    expect(summarizeOperatorError({ code: 'INPUT_INVALID', message: 'raw', rule: 'project_not_active' }).summary).toContain('PAUSED');
    expect(summarizeOperatorError({ code: 'INPUT_INVALID', message: 'raw', rule: 'project_closed' }).summary).toContain('CLOSED');
    expect(summarizeOperatorError({ code: 'POLICY_DENIED', message: 'raw', rule: 'authorization_expired' }).summary).toContain('valid_until');
  });

  it('validateProjectForm builds schedule, on_expiry, start_now, and valid_until', () => {
    const res = validateProjectForm({
      ...SAFE_LAB_POLICY_DEFAULTS,
      ...DEFAULT_SCHEDULE_FORM_VALUES,
      networkProfile: 'internet',
      authOwner: 'Owner',
      authReference: 'Ticket #297',
      authDate: '2026-12-01',
      authValidUntil: '2027-01-01',
      authSuffixesText: 'example.com',
      name: 'Prod Web Monitor',
      objective: 'Monitor prod perimeter',
      authorizationLabel: '',
      domainsText: 'app.example.com',
      ipsText: '',
      keywordsText: '',
      scheduleKind: 'weekly',
      scheduleAt: '03:30',
      scheduleDaysOfWeek: [1, 4],
      onExpiry: 'cancel_active',
      startNow: false,
    });

    expect(res.errors).toEqual({});
    expect(res.payload?.schedule).toEqual({
      kind: 'weekly',
      timezone: 'Asia/Ho_Chi_Minh',
      at: '03:30',
      days_of_week: [1, 4],
    });
    expect(res.payload?.on_expiry).toBe('cancel_active');
    expect(res.payload?.start_now).toBe(false);
    expect(res.payload?.policy.authorization?.valid_until).toBe('2027-01-01');
  });
});

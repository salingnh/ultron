import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { apiClient } from '../api/client';
import type { ActivityEntry, ScanJob } from '../api/types';
import { resetMockData } from '../mock/handlers';
import { mergeTimeline } from '../utils/timeline';

const PROJECT = '01934f6a-0000-7000-8000-000000001001';
const CAMPAIGN = '01934f6a-0000-7000-8000-000000000001';
const PENDING = ['CANDIDATE', 'CORROBORATED', 'REGRESSED'];

const renderApp = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>
  );

describe('Project -> Campaign navigation', () => {
  beforeEach(() => {
    apiClient.setMock(true);
    resetMockData();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    apiClient.setMock(null);
  });

  it('has exactly four top-level destinations and lands on the project list', async () => {
    renderApp('/');
    expect(await screen.findByRole('article', { name: 'Chiến dịch Recon Hạ tầng Vận hành Q4' })).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: /điều hướng/i });
    expect(within(nav).getAllByRole('link').map((link) => [link.textContent?.trim(), link.getAttribute('href')])).toEqual([
      ['Dự án', '/projects'],
      ['Hàng đợi xác nhận', '/triage'],
      ['Công cụ', '/tools'],
      ['Tình báo CVE', '/intel'],
    ]);
  });

  it.each(['/campaigns', `/campaigns/${CAMPAIGN}`, '/jobs', '/activity', '/graph', '/findings', '/assets'])(
    'no longer serves %s',
    async (path) => {
      renderApp(path);
      expect(await screen.findByRole('heading', { name: 'Không tìm thấy trang' })).toBeInTheDocument();
    }
  );

  it.each(['/triage', '/triage?status=CONFIRMED', '/triage?status=VERIFIED'])(
    'queries only statuses an operator can confirm at %s',
    async (path) => {
      const list = vi.spyOn(apiClient, 'listFindings');
      renderApp(path);
      expect(await screen.findByRole('heading', { name: 'Hàng đợi xác nhận' })).toBeInTheDocument();
      await waitFor(() => expect(list).toHaveBeenCalled());
      expect(list.mock.calls[0][0]).toMatchObject({ status: PENDING });
      const picker = screen.getByLabelText('Lọc theo trạng thái finding');
      expect(picker).toHaveValue('ALL');
      expect(within(picker).getAllByRole('option').map((option) => option.getAttribute('value')))
        .toEqual(['ALL', ...PENDING]);
      expect(list.mock.calls[0][0]).not.toHaveProperty('project_id');
      expect(list.mock.calls[0][0]).not.toHaveProperty('campaign_id');
    }
  );

  it('scopes the project findings tab by the project in the URL', async () => {
    const list = vi.spyOn(apiClient, 'listFindings');
    renderApp(`/projects/${PROJECT}/findings`);
    expect(await screen.findByRole('heading', { name: 'Findings của dự án' })).toBeInTheDocument();
    await waitFor(() => expect(list).toHaveBeenCalled());
    expect(list.mock.calls[0][0]).toMatchObject({ project_id: PROJECT });
    expect(list.mock.calls[0][0]).not.toHaveProperty('campaign_id');
    expect(list.mock.calls[0][0]).not.toHaveProperty('status');
    const picker = screen.getByLabelText('Lọc theo trạng thái finding');
    expect(within(picker).getByRole('option', { name: /CONFIRMED/ })).toBeInTheDocument();
    expect(within(picker).getByRole('option', { name: /VERIFIED/ })).toBeInTheDocument();
  });

  it('scopes the run results tab by the campaign in the URL and shows the breadcrumb', async () => {
    const list = vi.spyOn(apiClient, 'listFindings');
    renderApp(`/projects/${PROJECT}/campaigns/${CAMPAIGN}/results`);
    expect(await screen.findByRole('heading', { name: 'Kết quả & xác nhận' })).toBeInTheDocument();
    await waitFor(() => expect(list).toHaveBeenCalled());
    expect(list.mock.calls[0][0]).toMatchObject({ campaign_id: CAMPAIGN });
    expect(list.mock.calls[0][0]).not.toHaveProperty('status');
    const picker = screen.getByLabelText('Lọc theo trạng thái finding');
    expect(within(picker).getByRole('option', { name: /CONFIRMED/ })).toBeInTheDocument();
    expect(within(picker).getByRole('option', { name: /VERIFIED/ })).toBeInTheDocument();
    const crumbs = screen.getByRole('navigation', { name: 'Đường dẫn phân cấp' });
    expect(within(crumbs).getByRole('link', { name: 'Dự án' })).toHaveAttribute('href', '/projects');
    expect(crumbs).toHaveTextContent('Lượt #1');
  });

  it('scopes the project graph by the project in the URL', async () => {
    const graph = vi.spyOn(apiClient, 'getGraph');
    renderApp(`/projects/${PROJECT}/assets`);
    expect(await screen.findByRole('table', { name: 'Bảng tài sản số' })).toBeInTheDocument();
    await waitFor(() => expect(graph).toHaveBeenCalled());
    expect(graph.mock.calls[0][0]?.get('project_id')).toBe(PROJECT);

    fireEvent.click(screen.getByText('Trạng thái finding'));
    const confirmed = screen.getByRole('checkbox', { name: 'CONFIRMED' });
    expect(confirmed).toBeChecked();
    fireEvent.click(confirmed);
    await waitFor(() => {
      const statuses = graph.mock.lastCall?.[0]?.getAll('finding_status');
      expect(statuses).toHaveLength(7);
      expect(statuses).not.toContain('CONFIRMED');
    });
    fireEvent.click(confirmed);
    await waitFor(() => {
      const statuses = graph.mock.lastCall?.[0]?.getAll('finding_status');
      expect(statuses).toHaveLength(8);
      expect(statuses).toContain('CONFIRMED');
    });
  });

  it('refuses a run that belongs to another project', async () => {
    renderApp(`/projects/01934f6a-0000-7000-8000-000000001002/campaigns/${CAMPAIGN}/progress`);
    expect(await screen.findByText(/không thuộc dự án trên đường dẫn/)).toBeInTheDocument();
  });

  it('shows feed freshness and says when a value is missing', async () => {
    renderApp('/intel');
    const epss = await screen.findByRole('region', { name: 'Feed epss' });
    expect(epss).toHaveTextContent('Quá hạn');
    expect(epss).toHaveTextContent('Feed này chưa có bản chụp nào.');
    expect(screen.getByRole('region', { name: 'Feed nvd' })).toHaveTextContent('Còn mới');
    expect(screen.getByText('Chưa có lần đồng bộ nào.')).toBeInTheDocument();
  });
});

describe('mergeTimeline', () => {
  const entry = (at: string) => ({ at }) as ActivityEntry;
  const job = (created_at: string, finished_at?: string) => ({ created_at, finished_at }) as ScanJob;

  it('orders entries and jobs newest first, using the latest job state change', () => {
    const rows = mergeTimeline(
      [entry('2026-12-01T10:00:00Z'), entry('2026-12-01T12:00:00Z')],
      [job('2026-12-01T09:00:00Z', '2026-12-01T11:00:00Z')],
      null
    );
    expect(rows.map((row) => row.at)).toEqual([
      '2026-12-01T12:00:00Z',
      '2026-12-01T11:00:00Z',
      '2026-12-01T10:00:00Z',
    ]);
  });

  it('holds back jobs older than the oldest loaded activity entry', () => {
    const rows = mergeTimeline([], [job('2026-12-01T09:00:00Z')], Date.parse('2026-12-01T10:00:00Z'));
    expect(rows).toEqual([]);
  });
});

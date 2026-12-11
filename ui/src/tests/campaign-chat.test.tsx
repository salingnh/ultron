import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { ApiError, apiClient } from '../api/client';
import type { CampaignChatEntry, CampaignChatTranscript } from '../api/types';
import { resetMockData } from '../mock/handlers';

const PROJECT = '01934f6a-0000-7000-8000-000000001001';
const CAMPAIGN = '01934f6a-0000-7000-8000-000000000001';
const BASE = `/projects/${PROJECT}/campaigns/${CAMPAIGN}`;
const HOSTILE = '<img src=x onerror="alert(1)"> Banner lạ. [1][2][3][4][5][6] [9]';

const entry: CampaignChatEntry = {
  chat_id: '01934f6a-0000-7000-8000-00000000c001',
  status: 'answered',
  question: 'Có gì mới?',
  answer: HOSTILE,
  citations: [
    { kind: 'job', id: 'job-1' },
    { kind: 'finding', id: 'finding-1' },
    { kind: 'asset', id: 'asset-1' },
    { kind: 'activity', id: 'decision:d-1' },
    { kind: 'policy', id: 'roe-1' },
    { kind: 'campaign', id: CAMPAIGN },
  ],
  model: 'm',
  input_tokens: 1,
  output_tokens: 1,
  cost_usd: 0.01,
  actor: { kind: 'operator', id: 'op-1' },
  created_at: '2026-12-11T10:00:00Z',
};

const transcript = (spent: number, cap: number, items: CampaignChatEntry[] = []): CampaignChatTranscript => ({
  items,
  truncated: false,
  budget: { max_cost_usd_per_day: cap, spent_today_usd: spent },
});

const renderApp = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>
  );

describe('Campaign chat tab', () => {
  beforeEach(() => {
    apiClient.setMock(true);
    resetMockData();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    apiClient.setMock(null);
  });

  it('shows the answer as plain text and links every citation to its record', async () => {
    vi.spyOn(apiClient, 'getCampaignChat').mockResolvedValue(transcript(0.01, 1, [entry]));
    const { container } = renderApp(`${BASE}/chat`);

    const log = await screen.findByRole('list', { name: 'Hội thoại' });
    expect(log).toHaveTextContent('<img src=x onerror="alert(1)">');
    expect(container.querySelector('img[src="x"]')).toBeNull();
    const href = (name: string) => within(log).getByRole('link', { name }).getAttribute('href');
    expect(href('[1]')).toBe(`${BASE}/jobs?job_id=job-1`);
    expect(href('[2]')).toBe(`${BASE}/results?finding_id=finding-1`);
    expect(href('[3]')).toBe(`/projects/${PROJECT}/graph?focus=asset%3Aasset-1&expand=1`);
    expect(href('[4]')).toBe(`${BASE}/progress#decision%3Ad-1`);
    expect(href('[5]')).toBe(`${BASE}/policy`);
    expect(href('[6]')).toBe(`${BASE}/progress`);
    // A marker with no citation behind it stays text.
    expect(within(log).queryByRole('link', { name: '[9]' })).toBeNull();
  });

  it('asks a question and adds the answer with the new spend', async () => {
    vi.spyOn(apiClient, 'getCampaignChat').mockResolvedValue(transcript(0, 1));
    const ask = vi.spyOn(apiClient, 'askCampaignChat').mockResolvedValue({
      answer: 'Có một asset. [1]',
      citations: [{ kind: 'asset', id: 'asset-1' }],
      entry: { ...entry, answer: 'Có một asset. [1]', citations: [{ kind: 'asset', id: 'asset-1' }] },
      budget: { max_cost_usd_per_day: 1, spent_today_usd: 0.01 },
    });
    renderApp(`${BASE}/chat`);

    fireEvent.change(await screen.findByLabelText('Câu hỏi'), { target: { value: ' Có gì mới? ' } });
    fireEvent.click(screen.getByRole('button', { name: 'Hỏi' }));

    expect(await screen.findByText(/Có một asset\./)).toBeInTheDocument();
    expect(ask.mock.calls[0][0]).toBe(CAMPAIGN);
    expect(ask.mock.calls[0][1]).toBe('Có gì mới?');
    expect(screen.getByTestId('chat-budget')).toHaveTextContent('$0.01 / $1.00');
    expect(screen.getByLabelText('Câu hỏi')).toHaveValue('');
  });

  it('keeps the question and its idempotency key when the request fails', async () => {
    vi.spyOn(apiClient, 'getCampaignChat').mockResolvedValue(transcript(0, 1));
    const ask = vi.spyOn(apiClient, 'askCampaignChat').mockRejectedValue(
      new ApiError(503, { code: 'DEPENDENCY_MISSING', message: 'Chưa cấu hình model.', next_action: 'CHECK_PROVIDER' })
    );
    renderApp(`${BASE}/chat`);

    fireEvent.change(await screen.findByLabelText('Câu hỏi'), { target: { value: 'Q' } });
    fireEvent.click(screen.getByRole('button', { name: 'Hỏi' }));
    expect(await screen.findByText(/Chưa cấu hình model/)).toBeInTheDocument();
    expect(screen.getByLabelText('Câu hỏi')).toHaveValue('Q');
    fireEvent.click(screen.getByRole('button', { name: 'Hỏi' }));

    await waitFor(() => expect(ask).toHaveBeenCalledTimes(2));
    expect(ask.mock.calls[1][2]).toBe(ask.mock.calls[0][2]);
  });

  it.each([
    [1, 1, /Đã hết trần chi phí chat hôm nay/],
    [0, 0, /Chat đang tắt cho dự án này/],
  ])('blocks asking when spend is %s of cap %s', async (spent, cap, message) => {
    vi.spyOn(apiClient, 'getCampaignChat').mockResolvedValue(transcript(spent, cap));
    renderApp(`${BASE}/chat`);

    expect(await screen.findByText(message)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Hỏi' })).toBeDisabled();
    expect(screen.getByRole('link', { name: 'Cài đặt dự án' })).toHaveAttribute(
      'href',
      `/projects/${PROJECT}/settings`
    );
  });

  it('marks the activity entry a citation links to', async () => {
    const { items } = await apiClient.getCampaignActivity(CAMPAIGN);
    const cited = items.find((item) => item.kind === 'decision')!;
    renderApp(`${BASE}/progress#${encodeURIComponent(cited.entry_id)}`);

    await waitFor(() => expect(document.getElementById(cited.entry_id)).toHaveClass('activity-cited'));
  });

  it('edits the daily chat cap in project settings', async () => {
    const update = vi.spyOn(apiClient, 'updateProject');
    renderApp(`/projects/${PROJECT}/settings`);

    fireEvent.click(await screen.findByRole('button', { name: /Sửa thông tin/ }));
    fireEvent.change(screen.getByLabelText(/Trần chi phí chat mỗi ngày/), { target: { value: '2.5' } });
    fireEvent.click(screen.getByRole('button', { name: 'Lưu thay đổi' }));

    await waitFor(() => expect(update).toHaveBeenCalled());
    expect(update.mock.calls[0][1]).toMatchObject({ chat_max_cost_usd_per_day: 2.5 });
    expect(await screen.findByText('$2.50')).toBeInTheDocument();
  });
});

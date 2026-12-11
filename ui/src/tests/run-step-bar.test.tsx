import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { apiClient } from '../api/client';
import { mockCampaigns } from '../mock/fixtures';
import { mockHandlers, resetMockData } from '../mock/handlers';

const { project_id: PROJECT, campaign_id: CAMPAIGN } = mockCampaigns[0];

const renderProgressTab = () =>
  render(
    <MemoryRouter initialEntries={[`/projects/${PROJECT}/campaigns/${CAMPAIGN}/progress`]}>
      <App />
    </MemoryRouter>
  );

const findStepBar = () => screen.findByRole('region', { name: 'Các bước của lượt chạy' });

describe('Run step bar', () => {
  beforeEach(() => {
    apiClient.setMock(true);
    resetMockData();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    apiClient.setMock(null);
  });

  it('shows every stage in contract order with its status and job counts', async () => {
    renderProgressTab();
    const steps = within(await findStepBar()).getAllByRole('listitem');
    expect(steps.map((step) => step.textContent)).toEqual([
      'Trinh sátXong2/2 job',
      'Cổng & dịch vụLỗi1/2 job · 1 lỗi',
      'Nhận diệnĐang chạy0/1 job',
      'Đối chiếu lỗ hổngChờ0 job',
      'Xác minhChờ0 job',
      'KhácChờ0 job',
    ]);
  });

  it('shows what CVE matching did when the run recorded it, though no job ran', async () => {
    const campaign = await mockHandlers.getCampaign(CAMPAIGN);
    const stage = campaign.progress!.stages.find((item) => item.stage === 'vuln_match')!;
    stage.status = 'done';
    stage.cve_matching = {
      matching: { status: 'succeeded' },
      findings: { status: 'succeeded' },
      candidates: 7,
      retractions: 0,
      findings_created: 3,
    };
    renderProgressTab();
    const steps = within(await findStepBar()).getAllByRole('listitem');
    expect(steps[3].textContent).toBe('Đối chiếu lỗ hổngXong7 ứng viên · 3 finding');
  });

  it('shows a failed matching step with its error code', async () => {
    const campaign = await mockHandlers.getCampaign(CAMPAIGN);
    const stage = campaign.progress!.stages.find((item) => item.stage === 'vuln_match')!;
    stage.status = 'failed';
    stage.cve_matching = {
      matching: { status: 'failed', error_code: 'OperationalError' },
      findings: { status: 'succeeded' },
      candidates: 0,
      retractions: 0,
      findings_created: 0,
    };
    renderProgressTab();
    const steps = within(await findStepBar()).getAllByRole('listitem');
    expect(steps[3]).toHaveTextContent('đối chiếu lỗi (OperationalError)');
  });

  it('says there is no record when a finished run has no matching record and no job', async () => {
    const campaign = await mockHandlers.getCampaign(CAMPAIGN);
    campaign.progress!.stages.find((item) => item.stage === 'vuln_match')!.status = 'skipped';
    renderProgressTab();
    const steps = within(await findStepBar()).getAllByRole('listitem');
    expect(steps[3].textContent).toBe('Đối chiếu lỗ hổngBỏ quaChưa có bản ghi đối chiếu CVE');
  });

  it('shows the latest activity and the run totals', async () => {
    renderProgressTab();
    const bar = await findStepBar();
    expect(bar).toHaveTextContent('decision web.probe_http approved');
    expect(bar).toHaveTextContent('Tài sản mới: 4');
    expect(bar).toHaveTextContent('Finding mới: 2');
    expect(bar).toHaveTextContent('Bị policy từ chối: 1');
    expect(bar).toHaveTextContent('Trở ngại: 1');
  });

  it('says so when the run has no activity yet', async () => {
    const campaign = await mockHandlers.getCampaign(CAMPAIGN);
    delete campaign.progress!.current_activity;
    renderProgressTab();
    expect(await findStepBar()).toHaveTextContent('Chưa có hoạt động');
  });

  it('keeps the step bar after an action whose response carries no progress', async () => {
    const cancel = mockHandlers.cancelCampaign.bind(mockHandlers);
    vi.spyOn(apiClient, 'cancelCampaign').mockImplementation(async (id, reason) => {
      const { progress: _omitted, ...withoutProgress } = await cancel(id, reason);
      return withoutProgress;
    });
    const read = vi.spyOn(apiClient, 'getCampaign');
    renderProgressTab();
    await findStepBar();
    const readsBefore = read.mock.calls.length;

    fireEvent.click(screen.getByRole('button', { name: /Hủy lượt chạy/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Xác nhận thực hiện' }));

    await waitFor(() => expect(read.mock.calls.length).toBeGreaterThan(readsBefore));
    expect(await findStepBar()).toBeInTheDocument();
  });
});

import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { apiClient } from '../api/client';
import { resetMockData } from '../mock/handlers';
import { FindingDetailPanel } from '../components/FindingDetailPanel';
import { TriageSettingsCard } from '../components/TriageSettingsCard';
import { RoEPolicyFields } from '../components/RoEPolicyFields';
import { TargetExcludedNote } from '../components/TargetExcludedNote';
import { policyToFormValues, validatePolicyForm } from '../utils/campaignValidation';
import type { Finding, FindingHistoryResponse, Project } from '../api/types';

const FINDING_ID = '01934f6a-0000-7000-8000-00000000f101';

function renderPanel(finding: Finding, history: FindingHistoryResponse) {
  return render(
    <MemoryRouter>
      <FindingDetailPanel
        finding={finding}
        history={history}
        historyLoading={false}
        historyError={null}
        provenance={null}
        provenanceLoading={false}
        provenanceError={null}
        onRetryHistory={() => {}}
        onRefreshFinding={() => {}}
        onTransitionSuccess={() => {}}
        onClose={() => {}}
      />
    </MemoryRouter>
  );
}

beforeEach(() => {
  apiClient.setMock(true);
  resetMockData();
});

describe('Confirm action', () => {
  it('needs a reason and at least one evidence item, then sends evidence_ids', async () => {
    const finding = await apiClient.getFinding(FINDING_ID);
    const history = await apiClient.getFindingHistory(FINDING_ID);
    const evidenceId = finding.evidence[0].evidence_id;
    const spy = vi.spyOn(apiClient, 'transitionFinding');
    renderPanel(finding, history);

    fireEvent.change(screen.getByLabelText('Trạng thái đích (to)'), { target: { value: 'CONFIRMED' } });
    fireEvent.change(screen.getByLabelText(/Lý do chuyển trạng thái/), {
      target: { value: 'Đã kiểm tra bằng chứng' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Xác nhận chuyển trạng thái' }));
    expect(await screen.findByText('Chọn ít nhất một bằng chứng để xác nhận.')).toBeInTheDocument();
    expect(spy).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('checkbox', { name: new RegExp(evidenceId) }));
    fireEvent.click(screen.getByRole('button', { name: 'Xác nhận chuyển trạng thái' }));
    await waitFor(() => expect(spy).toHaveBeenCalled());
    expect(spy.mock.calls[0][1]).toMatchObject({ to: 'CONFIRMED', evidence_ids: [evidenceId] });
    spy.mockRestore();
  });

  it('sends no evidence_ids for other targets', async () => {
    const finding = await apiClient.getFinding(FINDING_ID);
    const history = await apiClient.getFindingHistory(FINDING_ID);
    const spy = vi.spyOn(apiClient, 'transitionFinding');
    renderPanel(finding, history);

    fireEvent.change(screen.getByLabelText('Trạng thái đích (to)'), { target: { value: 'FALSE_POSITIVE' } });
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Lý do chuyển trạng thái/), { target: { value: 'Báo nhầm' } });
    fireEvent.click(screen.getByRole('button', { name: 'Xác nhận chuyển trạng thái' }));
    await waitFor(() => expect(spy).toHaveBeenCalled());
    expect(spy.mock.calls[0][1]).not.toHaveProperty('evidence_ids');
    spy.mockRestore();
  });

  it.each([
    ['ai', 'Xác nhận bởi AI'],
    ['operator', 'Xác nhận bởi người vận hành'],
  ] as const)('shows who confirmed (%s)', async (confirmedBy, label) => {
    const finding = await apiClient.getFinding(FINDING_ID);
    const history = await apiClient.getFindingHistory(FINDING_ID);
    renderPanel(
      { ...finding, status: 'CONFIRMED' },
      {
        ...history,
        transitions: [
          ...history.transitions,
          {
            seq: 99,
            from_status: 'CANDIDATE',
            to_status: 'CONFIRMED',
            reason: 'ok',
            confirmed_by: confirmedBy,
            evidence_ids: [finding.evidence[0].evidence_id],
            actor: { kind: 'operator', id: 'x' },
            cause: 'operator',
            created_at: '2026-12-11T00:00:00Z',
          },
        ],
      }
    );

    // Once in the header, once on the timeline entry.
    expect(screen.getAllByText(label)).toHaveLength(2);
  });
});

describe('triage thresholds', () => {
  async function firstProject(): Promise<Project> {
    return (await apiClient.listProjects()).items.find((p) => p.status !== 'CLOSED')!;
  }

  it('saves both thresholds', async () => {
    const project = await firstProject();
    const onSaved = vi.fn();
    render(<TriageSettingsCard project={project} onSaved={onSaved} />);

    fireEvent.click(screen.getByRole('button', { name: /Sửa ngưỡng/ }));
    fireEvent.change(screen.getByLabelText(/severity_min_report/), { target: { value: 'HIGH' } });
    fireEvent.change(screen.getByLabelText(/ai_confirm_min_confidence/), { target: { value: '0.9' } });
    fireEvent.click(screen.getByRole('button', { name: 'Lưu ngưỡng' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(onSaved.mock.calls[0][0]).toMatchObject({
      severity_min_report: 'HIGH',
      ai_confirm_min_confidence: 0.9,
    });
  });

  it('sends null for empty values and rejects confidence above 1', async () => {
    const project = { ...(await firstProject()), severity_min_report: 'HIGH' as const, ai_confirm_min_confidence: 0.5 };
    const spy = vi.spyOn(apiClient, 'updateProject');
    render(<TriageSettingsCard project={project} onSaved={() => {}} />);
    fireEvent.click(screen.getByRole('button', { name: /Sửa ngưỡng/ }));

    const confidence = screen.getByLabelText(/ai_confirm_min_confidence/);
    fireEvent.change(confidence, { target: { value: '1.5' } });
    fireEvent.click(screen.getByRole('button', { name: 'Lưu ngưỡng' }));
    expect(await screen.findByText(/từ 0 đến 1/)).toBeInTheDocument();
    expect(spy).not.toHaveBeenCalled();

    fireEvent.change(confidence, { target: { value: '' } });
    fireEvent.change(screen.getByLabelText(/severity_min_report/), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Lưu ngưỡng' }));
    await waitFor(() => expect(spy).toHaveBeenCalled());
    expect(spy.mock.calls[0][1]).toEqual({ severity_min_report: null, ai_confirm_min_confidence: null });
    spy.mockRestore();
  });
});

describe('scope exclusions', () => {
  it('round-trips hosts and URL paths through the policy form', () => {
    const values = policyToFormValues();
    values.excludedHostsText = 'admin.example.com\n10.0.0.0/24';
    values.excludedPathsText = '/logout\napp.example.com /admin';
    const { policy, errors } = validatePolicyForm(values);

    expect(errors).toEqual({});
    expect(policy?.scope_exclusions).toEqual({
      hosts: ['admin.example.com', '10.0.0.0/24'],
      url_paths: [{ prefix: '/logout' }, { prefix: '/admin', host: 'app.example.com' }],
    });
    expect(policyToFormValues(policy).excludedHostsText).toBe(values.excludedHostsText);
    expect(policyToFormValues(policy).excludedPathsText).toBe(values.excludedPathsText);
  });

  it('omits scope_exclusions when both fields are empty', () => {
    expect(validatePolicyForm(policyToFormValues()).policy).not.toHaveProperty('scope_exclusions');
  });

  it.each(['admin', 'host.example.com admin', '/a?b=1', 'a b /c'])('rejects the path line %s', (line) => {
    const values = { ...policyToFormValues(), excludedPathsText: line };
    expect(validatePolicyForm(values).errors.excludedPathsText).toBeTruthy();
  });

  it('warns which capabilities a URL path exclusion blocks, only when a path is entered', () => {
    const props = { idPrefix: 't', onChange: () => {}, clientErrors: {}, serverErrors: {}, capabilities: [], limits: null };
    const { rerender } = render(<RoEPolicyFields {...props} values={policyToFormValues()} />);
    expect(screen.queryByRole('alert', { name: 'Cảnh báo loại trừ đường dẫn' })).not.toBeInTheDocument();

    rerender(<RoEPolicyFields {...props} values={{ ...policyToFormValues(), excludedPathsText: '/admin' }} />);
    const warning = screen.getByRole('alert', { name: 'Cảnh báo loại trừ đường dẫn' });
    for (const capability of ['web.probe_http', 'verify.check', 'service.fingerprint']) {
      expect(warning).toHaveTextContent(capability);
    }
    expect(warning).toHaveTextContent('cả lượt chạy');
  });

  it('explains a TARGET_EXCLUDED denial', () => {
    const { container, rerender } = render(<TargetExcludedNote rule="TARGET_EXCLUDED" />);
    expect(container).toHaveTextContent('loại trừ phạm vi');
    rerender(<TargetExcludedNote rule="OTHER_RULE" />);
    expect(container).toBeEmptyDOMElement();
  });
});

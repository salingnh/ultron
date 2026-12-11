import {
  mockCampaigns,
  mockJobs,
  mockCampaignFlow,
  mockAssets,
  mockGraph,
  mockGraphCandidatePage,
  mockAssetHistoryMap,
  mockAssetVulnerabilitiesMap,
  mockCampaignEvents,
  mockCapabilities,
  mockCampaignActivity,
  mockProvenanceMap,
  mockFindings,
  mockFindingCampaignMap,
  mockFindingHistoryMap,
  mockProjectFixtures,
  mockIntelStatus,
} from './fixtures';
import type {
  Campaign,
  ScanJob,
  CampaignFlow,
  AssetHistoryResponse,
  AssetVulnerabilitiesResponse,
  CampaignEventsResponse,
  CapabilitiesResponse,
  CampaignActivityResponse,
  CampaignChatExchange,
  CampaignChatTranscript,
  PlatformLimits,
  ProvenanceDetail,
  CampaignStatus,
  JobStatus,
  CreateProjectRequest,
  Project,
  ProjectStatus,
  ProjectPage,
  ProjectUpdateRequest,
  UpdateProjectTargetsRequest,
  UpdateProjectPolicyRequest,
  UpdateProjectScheduleRequest,
  SchedulePreviewResponse,
  ProjectRunPage,
  ProjectDiff,
  UpdateCampaignPolicyRequest,
  UpdateCampaignPolicyResponse,
  AppError,
  Finding,
  FindingListResponse,
  ListFindingsParams,
  FindingHistoryResponse,
  TransitionFindingRequest,
  FindingStatus,
  VerificationChecksResponse,
  VerificationRunsResponse,
  VerificationRequest,
  ListVerificationsParams,
  VerificationRun,
  IntelStatus,
} from '../api/types';
import { ApiError } from '../api/client';
import { buildBudgetFromPolicy } from '../utils/campaignStats';

// In-memory clones for state mutation during interactive testing
let campaigns: Campaign[] = JSON.parse(JSON.stringify(mockCampaigns));
let mockProjects: Project[] = JSON.parse(JSON.stringify(mockProjectFixtures));
let jobs: ScanJob[] = JSON.parse(JSON.stringify(mockJobs));
const flow: CampaignFlow = JSON.parse(JSON.stringify(mockCampaignFlow));
let findings: Finding[] = JSON.parse(JSON.stringify(mockFindings));
let findingHistoryMap: Record<string, FindingHistoryResponse> = JSON.parse(
  JSON.stringify(mockFindingHistoryMap)
);
let policySeq = 10;
let campaignSeq = 10;
const idempotencyStore = new Map<string, { fingerprint: string; response: unknown }>();

function makeUuidV7(seq: number): string {
  const tail = seq.toString(16).padStart(12, '0');
  return `01934f6a-0000-7000-8000-${tail}`;
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a.localeCompare(b)
  );
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableStringify(v)}`).join(',')}}`;
}

function makeError(
  status: number,
  code: AppError['code'],
  message: string,
  nextAction: AppError['next_action'],
  field?: string
): ApiError {
  const err: AppError = {
    code,
    message,
    next_action: nextAction,
    ...(field ? { field } : {}),
  };
  return new ApiError(status, err, message);
}

export function resetMockData() {
  mockProjects = JSON.parse(JSON.stringify(mockProjectFixtures));
  campaigns = JSON.parse(JSON.stringify(mockCampaigns));
  jobs = JSON.parse(JSON.stringify(mockJobs));
  findings = JSON.parse(JSON.stringify(mockFindings));
  findingHistoryMap = JSON.parse(JSON.stringify(mockFindingHistoryMap));
  policySeq = 10;
  campaignSeq = 10;
  idempotencyStore.clear();
}

const ALLOWED_OPERATOR_TRANSITIONS: Record<FindingStatus, FindingStatus[]> = {
  CANDIDATE: ['CONFIRMED', 'FALSE_POSITIVE', 'ACCEPTED_RISK'],
  CORROBORATED: ['CONFIRMED', 'FALSE_POSITIVE', 'ACCEPTED_RISK'],
  CONFIRMED: ['FALSE_POSITIVE', 'ACCEPTED_RISK'],
  VERIFIED: ['FALSE_POSITIVE', 'ACCEPTED_RISK'],
  REGRESSED: ['CONFIRMED', 'FALSE_POSITIVE', 'ACCEPTED_RISK'],
  FALSE_POSITIVE: ['CANDIDATE'],
  ACCEPTED_RISK: ['CANDIDATE'],
  FIXED: [],
};

export const mockHandlers = {
  async listCampaigns(params?: { cursor?: string; limit?: number; status?: CampaignStatus }) {
    let result = [...campaigns];
    if (params?.status) {
      result = result.filter((c) => c.status === params.status);
    }
    return {
      items: result,
      next_cursor: undefined,
    };
  },

  async getCampaign(id: string): Promise<Campaign> {
    const campaign = campaigns.find((c) => c.campaign_id === id);
    if (!campaign) {
      throw new Error(`Campaign ${id} không tồn tại (404)`);
    }
    return campaign;
  },

  async createProject(
    payload: CreateProjectRequest,
    idempotencyKey?: string
  ): Promise<Project> {
    if (!payload.name?.trim()) {
      throw makeError(400, 'INPUT_INVALID', 'body.name is required', 'FIX_INPUT', '/name');
    }
    if (!payload.objective?.trim()) {
      throw makeError(400, 'INPUT_INVALID', 'body.objective is required', 'FIX_INPUT', '/objective');
    }
    const t = payload.targets as {
      domains?: string[];
      ips?: string[];
      urls?: string[];
      emails?: string[];
      keywords?: string[];
    };
    const hasAnyTarget = Boolean(
      t?.domains?.length || t?.ips?.length || t?.urls?.length || t?.emails?.length || t?.keywords?.length
    );
    if (!hasAnyTarget) {
      throw makeError(
        400,
        'INPUT_INVALID',
        'targets must include at least one non-empty list',
        'FIX_INPUT',
        '/targets'
      );
    }

    const key = idempotencyKey || `mock-${Date.now()}`;
    const storeKey = `POST /projects|${key}`;
    const fingerprint = stableStringify(payload);
    const existing = idempotencyStore.get(storeKey);
    if (existing) {
      if (existing.fingerprint !== fingerprint) {
        throw makeError(
          409,
          'IDEMPOTENCY_CONFLICT',
          'Idempotency-Key was already used with a different body (POST /projects)',
          'NONE'
        );
      }
      return existing.response as Project;
    }

    campaignSeq += 1;
    policySeq += 1;
    const projectId = makeUuidV7(2000 + campaignSeq);
    const campaignId = makeUuidV7(campaignSeq);
    const scopeId = makeUuidV7(1000 + campaignSeq);
    const policyVersion = `roe-${policySeq}`;
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    const clonedPolicy = JSON.parse(JSON.stringify(payload.policy));
    const clonedTargets = JSON.parse(JSON.stringify(payload.targets));
    const startNow = payload.start_now ?? true;

    let openCampaign: Project['open_campaign'] = null;
    if (startNow) {
      const newCampaign: Campaign = {
        campaign_id: campaignId,
        project_id: projectId,
        project_target_version: 1,
        run_no: 1,
        trigger: 'manual',
        name: `${payload.name.trim()} · #1`,
        objective: payload.objective.trim(),
        status: 'CREATED',
        policy_version: policyVersion,
        scope_id: scopeId,
        created_at: nowIso,
        policy: clonedPolicy,
        targets: clonedTargets,
        counters: {
          jobs_by_status: {},
          assets_by_kind: {},
        },
        budget: buildBudgetFromPolicy(clonedPolicy),
      };
      campaigns = [newCampaign, ...campaigns];
      openCampaign = {
        campaign_id: campaignId,
        run_no: 1,
        name: newCampaign.name,
        status: 'CREATED',
        trigger: 'manual',
        project_target_version: 1,
        created_at: nowIso,
      };
    }

    const response: Project = {
      project_id: projectId,
      name: payload.name.trim(),
      objective: payload.objective.trim(),
      status: 'ACTIVE',
      target_version: 1,
      targets: clonedTargets,
      policy_version: 1,
      policy: clonedPolicy,
      schedule_version: payload.schedule ? 1 : null,
      schedule: payload.schedule ?? null,
      on_expiry: payload.on_expiry ?? 'skip_new_runs',
      next_fire_at: null,
      open_campaign: openCampaign,
      latest_campaign: openCampaign,
      campaigns_total: startNow ? 1 : 0,
      spend_to_date: { llm_cost_usd: 0, llm_tokens: 0, jobs: 0 },
      max_cost_per_day_usd: null,
      max_tokens_per_day: null,
      chat_max_cost_usd_per_day: 1,
      labels: payload.labels ?? {},
      created_at: nowIso,
      closed_at: null,
    };
    mockProjects = [response, ...mockProjects];
    idempotencyStore.set(storeKey, { fingerprint, response });
    return response;
  },

  async listProjects(params?: {
    cursor?: string;
    limit?: number;
    status?: ProjectStatus;
  }): Promise<ProjectPage> {
    let list = [...mockProjects];
    if (params?.status) {
      list = list.filter((p) => p.status === params.status);
    }
    return { items: list.slice(0, params?.limit ?? 50) };
  },

  async getProject(id: string): Promise<Project> {
    const found = mockProjects.find((p) => p.project_id === id);
    if (!found) {
      throw makeError(404, 'INPUT_INVALID', `Project ${id} not found`, 'NONE');
    }
    return found;
  },

  async updateProject(id: string, payload: ProjectUpdateRequest): Promise<Project> {
    const found = await this.getProject(id);
    if (found.status === 'CLOSED') {
      throw makeError(409, 'INPUT_INVALID', 'Project is CLOSED', 'NONE');
    }
    const updated: Project = {
      ...found,
      name: payload.name ?? found.name,
      on_expiry: payload.on_expiry ?? found.on_expiry,
      labels: payload.labels ?? found.labels,
      chat_max_cost_usd_per_day: payload.chat_max_cost_usd_per_day ?? found.chat_max_cost_usd_per_day,
      ...('severity_min_report' in payload ? { severity_min_report: payload.severity_min_report } : {}),
      ...('ai_confirm_min_confidence' in payload
        ? { ai_confirm_min_confidence: payload.ai_confirm_min_confidence }
        : {}),
    };
    mockProjects = mockProjects.map((p) => (p.project_id === id ? updated : p));
    return updated;
  },

  async updateProjectTargets(
    id: string,
    payload: UpdateProjectTargetsRequest,
    _idempotencyKey?: string
  ): Promise<Project> {
    const found = await this.getProject(id);
    if (found.status === 'CLOSED') {
      throw makeError(409, 'INPUT_INVALID', 'Project is CLOSED', 'NONE');
    }
    const updated: Project = {
      ...found,
      target_version: found.target_version + 1,
      targets: JSON.parse(JSON.stringify(payload.targets)),
    };
    mockProjects = mockProjects.map((p) => (p.project_id === id ? updated : p));
    return updated;
  },

  async updateProjectPolicy(
    id: string,
    payload: UpdateProjectPolicyRequest,
    _idempotencyKey?: string
  ): Promise<Project> {
    const found = await this.getProject(id);
    if (found.status === 'CLOSED') {
      throw makeError(409, 'INPUT_INVALID', 'Project is CLOSED', 'NONE');
    }
    const updated: Project = {
      ...found,
      policy_version: found.policy_version + 1,
      policy: JSON.parse(JSON.stringify(payload.policy)),
    };
    mockProjects = mockProjects.map((p) => (p.project_id === id ? updated : p));
    return updated;
  },

  async updateProjectSchedule(
    id: string,
    payload: UpdateProjectScheduleRequest,
    _idempotencyKey?: string
  ): Promise<Project> {
    const found = await this.getProject(id);
    if (found.status === 'CLOSED') {
      throw makeError(409, 'INPUT_INVALID', 'Project is CLOSED', 'NONE');
    }
    const updated: Project = {
      ...found,
      schedule_version: (found.schedule_version ?? 0) + 1,
      schedule: payload.spec,
    };
    mockProjects = mockProjects.map((p) => (p.project_id === id ? updated : p));
    return updated;
  },

  async previewProjectSchedule(id: string): Promise<SchedulePreviewResponse> {
    await this.getProject(id);
    return { next_fires: [] };
  },

  async pauseProject(id: string, reason?: string): Promise<Project> {
    const found = await this.getProject(id);
    const updated: Project = { ...found, status: 'PAUSED', status_reason: reason };
    mockProjects = mockProjects.map((p) => (p.project_id === id ? updated : p));
    return updated;
  },

  async resumeProject(id: string, reason?: string): Promise<Project> {
    const found = await this.getProject(id);
    const updated: Project = { ...found, status: 'ACTIVE', status_reason: reason };
    mockProjects = mockProjects.map((p) => (p.project_id === id ? updated : p));
    return updated;
  },

  async closeProject(id: string, reason?: string): Promise<Project> {
    const found = await this.getProject(id);
    const updated: Project = {
      ...found,
      status: 'CLOSED',
      status_reason: reason,
      closed_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    };
    mockProjects = mockProjects.map((p) => (p.project_id === id ? updated : p));
    return updated;
  },

  async startProjectCampaign(id: string, _idempotencyKey?: string): Promise<Campaign> {
    const found = await this.getProject(id);
    if (found.status === 'CLOSED') {
      throw makeError(409, 'INPUT_INVALID', 'Project is CLOSED', 'NONE');
    }
    if (found.status !== 'ACTIVE') {
      throw makeError(409, 'INPUT_INVALID', 'Project is PAUSED', 'NONE');
    }
    if (found.open_campaign) {
      throw makeError(409, 'INPUT_INVALID', 'Project already has an open campaign', 'NONE');
    }
    campaignSeq += 1;
    const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    const newCampaign: Campaign = {
      campaign_id: makeUuidV7(campaignSeq),
      project_id: found.project_id,
      project_target_version: found.target_version,
      run_no: found.campaigns_total + 1,
      trigger: 'manual',
      name: `${found.name} · #${found.campaigns_total + 1}`,
      objective: found.objective,
      status: 'CREATED',
      policy_version: `roe-${found.policy_version}`,
      scope_id: makeUuidV7(1000 + campaignSeq),
      created_at: nowIso,
      policy: found.policy,
      targets: found.targets,
      counters: { jobs_by_status: {}, assets_by_kind: {} },
      budget: buildBudgetFromPolicy(found.policy),
    };
    campaigns = [newCampaign, ...campaigns];
    return newCampaign;
  },

  async listProjectCampaigns(
    id: string,
    _params?: { cursor?: string; limit?: number; include_skipped?: boolean }
  ): Promise<ProjectRunPage> {
    const items = campaigns
      .filter((c) => c.project_id === id)
      .map((c, idx) => ({
        kind: 'campaign' as const,
        at: c.created_at,
        campaign: {
          campaign_id: c.campaign_id,
          run_no: c.run_no ?? idx + 1,
          name: c.name,
          status: c.status,
          trigger: c.trigger,
          project_target_version: c.project_target_version,
          created_at: c.created_at,
        },
      }));
    return { items };
  },

  async diffProjectCampaigns(
    id: string,
    _params?: { campaign_id?: string; base_campaign_id?: string }
  ): Promise<ProjectDiff> {
    throw makeError(400, 'INPUT_INVALID', `Diff not available in mock for ${id}`, 'FIX_INPUT');
  },

  async updateCampaignPolicy(
    id: string,
    payload: UpdateCampaignPolicyRequest,
    idempotencyKey?: string
  ): Promise<UpdateCampaignPolicyResponse> {
    const campaign = campaigns.find((c) => c.campaign_id === id);
    if (!campaign) {
      throw makeError(404, 'INPUT_INVALID', `campaign ${id} does not exist`, 'FIX_INPUT');
    }
    if (!payload.reason || payload.reason.trim().length < 3) {
      throw makeError(
        400,
        'INPUT_INVALID',
        'body.reason is required and at least 3 characters',
        'FIX_INPUT',
        '/reason'
      );
    }
    if (
      campaign.status === 'COMPLETED' ||
      campaign.status === 'FAILED' ||
      campaign.status === 'CANCELLED'
    ) {
      throw makeError(
        409,
        'INPUT_INVALID',
        `cannot adopt a policy for campaign ${id} in status ${campaign.status}`,
        'NONE'
      );
    }

    const key = idempotencyKey || `mock-policy-${Date.now()}`;
    const storeKey = `POST /campaigns/${id}/policy|${key}`;
    const fingerprint = stableStringify(payload);
    const existing = idempotencyStore.get(storeKey);
    if (existing) {
      if (existing.fingerprint !== fingerprint) {
        throw makeError(
          409,
          'IDEMPOTENCY_CONFLICT',
          'Idempotency-Key was already used with a different body (POST /campaigns/{campaign_id}/policy)',
          'NONE'
        );
      }
      return existing.response as UpdateCampaignPolicyResponse;
    }

    policySeq += 1;
    const version = `roe-${policySeq}`;
    const clonedPolicy = JSON.parse(JSON.stringify(payload.policy));
    campaign.policy = clonedPolicy;
    campaign.policy_version = version;
    campaign.budget = buildBudgetFromPolicy(clonedPolicy, campaign.budget?.used);

    const response: UpdateCampaignPolicyResponse = { policy_version: version };
    idempotencyStore.set(storeKey, { fingerprint, response });
    return response;
  },

  async pauseCampaign(id: string, reason?: string): Promise<Campaign> {
    const campaign = campaigns.find((c) => c.campaign_id === id);
    if (!campaign) throw new Error(`Campaign ${id} không tồn tại`);
    campaign.status = 'PAUSED';
    campaign.status_reason = reason || 'Tạm dừng bởi người vận hành';
    return campaign;
  },

  async resumeCampaign(id: string, reason?: string): Promise<Campaign> {
    const campaign = campaigns.find((c) => c.campaign_id === id);
    if (!campaign) throw new Error(`Campaign ${id} không tồn tại`);
    campaign.status = 'RUNNING';
    campaign.status_reason = reason || 'Tiếp tục bởi người vận hành';
    return campaign;
  },

  async cancelCampaign(id: string, reason?: string): Promise<Campaign> {
    const campaign = campaigns.find((c) => c.campaign_id === id);
    if (!campaign) throw new Error(`Campaign ${id} không tồn tại`);
    campaign.status = 'CANCELLED';
    campaign.status_reason = reason || 'Đã hủy bởi người vận hành';
    return campaign;
  },

  async getCampaignFlow(id: string): Promise<CampaignFlow> {
    const campaign = campaigns.find((c) => c.campaign_id === id);
    if (!campaign) throw new Error(`Campaign ${id} không tồn tại`);
    return flow;
  },

  async listJobs(params: { campaign_id: string; status?: JobStatus; cursor?: string; limit?: number }) {
    let result = jobs.filter((j) => j.campaign_id === params.campaign_id);
    if (params.status) {
      result = result.filter((j) => j.status === params.status);
    }
    return {
      items: result,
      next_cursor: undefined,
    };
  },

  async getJob(id: string): Promise<ScanJob> {
    const job = jobs.find((j) => j.job_id === id);
    if (!job) throw new Error(`Job ${id} không tồn tại`);
    return job;
  },

  async cancelJob(id: string, reason?: string): Promise<ScanJob> {
    const job = jobs.find((j) => j.job_id === id);
    if (!job) throw new Error(`Job ${id} không tồn tại`);
    job.status = 'CANCELLED';
    job.cancel = {
      requested_at: new Date().toISOString(),
      requested_by: { kind: 'operator', id: 'current-operator' },
      reason: reason || 'Hủy thủ công qua giao diện',
    };
    return job;
  },

  async listAssets(params?: { campaign_id?: string; kind?: string; q?: string; cursor?: string; limit?: number }) {
    let result = [...mockAssets];
    if (params?.kind) {
      result = result.filter((a) => a.kind === params.kind);
    }
    if (params?.q) {
      const q = params.q.toLowerCase();
      result = result.filter((a) => a.canonical_key.toLowerCase().includes(q));
    }
    return {
      items: result,
      next_cursor: undefined,
    };
  },

  async getGraph(params: URLSearchParams) {
    const query = params.get('q')?.toLowerCase();
    if (!query) return mockGraph;
    const nodes = mockGraph.nodes.filter((node) => 'canonical_key' in node && node.canonical_key?.toLowerCase().includes(query));
    return { ...mockGraph, nodes, edges: [] };
  },

  async getGraphNeighbors(nodeId: string) {
    const page = mockGraphCandidatePage;
    return nodeId === page.edges[0].from ? page : { ...page, nodes: [], edges: [], total_items: 0 };
  },

  async getAssetHistory(
    assetId: string,
    _params?: { cursor?: string; limit?: number }
  ): Promise<AssetHistoryResponse> {
    const asset = mockAssets.find((a) => a.asset_id === assetId) || mockAssets[0];
    const customItems = mockAssetHistoryMap[assetId];
    if (customItems) {
      return {
        asset,
        items: customItems,
      };
    }
    const prov =
      mockProvenanceMap[assetId] ||
      mockProvenanceMap['01934f6a-0000-7000-8000-0000000000f1'];
    return {
      asset,
      items: [
        {
          scan_id: prov?.jobId || '01934f6a-0000-7000-8000-00000000d001',
          capability: prov?.tool === 'subfinder' ? 'recon.subdomains' : 'recon.dns',
          provider: prov ? `${prov.tool}:${prov.version}` : 'subfinder:v2.17.0',
          observed_at: prov?.observedAt || asset.last_seen || new Date().toISOString(),
          predicate: prov?.tool === 'subfinder' ? 'dns.subdomain' : 'dns.record',
          polarity: 'present',
          evidence_ids: ['01934f6a-0000-7000-8000-0000000000e1'],
        },
      ],
    };
  },

  async listAssetVulnerabilities(
    assetId: string,
    params?: { campaign_id?: string; kev_only?: boolean; cursor?: string; limit?: number }
  ): Promise<AssetVulnerabilitiesResponse> {
    const asset = mockAssets.find((a) => a.asset_id === assetId) || mockAssets[0];
    const entry = mockAssetVulnerabilitiesMap[assetId];
    let items = entry ? [...entry.items] : [];
    if (params?.kev_only) {
      items = items.filter((item) => item.kev);
    }
    return {
      asset: entry
        ? entry.asset
        : {
            asset_id: asset.asset_id,
            canonical_key: asset.canonical_key,
            kind: asset.kind,
          },
      items,
    };
  },

  async listCampaignEvents(
    _campaignId: string,
    params?: { cursor?: string; limit?: number; types?: string[] }
  ): Promise<CampaignEventsResponse> {
    let items = [...mockCampaignEvents];
    if (params?.types && params.types.length > 0) {
      const allowed = new Set(params.types);
      items = items.filter((ev) => allowed.has(ev.type));
    }
    return {
      items: params?.limit ? items.slice(0, params.limit) : items,
    };
  },

  async listCapabilities(_campaignId?: string): Promise<CapabilitiesResponse> {
    return mockCapabilities;
  },

  // The mock has no model: it keeps no transcript and says the records do not answer.
  async getCampaignChat(campaignId: string): Promise<CampaignChatTranscript> {
    if (!campaigns.some((c) => c.campaign_id === campaignId)) {
      throw makeError(404, 'INPUT_INVALID', `campaign ${campaignId} does not exist`, 'FIX_INPUT');
    }
    return { items: [], truncated: false, budget: { max_cost_usd_per_day: 1, spent_today_usd: 0 } };
  },

  async askCampaignChat(campaignId: string, question: string): Promise<CampaignChatExchange> {
    const { budget } = await this.getCampaignChat(campaignId);
    const answer = 'Dữ liệu đã ghi của chiến dịch không trả lời được câu hỏi này.';
    return {
      answer,
      citations: [],
      budget,
      entry: {
        chat_id: crypto.randomUUID(),
        status: 'no_data',
        question,
        answer,
        citations: [],
        model: 'mock',
        input_tokens: 0,
        output_tokens: 0,
        cost_usd: 0,
        actor: { kind: 'operator', id: 'op-mock' },
        created_at: new Date().toISOString(),
      },
    };
  },

  async getCampaignActivity(
    campaignId: string,
    params?: { cursor?: string; limit?: number }
  ): Promise<CampaignActivityResponse> {
    if (!campaigns.some((c) => c.campaign_id === campaignId)) {
      throw makeError(404, 'INPUT_INVALID', `campaign ${campaignId} does not exist`, 'FIX_INPUT');
    }
    const allItems = mockCampaignActivity.items;
    const offset = params?.cursor ? Math.max(0, Number(params.cursor) || 0) : 0;
    const limit = params?.limit ?? 50;
    const pageItems = allItems.slice(offset, offset + limit);
    const hasMore = offset + limit < allItems.length;
    return {
      items: pageItems,
      truncated: hasMore,
      ...(hasMore ? { next_cursor: String(offset + limit) } : {}),
    };
  },

  async getIntelStatus(): Promise<IntelStatus> {
    return mockIntelStatus;
  },

  async getProvenance(targetId: string): Promise<ProvenanceDetail | null> {
    return mockProvenanceMap[targetId] || null;
  },

  async listFindings(params?: ListFindingsParams): Promise<FindingListResponse> {
    let result = [...findings];
    if (params?.project_id) {
      const ids = new Set(
        campaigns.filter((c) => c.project_id === params.project_id).map((c) => c.campaign_id),
      );
      result = result.filter((f) => ids.has(mockFindingCampaignMap[f.finding_id]));
    }
    if (params?.campaign_id) {
      result = result.filter((f) => mockFindingCampaignMap[f.finding_id] === params.campaign_id);
    }
    if (params?.asset_id) {
      result = result.filter((f) => f.asset_id === params.asset_id);
    }
    if (params?.status && params.status.length > 0) {
      const allowed = new Set(params.status);
      result = result.filter((f) => allowed.has(f.status));
    }
    if (params?.severity && params.severity.length > 0) {
      const allowed = new Set(params.severity);
      result = result.filter((f) => allowed.has(f.severity));
    }
    if (params?.category) {
      const cat = params.category.trim().toLowerCase();
      result = result.filter((f) => (f.category || '').toLowerCase() === cat);
    }
    if (params?.vulnerability_id) {
      const needle = params.vulnerability_id.trim().toLowerCase();
      result = result.filter(
        (f) =>
          f.vulnerability_ids?.some((v) => v.toLowerCase().includes(needle)) ||
          f.title.toLowerCase().includes(needle) ||
          f.rule_id.toLowerCase().includes(needle)
      );
    }
    if (params?.kev !== undefined) {
      result = result.filter(
        (f) => Boolean(f.severity_assessment?.inputs?.kev?.listed) === params.kev
      );
    }
    if (params?.changed_since) {
      const sinceMs = Date.parse(params.changed_since);
      if (Number.isFinite(sinceMs)) {
        result = result.filter((f) => Date.parse(f.last_seen) >= sinceMs);
      }
    }

    const offset = params?.cursor ? Math.max(0, Number(params.cursor) || 0) : 0;
    const limit = params?.limit ?? 20;
    const pageItems = result.slice(offset, offset + limit);
    const hasMore = offset + limit < result.length;

    return {
      items: JSON.parse(JSON.stringify(pageItems)) as Finding[],
      ...(hasMore ? { next_cursor: String(offset + limit) } : {}),
    };
  },

  async getFinding(findingId: string): Promise<Finding> {
    const found = findings.find((f) => f.finding_id === findingId);
    if (!found) {
      throw makeError(404, 'INPUT_INVALID', `finding ${findingId} does not exist`, 'FIX_INPUT');
    }
    return JSON.parse(JSON.stringify(found)) as Finding;
  },

  async getFindingHistory(findingId: string): Promise<FindingHistoryResponse> {
    const found = findings.find((f) => f.finding_id === findingId);
    if (!found) {
      throw makeError(404, 'INPUT_INVALID', `finding ${findingId} does not exist`, 'FIX_INPUT');
    }
    const history = findingHistoryMap[findingId];
    if (!history) {
      return { runs: [], transitions: [], assessments: [] };
    }
    return JSON.parse(JSON.stringify(history)) as FindingHistoryResponse;
  },

  async transitionFinding(
    findingId: string,
    payload: TransitionFindingRequest,
    idempotencyKey?: string
  ): Promise<Finding> {
    const found = findings.find((f) => f.finding_id === findingId);
    if (!found) {
      throw makeError(404, 'INPUT_INVALID', `finding ${findingId} does not exist`, 'FIX_INPUT');
    }
    if (!payload.reason || payload.reason.trim().length < 3) {
      throw makeError(
        400,
        'INPUT_INVALID',
        'body.reason is required and must be at least 3 characters',
        'FIX_INPUT',
        '/reason'
      );
    }

    const key = idempotencyKey || `mock-transition-${Date.now()}`;
    const storeKey = `POST /findings/${findingId}/transitions|${key}`;
    const fingerprint = stableStringify(payload);
    const existing = idempotencyStore.get(storeKey);
    if (existing) {
      if (existing.fingerprint !== fingerprint) {
        throw makeError(
          409,
          'IDEMPOTENCY_CONFLICT',
          `Idempotency-Key was already used with a different body (POST /findings/${findingId}/transitions)`,
          'NONE'
        );
      }
      return existing.response as Finding;
    }

    const history = findingHistoryMap[findingId] || { runs: [], transitions: [], assessments: [] };
    findingHistoryMap[findingId] = history;
    const currentSeq = history.transitions.reduce((max, t) => Math.max(max, t.seq), 0);
    if (payload.expected_seq !== currentSeq) {
      throw makeError(
        409,
        'INPUT_INVALID',
        `expected_seq ${payload.expected_seq} is stale; current transition seq is ${currentSeq}`,
        'RETRY',
        '/expected_seq'
      );
    }

    const allowedTargets = ALLOWED_OPERATOR_TRANSITIONS[found.status] || [];
    if (!allowedTargets.includes(payload.to)) {
      throw makeError(
        409,
        'INPUT_INVALID',
        `transition from ${found.status} to ${payload.to} is not permitted for operator`,
        'FIX_INPUT',
        '/to'
      );
    }

    const now = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    const nextSeq = currentSeq + 1;
    const fromStatus = found.status;
    found.status = payload.to;
    found.last_seen = now;
    history.transitions.push({
      seq: nextSeq,
      from_status: fromStatus,
      to_status: payload.to,
      reason: payload.reason.trim(),
      ...(payload.evidence_id ? { evidence_id: payload.evidence_id } : {}),
      ...(payload.to === 'CONFIRMED'
        ? { confirmed_by: 'operator' as const, evidence_ids: payload.evidence_ids }
        : {}),
      actor: { kind: 'operator', id: 'current-operator' },
      cause: 'operator',
      created_at: now,
    });

    const cloned = JSON.parse(JSON.stringify(found)) as Finding;
    idempotencyStore.set(storeKey, { fingerprint, response: cloned });
    return JSON.parse(JSON.stringify(cloned)) as Finding;
  },

  async listVerificationChecks(findingId: string): Promise<VerificationChecksResponse> {
    await new Promise((r) => setTimeout(r, 80));
    const found = findings.find((f) => f.finding_id === findingId);
    if (!found) {
      throw makeError(404, 'INPUT_INVALID', `Finding ${findingId} not found`, 'FIX_INPUT');
    }
    return {
      items: [
        {
          check_id: 'cve-2021-41773-traversal',
          title: 'Apache HTTP Server 2.4.49 Path Traversal (L1)',
          class: 'L1',
          lab_only: true,
          available: true,
        },
        {
          check_id: 'config.http.version-header',
          title: 'HTTP Server Version Header (E1)',
          class: 'E1',
          lab_only: false,
          available: false,
          unavailable_reason: 'Chưa được duyệt trong AEGIS_VERIFY_APPROVALS',
        },
      ],
    };
  },

  async listVerifications(
    findingId: string,
    params?: ListVerificationsParams
  ): Promise<VerificationRunsResponse> {
    await new Promise((r) => setTimeout(r, 80));
    const found = findings.find((f) => f.finding_id === findingId);
    if (!found) {
      throw makeError(404, 'INPUT_INVALID', `Finding ${findingId} not found`, 'FIX_INPUT');
    }
    if (findingId === '01934f6a-0000-7000-8000-00000000f101') {
      const sampleRun: VerificationRun = {
        verification_id: '01934f6a-0000-7000-8000-00000000v101',
        finding_id: findingId,
        campaign_id: mockFindingCampaignMap[findingId] || '01934f6a-0000-7000-8000-00000000c001',
        job_id: '01934f6a-0000-7000-8000-00000000j101',
        check_id: 'cve-2021-41773-traversal',
        check_class: 'L1',
        network_profile: 'lab',
        check_pack_sha256: 'a'.repeat(64),
        target: {
          asset_id: found.asset_id,
          canonical_key: found.asset_key,
          address: '10.114.53.31',
          port: 80,
        },
        controls: [
          {
            role: 'patched_twin',
            address: '10.114.53.32',
            port: 80,
            asset_id: null,
          },
        ],
        outcome: 'NOT_REPRODUCED',
        matched: {
          positive: false,
          control_a: false,
          control_b: false,
          discriminating: true,
          reason: 'Positive target did not return canary marker; patched twin did not match.',
        },
        requests_sent: 4,
        request_cap: 4,
        evidence: {
          positive: '01934f6a-0000-7000-8000-00000000e004',
          control_a: '01934f6a-0000-7000-8000-00000000e099',
          control_b: null,
        },
        transition_seq: null,
        requested_by: { kind: 'operator', id: 'op-mock-1' },
        decided_by: { kind: 'module', id: 'M21' },
        started_at: '2026-11-20T08:30:00Z',
        finished_at: '2026-11-20T08:30:05Z',
      };
      const limit = params?.limit ?? 50;
      return { items: [sampleRun].slice(0, limit) };
    }
    return { items: [] };
  },

  async requestVerification(
    findingId: string,
    payload: VerificationRequest,
    idempotencyKey: string
  ): Promise<ScanJob> {
    await new Promise((r) => setTimeout(r, 80));
    const found = findings.find((f) => f.finding_id === findingId);
    if (!found) {
      throw makeError(404, 'INPUT_INVALID', `Finding ${findingId} not found`, 'FIX_INPUT');
    }
    const storeKey = `verify:${findingId}:${idempotencyKey}`;
    const fingerprint = JSON.stringify(payload);
    const prev = idempotencyStore.get(storeKey);
    if (prev) {
      if (prev.fingerprint === fingerprint) {
        return JSON.parse(JSON.stringify(prev.response)) as ScanJob;
      }
      throw makeError(
        409,
        'IDEMPOTENCY_CONFLICT',
        'Idempotency-Key was already used with a different request body',
        'FIX_INPUT'
      );
    }
    const history = findingHistoryMap[findingId] || { runs: [], transitions: [], assessments: [] };
    const currentSeq = history.transitions.reduce((max, t) => Math.max(max, t.seq), 0);
    if (payload.expected_seq !== currentSeq) {
      throw makeError(
        409,
        'INPUT_INVALID',
        `expected_seq ${payload.expected_seq} is stale; current transition seq is ${currentSeq}`,
        'RETRY',
        '/expected_seq'
      );
    }
    if (payload.check_id !== 'cve-2021-41773-traversal') {
      throw makeError(
        403,
        'POLICY_DENIED',
        `Check ${payload.check_id} is not approved for this campaign profile`,
        'FIX_INPUT'
      );
    }
    const job: ScanJob = {
      ...mockJobs[0],
      job_id: '01934f6a-0000-7000-8000-00000000j999',
      campaign_id: mockFindingCampaignMap[findingId] || '01934f6a-0000-7000-8000-00000000c001',
      capability: 'verify.check',
      provider: 'nuclei-verify',
      priority: 50,
      depends_on: [],
      status: 'QUEUED',
      created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    };
    idempotencyStore.set(storeKey, { fingerprint, response: job });
    return JSON.parse(JSON.stringify(job)) as ScanJob;
  },

  async getPlatformLimits(): Promise<PlatformLimits> {
    await new Promise((r) => setTimeout(r, 40));
    return {
      campaign_target_budget: {
        max_addresses: 64,
        max_prefixes: 16,
        ipv4_prefix_length: 24,
        ipv6_prefix_length: 48,
      },
      agent_session: {
        max_steps: 30,
      },
      decision_context: {
        max_observations: 60,
        max_services: 40,
        max_surface_assets: 50,
        max_service_names: 8,
      },
      target_authorization: {
        max_authorized_suffixes: 16,
        rules: [
          { rule: 'authorization_missing', enforced_at: ['create'] },
          { rule: 'target_passive_only', enforced_at: ['create'] },
          { rule: 'target_cname_outside_authorization', enforced_at: ['create'] },
          { rule: 'target_cname_lookup_failed', enforced_at: ['create'] },
          { rule: 'wildcard_dns', enforced_at: ['create'] },
          { rule: 'target_wildcard_unknown', enforced_at: ['create'] },
          { rule: 'target_unresolvable', enforced_at: ['job'] },
          { rule: 'target_lookup_failed', enforced_at: ['job'] },
        ],
      },
      coverage: {
        max_limitations_per_job: 50,
      },
    };
  },
};

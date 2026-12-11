import type { operations } from './schema';
import type {
  Campaign,
  ScanJob,
  CampaignFlow,
  AssetGraphNode,
  AssetGraphEdge,
  AssetHistoryResponse,
  AssetVulnerabilitiesResponse,
  CampaignEventsResponse,
  Asset,
  CapabilitiesResponse,
  CampaignActivityResponse,
  CampaignChatExchange,
  CampaignChatTranscript,
  ProvenanceDetail,
  CampaignStatus,
  JobStatus,
  AppError,
  UiError,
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
  Finding,
  FindingListResponse,
  ListFindingsParams,
  FindingHistoryResponse,
  TransitionFindingRequest,
  VerificationChecksResponse,
  VerificationRunsResponse,
  VerificationRequest,
  PlatformLimits,
  ListVerificationsParams,
  IntelStatus,
} from './types';
import {
  recordCampaignEventId,
  subscribeToCampaignEvents,
  type SSEConnection,
  type SSEOptions,
} from './sse';

type MockHandlers = typeof import('../mock/handlers')['mockHandlers'];

async function getMockHandlers(): Promise<MockHandlers> {
  if (import.meta.env.VITE_USE_MOCK === 'true' || import.meta.env.MODE === 'test') {
    const mod = await import('../mock/handlers');
    return mod.mockHandlers;
  }
  throw new Error('Mock handlers are excluded from production builds unless VITE_USE_MOCK=true.');
}

export type { UiError };

export const STORAGE_KEY_TOKEN = 'ultron-operator-token';

export function getOperatorToken(): string {
  if (typeof window !== 'undefined' && window.localStorage) {
    const stored = window.localStorage.getItem(STORAGE_KEY_TOKEN);
    if (stored && stored.trim()) {
      return stored.trim();
    }
  }
  return import.meta.env.VITE_BEARER_TOKEN || '';
}

export function setOperatorToken(token: string): void {
  if (typeof window !== 'undefined' && window.localStorage) {
    const trimmed = token.trim();
    if (trimmed) {
      window.localStorage.setItem(STORAGE_KEY_TOKEN, trimmed);
    } else {
      window.localStorage.removeItem(STORAGE_KEY_TOKEN);
    }
    window.dispatchEvent(new CustomEvent('ultron-token-changed', { detail: { token: trimmed } }));
  }
}

const API_BASE = import.meta.env.VITE_API_BASE || '/api/v2';
let mockOverride: boolean | null = null;

const NETWORK_ERROR_VI =
  'Không thể kết nối tới máy chủ API (lỗi mạng hoặc CORS bị chặn). Kiểm tra API server đang chạy và cấu hình CORS.';

export function isLikelyNetworkError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  if (err.name === 'TypeError') return true;
  return /failed to fetch|networkerror|network request failed|load failed|fetch/i.test(err.message);
}

export class ApiError extends Error {
  public code: string;
  public path?: string;
  public isNetworkError: boolean;
  public next_action?: string;
  public next_action_detail?: string;
  public technical_cause?: string;
  public field?: string;
  public rule?: AppError['rule'];
  public trace_id?: string;

  constructor(
    public status: number | undefined,
    public appError?: AppError,
    message?: string,
    path?: string,
    isNetworkError: boolean = false
  ) {
    super(
      message ||
        appError?.message ||
        (isNetworkError
          ? NETWORK_ERROR_VI
          : status !== undefined
          ? `Yêu cầu thất bại với mã HTTP ${status}`
          : 'Lỗi kết nối API')
    );
    this.name = 'ApiError';
    this.path = path;
    this.isNetworkError = isNetworkError;
    this.code =
      appError?.code ||
      (isNetworkError
        ? 'NETWORK_ERROR'
        : status === 401
        ? 'POLICY_DENIED'
        : status === 404
        ? 'INPUT_INVALID'
        : 'INTERNAL_ERROR');
    if (appError) {
      this.next_action = appError.next_action;
      this.next_action_detail = appError.next_action_detail;
      this.technical_cause = appError.technical_cause;
      this.field = appError.field;
      this.rule = appError.rule;
      this.trace_id = appError.trace_id;
    } else if (isNetworkError) {
      this.next_action = 'CHECK_PROVIDER';
      this.next_action_detail = 'Kiểm tra kết nối mạng, trạng thái API server và cấu hình CORS.';
    }
  }

  toUiError(): UiError {
    return {
      status: this.status,
      code: this.code,
      path: this.path,
      message: this.message,
      next_action: this.next_action,
      next_action_detail: this.next_action_detail,
      technical_cause: this.technical_cause,
      field: this.field,
      rule: this.rule,
      trace_id: this.trace_id,
      isNetworkError: this.isNetworkError,
    };
  }
}

export function toUiError(err: unknown, fallbackPath?: string): UiError {
  if (err instanceof ApiError) {
    const uiErr = err.toUiError();
    if (!uiErr.path && fallbackPath) uiErr.path = fallbackPath;
    return uiErr;
  }
  if (typeof err === 'object' && err !== null && 'code' in err && 'message' in err) {
    const obj = err as UiError;
    return {
      ...obj,
      path: obj.path || fallbackPath,
    };
  }
  if (err instanceof Error) {
    if (isLikelyNetworkError(err)) {
      return {
        code: 'NETWORK_ERROR',
        path: fallbackPath,
        message: NETWORK_ERROR_VI,
        technical_cause: err.message,
        next_action: 'CHECK_PROVIDER',
        next_action_detail: 'Kiểm tra kết nối mạng, trạng thái API server và cấu hình CORS.',
        isNetworkError: true,
      };
    }
    return {
      code: 'ERROR',
      path: fallbackPath,
      message: err.message || 'Đã xảy ra lỗi không xác định',
    };
  }
  return {
    code: 'ERROR',
    path: fallbackPath,
    message: typeof err === 'string' ? err : 'Đã xảy ra lỗi không xác định',
  };
}

export function generateIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && crypto.randomUUID) {
    return crypto.randomUUID();
  }
  return 'idemp-' + Math.random().toString(36).substring(2, 15) + Date.now().toString(36);
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const url = `${API_BASE}${path}`;
  const headers = new Headers(options.headers || {});
  headers.set('Accept', 'application/json');

  if (options.body && typeof options.body === 'string') {
    headers.set('Content-Type', 'application/json');
  }

  const token = getOperatorToken();
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  if (options.method === 'POST' && !headers.has('Idempotency-Key')) {
    headers.set('Idempotency-Key', generateIdempotencyKey());
  }

  let res: Response;
  try {
    res = await fetch(url, { ...options, headers });
  } catch (err: unknown) {
    const netErr = new ApiError(undefined, undefined, NETWORK_ERROR_VI, path, true);
    if (err instanceof Error && err.message) {
      netErr.technical_cause = err.message;
    }
    throw netErr;
  }

  if (!res.ok) {
    let errorData: AppError | undefined;
    try {
      errorData = await res.json();
    } catch {
      // not json error
    }
    throw new ApiError(
      res.status,
      errorData,
      errorData?.message || `Yêu cầu thất bại với mã HTTP ${res.status}`,
      path,
      false
    );
  }

  return res.json();
}

export const apiClient = {
  get isMock(): boolean {
    if (mockOverride !== null) return mockOverride;
    return import.meta.env.VITE_USE_MOCK === 'true';
  },

  setMock(val: boolean | null) {
    mockOverride = val;
  },

  async listCampaigns(params?: { cursor?: string; limit?: number; status?: CampaignStatus }) {
    if (this.isMock) return (await getMockHandlers()).listCampaigns(params);
    const query = new URLSearchParams();
    if (params?.cursor) query.set('cursor', params.cursor);
    if (params?.limit) query.set('limit', String(params.limit));
    if (params?.status) query.set('status', params.status);
    const qs = query.toString() ? `?${query.toString()}` : '';
    return request<{ items: Campaign[]; next_cursor?: string }>(`/campaigns${qs}`);
  },

  async getCampaign(id: string): Promise<Campaign> {
    if (this.isMock) return (await getMockHandlers()).getCampaign(id);
    return request<Campaign>(`/campaigns/${encodeURIComponent(id)}`);
  },

  async createProject(
    payload: CreateProjectRequest,
    options?: { idempotencyKey?: string }
  ): Promise<Project> {
    const key = options?.idempotencyKey || generateIdempotencyKey();
    if (this.isMock) return (await getMockHandlers()).createProject(payload, key);
    return request<Project>('/projects', {
      method: 'POST',
      headers: { 'Idempotency-Key': key },
      body: JSON.stringify(payload),
    });
  },

  async getGraph(
    params: URLSearchParams,
    signal?: AbortSignal,
  ): Promise<Omit<operations['getGraphView']['responses'][200]['content']['application/json'], '$defs'>> {
    if (this.isMock) return (await getMockHandlers()).getGraph(params);
    return request('/graph?' + params.toString(), { signal });
  },

  async getGraphNeighbors(
    nodeId: string,
    params: URLSearchParams,
    signal?: AbortSignal,
  ): Promise<Omit<operations['getGraphNeighbors']['responses'][200]['content']['application/json'], '$defs'>> {
    if (this.isMock) return (await getMockHandlers()).getGraphNeighbors(nodeId);
    return request('/graph/nodes/' + encodeURIComponent(nodeId) + '/neighbors?' + params.toString(), { signal });
  },

  async getGraphPaths(
    params: URLSearchParams,
    signal?: AbortSignal,
  ): Promise<operations['getGraphPaths']['responses'][200]['content']['application/json']> {
    return request('/graph/paths?' + params.toString(), { signal });
  },

  async listProjects(params?: {
    cursor?: string;
    limit?: number;
    status?: ProjectStatus;
  }): Promise<ProjectPage> {
    if (this.isMock) return (await getMockHandlers()).listProjects(params);
    const query = new URLSearchParams();
    if (params?.cursor) query.set('cursor', params.cursor);
    if (params?.limit) query.set('limit', String(params.limit));
    if (params?.status) query.set('status', params.status);
    const qs = query.toString() ? `?${query.toString()}` : '';
    return request<ProjectPage>(`/projects${qs}`);
  },

  async getProject(id: string): Promise<Project> {
    if (this.isMock) return (await getMockHandlers()).getProject(id);
    return request<Project>(`/projects/${encodeURIComponent(id)}`);
  },

  async updateProject(id: string, payload: ProjectUpdateRequest): Promise<Project> {
    if (this.isMock) return (await getMockHandlers()).updateProject(id, payload);
    return request<Project>(`/projects/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  async updateProjectTargets(
    id: string,
    payload: UpdateProjectTargetsRequest,
    options?: { idempotencyKey?: string }
  ): Promise<Project> {
    const key = options?.idempotencyKey || generateIdempotencyKey();
    if (this.isMock) return (await getMockHandlers()).updateProjectTargets(id, payload, key);
    return request<Project>(`/projects/${encodeURIComponent(id)}/targets`, {
      method: 'POST',
      headers: { 'Idempotency-Key': key },
      body: JSON.stringify(payload),
    });
  },

  async updateProjectPolicy(
    id: string,
    payload: UpdateProjectPolicyRequest,
    options?: { idempotencyKey?: string }
  ): Promise<Project> {
    const key = options?.idempotencyKey || generateIdempotencyKey();
    if (this.isMock) return (await getMockHandlers()).updateProjectPolicy(id, payload, key);
    return request<Project>(`/projects/${encodeURIComponent(id)}/policy`, {
      method: 'POST',
      headers: { 'Idempotency-Key': key },
      body: JSON.stringify(payload),
    });
  },

  async updateProjectSchedule(
    id: string,
    payload: UpdateProjectScheduleRequest,
    options?: { idempotencyKey?: string }
  ): Promise<Project> {
    const key = options?.idempotencyKey || generateIdempotencyKey();
    if (this.isMock) return (await getMockHandlers()).updateProjectSchedule(id, payload, key);
    return request<Project>(`/projects/${encodeURIComponent(id)}/schedule`, {
      method: 'POST',
      headers: { 'Idempotency-Key': key },
      body: JSON.stringify(payload),
    });
  },

  async previewProjectSchedule(id: string): Promise<SchedulePreviewResponse> {
    if (this.isMock) return (await getMockHandlers()).previewProjectSchedule(id);
    return request<SchedulePreviewResponse>(`/projects/${encodeURIComponent(id)}/schedule/preview`);
  },

  async pauseProject(id: string, reason?: string): Promise<Project> {
    if (this.isMock) return (await getMockHandlers()).pauseProject(id, reason);
    return request<Project>(`/projects/${encodeURIComponent(id)}/pause`, {
      method: 'POST',
      body: JSON.stringify({ reason: reason || 'Tạm dừng dự án theo yêu cầu điều độ' }),
    });
  },

  async resumeProject(id: string, reason?: string): Promise<Project> {
    if (this.isMock) return (await getMockHandlers()).resumeProject(id, reason);
    return request<Project>(`/projects/${encodeURIComponent(id)}/resume`, {
      method: 'POST',
      body: JSON.stringify({ reason: reason || 'Tiếp tục dự án' }),
    });
  },

  async closeProject(id: string, reason?: string): Promise<Project> {
    if (this.isMock) return (await getMockHandlers()).closeProject(id, reason);
    return request<Project>(`/projects/${encodeURIComponent(id)}/close`, {
      method: 'POST',
      body: JSON.stringify({ reason: reason || 'Đóng dự án vĩnh viễn' }),
    });
  },

  async startProjectCampaign(
    id: string,
    options?: { idempotencyKey?: string }
  ): Promise<Campaign> {
    const key = options?.idempotencyKey || generateIdempotencyKey();
    if (this.isMock) return (await getMockHandlers()).startProjectCampaign(id, key);
    return request<Campaign>(`/projects/${encodeURIComponent(id)}/campaigns`, {
      method: 'POST',
      headers: { 'Idempotency-Key': key },
    });
  },

  async listProjectCampaigns(
    id: string,
    params?: { cursor?: string; limit?: number; include_skipped?: boolean }
  ): Promise<ProjectRunPage> {
    if (this.isMock) return (await getMockHandlers()).listProjectCampaigns(id, params);
    const query = new URLSearchParams();
    if (params?.cursor) query.set('cursor', params.cursor);
    if (params?.limit) query.set('limit', String(params.limit));
    if (params?.include_skipped !== undefined) {
      query.set('include_skipped', params.include_skipped ? 'true' : 'false');
    }
    const qs = query.toString() ? `?${query.toString()}` : '';
    return request<ProjectRunPage>(`/projects/${encodeURIComponent(id)}/campaigns${qs}`);
  },

  async diffProjectCampaigns(
    id: string,
    params?: { campaign_id?: string; base_campaign_id?: string }
  ): Promise<ProjectDiff> {
    if (this.isMock) return (await getMockHandlers()).diffProjectCampaigns(id, params);
    const query = new URLSearchParams();
    if (params?.campaign_id) query.set('campaign_id', params.campaign_id);
    if (params?.base_campaign_id) query.set('base_campaign_id', params.base_campaign_id);
    const qs = query.toString() ? `?${query.toString()}` : '';
    return request<ProjectDiff>(`/projects/${encodeURIComponent(id)}/diff${qs}`);
  },

  async updateCampaignPolicy(
    id: string,
    payload: UpdateCampaignPolicyRequest,
    options?: { idempotencyKey?: string }
  ): Promise<UpdateCampaignPolicyResponse> {
    const key = options?.idempotencyKey || generateIdempotencyKey();
    if (this.isMock) return (await getMockHandlers()).updateCampaignPolicy(id, payload, key);
    return request<UpdateCampaignPolicyResponse>(`/campaigns/${encodeURIComponent(id)}/policy`, {
      method: 'POST',
      headers: { 'Idempotency-Key': key },
      body: JSON.stringify(payload),
    });
  },

  async pauseCampaign(id: string, reason?: string): Promise<Campaign> {
    if (this.isMock) return (await getMockHandlers()).pauseCampaign(id, reason);
    return request<Campaign>(`/campaigns/${encodeURIComponent(id)}/pause`, {
      method: 'POST',
      body: JSON.stringify({ reason: reason || 'Tạm dừng tác chiến theo yêu cầu điều độ' }),
    });
  },

  async resumeCampaign(id: string, reason?: string): Promise<Campaign> {
    if (this.isMock) return (await getMockHandlers()).resumeCampaign(id, reason);
    return request<Campaign>(`/campaigns/${encodeURIComponent(id)}/resume`, {
      method: 'POST',
      body: JSON.stringify({ reason: reason || 'Tiếp tục chiến dịch' }),
    });
  },

  async cancelCampaign(id: string, reason?: string): Promise<Campaign> {
    if (this.isMock) return (await getMockHandlers()).cancelCampaign(id, reason);
    return request<Campaign>(`/campaigns/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
      body: JSON.stringify({ reason: reason || 'Hủy toàn bộ job và dừng chiến dịch' }),
    });
  },

  async getCampaignFlow(id: string): Promise<CampaignFlow> {
    if (this.isMock) return (await getMockHandlers()).getCampaignFlow(id);
    return request<CampaignFlow>(`/campaigns/${encodeURIComponent(id)}/flow`);
  },

  async listJobs(params: { campaign_id: string; status?: JobStatus; cursor?: string; limit?: number }) {
    if (this.isMock) return (await getMockHandlers()).listJobs(params);
    const query = new URLSearchParams();
    query.set('campaign_id', params.campaign_id);
    if (params.status) query.set('status', params.status);
    if (params.cursor) query.set('cursor', params.cursor);
    if (params.limit) query.set('limit', String(params.limit));
    return request<{ items: ScanJob[]; next_cursor?: string }>(`/jobs?${query.toString()}`);
  },

  async getJob(id: string): Promise<ScanJob> {
    if (this.isMock) return (await getMockHandlers()).getJob(id);
    return request<ScanJob>(`/jobs/${encodeURIComponent(id)}`);
  },

  async cancelJob(id: string, reason?: string): Promise<ScanJob> {
    if (this.isMock) return (await getMockHandlers()).cancelJob(id, reason);
    return request<ScanJob>(`/jobs/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
      body: JSON.stringify({ reason: reason || 'Hủy thủ công qua giao diện' }),
    });
  },

  async listAssets(params?: {
    project_id?: string;
    campaign_id?: string;
    kind?: string;
    q?: string;
    cursor?: string;
    limit?: number;
  }) {
    if (this.isMock) return (await getMockHandlers()).listAssets(params);
    const query = new URLSearchParams();
    if (params?.project_id) query.set('project_id', params.project_id);
    if (params?.campaign_id) query.set('campaign_id', params.campaign_id);
    if (params?.kind) query.set('kind', params.kind);
    if (params?.q) query.set('q', params.q);
    if (params?.cursor) query.set('cursor', params.cursor);
    if (params?.limit) query.set('limit', String(params.limit));
    const qs = query.toString() ? `?${query.toString()}` : '';
    return request<{ items: Asset[]; next_cursor?: string }>(`/assets${qs}`);
  },

  async getAssetHistory(
    assetId: string,
    params?: { cursor?: string; limit?: number }
  ): Promise<AssetHistoryResponse> {
    if (this.isMock) return (await getMockHandlers()).getAssetHistory(assetId, params);
    const query = new URLSearchParams();
    if (params?.cursor) query.set('cursor', params.cursor);
    if (params?.limit) query.set('limit', String(params.limit));
    const qs = query.toString() ? `?${query.toString()}` : '';
    return request<AssetHistoryResponse>(`/assets/${encodeURIComponent(assetId)}/history${qs}`);
  },

  async listAssetVulnerabilities(
    assetId: string,
    params?: { campaign_id?: string; kev_only?: boolean; cursor?: string; limit?: number }
  ): Promise<AssetVulnerabilitiesResponse> {
    if (this.isMock) return (await getMockHandlers()).listAssetVulnerabilities(assetId, params);
    const query = new URLSearchParams();
    if (params?.campaign_id) query.set('campaign_id', params.campaign_id);
    if (params?.kev_only !== undefined) query.set('kev_only', String(params.kev_only));
    if (params?.cursor) query.set('cursor', params.cursor);
    if (params?.limit) query.set('limit', String(params.limit));
    const qs = query.toString() ? `?${query.toString()}` : '';
    return request<AssetVulnerabilitiesResponse>(
      `/assets/${encodeURIComponent(assetId)}/vulnerabilities${qs}`
    );
  },

  async listCampaignEvents(
    campaignId: string,
    params?: { cursor?: string; limit?: number; types?: string[] }
  ): Promise<CampaignEventsResponse> {
    if (this.isMock) return (await getMockHandlers()).listCampaignEvents(campaignId, params);
    const query = new URLSearchParams();
    if (params?.cursor) query.set('cursor', params.cursor);
    if (params?.limit) query.set('limit', String(params.limit));
    if (params?.types && params.types.length > 0) query.set('types', params.types.join(','));
    const qs = query.toString() ? `?${query.toString()}` : '';
    const res = await request<CampaignEventsResponse>(
      `/campaigns/${encodeURIComponent(campaignId)}/events${qs}`
    );
    if (res.next_cursor) {
      recordCampaignEventId(campaignId, res.next_cursor);
    }
    return res;
  },

  async getCampaignChat(campaignId: string): Promise<CampaignChatTranscript> {
    if (this.isMock) return (await getMockHandlers()).getCampaignChat(campaignId);
    return request<CampaignChatTranscript>(`/campaigns/${encodeURIComponent(campaignId)}/chat`);
  },

  async askCampaignChat(campaignId: string, question: string, idempotencyKey: string): Promise<CampaignChatExchange> {
    if (this.isMock) return (await getMockHandlers()).askCampaignChat(campaignId, question);
    return request<CampaignChatExchange>(`/campaigns/${encodeURIComponent(campaignId)}/chat`, {
      method: 'POST',
      headers: { 'Idempotency-Key': idempotencyKey },
      body: JSON.stringify({ question }),
    });
  },

  async getCampaignActivity(
    campaignId: string,
    params?: { cursor?: string; limit?: number }
  ): Promise<CampaignActivityResponse> {
    if (this.isMock) return (await getMockHandlers()).getCampaignActivity(campaignId, params);
    const query = new URLSearchParams();
    if (params?.cursor) query.set('cursor', params.cursor);
    if (params?.limit) query.set('limit', String(params.limit));
    const qs = query.toString() ? `?${query.toString()}` : '';
    return request<CampaignActivityResponse>(
      `/campaigns/${encodeURIComponent(campaignId)}/activity${qs}`
    );
  },

  async listCapabilities(campaignId?: string): Promise<CapabilitiesResponse> {
    if (this.isMock) return (await getMockHandlers()).listCapabilities(campaignId);
    const query = campaignId ? `?campaign_id=${encodeURIComponent(campaignId)}` : '';
    return request<CapabilitiesResponse>(`/capabilities${query}`);
  },

  async listFindings(params?: ListFindingsParams): Promise<FindingListResponse> {
    if (this.isMock) return (await getMockHandlers()).listFindings(params);
    const query = new URLSearchParams();
    if (params?.campaign_id) query.set('campaign_id', params.campaign_id);
    if (params?.project_id) query.set('project_id', params.project_id);
    if (params?.asset_id) query.set('asset_id', params.asset_id);
    if (params?.status && params.status.length > 0) query.set('status', params.status.join(','));
    if (params?.severity && params.severity.length > 0) query.set('severity', params.severity.join(','));
    if (params?.category) query.set('category', params.category);
    if (params?.vulnerability_id) query.set('vulnerability_id', params.vulnerability_id);
    if (params?.kev !== undefined) query.set('kev', String(params.kev));
    if (params?.changed_since) query.set('changed_since', params.changed_since);
    if (params?.format) query.set('format', params.format);
    if (params?.cursor) query.set('cursor', params.cursor);
    if (params?.limit !== undefined) query.set('limit', String(params.limit));
    const qs = query.toString() ? `?${query.toString()}` : '';
    return request<FindingListResponse>(`/findings${qs}`);
  },

  async getFinding(findingId: string): Promise<Finding> {
    if (this.isMock) return (await getMockHandlers()).getFinding(findingId);
    return request<Finding>(`/findings/${encodeURIComponent(findingId)}`);
  },

  async getFindingHistory(findingId: string): Promise<FindingHistoryResponse> {
    if (this.isMock) return (await getMockHandlers()).getFindingHistory(findingId);
    return request<FindingHistoryResponse>(`/findings/${encodeURIComponent(findingId)}/history`);
  },

  async transitionFinding(
    findingId: string,
    payload: TransitionFindingRequest,
    options?: { idempotencyKey?: string }
  ): Promise<Finding> {
    const key = options?.idempotencyKey || generateIdempotencyKey();
    if (this.isMock) return (await getMockHandlers()).transitionFinding(findingId, payload, key);
    return request<Finding>(`/findings/${encodeURIComponent(findingId)}/transitions`, {
      method: 'POST',
      headers: { 'Idempotency-Key': key },
      body: JSON.stringify(payload),
    });
  },

  async listVerificationChecks(findingId: string): Promise<VerificationChecksResponse> {
    if (this.isMock) return (await getMockHandlers()).listVerificationChecks(findingId);
    return request<VerificationChecksResponse>(
      `/findings/${encodeURIComponent(findingId)}/verification-checks`
    );
  },

  async listVerifications(
    findingId: string,
    params?: ListVerificationsParams
  ): Promise<VerificationRunsResponse> {
    if (this.isMock) return (await getMockHandlers()).listVerifications(findingId, params);
    const query = new URLSearchParams();
    if (params?.cursor) query.set('cursor', params.cursor);
    if (params?.limit !== undefined) query.set('limit', String(params.limit));
    const qs = query.toString() ? `?${query.toString()}` : '';
    return request<VerificationRunsResponse>(
      `/findings/${encodeURIComponent(findingId)}/verifications${qs}`
    );
  },

  async requestVerification(
    findingId: string,
    payload: VerificationRequest,
    options?: { idempotencyKey?: string }
  ): Promise<ScanJob> {
    const key = options?.idempotencyKey || generateIdempotencyKey();
    if (this.isMock) return (await getMockHandlers()).requestVerification(findingId, payload, key);
    return request<ScanJob>(`/findings/${encodeURIComponent(findingId)}/verifications`, {
      method: 'POST',
      headers: { 'Idempotency-Key': key },
      body: JSON.stringify(payload),
    });
  },

  async getProvenance(
    targetId: string,
    options?: {
      edge?: AssetGraphEdge;
      fallbackAsset?: AssetGraphNode;
    }
  ): Promise<ProvenanceDetail | null> {
    if (this.isMock) {
      return (await getMockHandlers()).getProvenance(targetId);
    }

    const edge = options?.edge;
    const fallbackNode = options?.fallbackAsset;

    // UUID regex check (Id in common/ids.v2.schema.json)
    const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(targetId);

    if (isUuid) {
      try {
        const history = await this.getAssetHistory(targetId);
        const latestObs = history.items && history.items.length > 0 ? history.items[0] : null;

        if (latestObs) {
          const tool = latestObs.provider || latestObs.capability || undefined;
          return {
            tool,
            capability: latestObs.capability,
            provider: latestObs.provider,
            jobId: latestObs.scan_id,
            observedAt: latestObs.observed_at,
            predicate: latestObs.predicate,
            polarity: latestObs.polarity,
            evidenceIds: latestObs.evidence_ids,
            confidence: edge?.confidence,
            sourceAsset: history.asset.discovered_from?.[0] || edge?.from,
            targetAsset: history.asset.canonical_key || edge?.to,
          };
        }

        return {
          observedAt: history.asset.last_seen || history.asset.first_seen,
          sourceAsset: history.asset.discovered_from?.[0] || edge?.from,
          targetAsset: history.asset.canonical_key || edge?.to,
        };
      } catch (err) {
        console.warn('Failed to load asset history for provenance:', err);
      }
    }

    if (edge) {
      return {
        jobId: edge.source_job_id,
        observedAt: edge.observed_at || edge.valid_from,
        confidence: edge.confidence,
        sourceAsset: edge.from,
        targetAsset: edge.to,
      };
    }

    if (fallbackNode) {
      return {
        observedAt: fallbackNode.last_seen || fallbackNode.first_seen,
        targetAsset: fallbackNode.canonical_key,
      };
    }

    return null;
  },

  async getIntelStatus(): Promise<IntelStatus> {
    if (this.isMock) return (await getMockHandlers()).getIntelStatus();
    return request<IntelStatus>('/intel/status');
  },

  async getPlatformLimits(): Promise<PlatformLimits> {
    if (this.isMock) return (await getMockHandlers()).getPlatformLimits();
    return request<PlatformLimits>('/limits');
  },

  subscribeCampaignEvents(options: SSEOptions): SSEConnection {
    if (this.isMock) {
      return { close: () => {}, getLastEventId: () => null };
    }
    return subscribeToCampaignEvents(options);
  },
};

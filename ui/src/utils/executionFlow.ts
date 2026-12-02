import type {
  ActivityEntry,
  ActivityServedModel,
  CampaignFlow,
  ScanJob,
  TargetRef,
} from '../api/types';

export const CAPABILITY_LABELS_VI: Record<string, string> = {
  'network.discover_services': 'Quét cổng',
  'service.fingerprint': 'Nhận diện dịch vụ',
  'web.probe_http': 'Thăm dò HTTP',
  'tls.fingerprint': 'Kiểm tra TLS',
  'dns.enumerate_subdomains': 'Liệt kê tên miền phụ',
  'dns.resolve': 'Phân giải DNS',
  'verify.check': 'Xác minh động',
  'artifact.scan': 'Quét artifact',
};

export const STOP_REASON_SHORT_VI: Record<string, string> = {
  objective_met: 'Dừng: đạt mục tiêu',
  no_new_evidence: 'Dừng: không có bằng chứng mới',
  budget_exhausted: 'Dừng: hết ngân sách',
  step_limit: 'Dừng: đạt giới hạn bước',
  blocked: 'Dừng: bị chặn',
  operator: 'Dừng: vận hành yêu cầu',
};

export interface FlowStepCard {
  id: string;
  kind: 'job' | 'wait_stop';
  stepNumber: number;
  sessionId: string;
  status: string;
  startedAt?: string;
  finishedAt?: string;
  durationText?: string;
  // Job fields (when kind === 'job')
  job?: ScanJob;
  title: string;
  targetsSummary?: string;
  // Session / model metadata
  decision?: 'continue' | 'wait' | 'stop';
  stopReason?: string;
  idleCycle?: number;
  stepsUsed?: number;
  models?: string[];
  served?: ActivityServedModel[];
  sentTokens?: number;
  sentCostUsd?: number;
}

export interface SeverityGroupCard {
  id: string;
  kind: 'severity_group';
  sessionCount: number;
  findingsCount: number | null;
  models: string[];
  served: ActivityServedModel[];
  totalTokens: number;
  totalCostUsd: number;
  sessions: Array<{
    sessionId: string;
    status: string;
    startedAt?: string;
    finishedAt?: string;
    models?: string[];
    served?: ActivityServedModel[];
    sentTokens?: number;
    sentCostUsd?: number;
  }>;
}

export type ExecutionFlowItem = FlowStepCard | SeverityGroupCard;

export interface ExecutionFlowModel {
  steps: FlowStepCard[];
  severityGroup: SeverityGroupCard | null;
  dependsOnEdges: Array<{ fromJobId: string; toJobId: string }>;
}

export function formatDurationShort(startedAt?: string, finishedAt?: string): string | undefined {
  if (!startedAt || !finishedAt) return undefined;
  const startMs = Date.parse(startedAt);
  const endMs = Date.parse(finishedAt);
  if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs < startMs) return undefined;
  const secs = Math.round((endMs - startMs) / 1000);
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  return rem > 0 ? `${mins}m ${rem}s` : `${mins}m`;
}

export function formatShortTargets(targets?: TargetRef[]): string | undefined {
  if (!targets || targets.length === 0) return undefined;
  const first = targets[0];
  let head = '';
  if ('canonical_key' in first && first.canonical_key) {
    head = first.canonical_key.replace(/^(service|ip|dns|url):/, '');
  } else if ('seed_id' in first && first.seed_id) {
    head = `seed:${first.seed_id.slice(0, 8)}`;
  }
  if (!head) return `${targets.length} mục tiêu`;
  return targets.length === 1 ? head : `${head} (+${targets.length - 1} · ${targets.length} mục tiêu)`;
}

export function formatServedLine(models?: string[], served?: ActivityServedModel[]): string | undefined {
  if (served && served.length > 0) {
    const text = served.map((s) => `${s.model} (${s.endpoint}) × ${s.calls}`).join(', ');
    return models && models.length > 0 ? `${models.join(', ')} → ${text}` : text;
  }
  if (models && models.length > 0) return models.join(', ');
  return undefined;
}

interface SessionAcc {
  sessionId: string;
  startedAt?: string;
  finishedAt?: string;
  hasObjectiveId: boolean;
  status: string;
  decision?: 'continue' | 'wait' | 'stop';
  stopReason?: string;
  stepsUsed?: number;
  idleCycle?: number;
  models?: string[];
  served?: ActivityServedModel[];
  sentTokens?: number;
  sentCostUsd?: number;
  jobs: ScanJob[];
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function buildExecutionFlowModel(
  activityItems: ActivityEntry[],
  jobs: ScanJob[],
  flowData: CampaignFlow | null,
  findingsCount: number | null = null
): ExecutionFlowModel {
  const sessionMap = new Map<string, SessionAcc>();

  const ensureSession = (sessionId: string): SessionAcc => {
    let acc = sessionMap.get(sessionId);
    if (!acc) {
      acc = {
        sessionId,
        hasObjectiveId: false,
        status: 'RUNNING',
        jobs: [],
      };
      sessionMap.set(sessionId, acc);
    }
    return acc;
  };

  for (const item of activityItems) {
    if (item.kind === 'session_started') {
      const acc = ensureSession(item.session_id);
      if (!acc.startedAt || item.at < acc.startedAt) acc.startedAt = item.at;
      if (item.objective_id) acc.hasObjectiveId = true;
    } else if (item.kind === 'session_finished') {
      const acc = ensureSession(item.session_id);
      acc.finishedAt = item.at;
      acc.status = item.status;
      acc.decision = item.decision;
      acc.stopReason = item.stop_reason;
      acc.stepsUsed = item.steps_used;
      if (item.served && item.served.length > 0) acc.served = item.served;
    } else if (item.kind === 'budget' && item.session_id) {
      const acc = ensureSession(item.session_id);
      acc.models = item.models;
      acc.sentTokens = item.sent_tokens;
      acc.sentCostUsd = item.sent_cost_usd;
    } else if (item.kind === 'idle_cycle' && item.session_id) {
      const acc = ensureSession(item.session_id);
      acc.idleCycle = item.cycle;
      acc.hasObjectiveId = true;
    }
  }

  // Link jobs to their proposing session
  const jobsById = new Map<string, ScanJob>();
  const attachedJobIds = new Set<string>();
  for (const job of jobs) {
    jobsById.set(job.job_id, job);
    const proposerId = job.proposed_by?.id;
    if (proposerId) {
      const acc = ensureSession(proposerId);
      acc.hasObjectiveId = true;
      acc.jobs.push(job);
      attachedJobIds.add(job.job_id);
    }
  }

  // Link via decision entries if proposed_by on job was absent
  for (const item of activityItems) {
    if (item.kind === 'decision' && item.job_id && item.proposed_by?.id) {
      const job = jobsById.get(item.job_id);
      if (job && !attachedJobIds.has(job.job_id)) {
        const acc = ensureSession(item.proposed_by.id);
        acc.hasObjectiveId = true;
        acc.jobs.push(job);
        attachedJobIds.add(job.job_id);
      }
    }
  }

  // Fallback: if activityItems was empty (e.g. legacy/partial), infer from flowData.nodes
  if (sessionMap.size === 0 && flowData?.nodes) {
    for (const node of flowData.nodes) {
      if (node.type === 'session') {
        const acc = ensureSession(node.id);
        acc.status = node.status;
        acc.startedAt = node.started_at;
        acc.finishedAt = node.finished_at;
        acc.hasObjectiveId = !UUID_RE.test(node.label.trim());
      }
    }
  }

  // Sort all sessions chronologically
  const allSessions = Array.from(sessionMap.values()).sort((a, b) => {
    const ta = a.startedAt || a.finishedAt || '';
    const tb = b.startedAt || b.finishedAt || '';
    if (ta !== tb) return ta.localeCompare(tb);
    return a.sessionId.localeCompare(b.sessionId);
  });

  const planningSessions: SessionAcc[] = [];
  const severitySessions: SessionAcc[] = [];

  for (const s of allSessions) {
    const isSeverity = !s.hasObjectiveId && s.jobs.length === 0 && s.idleCycle === undefined;
    if (isSeverity) {
      severitySessions.push(s);
    } else {
      planningSessions.push(s);
    }
  }

  const steps: FlowStepCard[] = [];
  let stepCounter = 1;

  for (const s of planningSessions) {
    if (s.jobs.length > 0) {
      const sortedJobs = [...s.jobs].sort((a, b) => a.created_at.localeCompare(b.created_at));
      for (const job of sortedJobs) {
        const capVi = CAPABILITY_LABELS_VI[job.capability] || job.capability;
        steps.push({
          id: `step-${job.job_id}`,
          kind: 'job',
          stepNumber: stepCounter++,
          sessionId: s.sessionId,
          status: job.status,
          startedAt: job.started_at || s.startedAt,
          finishedAt: job.finished_at || s.finishedAt,
          durationText: formatDurationShort(job.started_at || job.created_at, job.finished_at),
          job,
          title: `${capVi} · ${job.provider}`,
          targetsSummary: formatShortTargets(job.targets),
          decision: s.decision,
          stopReason: s.stopReason,
          stepsUsed: s.stepsUsed,
          models: s.models,
          served: s.served,
          sentTokens: s.sentTokens,
          sentCostUsd: s.sentCostUsd,
        });
      }
    } else {
      let title = 'Phiên lập kế hoạch';
      if (s.decision === 'stop') {
        title = (s.stopReason && STOP_REASON_SHORT_VI[s.stopReason]) || 'Dừng chiến dịch';
      } else if (s.decision === 'wait') {
        title = s.idleCycle !== undefined ? `Chờ job (chu kỳ rỗi ${s.idleCycle})` : 'Chờ job đang chạy';
      } else if (s.status === 'RUNNING') {
        title = 'Đang lập kế hoạch...';
      }
      steps.push({
        id: `step-${s.sessionId}`,
        kind: 'wait_stop',
        stepNumber: stepCounter++,
        sessionId: s.sessionId,
        status: s.status,
        startedAt: s.startedAt,
        finishedAt: s.finishedAt,
        durationText: formatDurationShort(s.startedAt, s.finishedAt),
        title,
        decision: s.decision,
        stopReason: s.stopReason,
        idleCycle: s.idleCycle,
        stepsUsed: s.stepsUsed,
        models: s.models,
        served: s.served,
        sentTokens: s.sentTokens,
        sentCostUsd: s.sentCostUsd,
      });
    }
  }

  // Unattached jobs (e.g. operator-triggered or missing proposed_by)
  for (const job of jobs) {
    if (!attachedJobIds.has(job.job_id)) {
      const capVi = CAPABILITY_LABELS_VI[job.capability] || job.capability;
      steps.push({
        id: `step-${job.job_id}`,
        kind: 'job',
        stepNumber: stepCounter++,
        sessionId: job.proposed_by?.id || '',
        status: job.status,
        startedAt: job.started_at || job.created_at,
        finishedAt: job.finished_at,
        durationText: formatDurationShort(job.started_at || job.created_at, job.finished_at),
        job,
        title: `${capVi} · ${job.provider}`,
        targetsSummary: formatShortTargets(job.targets),
      });
    }
  }

  // Group severity-assessment sessions into one card
  let severityGroup: SeverityGroupCard | null = null;
  if (severitySessions.length > 0) {
    const modelSet = new Set<string>();
    const servedMap = new Map<string, ActivityServedModel>();
    let totalTokens = 0;
    let totalCostUsd = 0;

    for (const s of severitySessions) {
      for (const m of s.models || []) modelSet.add(m);
      for (const sv of s.served || []) {
        const key = `${sv.model}::${sv.endpoint}`;
        const prev = servedMap.get(key);
        if (prev) {
          prev.calls += sv.calls;
        } else {
          servedMap.set(key, { ...sv });
        }
      }
      totalTokens += s.sentTokens || 0;
      totalCostUsd += s.sentCostUsd || 0;
    }

    severityGroup = {
      id: 'severity-group',
      kind: 'severity_group',
      sessionCount: severitySessions.length,
      findingsCount,
      models: Array.from(modelSet),
      served: Array.from(servedMap.values()),
      totalTokens,
      totalCostUsd,
      sessions: severitySessions.map((s) => ({
        sessionId: s.sessionId,
        status: s.status,
        startedAt: s.startedAt,
        finishedAt: s.finishedAt,
        models: s.models,
        served: s.served,
        sentTokens: s.sentTokens,
        sentCostUsd: s.sentCostUsd,
      })),
    };
  }

  // Collect real depends_on edges between jobs
  const dependsOnEdges: Array<{ fromJobId: string; toJobId: string }> = [];
  for (const job of jobs) {
    for (const depId of job.depends_on || []) {
      if (jobsById.has(depId)) {
        dependsOnEdges.push({ fromJobId: depId, toJobId: job.job_id });
      }
    }
  }

  return { steps, severityGroup, dependsOnEdges };
}

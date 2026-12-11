import type { components, operations } from './schema';

// Error types
export type AppError = Omit<components['schemas']['error.v2.schema'], '$defs'> & { $defs?: unknown };
export type ErrorCode = components['schemas']['ErrorCode'];
export type NextAction = components['schemas']['NextAction'];
export type TargetAuthorizationRule = components['schemas']['TargetAuthorizationRule'];
export type PlatformLimits = Omit<components['schemas']['platform-limits.v2.schema'], '$defs'> & {
  $defs?: unknown;
};

// Campaign types
export type Campaign = Omit<components['schemas']['campaign.v2.schema'], '$defs' | 'policy'> & {
  $defs?: unknown;
  policy?: Omit<components['schemas']['roe-policy.v2.schema'], '$defs'> & { $defs?: unknown };
};
export type StatusLimit = components['schemas']['StatusLimit'];
export type CampaignProgress = components['schemas']['Progress'];
export type CampaignPage = components['schemas']['CampaignPage'];
export type CampaignStatus = components['schemas']['CampaignStatus'];
export type RoEPolicy = Omit<components['schemas']['roe-policy.v2.schema'], '$defs'> & { $defs?: unknown };
export type Targets = components['schemas']['Targets'];
export type CreateProjectRequest = Omit<
  components['schemas']['project-create.v2.schema'],
  '$defs' | 'policy' | 'targets' | 'on_expiry' | 'start_now'
> & {
  policy: RoEPolicy;
  targets: Targets;
  on_expiry?: 'skip_new_runs' | 'cancel_active';
  start_now?: boolean;
};
export type Project = Omit<
  components['schemas']['project.v2.schema'],
  '$defs' | 'policy' | 'targets'
> & {
  $defs?: unknown;
  policy: RoEPolicy;
  targets: Targets;
};
export type ProjectStatus = components['schemas']['ProjectStatus'];
export type ProjectSchedule = components['schemas']['project-schedule.v2.schema'];
export type ProjectFire = components['schemas']['ProjectFire'];
export type ProjectRunItem = components['schemas']['ProjectRunItem'];
export type ProjectRunPage = components['schemas']['ProjectRunPage'];
export type CampaignSummary = components['schemas']['CampaignSummary'];
export type ProjectPage = Omit<components['schemas']['ProjectPage'], 'items'> & {
  items: Project[];
};
export type ProjectUpdateRequest = components['schemas']['project-update.v2.schema'];
export type SchedulePreviewResponse =
  operations['previewProjectSchedule']['responses'][200]['content']['application/json'];
export type ProjectDiff = Omit<components['schemas']['project-diff.v2.schema'], '$defs'> & {
  $defs?: unknown;
};
export type ProjectRule = components['schemas']['ProjectRule'];
export type UpdateProjectTargetsRequest =
  operations['updateProjectTargets']['requestBody']['content']['application/json'];
export type UpdateProjectPolicyRequest = Omit<
  operations['updateProjectPolicy']['requestBody']['content']['application/json'],
  'policy'
> & {
  policy: RoEPolicy;
};
export type UpdateProjectScheduleRequest =
  operations['updateProjectSchedule']['requestBody']['content']['application/json'];
export type UpdateCampaignPolicyRequest = Omit<
  operations['updateCampaignPolicy']['requestBody']['content']['application/json'],
  'policy'
> & {
  policy: RoEPolicy;
};
export type UpdateCampaignPolicyResponse =
  operations['updateCampaignPolicy']['responses'][200]['content']['application/json'];

// Job types
export type ScanJob = Omit<components['schemas']['job.v2.schema'], '$defs' | 'error'> & {
  $defs?: unknown;
  error?: AppError;
};
export type JobStatus = components['schemas']['JobStatus'];
export type WaitReason = components['schemas']['WaitReason'];
export type WaitReasonCode = WaitReason['code'];
export type CancelIntent = components['schemas']['CancelIntent'];
export type CoverageLimitations = components['schemas']['CoverageLimitations'];
export type CoverageLimitationItem = CoverageLimitations['items'][number];
export type EffectiveLimits = NonNullable<ScanJob['effective_limits']>;

// Graph & Asset types
export type Asset = components['schemas']['Asset'];
type AssetGraphResponse = operations['getAssetGraph']['responses'][200]['content']['application/json'];
export type AssetGraphNode = AssetGraphResponse['nodes'][number];
export type AssetGraphEdge = AssetGraphResponse['edges'][number];
export type AssetKind = components['schemas']['AssetKind'];
export type AssetExposure = components['schemas']['Asset']['exposure'];
export type AssetCriticality = components['schemas']['Asset']['criticality'];

export type CampaignFlow = operations['getCampaignFlow']['responses'][200]['content']['application/json'];
export type FlowNode = CampaignFlow['nodes'][number];
export type FlowEdge = CampaignFlow['edges'][number];

export type AssetHistoryResponse = operations['getAssetHistory']['responses'][200]['content']['application/json'];
export type AssetHistoryItem = AssetHistoryResponse['items'][number];
export type AssetVulnerabilitiesResponse = Omit<
  operations['listAssetVulnerabilities']['responses'][200]['content']['application/json'],
  '$defs'
>;
export type VulnerabilityCandidate = components['schemas']['Candidate'];

export type EventEnvelope = Omit<components['schemas']['event-envelope.v2.schema'], 'payload'> & {
  payload: Record<string, unknown>;
};
export type CampaignEventsResponse = Omit<
  operations['streamCampaignEvents']['responses'][200]['content']['application/json'],
  'items'
> & {
  items: EventEnvelope[];
};
export type AssetDiscoveredPayload = components['schemas']['asset.discovered.v2.schema'];

// Capability / Tool types
export type CapabilitiesResponse = operations['listCapabilities']['responses'][200]['content']['application/json'];
export type CapabilityItem = CapabilitiesResponse['items'][number];
export type CapabilityProvider = CapabilityItem['providers'][number];
export type ProviderHealth = CapabilityProvider['health'];

// Campaign Q&A (GET/POST /campaigns/{id}/chat)
export type CampaignChatTranscript = operations['getCampaignChat']['responses'][200]['content']['application/json'];
export type CampaignChatExchange = Omit<
  operations['askCampaignChat']['responses'][200]['content']['application/json'],
  '$defs'
>;
export type CampaignChatEntry = CampaignChatExchange['entry'];
export type CampaignChatCitation = CampaignChatExchange['citations'][number];

// Agent Activity types (PR #85: GET /campaigns/{id}/activity)
export type CampaignActivityResponse = Omit<
  operations['getCampaignActivity']['responses'][200]['content']['application/json'],
  '$defs'
>;
export type ActivityEntry = components['schemas']['Entry'];
export type ActivitySessionStarted = components['schemas']['SessionStarted'];
export type ActivitySessionFinished = components['schemas']['SessionFinished'];
export type ActivityServedModel = components['schemas']['ServedModel'];
export type ActivityDecision = components['schemas']['Decision'];
export type ActivityIdleCycle = components['schemas']['IdleCycle'];
export type ActivityBlocker = components['schemas']['Blocker'];
export type ActivityBudget = components['schemas']['Budget'];
export type ServedModel = components['schemas']['ServedModel'];

// Finding types (contracts/finding/*.v2.schema.json + OpenAPI /findings)
export type FindingStatus = components['schemas']['finding-status.v2.schema'];
export type FindingSeverity = components['schemas']['Severity'];
export type SeverityTrigger = components['schemas']['Trigger'];
export type SeverityRawSignal = components['schemas']['RawSignal'];
export type SeverityFailure = components['schemas']['Failure'];
export type SeverityAssessment = Omit<
  components['schemas']['severity-assessment.v2.schema'],
  '$defs'
> & {
  $defs?: unknown;
};
export type Finding = Omit<
  components['schemas']['finding.v2.schema'],
  'location' | 'severity_assessment'
> & {
  location?: Record<string, unknown>;
  severity_assessment?: SeverityAssessment;
};
export type FindingEvidenceItem = Finding['evidence'][number];
export type FindingListResponse = Omit<
  operations['listFindings']['responses'][200]['content']['application/json'],
  'items'
> & {
  items: Finding[];
};
export type ListFindingsParams = NonNullable<operations['listFindings']['parameters']['query']>;
export type TransitionFindingRequest = components['schemas']['transition-request.v2.schema'];
export type FindingHistoryResponse = Omit<
  operations['getFindingHistory']['responses'][200]['content']['application/json'],
  'assessments'
> & {
  assessments: SeverityAssessment[];
};
export type FindingRunItem = FindingHistoryResponse['runs'][number];
export type FindingTransitionItem = FindingHistoryResponse['transitions'][number];

// Verification types (contracts/verification/*.v2.schema.json + OpenAPI /findings/{id}/verification*)
export type VerificationChecksResponse =
  operations['listVerificationChecks']['responses'][200]['content']['application/json'];
export type VerificationCheckItem = VerificationChecksResponse['items'][number];
export type VerificationRequest = components['schemas']['verification-request.v2.schema'];
export type VerificationCheckId = VerificationRequest['check_id'];
export type VerificationRun = Omit<
  components['schemas']['verification-run.v2.schema'],
  '$defs'
> & {
  $defs?: unknown;
};
export type VerificationOutcome = VerificationRun['outcome'];
export type VerificationRunsResponse = Omit<
  operations['listVerifications']['responses'][200]['content']['application/json'],
  'items'
> & {
  items: VerificationRun[];
};
export type ListVerificationsParams = NonNullable<
  operations['listVerifications']['parameters']['query']
>;

export type ProjectStats = components['schemas']['ProjectStats'];

export type IntelStatus = operations['getIntelStatus']['responses'][200]['content']['application/json'];

export interface UiError {
  status?: number;
  code: string;
  path?: string;
  message: string;
  next_action?: string;
  next_action_detail?: string;
  technical_cause?: string;
  field?: string;
  rule?: AppError['rule'];
  trace_id?: string;
  isNetworkError?: boolean;
}

// Common types
export type Actor = components['schemas']['Actor'];
export type TargetRef = components['schemas']['TargetRef'];
export type Timestamp = components['schemas']['Timestamp'];

// Provenance detail model
export interface ProvenanceDetail {
  tool?: string;
  version?: string;
  adapterVersion?: string;
  jobId?: string;
  observedAt?: string;
  confidence?: number;
  sha256?: string;
  sourceAsset?: string;
  targetAsset?: string;
  evidenceUri?: string;
  rawRef?: string;
  capability?: string;
  provider?: string;
  predicate?: string;
  polarity?: string;
  evidenceIds?: string[];
}

// Service & Vulnerability view models (derived strictly from contract observations & Candidate)
export interface ServiceProductValue {
  product?: string;
  version?: string;
  cpe?: string;
}

export interface AssetEnrichment {
  protocol?: string;
  portState?: string;
  product?: ServiceProductValue;
  technologies: string[];
  tlsSubjectCn?: string;
  tlsIssuer?: string;
  tlsNotBefore?: string;
  tlsNotAfter?: string;
  tlsSha256?: string;
  tlsSans?: string[];
  tlsVersion?: string;
  tlsCipher?: string;
  tlsAlpn?: string;
  httpStatus?: number;
  httpTitle?: string;
}

export interface ServiceRowData {
  asset: Asset;
  host: string;
  port: string;
  transport: string;
  protocol: string;
  product: string;
  version: string;
  cpe: string;
  candidates: VulnerabilityCandidate[];
  candidateCount: number;
  kevCount: number;
  criticalCount?: number;
  highCount?: number;
  truncatedCandidates: boolean;
}

export type CandidateDetails = Pick<VulnerabilityCandidate, 'vulnerability_id' | 'kev'>
  & Partial<Omit<VulnerabilityCandidate, 'match_method'>> & { match_method: string };

export interface SelectedVulnerabilityState {
  candidate: CandidateDetails;
  assetKey: string;
  assetId: string;
  siblings?: CandidateDetails[];
}

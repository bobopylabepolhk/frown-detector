import type {
  ApiKeyRecord,
  AgencyRecord,
  DecisionRecord,
  DeviceOverrideRecord,
  FlowBlueprintRecord,
  FlowRecord,
  FlowVersionRecord,
  HourlyRoiBucket,
  ProjectRecord,
  SignalEventRecord,
  StepUpConfigRecord,
  TenantMembershipRecord,
  TenantRecord,
  UserRecord,
  WebhookEndpointRecord,
} from './records.js';
import type {
  AgentChannel,
  ClientDirectives,
  ClusterFeatureVector,
  FrownVerdict,
  HumanLabel,
  OverrideAction,
  OverrideTargetType,
  RiskBreakdown,
  SignalInput,
  StepUpConfigProvider,
  StepUpProvider,
  VerifiedAgentInfo,
  ZeroPiiHashes,
} from './signals.js';
import type { FlowGraphDocument, PendingStepUpState } from './flow-dsl.js';

// ---------------------------------------------------------------------------
// Detection Engine Contract
// ---------------------------------------------------------------------------

export interface DetectionEngine {
  evaluate(input: SignalInput): RiskBreakdown;
  computeClusterId(features: ClusterFeatureVector, tenantPepper?: string): string;
  hammingDistanceHex(a: string, b: string): number;
}

// ---------------------------------------------------------------------------
// Flow Engine Contract
// ---------------------------------------------------------------------------

export interface FlowValidationIssue {
  code:
    | 'INVALID_SCHEMA'
    | 'MISSING_ENTRY_NODE'
    | 'INVALID_ENTRY_TYPE'
    | 'CYCLE_DETECTED'
    | 'UNREACHABLE_NODE'
    | 'MISSING_TARGET'
    | 'MISSING_REQUIRED_HANDLE'
    | 'MAX_STEPS_EXCEEDED'
    | 'MAX_NODES_EXCEEDED'
    | 'INVALID_NODE_CONFIG'
    | 'MISSING_PROVIDER_CONFIG'
    | 'DEAD_END_NODE';
  message: string;
  nodeId?: string;
  edgeId?: string;
}

export interface FlowValidationResult {
  valid: boolean;
  issues: FlowValidationIssue[];
  topologicalOrder: string[];
  maxDepth: number;
}

export interface FlowEvaluationContext {
  decisionId: string;
  deviceId: string;
  clusterId: string;
  flowVersionId: string;
  breakdown: RiskBreakdown;
  isShadowEval?: boolean;
  overrideAction?: OverrideAction | 'none';
  globalThreat?: {
    clusterFraudScore: number;
    clusterTenantsCount: number;
    phoneCrossTenantCount: number;
  };
  velocityCounts?: Partial<
    Record<
      | 'device_id'
      | 'cluster_id'
      | 'phone_hash'
      | 'email_hash'
      | 'ip_subnet'
      | 'verified_agent'
      | 'agent_assisted_session',
      number
    >
  >;
  attribution?: {
    utmSource?: string;
    utmMedium?: string;
    utmCampaign?: string;
    placement?: string;
    yclid?: string;
  };
  payloadIntegrity?: {
    validRuPhone?: boolean;
    disposableEmail?: boolean;
    missingFdToken?: boolean;
  };
  payloadHashes?: ZeroPiiHashes;
  avgCpaRub?: number;
  verifiedAgent?: VerifiedAgentInfo;
  agentAssisted?: boolean;
  agentChannel?: AgentChannel;
}

export interface FlowEvaluationResult {
  verdict: FrownVerdict;
  allowPixel: boolean;
  executedNodeIds: string[];
  emitWebhook: boolean;
  estSavedRub: number;
  crmStage?: string;
  pendingStepUp?: {
    nodeId: string;
    provider: StepUpProvider;
    ttlSec: number;
    config: Record<string, unknown>;
  };
  clientDirectives: ClientDirectives;
  shadowSimulatedStepUp?: string;
  agentAssisted?: boolean;
}

export interface FlowEngine {
  validate(
    graph: FlowGraphDocument,
    options?: { enabledProviders?: StepUpConfigProvider[] }
  ): FlowValidationResult;
  evaluate(graph: FlowGraphDocument, ctx: FlowEvaluationContext): FlowEvaluationResult;
  resume(
    graph: FlowGraphDocument,
    pending: PendingStepUpState,
    outcome: 'pass' | 'fail' | 'timeout',
    ctx: FlowEvaluationContext
  ): FlowEvaluationResult;
}

// ---------------------------------------------------------------------------
// Store Contracts (Implemented by @frown-detector/db)
// ---------------------------------------------------------------------------

export interface ControlPlaneStore {
  // Agencies
  getAgency(id: string): Promise<AgencyRecord | null>;
  upsertAgency(agency: AgencyRecord): Promise<AgencyRecord>;
  listAgencies(): Promise<AgencyRecord[]>;

  // Tenants
  getTenant(id: string): Promise<TenantRecord | null>;
  getTenantBySlug(slug: string): Promise<TenantRecord | null>;
  listTenants(agencyId?: string): Promise<TenantRecord[]>;
  upsertTenant(tenant: TenantRecord): Promise<TenantRecord>;

  // Users & Memberships
  getUserByEmail(email: string): Promise<UserRecord | null>;
  getUser(id: string): Promise<UserRecord | null>;
  upsertUser(user: UserRecord): Promise<UserRecord>;
  listMembershipsForUser(userId: string): Promise<TenantMembershipRecord[]>;
  upsertMembership(membership: TenantMembershipRecord): Promise<TenantMembershipRecord>;

  // Projects
  getProject(id: string): Promise<ProjectRecord | null>;
  getProjectBySlug(slug: string): Promise<ProjectRecord | null>;
  listProjects(tenantId?: string): Promise<ProjectRecord[]>;
  upsertProject(project: ProjectRecord): Promise<ProjectRecord>;

  // API Keys
  getApiKeyByHash(keyHash: string): Promise<ApiKeyRecord | null>;
  listApiKeys(projectId: string): Promise<ApiKeyRecord[]>;
  upsertApiKey(key: ApiKeyRecord): Promise<ApiKeyRecord>;
  revokeApiKey(id: string, revokedAtIso: string): Promise<ApiKeyRecord | null>;
  touchApiKeyLastUsed(id: string, atIso: string): Promise<void>;

  // Flow Blueprints, Flows & Versions
  listFlowBlueprints(agencyId?: string): Promise<FlowBlueprintRecord[]>;
  getFlowBlueprint(id: string): Promise<FlowBlueprintRecord | null>;
  upsertFlowBlueprint(blueprint: FlowBlueprintRecord): Promise<FlowBlueprintRecord>;

  getFlow(id: string): Promise<FlowRecord | null>;
  listFlows(projectId: string): Promise<FlowRecord[]>;
  upsertFlow(flow: FlowRecord): Promise<FlowRecord>;

  getFlowVersion(id: string): Promise<FlowVersionRecord | null>;
  listFlowVersions(flowId: string): Promise<FlowVersionRecord[]>;
  upsertFlowVersion(version: FlowVersionRecord): Promise<FlowVersionRecord>;

  // Device Overrides
  findDeviceOverride(
    tenantId: string,
    targetType: OverrideTargetType,
    targetValue: string,
    projectId?: string
  ): Promise<DeviceOverrideRecord | null>;
  listDeviceOverrides(tenantId: string, projectId?: string): Promise<DeviceOverrideRecord[]>;
  upsertDeviceOverride(override: DeviceOverrideRecord): Promise<DeviceOverrideRecord>;
  deleteDeviceOverride(id: string): Promise<boolean>;

  // Webhook Endpoints
  getWebhookEndpoint(id: string): Promise<WebhookEndpointRecord | null>;
  listWebhookEndpoints(projectId: string): Promise<WebhookEndpointRecord[]>;
  upsertWebhookEndpoint(endpoint: WebhookEndpointRecord): Promise<WebhookEndpointRecord>;

  // Step-Up Configs
  listStepUpConfigs(tenantId: string): Promise<StepUpConfigRecord[]>;
  upsertStepUpConfig(config: StepUpConfigRecord): Promise<StepUpConfigRecord>;
}

export interface NonceRecord {
  ja4: string;
  uaHash: string;
  diff: number;
  used: boolean;
}

export interface SessionSnapshot {
  did: string;
  cls: string;
  score: number;
  gaps: string[];
  geoRegion: string;
  asnType: string;
  updatedAtMs: number;
  reasonCodes?: string[];
  confidence?: number;
  ja4Family?: string;
  tcpRttUs?: number;
  tlsRttUs?: number;
  asn?: number;
  geoCc?: string;
}

export interface GlobalClusterReputation {
  tenantsCount: number;
  fraudScore: number;
  lastSeen: number;
}

export interface HotStateStore {
  // Nonce binding & atomic single-use consume
  setNonce(projectId: string, nonce: string, value: Omit<NonceRecord, 'used'>, ttlSec?: number): Promise<void>;
  getNonce(projectId: string, nonce: string): Promise<NonceRecord | null>;
  consumeNonce(projectId: string, nonce: string): Promise<NonceRecord | null>;

  // Session snapshot
  setSession(sessionId: string, snapshot: SessionSnapshot, ttlSec?: number): Promise<void>;
  getSession(sessionId: string): Promise<SessionSnapshot | null>;

  // Pending step-up state (atomic GETDEL)
  setPending(state: PendingStepUpState, ttlSec?: number): Promise<void>;
  getPending(pendingToken: string): Promise<PendingStepUpState | null>;
  consumePending(pendingToken: string): Promise<PendingStepUpState | null>;

  // Sliding-window velocity sorted sets
  recordVelocityEvent(
    tenantId: string,
    dim: string,
    hash: string,
    timestampMs: number,
    windowSec: number,
    memberId?: string
  ): Promise<number>;
  getVelocityCount(
    tenantId: string,
    dim: string,
    hash: string,
    windowSec: number,
    nowMs?: number
  ): Promise<number>;

  // Cluster -> last deviceId stitching
  setClusterDeviceMap(clusterId: string, deviceId: string, ttlSec?: number): Promise<void>;
  getClusterDeviceMap(clusterId: string): Promise<string | null>;

  // Opt-in Global Threat Graph
  getGlobalClusterReputation(globalClusterHmac: string): Promise<GlobalClusterReputation | null>;
  updateGlobalClusterReputation(
    globalClusterHmac: string,
    fraudDelta: number,
    tenantId: string,
    ttlSec?: number
  ): Promise<GlobalClusterReputation>;
  recordGlobalPhoneTenant(globalPhoneHmac: string, tenantId: string, ttlSec?: number): Promise<number>;
  getGlobalPhoneTenantCount(globalPhoneHmac: string): Promise<number>;

  // Override read-through cache
  setCachedOverride(tenantId: string, target: string, action: OverrideAction, ttlSec?: number): Promise<void>;
  getCachedOverride(tenantId: string, target: string): Promise<OverrideAction | null>;
  deleteCachedOverride(tenantId: string, target: string): Promise<void>;

  // Replay guard (SET NX EX) — returns true if token is fresh & claimed, false if replay
  claimTokenReplay(tokenHash: string, ttlSec?: number): Promise<boolean>;
}

export interface DecisionQueryFilter {
  tenantId?: string;
  projectId?: string;
  decisionId?: string;
  deviceId?: string;
  clusterId?: string;
  verdict?: FrownVerdict;
  includeShadow?: boolean;
  fromIso?: string;
  toIso?: string;
  limit?: number;
}

export interface TelemetryStore {
  insertDecision(record: DecisionRecord): Promise<void>;
  insertDecisions(records: DecisionRecord[]): Promise<void>;
  insertSignalEvents(events: SignalEventRecord[]): Promise<void>;
  getDecisionById(decisionId: string, tenantId?: string): Promise<DecisionRecord | null>;
  queryDecisions(filter: DecisionQueryFilter): Promise<DecisionRecord[]>;
  getSignalEvents(decisionId: string, tenantId?: string): Promise<SignalEventRecord[]>;
  updateHumanLabel(decisionId: string, tenantId: string, label: HumanLabel): Promise<boolean>;
  getHourlyRoi(filter: {
    tenantId?: string;
    projectId?: string;
    fromIso?: string;
    toIso?: string;
  }): Promise<HourlyRoiBucket[]>;
}

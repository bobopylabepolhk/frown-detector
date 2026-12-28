import type {
  AgencyRecord,
  ApiKeyRecord,
  ControlPlaneStore,
  DecisionQueryFilter,
  DecisionRecord,
  DeviceOverrideRecord,
  FlowBlueprintRecord,
  FlowRecord,
  FlowVersionRecord,
  GlobalClusterReputation,
  HourlyRoiBucket,
  HotStateStore,
  HumanLabel,
  NonceRecord,
  OverrideAction,
  OverrideTargetType,
  PendingStepUpState,
  ProjectRecord,
  SessionSnapshot,
  SignalEventRecord,
  StepUpConfigRecord,
  TelemetryStore,
  TenantMembershipRecord,
  TenantRecord,
  UserRecord,
  WebhookEndpointRecord,
} from '@frown-detector/shared-types';
import { REDIS_DEFAULT_TTLS, redisKeys } from './redis-keys.js';

function clone<T>(value: T): T {
  return structuredClone(value);
}

// ---------------------------------------------------------------------------
// InMemoryControlPlaneStore
// ---------------------------------------------------------------------------

export class InMemoryControlPlaneStore implements ControlPlaneStore {
  private readonly agencies = new Map<string, AgencyRecord>();
  private readonly tenants = new Map<string, TenantRecord>();
  private readonly users = new Map<string, UserRecord>();
  private readonly memberships = new Map<string, TenantMembershipRecord>();
  private readonly projects = new Map<string, ProjectRecord>();
  private readonly apiKeys = new Map<string, ApiKeyRecord>();
  private readonly blueprints = new Map<string, FlowBlueprintRecord>();
  private readonly flows = new Map<string, FlowRecord>();
  private readonly flowVersions = new Map<string, FlowVersionRecord>();
  private readonly overrides = new Map<string, DeviceOverrideRecord>();
  private readonly webhooks = new Map<string, WebhookEndpointRecord>();
  private readonly stepUpConfigs = new Map<string, StepUpConfigRecord>();

  async getAgency(id: string): Promise<AgencyRecord | null> {
    const r = this.agencies.get(id);
    return r ? clone(r) : null;
  }

  async upsertAgency(agency: AgencyRecord): Promise<AgencyRecord> {
    this.agencies.set(agency.id, clone(agency));
    return clone(agency);
  }

  async listAgencies(): Promise<AgencyRecord[]> {
    return [...this.agencies.values()].map(clone);
  }

  async getTenant(id: string): Promise<TenantRecord | null> {
    const r = this.tenants.get(id);
    return r ? clone(r) : null;
  }

  async getTenantBySlug(slug: string): Promise<TenantRecord | null> {
    for (const t of this.tenants.values()) {
      if (t.slug === slug) return clone(t);
    }
    return null;
  }

  async listTenants(agencyId?: string): Promise<TenantRecord[]> {
    const out: TenantRecord[] = [];
    for (const t of this.tenants.values()) {
      if (!agencyId || t.agencyId === agencyId) out.push(clone(t));
    }
    return out;
  }

  async upsertTenant(tenant: TenantRecord): Promise<TenantRecord> {
    this.tenants.set(tenant.id, clone(tenant));
    return clone(tenant);
  }

  async getUserByEmail(email: string): Promise<UserRecord | null> {
    const norm = email.trim().toLowerCase();
    for (const u of this.users.values()) {
      if (u.email.toLowerCase() === norm) return clone(u);
    }
    return null;
  }

  async getUser(id: string): Promise<UserRecord | null> {
    const u = this.users.get(id);
    return u ? clone(u) : null;
  }

  async upsertUser(user: UserRecord): Promise<UserRecord> {
    this.users.set(user.id, clone(user));
    return clone(user);
  }

  async listMembershipsForUser(userId: string): Promise<TenantMembershipRecord[]> {
    const out: TenantMembershipRecord[] = [];
    for (const m of this.memberships.values()) {
      if (m.userId === userId) out.push(clone(m));
    }
    return out;
  }

  async upsertMembership(membership: TenantMembershipRecord): Promise<TenantMembershipRecord> {
    this.memberships.set(membership.id, clone(membership));
    return clone(membership);
  }

  async getProject(id: string): Promise<ProjectRecord | null> {
    const p = this.projects.get(id);
    return p ? clone(p) : null;
  }

  async getProjectBySlug(slug: string): Promise<ProjectRecord | null> {
    for (const p of this.projects.values()) {
      if (p.slug === slug) return clone(p);
    }
    return null;
  }

  async listProjects(tenantId?: string): Promise<ProjectRecord[]> {
    const out: ProjectRecord[] = [];
    for (const p of this.projects.values()) {
      if (!tenantId || p.tenantId === tenantId) out.push(clone(p));
    }
    return out;
  }

  async upsertProject(project: ProjectRecord): Promise<ProjectRecord> {
    this.projects.set(project.id, clone(project));
    return clone(project);
  }

  async getApiKeyByHash(keyHash: string): Promise<ApiKeyRecord | null> {
    for (const k of this.apiKeys.values()) {
      if (k.keyHash === keyHash) return clone(k);
    }
    return null;
  }

  async listApiKeys(projectId: string): Promise<ApiKeyRecord[]> {
    const out: ApiKeyRecord[] = [];
    for (const k of this.apiKeys.values()) {
      if (k.projectId === projectId) out.push(clone(k));
    }
    return out;
  }

  async upsertApiKey(key: ApiKeyRecord): Promise<ApiKeyRecord> {
    this.apiKeys.set(key.id, clone(key));
    return clone(key);
  }

  async revokeApiKey(id: string, revokedAtIso: string): Promise<ApiKeyRecord | null> {
    const existing = this.apiKeys.get(id);
    if (!existing) return null;
    const updated: ApiKeyRecord = { ...existing, revokedAt: revokedAtIso };
    this.apiKeys.set(id, updated);
    return clone(updated);
  }

  async touchApiKeyLastUsed(id: string, atIso: string): Promise<void> {
    const existing = this.apiKeys.get(id);
    if (existing) {
      this.apiKeys.set(id, { ...existing, lastUsedAt: atIso });
    }
  }

  async listFlowBlueprints(agencyId?: string): Promise<FlowBlueprintRecord[]> {
    const out: FlowBlueprintRecord[] = [];
    for (const b of this.blueprints.values()) {
      if (!agencyId || b.agencyId === null || b.agencyId === agencyId) {
        out.push(clone(b));
      }
    }
    return out;
  }

  async getFlowBlueprint(id: string): Promise<FlowBlueprintRecord | null> {
    const b = this.blueprints.get(id);
    return b ? clone(b) : null;
  }

  async upsertFlowBlueprint(blueprint: FlowBlueprintRecord): Promise<FlowBlueprintRecord> {
    this.blueprints.set(blueprint.id, clone(blueprint));
    return clone(blueprint);
  }

  async getFlow(id: string): Promise<FlowRecord | null> {
    const f = this.flows.get(id);
    return f ? clone(f) : null;
  }

  async listFlows(projectId: string): Promise<FlowRecord[]> {
    const out: FlowRecord[] = [];
    for (const f of this.flows.values()) {
      if (f.projectId === projectId) out.push(clone(f));
    }
    return out;
  }

  async upsertFlow(flow: FlowRecord): Promise<FlowRecord> {
    this.flows.set(flow.id, clone(flow));
    return clone(flow);
  }

  async getFlowVersion(id: string): Promise<FlowVersionRecord | null> {
    const fv = this.flowVersions.get(id);
    return fv ? clone(fv) : null;
  }

  async listFlowVersions(flowId: string): Promise<FlowVersionRecord[]> {
    const out: FlowVersionRecord[] = [];
    for (const fv of this.flowVersions.values()) {
      if (fv.flowId === flowId) out.push(clone(fv));
    }
    return out.sort((a, b) => b.version - a.version);
  }

  async upsertFlowVersion(version: FlowVersionRecord): Promise<FlowVersionRecord> {
    this.flowVersions.set(version.id, clone(version));
    return clone(version);
  }

  async findDeviceOverride(
    tenantId: string,
    targetType: OverrideTargetType,
    targetValue: string,
    projectId?: string
  ): Promise<DeviceOverrideRecord | null> {
    const nowMs = Date.now();
    let tenantMatch: DeviceOverrideRecord | null = null;
    for (const o of this.overrides.values()) {
      if (o.tenantId !== tenantId || o.targetType !== targetType || o.targetValue !== targetValue) {
        continue;
      }
      if (o.expiresAt && new Date(o.expiresAt).getTime() <= nowMs) continue;
      if (projectId && o.projectId === projectId) return clone(o);
      if (o.projectId === null) tenantMatch = o;
    }
    return tenantMatch ? clone(tenantMatch) : null;
  }

  async listDeviceOverrides(tenantId: string, projectId?: string): Promise<DeviceOverrideRecord[]> {
    const out: DeviceOverrideRecord[] = [];
    for (const o of this.overrides.values()) {
      if (o.tenantId !== tenantId) continue;
      if (projectId && o.projectId !== null && o.projectId !== projectId) continue;
      out.push(clone(o));
    }
    return out;
  }

  async upsertDeviceOverride(override: DeviceOverrideRecord): Promise<DeviceOverrideRecord> {
    // Enforce UNIQUE (tenant_id, target_type, target_value)
    for (const [id, existing] of this.overrides.entries()) {
      if (
        id !== override.id &&
        existing.tenantId === override.tenantId &&
        existing.targetType === override.targetType &&
        existing.targetValue === override.targetValue
      ) {
        this.overrides.delete(id);
      }
    }
    this.overrides.set(override.id, clone(override));
    return clone(override);
  }

  async deleteDeviceOverride(id: string): Promise<boolean> {
    return this.overrides.delete(id);
  }

  async getWebhookEndpoint(id: string): Promise<WebhookEndpointRecord | null> {
    const w = this.webhooks.get(id);
    return w ? clone(w) : null;
  }

  async listWebhookEndpoints(projectId: string): Promise<WebhookEndpointRecord[]> {
    const out: WebhookEndpointRecord[] = [];
    for (const w of this.webhooks.values()) {
      if (w.projectId === projectId) out.push(clone(w));
    }
    return out;
  }

  async upsertWebhookEndpoint(endpoint: WebhookEndpointRecord): Promise<WebhookEndpointRecord> {
    this.webhooks.set(endpoint.id, clone(endpoint));
    return clone(endpoint);
  }

  async listStepUpConfigs(tenantId: string): Promise<StepUpConfigRecord[]> {
    const out: StepUpConfigRecord[] = [];
    for (const c of this.stepUpConfigs.values()) {
      if (c.tenantId === tenantId) out.push(clone(c));
    }
    return out;
  }

  async upsertStepUpConfig(config: StepUpConfigRecord): Promise<StepUpConfigRecord> {
    this.stepUpConfigs.set(config.id, clone(config));
    return clone(config);
  }
}

// ---------------------------------------------------------------------------
// InMemoryHotStateStore (TTL, atomic consume, velocity zset, HLL emulation)
// ---------------------------------------------------------------------------

interface TtlEntry<T> {
  value: T;
  expiresAtMs: number;
}

interface GlobalClusterInternal {
  tenants: Set<string>;
  fraudScore: number;
  lastSeen: number;
}

export class InMemoryHotStateStore implements HotStateStore {
  private readonly nonces = new Map<string, TtlEntry<NonceRecord>>();
  private readonly sessions = new Map<string, TtlEntry<SessionSnapshot>>();
  private readonly pendings = new Map<string, TtlEntry<PendingStepUpState>>();
  private readonly velocities = new Map<string, TtlEntry<Array<{ member: string; ts: number }>>>();
  private readonly didMaps = new Map<string, TtlEntry<string>>();
  private readonly gtgClusters = new Map<string, TtlEntry<GlobalClusterInternal>>();
  private readonly gtgPhoneHlls = new Map<string, TtlEntry<Set<string>>>();
  private readonly overrideCache = new Map<string, TtlEntry<OverrideAction>>();
  private readonly replayKeys = new Map<string, TtlEntry<true>>();
  private readonly nowFn: () => number;
  private velSeq = 0;

  constructor(options?: { nowFn?: () => number }) {
    this.nowFn = options?.nowFn ?? (() => Date.now());
  }

  private getFresh<T>(map: Map<string, TtlEntry<T>>, key: string): T | null {
    const entry = map.get(key);
    if (!entry) return null;
    if (entry.expiresAtMs <= this.nowFn()) {
      map.delete(key);
      return null;
    }
    return entry.value;
  }

  private setWithTtl<T>(map: Map<string, TtlEntry<T>>, key: string, value: T, ttlSec: number): void {
    map.set(key, {
      value,
      expiresAtMs: this.nowFn() + Math.max(1, ttlSec) * 1000,
    });
  }

  async setNonce(
    projectId: string,
    nonce: string,
    value: Omit<NonceRecord, 'used'>,
    ttlSec: number = REDIS_DEFAULT_TTLS.nonceSec
  ): Promise<void> {
    this.setWithTtl(
      this.nonces,
      redisKeys.nonce(projectId, nonce),
      { ...value, used: false },
      ttlSec
    );
  }

  async getNonce(projectId: string, nonce: string): Promise<NonceRecord | null> {
    const v = this.getFresh(this.nonces, redisKeys.nonce(projectId, nonce));
    return v ? clone(v) : null;
  }

  async consumeNonce(projectId: string, nonce: string): Promise<NonceRecord | null> {
    const key = redisKeys.nonce(projectId, nonce);
    const entry = this.nonces.get(key);
    if (!entry) return null;
    if (entry.expiresAtMs <= this.nowFn()) {
      this.nonces.delete(key);
      return null;
    }
    if (entry.value.used) return null;
    const consumed: NonceRecord = { ...entry.value, used: true };
    entry.value = consumed;
    return clone(consumed);
  }

  async setSession(
    sessionId: string,
    snapshot: SessionSnapshot,
    ttlSec: number = REDIS_DEFAULT_TTLS.sessionSec
  ): Promise<void> {
    this.setWithTtl(this.sessions, redisKeys.session(sessionId), clone(snapshot), ttlSec);
  }

  async getSession(sessionId: string): Promise<SessionSnapshot | null> {
    const v = this.getFresh(this.sessions, redisKeys.session(sessionId));
    return v ? clone(v) : null;
  }

  async setPending(
    state: PendingStepUpState,
    ttlSec: number = REDIS_DEFAULT_TTLS.pendingSec
  ): Promise<void> {
    this.setWithTtl(this.pendings, redisKeys.pending(state.pendingToken), clone(state), ttlSec);
  }

  async getPending(pendingToken: string): Promise<PendingStepUpState | null> {
    const v = this.getFresh(this.pendings, redisKeys.pending(pendingToken));
    return v ? clone(v) : null;
  }

  /** Atomic GETDEL semantics for async step-up resume. */
  async consumePending(pendingToken: string): Promise<PendingStepUpState | null> {
    const key = redisKeys.pending(pendingToken);
    const v = this.getFresh(this.pendings, key);
    if (!v) return null;
    this.pendings.delete(key);
    return clone(v);
  }

  async recordVelocityEvent(
    tenantId: string,
    dim: string,
    hash: string,
    timestampMs: number,
    windowSec: number,
    memberId?: string
  ): Promise<number> {
    const key = redisKeys.velocity(tenantId, dim, hash);
    const cutoff = timestampMs - windowSec * 1000;
    const existing = this.getFresh(this.velocities, key) ?? [];
    const pruned = existing.filter((e) => e.ts >= cutoff);
    const member = memberId ?? `${timestampMs}-${++this.velSeq}`;
    if (!pruned.some((e) => e.member === member)) {
      pruned.push({ member, ts: timestampMs });
    }
    this.setWithTtl(this.velocities, key, pruned, Math.max(windowSec, 60));
    return pruned.length;
  }

  async getVelocityCount(
    tenantId: string,
    dim: string,
    hash: string,
    windowSec: number,
    nowMs = this.nowFn()
  ): Promise<number> {
    const key = redisKeys.velocity(tenantId, dim, hash);
    const existing = this.getFresh(this.velocities, key);
    if (!existing) return 0;
    const cutoff = nowMs - windowSec * 1000;
    const pruned = existing.filter((e) => e.ts >= cutoff);
    if (pruned.length !== existing.length) {
      const entry = this.velocities.get(key);
      if (entry) entry.value = pruned;
    }
    return pruned.length;
  }

  async setClusterDeviceMap(
    clusterId: string,
    deviceId: string,
    ttlSec: number = REDIS_DEFAULT_TTLS.clusterDeviceMapSec
  ): Promise<void> {
    this.setWithTtl(this.didMaps, redisKeys.clusterDeviceMap(clusterId), deviceId, ttlSec);
  }

  async getClusterDeviceMap(clusterId: string): Promise<string | null> {
    return this.getFresh(this.didMaps, redisKeys.clusterDeviceMap(clusterId));
  }

  async getGlobalClusterReputation(
    globalClusterHmac: string
  ): Promise<GlobalClusterReputation | null> {
    const v = this.getFresh(this.gtgClusters, redisKeys.globalCluster(globalClusterHmac));
    if (!v) return null;
    return {
      tenantsCount: v.tenants.size,
      fraudScore: v.fraudScore,
      lastSeen: v.lastSeen,
    };
  }

  async updateGlobalClusterReputation(
    globalClusterHmac: string,
    fraudDelta: number,
    tenantId: string,
    ttlSec: number = REDIS_DEFAULT_TTLS.globalClusterSec
  ): Promise<GlobalClusterReputation> {
    const key = redisKeys.globalCluster(globalClusterHmac);
    const existing = this.getFresh(this.gtgClusters, key) ?? {
      tenants: new Set<string>(),
      fraudScore: 0,
      lastSeen: 0,
    };
    existing.tenants.add(tenantId);
    existing.fraudScore = Math.max(0, Math.min(100, existing.fraudScore + fraudDelta));
    existing.lastSeen = this.nowFn();
    this.setWithTtl(this.gtgClusters, key, existing, ttlSec);
    return {
      tenantsCount: existing.tenants.size,
      fraudScore: existing.fraudScore,
      lastSeen: existing.lastSeen,
    };
  }

  async recordGlobalPhoneTenant(
    globalPhoneHmac: string,
    tenantId: string,
    ttlSec: number = REDIS_DEFAULT_TTLS.globalPhoneHllSec
  ): Promise<number> {
    const key = redisKeys.globalPhoneHll(globalPhoneHmac);
    const existing = this.getFresh(this.gtgPhoneHlls, key) ?? new Set<string>();
    existing.add(tenantId);
    this.setWithTtl(this.gtgPhoneHlls, key, existing, ttlSec);
    return existing.size;
  }

  async getGlobalPhoneTenantCount(globalPhoneHmac: string): Promise<number> {
    const existing = this.getFresh(this.gtgPhoneHlls, redisKeys.globalPhoneHll(globalPhoneHmac));
    return existing ? existing.size : 0;
  }

  async setCachedOverride(
    tenantId: string,
    target: string,
    action: OverrideAction,
    ttlSec: number = REDIS_DEFAULT_TTLS.overrideCacheSec
  ): Promise<void> {
    this.setWithTtl(this.overrideCache, redisKeys.override(tenantId, target), action, ttlSec);
  }

  async getCachedOverride(tenantId: string, target: string): Promise<OverrideAction | null> {
    return this.getFresh(this.overrideCache, redisKeys.override(tenantId, target));
  }

  async deleteCachedOverride(tenantId: string, target: string): Promise<void> {
    this.overrideCache.delete(redisKeys.override(tenantId, target));
  }

  async claimTokenReplay(
    tokenHash: string,
    ttlSec: number = REDIS_DEFAULT_TTLS.replayGuardSec
  ): Promise<boolean> {
    const key = redisKeys.replay(tokenHash);
    if (this.getFresh(this.replayKeys, key)) {
      return false; // Replay detected
    }
    this.setWithTtl(this.replayKeys, key, true, ttlSec);
    return true;
  }
}

// ---------------------------------------------------------------------------
// InMemoryTelemetryStore (Decisions, signal events, hourly ROI, labeling)
// ---------------------------------------------------------------------------

export class InMemoryTelemetryStore implements TelemetryStore {
  private readonly decisions: DecisionRecord[] = [];
  private readonly signalEvents: SignalEventRecord[] = [];

  async insertDecision(record: DecisionRecord): Promise<void> {
    this.decisions.push(clone(record));
  }

  async insertDecisions(records: DecisionRecord[]): Promise<void> {
    for (const r of records) {
      this.decisions.push(clone(r));
    }
  }

  async insertSignalEvents(events: SignalEventRecord[]): Promise<void> {
    for (const e of events) {
      this.signalEvents.push(clone(e));
    }
  }

  async getDecisionById(decisionId: string, tenantId?: string): Promise<DecisionRecord | null> {
    for (let i = this.decisions.length - 1; i >= 0; i--) {
      const d = this.decisions[i];
      if (!d) continue;
      if (d.decisionId === decisionId && (!tenantId || d.tenantId === tenantId)) {
        return clone(d);
      }
    }
    return null;
  }

  async queryDecisions(filter: DecisionQueryFilter): Promise<DecisionRecord[]> {
    const fromMs = filter.fromIso ? new Date(filter.fromIso).getTime() : -Infinity;
    const toMs = filter.toIso ? new Date(filter.toIso).getTime() : Infinity;
    const includeShadow = filter.includeShadow ?? false;
    const limit = filter.limit ?? 200;

    const matched: DecisionRecord[] = [];
    for (let i = this.decisions.length - 1; i >= 0; i--) {
      const d = this.decisions[i];
      if (!d) continue;
      if (!includeShadow && d.isShadowEval) continue;
      if (filter.tenantId && d.tenantId !== filter.tenantId) continue;
      if (filter.projectId && d.projectId !== filter.projectId) continue;
      if (filter.decisionId && d.decisionId !== filter.decisionId) continue;
      if (filter.deviceId && d.deviceId !== filter.deviceId) continue;
      if (filter.clusterId && d.clusterId !== filter.clusterId) continue;
      if (filter.verdict && d.verdict !== filter.verdict) continue;
      const tsMs = new Date(d.ts).getTime();
      if (tsMs < fromMs || tsMs > toMs) continue;
      matched.push(clone(d));
      if (matched.length >= limit) break;
    }
    return matched;
  }

  async getSignalEvents(decisionId: string, tenantId?: string): Promise<SignalEventRecord[]> {
    const out: SignalEventRecord[] = [];
    for (const e of this.signalEvents) {
      if (e.decisionId !== decisionId) continue;
      if (tenantId && e.tenantId !== tenantId) continue;
      out.push(clone(e));
    }
    return out;
  }

  async updateHumanLabel(
    decisionId: string,
    tenantId: string,
    label: HumanLabel
  ): Promise<boolean> {
    let updated = false;
    for (const d of this.decisions) {
      if (d.decisionId === decisionId && d.tenantId === tenantId) {
        d.humanLabel = label;
        updated = true;
      }
    }
    return updated;
  }

  async getHourlyRoi(filter: {
    tenantId?: string;
    projectId?: string;
    fromIso?: string;
    toIso?: string;
  }): Promise<HourlyRoiBucket[]> {
    const fromMs = filter.fromIso ? new Date(filter.fromIso).getTime() : -Infinity;
    const toMs = filter.toIso ? new Date(filter.toIso).getTime() : Infinity;
    const buckets = new Map<string, HourlyRoiBucket>();

    for (const d of this.decisions) {
      if (d.isShadowEval) continue;
      if (filter.tenantId && d.tenantId !== filter.tenantId) continue;
      if (filter.projectId && d.projectId !== filter.projectId) continue;
      const dt = new Date(d.ts);
      const tsMs = dt.getTime();
      if (tsMs < fromMs || tsMs > toMs) continue;
      dt.setUTCMinutes(0, 0, 0);
      const hour = dt.toISOString();
      const key = `${d.tenantId}|${d.projectId}|${hour}|${d.verdict}|${d.utmMedium}`;
      let b = buckets.get(key);
      if (!b) {
        b = {
          tenantId: d.tenantId,
          projectId: d.projectId,
          hour,
          verdict: d.verdict,
          utmMedium: d.utmMedium,
          events: 0,
          savedRub: 0,
          pixelsAllowed: 0,
          pixelsBlocked: 0,
        };
        buckets.set(key, b);
      }
      b.events += 1;
      b.savedRub += d.estSavedRub;
      if (d.allowPixel) b.pixelsAllowed += 1;
      else b.pixelsBlocked += 1;
    }

    return [...buckets.values()].sort((a, b) => a.hour.localeCompare(b.hour));
  }
}

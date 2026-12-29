import {
  STEPUP_PROVIDERS,
  type ControlPlaneStore,
  type DecisionRecord,
  type FlowEvaluationContext,
  type FlowGraphDocument,
  type HotStateStore,
  type OverrideAction,
  type ProjectRecord,
  type RiskBreakdown,
  type SignalEventRecord,
  type StepUpProvider,
  type TelemetryStore,
  type TenantRecord,
  type TriggerType,
  type ZeroPiiHashes,
} from '@frown-detector/shared-types';
import { sha256Hex } from '@frown-detector/shared-types/crypto';
import type { ExtendedFlowEngine, ExtendedFlowEvaluationResult } from '@frown-detector/flow-engine';
import type { CollectorConfig } from './config.js';
import type { StepUpAdapterRegistry } from './adapters/stepup.js';
import { resolveStepUpCredential } from './config.js';
import {
  AGENT_VELOCITY_WINDOW_SEC,
  MAGIC_LINK_AGENT_HINT,
  MAGIC_LINK_DEFAULT_TTL_SEC,
  MAGIC_LINK_MAX_TTL_SEC,
  MAGIC_LINK_MIN_TTL_SEC,
} from './constants.js';
import { scrubPiiText } from './logger.js';

const SAFE_UTM_TAG_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/;
const DIGIT_RUN_RE = /\d{7,}/;

/**
 * Allows only low-cardinality lowercase UTM taxonomy tokens (e.g. yandex, cpc,
 * rsya, vk_ads, vk.com) and drops arbitrary strings/PII before telemetry storage.
 */
function sanitizeUtmTag(raw: string | undefined): string {
  if (!raw) return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (!SAFE_UTM_TAG_RE.test(trimmed)) return '';
  if (DIGIT_RUN_RE.test(trimmed)) return '';
  if (scrubPiiText(trimmed) !== trimmed) return '';
  return trimmed;
}

function isPrivateOrInternalIpv4(a: number, b: number, c: number): boolean {
  if (a === 0 || a === 10 || a === 127) return true; // unspecified, RFC1918, loopback
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // IETF protocol assignments
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a >= 224) return true; // multicast & reserved/broadcast
  return false;
}

/**
 * Guards outbound webhook URLs against SSRF (non-HTTP(S) schemes, loopback,
 * RFC1918 private networks, link-local / cloud metadata, and internal hosts).
 */
export function isSafeOutboundWebhookUrl(rawUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return false;
  }
  if (parsed.username || parsed.password) {
    return false;
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!host) return false;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal' ||
    host === 'metadata.goog'
  ) {
    return false;
  }

  // IPv4 literal (WHATWG URL normalizes decimal/hex/octal forms to dotted quad)
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4Match) {
    const [a, b, c, d] = ipv4Match.slice(1).map((n) => Number.parseInt(n, 10));
    if (
      a === undefined ||
      b === undefined ||
      c === undefined ||
      d === undefined ||
      a > 255 ||
      b > 255 ||
      c > 255 ||
      d > 255
    ) {
      return false;
    }
    return !isPrivateOrInternalIpv4(a, b, c);
  }

  // IPv6 literal checks
  if (host.includes(':')) {
    if (host === '::' || host === '::1') return false;
    // Unique local (fc00::/7), link-local (fe80::/10), multicast (ff00::/8)
    if (
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      host.startsWith('fe8') ||
      host.startsWith('fe9') ||
      host.startsWith('fea') ||
      host.startsWith('feb') ||
      host.startsWith('ff')
    ) {
      return false;
    }
    // IPv4-mapped IPv6 (e.g., ::ffff:7f00:1 or ::ffff:127.0.0.1)
    const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
    if (mappedHex) {
      const hi = Number.parseInt(mappedHex[1] ?? '0', 16);
      const lo = Number.parseInt(mappedHex[2] ?? '0', 16);
      return !isPrivateOrInternalIpv4((hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff);
    }
    const mappedDotted = /^::ffff:(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
    if (mappedDotted) {
      const [a, b, c] = mappedDotted.slice(1).map((n) => Number.parseInt(n, 10));
      return !isPrivateOrInternalIpv4(a ?? 0, b ?? 0, c ?? 0);
    }
  }

  return true;
}

/**
 * Strict SSRF guard for HTTPS-only public origins (used by Web Bot Auth JWKS fetches).
 * Rejects non-HTTPS schemes, credentials, paths/queries, localhost, internal hosts,
 * loopback, RFC1918, CGNAT, link-local / cloud metadata, and private IPv6 literals.
 */
export function isPublicHttpsOrigin(rawUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:') return false;
  if (parsed.username || parsed.password) return false;
  if (parsed.pathname !== '/' || parsed.search !== '' || parsed.hash !== '') return false;
  return isSafeOutboundWebhookUrl(parsed.origin);
}

export interface ActiveFlowBundle {
  flowVersionId: string;
  version: number;
  graph: FlowGraphDocument;
}

export function buildFallbackFlowGraph(project: ProjectRecord): FlowGraphDocument {
  const isClosed = project.failMode === 'fail_closed';
  return {
    schemaVersion: '1.0',
    flowId: `default_${project.id}`,
    version: 1,
    name: 'Default Safeguard Flow',
    entryNodeId: 'trig',
    maxSteps: 10,
    nodes: [
      {
        id: 'trig',
        type: 'on_form_submit',
        label: 'Default Trigger',
        position: { x: 0, y: 0 },
        config: {},
      },
      {
        id: 'ovr',
        type: 'device_override_check',
        label: 'Override Check',
        position: { x: 180, y: 0 },
        config: {},
      },
      {
        id: 'score',
        type: 'risk_score_branch',
        label: 'Risk Threshold',
        position: { x: 360, y: 0 },
        config: {
          branches: [
            { handle: 'high', minScore: isClosed ? 70 : 80 },
            { handle: 'gray', minScore: isClosed ? 40 : 55 },
          ],
        },
      },
      {
        id: 'act_block',
        type: 'shadowban',
        label: 'Shadowban',
        position: { x: 560, y: -100 },
        config: { countSavedRub: true },
      },
      {
        id: 'act_quarantine',
        type: 'quarantine_crm',
        label: 'Quarantine CRM',
        position: { x: 560, y: 0 },
        config: { crmStage: 'quarantine', countSavedRub: false },
      },
      {
        id: 'act_allow',
        type: 'allow_and_gate_pixel',
        label: 'Allow',
        position: { x: 560, y: 100 },
        config: { passTokenTtlSec: 300 },
      },
    ],
    edges: [
      { id: 'e1', source: 'trig', sourceHandle: 'next', target: 'ovr' },
      { id: 'e2', source: 'ovr', sourceHandle: 'allow', target: 'act_allow' },
      { id: 'e3', source: 'ovr', sourceHandle: 'block', target: 'act_block' },
      { id: 'e4', source: 'ovr', sourceHandle: 'challenge', target: 'act_quarantine' },
      { id: 'e5', source: 'ovr', sourceHandle: 'none', target: 'score' },
      { id: 'e6', source: 'score', sourceHandle: 'high', target: 'act_block' },
      { id: 'e7', source: 'score', sourceHandle: 'gray', target: 'act_quarantine' },
      { id: 'e8', source: 'score', sourceHandle: 'else', target: 'act_allow' },
    ],
  };
}

export async function loadActiveFlowBundle(
  controlPlane: ControlPlaneStore,
  project: ProjectRecord
): Promise<ActiveFlowBundle> {
  if (project.activeFlowVersionId) {
    const fv = await controlPlane.getFlowVersion(project.activeFlowVersionId);
    if (fv) {
      return {
        flowVersionId: fv.id,
        version: fv.version,
        graph: fv.graphJson,
      };
    }
  }
  return {
    flowVersionId: `default_${project.id}`,
    version: 1,
    graph: buildFallbackFlowGraph(project),
  };
}

export async function loadShadowFlowBundle(
  controlPlane: ControlPlaneStore,
  project: ProjectRecord
): Promise<ActiveFlowBundle | null> {
  if (!project.shadowFlowVersionId) return null;
  const fv = await controlPlane.getFlowVersion(project.shadowFlowVersionId);
  if (!fv) return null;
  return {
    flowVersionId: fv.id,
    version: fv.version,
    graph: fv.graphJson,
  };
}

export async function lookupOverrideAction(
  controlPlane: ControlPlaneStore,
  hotState: HotStateStore,
  tenantId: string,
  projectId: string,
  targets: { deviceId?: string; clusterId?: string; ipSubnetHmac?: string }
): Promise<OverrideAction | 'none'> {
  const ordered: Array<{ type: 'device_id' | 'cluster_id' | 'ip_subnet_hmac'; value?: string }> = [
    { type: 'device_id', value: targets.deviceId },
    { type: 'cluster_id', value: targets.clusterId },
    { type: 'ip_subnet_hmac', value: targets.ipSubnetHmac },
  ];

  for (const t of ordered) {
    if (!t.value) continue;
    const cacheKey = `${t.type}:${t.value}`;
    try {
      const cached = await hotState.getCachedOverride(tenantId, cacheKey);
      if (cached) return cached;
    } catch {
      // Fall through to control plane store on cache failure
    }
    const record = await controlPlane.findDeviceOverride(tenantId, t.type, t.value, projectId);
    if (record) {
      if (record.expiresAt && Date.parse(record.expiresAt) < Date.now()) {
        continue;
      }
      try {
        await hotState.setCachedOverride(tenantId, cacheKey, record.action);
      } catch {
        // Non-fatal cache write error
      }
      return record.action;
    }
  }
  return 'none';
}

export async function collectVelocityAndGtg(params: {
  hotState: HotStateStore;
  tenant: TenantRecord;
  deviceId: string;
  clusterId: string;
  hashes: ZeroPiiHashes;
  nowMs: number;
  projectId?: string;
  verifiedAgentName?: string;
  agentAssisted?: boolean;
}): Promise<{
  redisDown: boolean;
  velocity: {
    deviceCount1h: number;
    deviceCount24h: number;
    clusterCount1h: number;
    clusterCount24h: number;
    phoneCount24h: number;
    subnetCount1h: number;
  };
  velocityCounts: Partial<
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
  globalThreat: {
    optIn: boolean;
    clusterFraudScore: number;
    clusterTenantsCount: number;
    phoneCrossTenantCount: number;
  };
}> {
  const { hotState, tenant, deviceId, clusterId, hashes, nowMs } = params;
  let redisDown = false;

  const velocity = {
    deviceCount1h: 0,
    deviceCount24h: 0,
    clusterCount1h: 0,
    clusterCount24h: 0,
    phoneCount24h: 0,
    subnetCount1h: 0,
  };
  const velocityCounts: Partial<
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
  > = {};

  const globalThreat = {
    optIn: tenant.globalThreatOptIn,
    clusterFraudScore: 0,
    clusterTenantsCount: 0,
    phoneCrossTenantCount: 0,
  };

  try {
    if (deviceId) {
      velocity.deviceCount24h = await hotState.recordVelocityEvent(
        tenant.id,
        'device_id',
        deviceId,
        nowMs,
        86_400
      );
      velocity.deviceCount1h = await hotState.getVelocityCount(
        tenant.id,
        'device_id',
        deviceId,
        3_600,
        nowMs
      );
      velocityCounts.device_id = velocity.deviceCount24h;
    }

    if (clusterId) {
      velocity.clusterCount24h = await hotState.recordVelocityEvent(
        tenant.id,
        'cluster_id',
        clusterId,
        nowMs,
        86_400
      );
      velocity.clusterCount1h = await hotState.getVelocityCount(
        tenant.id,
        'cluster_id',
        clusterId,
        3_600,
        nowMs
      );
      velocityCounts.cluster_id = velocity.clusterCount24h;
    }

    if (hashes.phoneHash) {
      velocity.phoneCount24h = await hotState.recordVelocityEvent(
        tenant.id,
        'phone_hash',
        hashes.phoneHash,
        nowMs,
        86_400
      );
      velocityCounts.phone_hash = velocity.phoneCount24h;
    }

    if (hashes.emailHash) {
      velocityCounts.email_hash = await hotState.recordVelocityEvent(
        tenant.id,
        'email_hash',
        hashes.emailHash,
        nowMs,
        86_400
      );
    }

    if (hashes.ipSubnetHmac) {
      velocity.subnetCount1h = await hotState.recordVelocityEvent(
        tenant.id,
        'ip_subnet',
        hashes.ipSubnetHmac,
        nowMs,
        3_600
      );
      velocityCounts.ip_subnet = velocity.subnetCount1h;
    }

    if (params.verifiedAgentName) {
      const agentScopeKey = `${params.projectId ?? 'default'}:${params.verifiedAgentName}`;
      velocityCounts.verified_agent = await hotState.recordVelocityEvent(
        tenant.id,
        'verified_agent',
        agentScopeKey,
        nowMs,
        AGENT_VELOCITY_WINDOW_SEC
      );
    }

    if (params.agentAssisted) {
      const sessionKey = deviceId || clusterId;
      if (sessionKey) {
        const assistedScopeKey = `${params.projectId ?? 'default'}:${sessionKey}`;
        velocityCounts.agent_assisted_session = await hotState.recordVelocityEvent(
          tenant.id,
          'agent_assisted_session',
          assistedScopeKey,
          nowMs,
          AGENT_VELOCITY_WINDOW_SEC
        );
      }
    }

    if (tenant.globalThreatOptIn) {
      if (hashes.globalClusterHmac) {
        const rep = await hotState.getGlobalClusterReputation(hashes.globalClusterHmac);
        if (rep) {
          globalThreat.clusterFraudScore = rep.fraudScore;
          globalThreat.clusterTenantsCount = rep.tenantsCount;
        }
      }
      if (hashes.globalPhoneHmac) {
        globalThreat.phoneCrossTenantCount = await hotState.recordGlobalPhoneTenant(
          hashes.globalPhoneHmac,
          tenant.id,
          172_800
        );
      }
    }
  } catch {
    redisDown = true;
  }

  return { redisDown, velocity, velocityCounts, globalThreat };
}

export async function recordZeroPiiTelemetry(params: {
  telemetry: TelemetryStore;
  tenant: TenantRecord;
  project: ProjectRecord;
  decisionId: string;
  deviceId: string;
  clusterId: string;
  triggerType: TriggerType;
  flowVersionId: string;
  isShadowEval: boolean;
  result: ExtendedFlowEvaluationResult;
  breakdown: RiskBreakdown;
  asn?: number;
  asnType?: DecisionRecord['asnType'];
  geoCc?: string;
  geoRegion?: string;
  ja4Family?: string;
  tcpRttUs?: number;
  tlsRttUs?: number;
  utmSource?: string;
  utmMedium?: string;
  hashes: ZeroPiiHashes;
  latencyMs: number;
  nowIso: string;
}): Promise<void> {
  const { telemetry } = params;
  const record: DecisionRecord = {
    ts: params.nowIso,
    agencyId: params.tenant.agencyId,
    tenantId: params.tenant.id,
    projectId: params.project.id,
    decisionId: params.decisionId,
    deviceId: params.deviceId,
    clusterId: params.clusterId,
    triggerType: params.triggerType,
    flowVersionId: params.flowVersionId,
    isShadowEval: params.isShadowEval,
    verdict: params.result.verdict,
    allowPixel: params.result.allowPixel,
    riskScore: Math.round(params.breakdown.riskScore),
    confidence: params.breakdown.confidence,
    reasonCodes: params.breakdown.reasonCodes,
    coverageGaps: params.breakdown.coverageGaps,
    executedNodeIds: params.result.executedNodeIds,
    asn: params.asn ?? 0,
    asnType: params.asnType ?? 'unknown',
    geoCc: params.geoCc ?? '',
    geoRegion: params.geoRegion ?? '',
    ja4Family: params.ja4Family ?? '',
    tcpRttUs: params.tcpRttUs ?? 0,
    tlsRttUs: params.tlsRttUs ?? 0,
    utmSource: sanitizeUtmTag(params.utmSource),
    utmMedium: sanitizeUtmTag(params.utmMedium),
    utmCampaignHash: (params.hashes.utmCampaignHash ?? '').slice(0, 16),
    placementHash: (params.hashes.placementHash ?? '').slice(0, 16),
    phoneHmacShort: (params.hashes.phoneHmacShort ?? '').slice(0, 16),
    estSavedRub: params.isShadowEval ? 0 : params.result.estSavedRub,
    latencyMs: Math.max(0, Math.round(params.latencyMs)),
    humanLabel: 'unlabeled',
  };

  try {
    await telemetry.insertDecision(record);
    if (!params.isShadowEval && params.breakdown.signals.length > 0) {
      const events: SignalEventRecord[] = params.breakdown.signals
        .filter((s) => s.triggered)
        .map((s) => ({
          ts: params.nowIso,
          tenantId: params.tenant.id,
          projectId: params.project.id,
          decisionId: params.decisionId,
          signalId: s.signalId,
          triggered: s.triggered,
          scoreDelta: s.scoreDelta,
          metaJson: '{}', // Strictly non-PII diagnostic metadata
        }));
      if (events.length > 0) {
        await telemetry.insertSignalEvents(events);
      }
    }
  } catch {
    // Telemetry outage MUST NEVER fail the live request path (Spec 02 §6)
  }
}

export async function runShadowEvaluationIfConfigured(params: {
  controlPlane: ControlPlaneStore;
  telemetry: TelemetryStore;
  flowEngine: ExtendedFlowEngine;
  tenant: TenantRecord;
  project: ProjectRecord;
  decisionId: string;
  deviceId: string;
  clusterId: string;
  triggerType: TriggerType;
  flowCtx: FlowEvaluationContext;
  breakdown: RiskBreakdown;
  asn?: number;
  asnType?: DecisionRecord['asnType'];
  geoCc?: string;
  geoRegion?: string;
  ja4Family?: string;
  tcpRttUs?: number;
  tlsRttUs?: number;
  utmSource?: string;
  utmMedium?: string;
  hashes: ZeroPiiHashes;
  latencyMs: number;
  nowIso: string;
}): Promise<void> {
  const shadow = await loadShadowFlowBundle(params.controlPlane, params.project);
  if (!shadow) return;

  const shadowResult = params.flowEngine.evaluateShadow(shadow.graph, {
    ...params.flowCtx,
    flowVersionId: shadow.flowVersionId,
    isShadowEval: true,
  });

  await recordZeroPiiTelemetry({
    telemetry: params.telemetry,
    tenant: params.tenant,
    project: params.project,
    decisionId: params.decisionId,
    deviceId: params.deviceId,
    clusterId: params.clusterId,
    triggerType: params.triggerType,
    flowVersionId: shadow.flowVersionId,
    isShadowEval: true,
    result: shadowResult,
    breakdown: params.breakdown,
    asn: params.asn,
    asnType: params.asnType,
    geoCc: params.geoCc,
    geoRegion: params.geoRegion,
    ja4Family: params.ja4Family,
    tcpRttUs: params.tcpRttUs,
    tlsRttUs: params.tlsRttUs,
    utmSource: params.utmSource,
    utmMedium: params.utmMedium,
    hashes: params.hashes,
    latencyMs: params.latencyMs,
    nowIso: params.nowIso,
  });
}

export async function buildChallengeUiPayload(params: {
  controlPlane: ControlPlaneStore;
  config: CollectorConfig;
  stepUpAdapters: StepUpAdapterRegistry;
  tenant: TenantRecord;
  pendingToken: string;
  provider: StepUpProvider;
  nodeConfig: Record<string, unknown>;
  /** Project ID used to bind HMAC magic-link confirmation tokens (zero PII). */
  projectId?: string;
  /** Optional clock override for deterministic token expiry. */
  nowMs?: number;
  /** Optional TTL (seconds) for magic-link confirmation token. */
  ttlSec?: number;
  /** Transient RAM-only phone for initiating FlashCall OTP (never stored!). */
  transientPhone?: string;
}): Promise<Record<string, unknown>> {
  const { provider, nodeConfig, pendingToken, tenant, controlPlane, config, stepUpAdapters } =
    params;

  if (provider === STEPUP_PROVIDERS.MAGIC_LINK) {
    const rawTtl =
      typeof params.ttlSec === 'number'
        ? params.ttlSec
        : typeof nodeConfig.ttlSec === 'number'
          ? nodeConfig.ttlSec
          : MAGIC_LINK_DEFAULT_TTL_SEC;
    const clampedTtl = Math.max(
      MAGIC_LINK_MIN_TTL_SEC,
      Math.min(MAGIC_LINK_MAX_TTL_SEC, Math.floor(rawTtl))
    );
    const exp = Math.floor((params.nowMs ?? Date.now()) / 1000) + clampedTtl;
    const token = stepUpAdapters.magicLink.signToken({
      pendingToken,
      projectId: params.projectId ?? '',
      exp,
    });

    let baseUrl = config.collectorPublicBaseUrl;
    if (typeof nodeConfig.confirmUrlBase === 'string' && nodeConfig.confirmUrlBase.trim()) {
      const candidate = nodeConfig.confirmUrlBase.trim();
      if (isPublicHttpsOrigin(candidate)) {
        baseUrl = candidate.replace(/\/+$/, '');
      }
    }

    const confirmationUrl = stepUpAdapters.magicLink.buildConfirmationUrl({
      baseUrl,
      token,
    });

    return {
      confirmationChannel: STEPUP_PROVIDERS.MAGIC_LINK,
      confirmationUrl,
      agentHint: MAGIC_LINK_AGENT_HINT,
      expiresAt: new Date(exp * 1000).toISOString(),
    };
  }

  if (provider === 'telegram_deeplink') {
    const configs = await controlPlane.listStepUpConfigs(tenant.id);
    const tgCfg = configs.find((c) => c.provider === 'telegram_bot' && c.enabled);
    const botUsername =
      (typeof nodeConfig.botUsername === 'string' && nodeConfig.botUsername) ||
      (typeof tgCfg?.configJson?.botUsername === 'string' && tgCfg.configJson.botUsername) ||
      'frown_verify_bot';
    return {
      deepLinkUrl: stepUpAdapters.telegram.buildDeepLink({ botUsername, pendingToken }),
      botUsername,
    };
  }

  if (provider === 'smartcaptcha') {
    const configs = await controlPlane.listStepUpConfigs(tenant.id);
    const scCfg = configs.find((c) => c.provider === 'smartcaptcha' && c.enabled);
    return {
      mode: nodeConfig.mode ?? 'invisible_with_fallback',
      sitekey: typeof scCfg?.configJson?.sitekey === 'string' ? scCfg.configJson.sitekey : undefined,
    };
  }

  if (provider === 'flashcall_sms') {
    const fcProvider =
      nodeConfig.provider === 'flashcall_ucaller' || nodeConfig.provider === 'sms_ru'
        ? nodeConfig.provider
        : 'flashcall_zvonok';
    const configs = await controlPlane.listStepUpConfigs(tenant.id);
    const fcCfg = configs.find((c) => c.provider === fcProvider && c.enabled);
    const creds = fcCfg ? resolveStepUpCredential(config, fcCfg.credentialsRef) : undefined;
    if (params.transientPhone && creds) {
      const init = await stepUpAdapters.flashcall.initiate({
        provider: fcProvider,
        phone: params.transientPhone,
        pendingToken,
        credentials: creds,
        config: { ...fcCfg?.configJson, ...nodeConfig },
      });
      if (init.ok) {
        return {
          provider: fcProvider,
          initiated: true,
          challengeId: init.challengeId,
          ...(init.uiPayload ?? {}),
        };
      }
    }
    return {
      provider: fcProvider,
      initiated: false,
      codeLength: 4,
      fallbackSms: nodeConfig.fallbackSms !== false,
    };
  }

  if (provider === 'pow') {
    return {
      bits: typeof nodeConfig.bits === 'number' ? nodeConfig.bits : 18,
      nonceHash: sha256Hex(pendingToken).slice(0, 16),
    };
  }

  return {
    variant: typeof nodeConfig.variant === 'string' ? nodeConfig.variant : 'slider',
  };
}

import {
  FLOW_BLUEPRINTS,
  cloneBlueprintToFlow,
} from '@frown-detector/flow-engine/blueprints';
import type {
  DecisionRecord,
  FlowGraphDocument,
  FlowVersionStatus,
  HourlyRoiBucket,
  HumanLabel,
  SignalEventRecord,
  StepUpConfigProvider,
  TenantRole,
} from '@frown-detector/shared-types';
import {
  validateFlowBrowserSafe,
  type ClientFlowValidationResult,
} from './flow-catalog';

// ---------------------------------------------------------------------------
// API Error Type
// ---------------------------------------------------------------------------

export class AdminApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;

  constructor(message: string, options: { status: number; code?: string; retryable?: boolean }) {
    super(message);
    this.name = 'AdminApiError';
    this.status = options.status;
    this.code = options.code ?? 'API_ERROR';
    this.retryable = options.retryable ?? (options.status >= 500 || options.status === 0 || options.status === 429);
  }
}

// ---------------------------------------------------------------------------
// View Data Models
// ---------------------------------------------------------------------------

export interface AgencyBrand {
  id: string;
  name: string;
  brandDomain: string;
  brandLogoUrl: string | null;
  accentColor: string;
}

export interface TenantOption {
  id: string;
  name: string;
  slug: string;
  projectId: string;
  projectName: string;
  cnameHost: string;
  avgCpaRub: number;
  globalThreatOptIn: boolean;
  enabledProviders: StepUpConfigProvider[];
}

export interface SessionContext {
  userId: string;
  fullName: string;
  email: string;
  role: TenantRole;
  canEditFlows: boolean;
  tenantId: string | null;
  assignedTenantIds: string[];
  agency: AgencyBrand;
  tenants: TenantOption[];
}

export interface ShadowModeDiff {
  tenantId: string;
  tenantName: string;
  liveVersion: number;
  shadowVersion: number;
  comparedEvents: number;
  wouldBlockMore: number;
  wouldQuarantineMore: number;
  estimatedDeltaRub: number;
  falsePositiveRisk: 'low' | 'medium' | 'high';
}

export interface IspProbeStatus {
  isp: string;
  region: string;
  payloadKbGz: number;
  rttMs: number;
  status: 'healthy' | 'degraded' | 'blocked';
  checkedAtIso: string;
}

export interface PortfolioTenantRow {
  tenantId: string;
  tenantName: string;
  projectSlug: string;
  status: 'healthy' | 'under_attack' | 'shadow_testing';
  events24h: number;
  blocked24h: number;
  quarantined24h: number;
  fraudRatePct: number;
  avgCpaRub: number;
  savedRub24h: number;
  activeFlowVersion: number;
  shadowFlowVersion: number | null;
}

export interface PortfolioOverviewData {
  updatedAtIso: string;
  totalEvents24h: number;
  totalBlocked24h: number;
  aggregateSavedRub24h: number;
  activeBotAttacks: number;
  tenants: PortfolioTenantRow[];
  shadowDiffs: ShadowModeDiff[];
  ispProbes: IspProbeStatus[];
}

export interface ReasonCodeStat {
  code: string;
  count: number;
  layer: 1 | 2 | 3 | 4 | 5;
  description: string;
}

export interface ClientRoiData {
  tenantId: string;
  tenantName: string;
  avgCpaRub: number;
  rangeDays: number;
  buckets: HourlyRoiBucket[];
  topReasonCodes: ReasonCodeStat[];
}

export interface FlowVersionSummary {
  id: string;
  flowId: string;
  version: number;
  status: FlowVersionStatus;
  compiledHash: string | null;
  updatedAtIso: string;
  updatedBy: string;
  graph: FlowGraphDocument;
}

export interface ForensicsDetail {
  decision: DecisionRecord;
  signals: SignalEventRecord[];
  ja4Observed: string;
  h2Observed: string;
  workerDiffSummary: string;
  subnetPrefixLabel: string;
}

export interface ApiKeySummary {
  id: string;
  keyType: 'publishable' | 'secret';
  env: 'live' | 'test';
  keyPrefix: string;
  label: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
}

export interface WebhookHealthSummary {
  id: string;
  direction: 'inbound' | 'outbound';
  name: string;
  url: string;
  source?: string;
  enabled: boolean;
  lastStatusCode: number | null;
  lastDeliveryIso: string | null;
  errorCount24h: number;
}

export interface IntegrationsSummary {
  tenantId: string;
  projectId: string;
  projectSlug: string;
  cnameHost: string;
  cnameTarget: string;
  cnameVerified: boolean;
  globalThreatOptIn: boolean;
  yandexCounterId: number;
  apiKeys: ApiKeySummary[];
  webhooks: WebhookHealthSummary[];
  enabledProviders: StepUpConfigProvider[];
}

export interface AdminApiClient {
  readonly mode: 'live' | 'mock';
  getSessionContext(): Promise<SessionContext>;
  getPortfolioOverview(): Promise<PortfolioOverviewData>;
  getClientRoi(tenantId: string, rangeDays?: number): Promise<ClientRoiData>;
  listFlowVersions(projectId: string): Promise<FlowVersionSummary[]>;
  saveFlowVersion(input: {
    projectId: string;
    graph: FlowGraphDocument;
    targetStatus: 'draft' | 'shadow' | 'published';
    updatedBy: string;
  }): Promise<FlowVersionSummary>;
  rollbackFlowVersion(projectId: string, versionId: string): Promise<FlowVersionSummary>;
  validateFlowRemote(
    graph: FlowGraphDocument,
    enabledProviders?: StepUpConfigProvider[]
  ): Promise<ClientFlowValidationResult>;
  searchForensics(query: string, tenantId?: string): Promise<DecisionRecord[]>;
  getForensicsDetail(decisionId: string, tenantId?: string): Promise<ForensicsDetail | null>;
  submitHumanLabel(
    decisionId: string,
    tenantId: string,
    label: HumanLabel
  ): Promise<{ decision: DecisionRecord; overrideAction: 'allow' | 'block' | null }>;
  getIntegrationsSummary(tenantId: string): Promise<IntegrationsSummary>;
  toggleGlobalThreatGraph(tenantId: string, optIn: boolean): Promise<{ optIn: boolean }>;
  rotateApiKey(
    tenantId: string,
    keyType: 'publishable' | 'secret',
    env: 'live' | 'test'
  ): Promise<ApiKeySummary>;
}

// ---------------------------------------------------------------------------
// Live REST Client targeting collector-api
// ---------------------------------------------------------------------------

export interface CreateAdminApiClientOptions {
  baseUrl?: string;
  authToken?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

function isValidValidationResult(raw: unknown): raw is Omit<ClientFlowValidationResult, 'source'> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  const obj = raw as Record<string, unknown>;
  return (
    typeof obj.valid === 'boolean' &&
    Array.isArray(obj.issues) &&
    Array.isArray(obj.topologicalOrder) &&
    typeof obj.maxDepth === 'number' &&
    Number.isFinite(obj.maxDepth)
  );
}

export function createAdminApiClient(
  options: CreateAdminApiClientOptions = {}
): AdminApiClient {
  const baseUrl = (
    options.baseUrl ??
    process.env.NEXT_PUBLIC_FD_API_URL ??
    'http://localhost:8080'
  ).replace(/\/+$/, '');
  const fetchFn = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 15_000;

  async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
    };
    if (options.authToken) {
      headers.Authorization = `Bearer ${options.authToken}`;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const externalSignal = init?.signal;
    const onExternalAbort = () => controller.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        controller.abort();
      } else {
        externalSignal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    let response: Response;
    try {
      response = await fetchFn(`${baseUrl}${path}`, {
        ...init,
        signal: controller.signal,
        headers: { ...headers, ...(init?.headers as Record<string, string> | undefined) },
        cache: 'no-store',
      });
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        throw new AdminApiError(`Request timed out after ${timeoutMs}ms`, {
          status: 408,
          code: 'TIMEOUT',
          retryable: true,
        });
      }
      throw new AdminApiError(
        err instanceof Error ? `Network error: ${err.message}` : 'Network request failed',
        { status: 0, code: 'NETWORK_ERROR', retryable: true }
      );
    } finally {
      clearTimeout(timer);
      externalSignal?.removeEventListener('abort', onExternalAbort);
    }

    if (!response.ok) {
      let detail = response.statusText || 'Request failed';
      try {
        const text = await response.text();
        if (text) {
          try {
            const body = JSON.parse(text) as { error?: string; message?: string };
            detail = body.message ?? body.error ?? detail;
          } catch {
            detail = text.trim().slice(0, 200) || detail;
          }
        }
      } catch {
        // unreadable error body
      }
      throw new AdminApiError(`API ${response.status}: ${detail}`, {
        status: response.status,
        code: `HTTP_${response.status}`,
      });
    }

    try {
      return (await response.json()) as T;
    } catch {
      throw new AdminApiError('Invalid JSON response received from API server.', {
        status: response.status,
        code: 'INVALID_JSON',
        retryable: true,
      });
    }
  }

  return {
    mode: 'live',
    getSessionContext: () => requestJson<SessionContext>('/v1/admin/session'),
    getPortfolioOverview: () => requestJson<PortfolioOverviewData>('/v1/admin/portfolio'),
    getClientRoi: (tenantId, rangeDays = 7) =>
      requestJson<ClientRoiData>(
        `/v1/admin/tenants/${encodeURIComponent(tenantId)}/roi?days=${encodeURIComponent(String(rangeDays))}`
      ),
    listFlowVersions: (projectId) =>
      requestJson<FlowVersionSummary[]>(
        `/v1/admin/projects/${encodeURIComponent(projectId)}/flows/versions`
      ),
    saveFlowVersion: (input) =>
      requestJson<FlowVersionSummary>(
        `/v1/admin/projects/${encodeURIComponent(input.projectId)}/flows/versions`,
        { method: 'POST', body: JSON.stringify(input) }
      ),
    rollbackFlowVersion: (projectId, versionId) =>
      requestJson<FlowVersionSummary>(
        `/v1/admin/projects/${encodeURIComponent(projectId)}/flows/versions/${encodeURIComponent(versionId)}/rollback`,
        { method: 'POST' }
      ),
    validateFlowRemote: async (graph, enabledProviders) => {
      try {
        const res = await fetchFn('/api/flows/validate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ graph, enabledProviders }),
        });
        if (res.ok) {
          const data: unknown = await res.json();
          if (isValidValidationResult(data)) {
            return { ...data, source: 'flow-engine-api' };
          }
        }
      } catch {
        // fall through to browser validator
      }
      return validateFlowBrowserSafe(graph, enabledProviders);
    },
    searchForensics: (query, tenantId) => {
      const qs = new URLSearchParams({ q: query });
      if (tenantId) qs.set('tenantId', tenantId);
      return requestJson<DecisionRecord[]>(`/v1/admin/forensics?${qs.toString()}`);
    },
    getForensicsDetail: async (decisionId, tenantId) => {
      const qs = tenantId ? `?tenantId=${encodeURIComponent(tenantId)}` : '';
      try {
        return await requestJson<ForensicsDetail>(
          `/v1/admin/forensics/${encodeURIComponent(decisionId)}${qs}`
        );
      } catch (err) {
        if (err instanceof AdminApiError && err.status === 404) return null;
        throw err;
      }
    },
    submitHumanLabel: (decisionId, tenantId, label) =>
      requestJson(`/v1/admin/forensics/${encodeURIComponent(decisionId)}/label`, {
        method: 'POST',
        body: JSON.stringify({ tenantId, label }),
      }),
    getIntegrationsSummary: (tenantId) =>
      requestJson<IntegrationsSummary>(
        `/v1/admin/tenants/${encodeURIComponent(tenantId)}/integrations`
      ),
    toggleGlobalThreatGraph: (tenantId, optIn) =>
      requestJson<{ optIn: boolean }>(
        `/v1/admin/tenants/${encodeURIComponent(tenantId)}/global-threat`,
        { method: 'PATCH', body: JSON.stringify({ optIn }) }
      ),
    rotateApiKey: (tenantId, keyType, env) =>
      requestJson<ApiKeySummary>(
        `/v1/admin/tenants/${encodeURIComponent(tenantId)}/api-keys/rotate`,
        { method: 'POST', body: JSON.stringify({ keyType, env }) }
      ),
  };
}

// ---------------------------------------------------------------------------
// Standalone Zero-PII Mock Adapter (safe preview / CI / vitest)
// ---------------------------------------------------------------------------

function makeDeterministicHash(seed: string): string {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, '0').repeat(4).slice(0, 32);
}

export function createMockAdminApi(): AdminApiClient {
  const tenants: TenantOption[] = [
    {
      id: 'tnt_clinic_msk',
      name: 'MSK Dental Clinic',
      slug: 'clinic-msk',
      projectId: 'prj_clinic_msk',
      projectName: 'Main Landing (Tilda)',
      cnameHost: 'fd.msk-dental.example.ru',
      avgCpaRub: 4500,
      globalThreatOptIn: true,
      enabledProviders: ['smartcaptcha', 'flashcall_zvonok', 'telegram_bot'],
    },
    {
      id: 'tnt_auto_spb',
      name: 'Auto Dealer SPB',
      slug: 'auto-spb',
      projectId: 'prj_auto_spb',
      projectName: 'Trade-in Portal (Next.js)',
      cnameHost: 'fd.auto-spb.example.ru',
      avgCpaRub: 9200,
      globalThreatOptIn: true,
      enabledProviders: ['smartcaptcha', 'flashcall_zvonok'],
    },
    {
      id: 'tnt_realty_kzn',
      name: 'Realty Group Kazan',
      slug: 'realty-kzn',
      projectId: 'prj_realty_kzn',
      projectName: 'New Builds Quiz (Marquiz)',
      cnameHost: 'fd.realty-kzn.example.ru',
      avgCpaRub: 12000,
      globalThreatOptIn: false,
      enabledProviders: ['smartcaptcha'],
    },
    {
      id: 'tnt_law_ekb',
      name: 'Law Firm EKB',
      slug: 'law-ekb',
      projectId: 'prj_law_ekb',
      projectName: 'Bankruptcy Funnel (TG/WA)',
      cnameHost: 'fd.law-ekb.example.ru',
      avgCpaRub: 6800,
      globalThreatOptIn: true,
      enabledProviders: ['telegram_bot', 'smartcaptcha'],
    },
  ];

  const agency: AgencyBrand = {
    id: 'agy_northstar',
    name: 'NorthStar Performance RU',
    brandDomain: 'shield.northstar-ads.ru',
    brandLogoUrl: null,
    accentColor: '#0f62fe',
  };

  // Seed initial flow versions via real cloneBlueprintToFlow()
  const flowStore = new Map<string, FlowVersionSummary[]>();
  const tildaBp = FLOW_BLUEPRINTS[0];
  const nextBp = FLOW_BLUEPRINTS[1];
  const messengerBp = FLOW_BLUEPRINTS[2];
  const quizBp = FLOW_BLUEPRINTS[3];

  function seedFlow(projectId: string, bp: typeof tildaBp, flowId: string, name: string, liveVer: number, shadowVer?: number) {
    const liveGraph = cloneBlueprintToFlow(bp, { flowId, name, version: liveVer });
    const versions: FlowVersionSummary[] = [
      {
        id: `${flowId}_v${liveVer}`,
        flowId,
        version: liveVer,
        status: 'published',
        compiledHash: makeDeterministicHash(`${flowId}:${liveVer}`),
        updatedAtIso: '2026-12-26T14:20:00Z',
        updatedBy: 'elena.eng@northstar-ads.ru',
        graph: liveGraph,
      },
    ];
    if (shadowVer) {
      const shadowGraph = cloneBlueprintToFlow(bp, {
        flowId,
        name: `${name} (Shadow)`,
        version: shadowVer,
      });
      versions.unshift({
        id: `${flowId}_v${shadowVer}`,
        flowId,
        version: shadowVer,
        status: 'shadow',
        compiledHash: makeDeterministicHash(`${flowId}:${shadowVer}`),
        updatedAtIso: '2026-12-26T18:45:00Z',
        updatedBy: 'dmitry.mkt@northstar-ads.ru',
        graph: shadowGraph,
      });
    }
    const archiveGraph = cloneBlueprintToFlow(bp, {
      flowId,
      name: `${name} (Initial)`,
      version: Math.max(1, liveVer - 1),
    });
    if (liveVer > 1) {
      versions.push({
        id: `${flowId}_v${liveVer - 1}`,
        flowId,
        version: liveVer - 1,
        status: 'archived',
        compiledHash: makeDeterministicHash(`${flowId}:${liveVer - 1}`),
        updatedAtIso: '2026-12-18T10:15:00Z',
        updatedBy: 'elena.eng@northstar-ads.ru',
        graph: archiveGraph,
      });
    }
    flowStore.set(projectId, versions);
  }

  seedFlow('prj_clinic_msk', tildaBp, 'flow_clinic_msk', 'MSK Clinic Lead Shield', 3, 4);
  seedFlow('prj_auto_spb', nextBp, 'flow_auto_spb', 'Auto SPB Trade-in Guard', 2);
  seedFlow('prj_realty_kzn', quizBp, 'flow_realty_kzn', 'Kazan Quiz Anti-Buksy', 2, 3);
  seedFlow('prj_law_ekb', messengerBp, 'flow_law_ekb', 'EKB Messenger Funnel Guard', 1);

  // Zero-PII Forensics Decision Store
  const decisions: DecisionRecord[] = [
    {
      ts: '2026-12-26T22:14:08Z',
      agencyId: agency.id,
      tenantId: 'tnt_clinic_msk',
      projectId: 'prj_clinic_msk',
      decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
      deviceId: 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
      clusterId: 'fd_cls_9f4e2a7c1b8d3056',
      triggerType: 'form_submit',
      flowVersionId: 'flow_clinic_msk_v3',
      isShadowEval: false,
      verdict: 'quarantine_crm',
      allowPixel: false,
      riskScore: 68,
      confidence: 0.87,
      reasonCodes: ['NET_RTT_PROXY_DELTA', 'BRW_CANVAS_AUDIO_NOISE', 'BEH_FAST_SUBMIT'],
      coverageGaps: ['ios_motion_gated'],
      executedNodeIds: ['trig_webhook', 'ovr_check', 'hard_trap', 'utm_split', 'score_rsya', 'act_quarantine'],
      asn: 49505,
      asnType: 'datacenter',
      geoCc: 'RU',
      geoRegion: 'MOW',
      ja4Family: 't13d1516h2_8daaf6152771',
      tcpRttUs: 84200,
      tlsRttUs: 192400,
      utmSource: 'yandex',
      utmMedium: 'rsya',
      utmCampaignHash: 'a91f3c4e20b7d112',
      placementHash: 'f03e88c21d4a7901',
      phoneHmacShort: '7a91cc03e2f194b8',
      estSavedRub: 4500,
      latencyMs: 14,
      humanLabel: 'unlabeled',
    },
    {
      ts: '2026-12-26T21:58:31Z',
      agencyId: agency.id,
      tenantId: 'tnt_clinic_msk',
      projectId: 'prj_clinic_msk',
      decisionId: 'fd_dec_01JFX9J0N8P2Q4R6S8T0V2W4XY',
      deviceId: 'fd_did_8mNq3rTv6wYzAbCdEfGhJk',
      clusterId: 'fd_cls_1a2b3c4d5e6f7081',
      triggerType: 'webhook_inbound',
      flowVersionId: 'flow_clinic_msk_v3',
      isShadowEval: false,
      verdict: 'shadowban',
      allowPixel: false,
      riskScore: 94,
      confidence: 0.96,
      reasonCodes: ['DEC_HONEYPOT_FILLED', 'BRW_CDP_RUNTIME_LEAK', 'POW_INVALID_OR_MISSING'],
      coverageGaps: [],
      executedNodeIds: ['trig_webhook', 'ovr_check', 'hard_trap', 'act_shadowban'],
      asn: 24940,
      asnType: 'datacenter',
      geoCc: 'RU',
      geoRegion: 'SPE',
      ja4Family: 't13d1517h2_002f1b4c8d9e',
      tcpRttUs: 38100,
      tlsRttUs: 41200,
      utmSource: 'yandex',
      utmMedium: 'rsya',
      utmCampaignHash: 'b22d8a10f9c3e445',
      placementHash: 'c88a12d94e0b3177',
      phoneHmacShort: '3e10ff92b10c55d4',
      estSavedRub: 4500,
      latencyMs: 9,
      humanLabel: 'confirmed_fraud',
    },
    {
      ts: '2026-12-26T21:41:12Z',
      agencyId: agency.id,
      tenantId: 'tnt_auto_spb',
      projectId: 'prj_auto_spb',
      decisionId: 'fd_dec_01JFX9G8K2M4P6Q8R0S2T4V6AB',
      deviceId: 'fd_did_2pQr5sTu8vWxYzAbCdEfGh',
      clusterId: 'fd_cls_5c4b3a2918f7e6d5',
      triggerType: 'form_submit',
      flowVersionId: 'flow_auto_spb_v2',
      isShadowEval: false,
      verdict: 'allow',
      allowPixel: true,
      riskScore: 12,
      confidence: 0.94,
      reasonCodes: [],
      coverageGaps: [],
      executedNodeIds: ['trig_submit', 'gtg_check', 'score_b2b', 'act_allow'],
      asn: 25513,
      asnType: 'mobile_cgnat',
      geoCc: 'RU',
      geoRegion: 'SPE',
      ja4Family: 't13d1516h2_8daaf6152771',
      tcpRttUs: 42300,
      tlsRttUs: 44100,
      utmSource: 'yandex',
      utmMedium: 'cpc',
      utmCampaignHash: 'd11e7b02c4f8a991',
      placementHash: '0000000000000000',
      phoneHmacShort: '9c04aa17d3e882b0',
      estSavedRub: 0,
      latencyMs: 11,
      humanLabel: 'confirmed_human',
    },
    {
      ts: '2026-12-26T21:22:05Z',
      agencyId: agency.id,
      tenantId: 'tnt_realty_kzn',
      projectId: 'prj_realty_kzn',
      decisionId: 'fd_dec_01JFX9D4B6C8D0E2F4G6H8J0KL',
      deviceId: 'fd_did_9xYz1aBc3dEf5gHi7jKlMn',
      clusterId: 'fd_cls_778899aabbccdde0',
      triggerType: 'quiz_step',
      flowVersionId: 'flow_realty_kzn_v2',
      isShadowEval: false,
      verdict: 'challenge',
      allowPixel: false,
      riskScore: 54,
      confidence: 0.58,
      reasonCodes: ['BEH_FAST_SUBMIT', 'VEL_PHONE_DUPLICATE'],
      coverageGaps: ['worker_unavailable', 'webrtc_disabled'],
      executedNodeIds: ['trig_quiz', 'vel_phone', 'gtg_phone', 'fast_submit', 'ch_flashcall'],
      asn: 12389,
      asnType: 'residential',
      geoCc: 'RU',
      geoRegion: 'TA',
      ja4Family: 't13d1516h2_9a1b2c3d4e5f',
      tcpRttUs: 51200,
      tlsRttUs: 56400,
      utmSource: 'yandex',
      utmMedium: 'rsya',
      utmCampaignHash: 'e77a4d21b8c9f002',
      placementHash: 'aa190b334c7d8812',
      phoneHmacShort: '5b82de40a1f763c9',
      estSavedRub: 0,
      latencyMs: 16,
      humanLabel: 'unlabeled',
    },
    {
      ts: '2026-12-26T20:55:44Z',
      agencyId: agency.id,
      tenantId: 'tnt_law_ekb',
      projectId: 'prj_law_ekb',
      decisionId: 'fd_dec_01JFX9A1Z3X5C7V9B1N3M5Q7WE',
      deviceId: 'fd_did_6uVw8xYz0aBc2dEf4gHiJk',
      clusterId: 'fd_cls_44556677889900ab',
      triggerType: 'cta_click',
      flowVersionId: 'flow_law_ekb_v1',
      isShadowEval: false,
      verdict: 'tarpit',
      allowPixel: false,
      riskScore: 89,
      confidence: 0.91,
      reasonCodes: ['DEC_HIDDEN_LINK_TRAP', 'BRW_WEBDRIVER_ARTIFACTS', 'NET_JA4_UA_MISMATCH'],
      coverageGaps: ['ingress_ja4_missing'],
      executedNodeIds: ['trig_cta', 'hard_trap', 'act_mask_dom', 'act_shadowban'],
      asn: 20473,
      asnType: 'datacenter',
      geoCc: 'RU',
      geoRegion: 'SVE',
      ja4Family: 't13d1312h1_missing_grease',
      tcpRttUs: 96000,
      tlsRttUs: 244000,
      utmSource: 'yandex',
      utmMedium: 'rsya',
      utmCampaignHash: 'f88b1c34d2e9a110',
      placementHash: '1234567890abcdef',
      phoneHmacShort: '0000000000000000',
      estSavedRub: 6800,
      latencyMs: 19,
      humanLabel: 'unlabeled',
    },
  ];

  const signalEventsByDecision = new Map<string, SignalEventRecord[]>([
    [
      'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
      [
        { ts: '2026-12-26T22:14:08Z', tenantId: 'tnt_clinic_msk', projectId: 'prj_clinic_msk', decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ', signalId: 'NET_RTT_PROXY_DELTA', triggered: true, scoreDelta: 22, metaJson: '{"tcpMs":84,"tlsMs":192,"ratio":2.29}' },
        { ts: '2026-12-26T22:14:08Z', tenantId: 'tnt_clinic_msk', projectId: 'prj_clinic_msk', decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ', signalId: 'BRW_CANVAS_AUDIO_NOISE', triggered: true, scoreDelta: 18, metaJson: '{"canvasEntropyDelta":0.84}' },
        { ts: '2026-12-26T22:14:08Z', tenantId: 'tnt_clinic_msk', projectId: 'prj_clinic_msk', decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ', signalId: 'BEH_FAST_SUBMIT', triggered: true, scoreDelta: 28, metaJson: '{"elapsedMs":1140}' },
        { ts: '2026-12-26T22:14:08Z', tenantId: 'tnt_clinic_msk', projectId: 'prj_clinic_msk', decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ', signalId: 'POW_INVALID_OR_MISSING', triggered: false, scoreDelta: 0, metaJson: '{"difficultyBits":16,"valid":true}' },
        { ts: '2026-12-26T22:14:08Z', tenantId: 'tnt_clinic_msk', projectId: 'prj_clinic_msk', decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ', signalId: 'GTG_PHONE_CROSS_TENANT', triggered: false, scoreDelta: 0, metaJson: '{"tenantsSeen":1}' },
      ],
    ],
    [
      'fd_dec_01JFX9J0N8P2Q4R6S8T0V2W4XY',
      [
        { ts: '2026-12-26T21:58:31Z', tenantId: 'tnt_clinic_msk', projectId: 'prj_clinic_msk', decisionId: 'fd_dec_01JFX9J0N8P2Q4R6S8T0V2W4XY', signalId: 'DEC_HONEYPOT_FILLED', triggered: true, scoreDelta: 85, metaJson: '{"field":"_fd_hp_7a9"}' },
        { ts: '2026-12-26T21:58:31Z', tenantId: 'tnt_clinic_msk', projectId: 'prj_clinic_msk', decisionId: 'fd_dec_01JFX9J0N8P2Q4R6S8T0V2W4XY', signalId: 'BRW_CDP_RUNTIME_LEAK', triggered: true, scoreDelta: 70, metaJson: '{"confirmCount":2}' },
        { ts: '2026-12-26T21:58:31Z', tenantId: 'tnt_clinic_msk', projectId: 'prj_clinic_msk', decisionId: 'fd_dec_01JFX9J0N8P2Q4R6S8T0V2W4XY', signalId: 'POW_INVALID_OR_MISSING', triggered: true, scoreDelta: 60, metaJson: '{"tokenMissing":true}' },
      ],
    ],
    [
      'fd_dec_01JFX9G8K2M4P6Q8R0S2T4V6AB',
      [
        { ts: '2026-12-26T21:41:12Z', tenantId: 'tnt_auto_spb', projectId: 'prj_auto_spb', decisionId: 'fd_dec_01JFX9G8K2M4P6Q8R0S2T4V6AB', signalId: 'NET_MOBILE_CGNAT_FLAG', triggered: true, scoreDelta: 0, metaJson: '{"carrier":"MTS","ipPenaltySuppressed":true}' },
        { ts: '2026-12-26T21:41:12Z', tenantId: 'tnt_auto_spb', projectId: 'prj_auto_spb', decisionId: 'fd_dec_01JFX9G8K2M4P6Q8R0S2T4V6AB', signalId: 'BEH_POINTER_KINEMATICS', triggered: false, scoreDelta: 0, metaJson: '{"isTrusted":true,"jitterScore":0.82}' },
        { ts: '2026-12-26T21:41:12Z', tenantId: 'tnt_auto_spb', projectId: 'prj_auto_spb', decisionId: 'fd_dec_01JFX9G8K2M4P6Q8R0S2T4V6AB', signalId: 'POW_INVALID_OR_MISSING', triggered: false, scoreDelta: 0, metaJson: '{"valid":true,"difficultyBits":16}' },
      ],
    ],
    [
      'fd_dec_01JFX9D4B6C8D0E2F4G6H8J0KL',
      [
        { ts: '2026-12-26T21:22:05Z', tenantId: 'tnt_realty_kzn', projectId: 'prj_realty_kzn', decisionId: 'fd_dec_01JFX9D4B6C8D0E2F4G6H8J0KL', signalId: 'BEH_FAST_SUBMIT', triggered: true, scoreDelta: 30, metaJson: '{"elapsedMs":890}' },
        { ts: '2026-12-26T21:22:05Z', tenantId: 'tnt_realty_kzn', projectId: 'prj_realty_kzn', decisionId: 'fd_dec_01JFX9D4B6C8D0E2F4G6H8J0KL', signalId: 'VEL_PHONE_DUPLICATE', triggered: true, scoreDelta: 24, metaJson: '{"phoneCount24h":3}' },
        { ts: '2026-12-26T21:22:05Z', tenantId: 'tnt_realty_kzn', projectId: 'prj_realty_kzn', decisionId: 'fd_dec_01JFX9D4B6C8D0E2F4G6H8J0KL', signalId: 'BRW_WORKER_DIFF', triggered: false, scoreDelta: 0, metaJson: '{"skipped":"worker_unavailable"}' },
      ],
    ],
    [
      'fd_dec_01JFX9A1Z3X5C7V9B1N3M5Q7WE',
      [
        { ts: '2026-12-26T20:55:44Z', tenantId: 'tnt_law_ekb', projectId: 'prj_law_ekb', decisionId: 'fd_dec_01JFX9A1Z3X5C7V9B1N3M5Q7WE', signalId: 'DEC_HIDDEN_LINK_TRAP', triggered: true, scoreDelta: 90, metaJson: '{"selector":"a.fd-trap-cta"}' },
        { ts: '2026-12-26T20:55:44Z', tenantId: 'tnt_law_ekb', projectId: 'prj_law_ekb', decisionId: 'fd_dec_01JFX9A1Z3X5C7V9B1N3M5Q7WE', signalId: 'BRW_WEBDRIVER_ARTIFACTS', triggered: true, scoreDelta: 55, metaJson: '{"webdriver":true}' },
        { ts: '2026-12-26T20:55:44Z', tenantId: 'tnt_law_ekb', projectId: 'prj_law_ekb', decisionId: 'fd_dec_01JFX9A1Z3X5C7V9B1N3M5Q7WE', signalId: 'NET_JA4_UA_MISMATCH', triggered: true, scoreDelta: 35, metaJson: '{"ua":"Chrome/131","ja4":"curl_like"}' },
      ],
    ],
  ]);

  const apiKeyStore = new Map<string, ApiKeySummary[]>();
  for (const t of tenants) {
    apiKeyStore.set(t.id, [
      { id: `key_pub_${t.slug}`, keyType: 'publishable', env: 'live', keyPrefix: `fd_pub_live_${t.slug.slice(0, 4)}`, label: 'Production Browser SDK', lastUsedAt: '2026-12-26T22:12:00Z', revokedAt: null },
      { id: `key_sec_${t.slug}`, keyType: 'secret', env: 'live', keyPrefix: `fd_sec_live_${t.slug.slice(0, 4)}`, label: 'Production Server Verify', lastUsedAt: '2026-12-26T22:14:00Z', revokedAt: null },
      { id: `key_test_${t.slug}`, keyType: 'secret', env: 'test', keyPrefix: `fd_sec_test_${t.slug.slice(0, 4)}`, label: 'CI / E2E Test Key', lastUsedAt: '2026-12-25T16:40:00Z', revokedAt: null },
    ]);
  }

  return {
    mode: 'mock',
    async getSessionContext() {
      return {
        userId: 'usr_owner_1',
        fullName: 'Alexey Morozov',
        email: 'alexey@northstar-ads.ru',
        role: 'agency_owner',
        canEditFlows: true,
        tenantId: null,
        assignedTenantIds: ['tnt_clinic_msk', 'tnt_realty_kzn'],
        agency,
        tenants: tenants.map((t) => ({ ...t })),
      };
    },
    async getPortfolioOverview() {
      const rows: PortfolioTenantRow[] = [
        { tenantId: 'tnt_clinic_msk', tenantName: 'MSK Dental Clinic', projectSlug: 'clinic-msk', status: 'under_attack', events24h: 1840, blocked24h: 214, quarantined24h: 98, fraudRatePct: 11.6, avgCpaRub: 4500, savedRub24h: 214 * 4500, activeFlowVersion: 3, shadowFlowVersion: 4 },
        { tenantId: 'tnt_auto_spb', tenantName: 'Auto Dealer SPB', projectSlug: 'auto-spb', status: 'healthy', events24h: 920, blocked24h: 41, quarantined24h: 27, fraudRatePct: 4.5, avgCpaRub: 9200, savedRub24h: 41 * 9200, activeFlowVersion: 2, shadowFlowVersion: null },
        { tenantId: 'tnt_realty_kzn', tenantName: 'Realty Group Kazan', projectSlug: 'realty-kzn', status: 'shadow_testing', events24h: 1410, blocked24h: 112, quarantined24h: 64, fraudRatePct: 7.9, avgCpaRub: 12000, savedRub24h: 112 * 12000, activeFlowVersion: 2, shadowFlowVersion: 3 },
        { tenantId: 'tnt_law_ekb', tenantName: 'Law Firm EKB', projectSlug: 'law-ekb', status: 'healthy', events24h: 680, blocked24h: 63, quarantined24h: 19, fraudRatePct: 9.3, avgCpaRub: 6800, savedRub24h: 63 * 6800, activeFlowVersion: 1, shadowFlowVersion: null },
      ];
      return {
        updatedAtIso: '2026-12-26T22:15:00Z',
        totalEvents24h: rows.reduce((s, r) => s + r.events24h, 0),
        totalBlocked24h: rows.reduce((s, r) => s + r.blocked24h, 0),
        aggregateSavedRub24h: rows.reduce((s, r) => s + r.savedRub24h, 0),
        activeBotAttacks: rows.filter((r) => r.status === 'under_attack').length,
        tenants: rows,
        shadowDiffs: [
          { tenantId: 'tnt_clinic_msk', tenantName: 'MSK Dental Clinic', liveVersion: 3, shadowVersion: 4, comparedEvents: 1840, wouldBlockMore: 26, wouldQuarantineMore: 11, estimatedDeltaRub: 117000, falsePositiveRisk: 'low' },
          { tenantId: 'tnt_realty_kzn', tenantName: 'Realty Group Kazan', liveVersion: 2, shadowVersion: 3, comparedEvents: 1410, wouldBlockMore: 18, wouldQuarantineMore: 9, estimatedDeltaRub: 216000, falsePositiveRisk: 'medium' },
        ],
        ispProbes: [
          { isp: 'MTS Mobile', region: 'RU-MOW', payloadKbGz: 13.0, rttMs: 42, status: 'healthy', checkedAtIso: '2026-12-26T22:14:00Z' },
          { isp: 'MegaFon CGNAT', region: 'RU-SPE', payloadKbGz: 13.0, rttMs: 48, status: 'healthy', checkedAtIso: '2026-12-26T22:14:00Z' },
          { isp: 'Beeline', region: 'RU-MOW', payloadKbGz: 13.0, rttMs: 53, status: 'healthy', checkedAtIso: '2026-12-26T22:14:00Z' },
          { isp: 'Rostelecom', region: 'RU-SVE', payloadKbGz: 13.0, rttMs: 67, status: 'healthy', checkedAtIso: '2026-12-26T22:14:00Z' },
          { isp: 'Tele2', region: 'RU-TA', payloadKbGz: 13.0, rttMs: 91, status: 'degraded', checkedAtIso: '2026-12-26T22:14:00Z' },
        ],
      };
    },
    async getClientRoi(tenantId, rangeDays = 7) {
      const tenant = tenants.find((t) => t.id === tenantId);
      if (!tenant) {
        throw new AdminApiError(`Tenant "${tenantId}" not found.`, {
          status: 404,
          code: 'NOT_FOUND',
          retryable: false,
        });
      }
      const mult = rangeDays === 30 ? 4 : rangeDays === 1 ? 0.25 : 1;
      const scale = tenant.id === 'tnt_clinic_msk' ? 1.2 : tenant.id === 'tnt_realty_kzn' ? 0.95 : 0.7;
      const n = (v: number) => Math.round(v * mult * scale);

      const buckets: HourlyRoiBucket[] = [
        { tenantId: tenant.id, projectId: tenant.projectId, hour: '2026-12-26T12:00:00Z', verdict: 'allow', utmMedium: 'rsya', events: n(640), savedRub: 0, pixelsAllowed: n(640), pixelsBlocked: 0 },
        { tenantId: tenant.id, projectId: tenant.projectId, hour: '2026-12-26T12:00:00Z', verdict: 'shadowban', utmMedium: 'rsya', events: n(148), savedRub: n(148) * tenant.avgCpaRub, pixelsAllowed: 0, pixelsBlocked: n(148) },
        { tenantId: tenant.id, projectId: tenant.projectId, hour: '2026-12-26T12:00:00Z', verdict: 'tarpit', utmMedium: 'rsya', events: n(34), savedRub: n(34) * tenant.avgCpaRub, pixelsAllowed: 0, pixelsBlocked: n(34) },
        { tenantId: tenant.id, projectId: tenant.projectId, hour: '2026-12-26T12:00:00Z', verdict: 'quarantine_crm', utmMedium: 'rsya', events: n(72), savedRub: 0, pixelsAllowed: 0, pixelsBlocked: n(72) },
        { tenantId: tenant.id, projectId: tenant.projectId, hour: '2026-12-26T12:00:00Z', verdict: 'challenge', utmMedium: 'rsya', events: n(51), savedRub: 0, pixelsAllowed: 0, pixelsBlocked: n(51) },
        { tenantId: tenant.id, projectId: tenant.projectId, hour: '2026-12-26T12:00:00Z', verdict: 'allow', utmMedium: 'cpc', events: n(820), savedRub: 0, pixelsAllowed: n(820), pixelsBlocked: 0 },
        { tenantId: tenant.id, projectId: tenant.projectId, hour: '2026-12-26T12:00:00Z', verdict: 'shadowban', utmMedium: 'cpc', events: n(28), savedRub: n(28) * tenant.avgCpaRub, pixelsAllowed: 0, pixelsBlocked: n(28) },
        { tenantId: tenant.id, projectId: tenant.projectId, hour: '2026-12-26T12:00:00Z', verdict: 'quarantine_crm', utmMedium: 'cpc', events: n(19), savedRub: 0, pixelsAllowed: 0, pixelsBlocked: n(19) },
        { tenantId: tenant.id, projectId: tenant.projectId, hour: '2026-12-26T12:00:00Z', verdict: 'challenge', utmMedium: 'cpc', events: n(15), savedRub: 0, pixelsAllowed: 0, pixelsBlocked: n(15) },
        { tenantId: tenant.id, projectId: tenant.projectId, hour: '2026-12-26T12:00:00Z', verdict: 'allow', utmMedium: 'direct', events: n(190), savedRub: 0, pixelsAllowed: n(190), pixelsBlocked: 0 },
        { tenantId: tenant.id, projectId: tenant.projectId, hour: '2026-12-26T12:00:00Z', verdict: 'shadowban', utmMedium: 'direct', events: n(11), savedRub: n(11) * tenant.avgCpaRub, pixelsAllowed: 0, pixelsBlocked: n(11) },
      ];

      return {
        tenantId: tenant.id,
        tenantName: tenant.name,
        avgCpaRub: tenant.avgCpaRub,
        rangeDays,
        buckets,
        topReasonCodes: [
          { code: 'DEC_HONEYPOT_FILLED', count: n(74), layer: 3, description: 'Hidden autofill-safe honeypot populated by bot' },
          { code: 'BRW_CDP_RUNTIME_LEAK', count: n(52), layer: 2, description: 'Chrome DevTools Protocol Runtime leak confirmed' },
          { code: 'NET_RTT_PROXY_DELTA', count: n(46), layer: 1, description: 'TLS handshake RTT significantly exceeds TCP RTT' },
          { code: 'BEH_FAST_SUBMIT', count: n(39), layer: 3, description: 'Lead form submitted faster than human baseline' },
          { code: 'POW_INVALID_OR_MISSING', count: n(27), layer: 4, description: 'Missing or invalid Web Worker SHA-256 PoW token' },
          { code: 'VEL_PHONE_DUPLICATE', count: n(21), layer: 5, description: 'Repeated phone HMAC burst inside 24h window' },
        ],
      };
    },
    async listFlowVersions(projectId) {
      const list = flowStore.get(projectId) ?? [];
      return structuredClone(list);
    },
    async saveFlowVersion(input) {
      const list = flowStore.get(input.projectId) ?? [];
      const nextVersion = list.reduce((m, v) => Math.max(m, v.version), 0) + 1;
      const cloned = structuredClone(input.graph);
      cloned.version = nextVersion;

      if (input.targetStatus === 'published') {
        for (const item of list) {
          if (item.status === 'published') item.status = 'archived';
        }
      } else if (input.targetStatus === 'shadow') {
        for (const item of list) {
          if (item.status === 'shadow') item.status = 'draft';
        }
      }

      const created: FlowVersionSummary = {
        id: `${cloned.flowId}_v${nextVersion}`,
        flowId: cloned.flowId,
        version: nextVersion,
        status: input.targetStatus,
        compiledHash: makeDeterministicHash(`${cloned.flowId}:${nextVersion}:${cloned.nodes.length}`),
        updatedAtIso: new Date().toISOString(),
        updatedBy: input.updatedBy,
        graph: cloned,
      };
      flowStore.set(input.projectId, [created, ...list]);
      return structuredClone(created);
    },
    async rollbackFlowVersion(projectId, versionId) {
      const list = flowStore.get(projectId) ?? [];
      const target = list.find((v) => v.id === versionId);
      if (!target) {
        throw new AdminApiError(`Flow version "${versionId}" not found.`, {
          status: 404,
          code: 'NOT_FOUND',
          retryable: false,
        });
      }
      for (const item of list) {
        if (item.status === 'published') item.status = 'archived';
      }
      target.status = 'published';
      target.updatedAtIso = new Date().toISOString();
      return structuredClone(target);
    },
    async validateFlowRemote(graph, enabledProviders) {
      try {
        const res = await fetch('/api/flows/validate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ graph, enabledProviders }),
        });
        if (res.ok) {
          const data: unknown = await res.json();
          if (isValidValidationResult(data)) {
            return { ...data, source: 'flow-engine-api' };
          }
        }
      } catch {
        // Standalone / jsdom preview falls back cleanly to browser-safe validation
      }
      return validateFlowBrowserSafe(graph, enabledProviders);
    },
    async searchForensics(query, tenantId) {
      const q = query.trim().toLowerCase();
      return decisions
        .filter((d) => (!tenantId || d.tenantId === tenantId))
        .filter(
          (d) =>
            !q ||
            d.decisionId.toLowerCase().includes(q) ||
            d.deviceId.toLowerCase().includes(q) ||
            d.clusterId.toLowerCase().includes(q) ||
            d.reasonCodes.some((r) => r.toLowerCase().includes(q))
        )
        .map((d) => ({ ...d, reasonCodes: [...d.reasonCodes], coverageGaps: [...d.coverageGaps], executedNodeIds: [...d.executedNodeIds] }));
    },
    async getForensicsDetail(decisionId, tenantId) {
      const found = decisions.find(
        (d) => d.decisionId === decisionId && (!tenantId || d.tenantId === tenantId)
      );
      if (!found) return null;
      return {
        decision: structuredClone(found),
        signals: structuredClone(signalEventsByDecision.get(found.decisionId) ?? []),
        ja4Observed: found.ja4Family,
        h2Observed: '1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p',
        workerDiffSummary: found.coverageGaps.includes('worker_unavailable')
          ? 'Worker unavailable — coverage gap logged'
          : found.reasonCodes.includes('BRW_WORKER_DIFF')
          ? 'Mismatch detected (hardwareConcurrency / platform)'
          : 'Main thread and Dedicated Worker consistent',
        subnetPrefixLabel: 'HMAC-hashed /24 subnet (raw IP never persisted)',
      };
    },
    async submitHumanLabel(decisionId, tenantId, label) {
      const found = decisions.find((d) => d.decisionId === decisionId && d.tenantId === tenantId);
      if (!found) {
        throw new AdminApiError(`Decision "${decisionId}" not found in tenant scope.`, {
          status: 404,
          code: 'NOT_FOUND',
          retryable: false,
        });
      }
      found.humanLabel = label;
      const overrideAction =
        label === 'confirmed_human' ? 'allow' : label === 'confirmed_fraud' ? 'block' : null;
      return { decision: structuredClone(found), overrideAction };
    },
    async getIntegrationsSummary(tenantId) {
      const tenant = tenants.find((t) => t.id === tenantId);
      if (!tenant) {
        throw new AdminApiError(`Tenant "${tenantId}" not found.`, {
          status: 404,
          code: 'NOT_FOUND',
          retryable: false,
        });
      }
      return {
        tenantId: tenant.id,
        projectId: tenant.projectId,
        projectSlug: tenant.slug,
        cnameHost: tenant.cnameHost,
        cnameTarget: 'edge.ru.frown-detector.internal',
        cnameVerified: tenant.id !== 'tnt_law_ekb',
        globalThreatOptIn: tenant.globalThreatOptIn,
        yandexCounterId: tenant.id === 'tnt_clinic_msk' ? 94827105 : 88410234,
        apiKeys: structuredClone(apiKeyStore.get(tenant.id) ?? []),
        webhooks: [
          { id: `wh_in_${tenant.slug}`, direction: 'inbound', name: 'Tilda / Marquiz Inbound', url: `https://${tenant.cnameHost}/v1/inbound/${tenant.slug}/whsec_***`, source: 'tilda', enabled: true, lastStatusCode: 200, lastDeliveryIso: '2026-12-26T22:12:00Z', errorCount24h: 0 },
          { id: `wh_out_${tenant.slug}`, direction: 'outbound', name: 'CRM Lead Dispatch', url: `https://crm.${tenant.slug}.example.ru/hooks/frown-lead`, enabled: true, lastStatusCode: tenant.id === 'tnt_realty_kzn' ? 502 : 200, lastDeliveryIso: '2026-12-26T22:14:00Z', errorCount24h: tenant.id === 'tnt_realty_kzn' ? 2 : 0 },
        ],
        enabledProviders: [...tenant.enabledProviders],
      };
    },
    async toggleGlobalThreatGraph(tenantId, optIn) {
      const tenant = tenants.find((t) => t.id === tenantId);
      if (!tenant) {
        throw new AdminApiError(`Tenant "${tenantId}" not found.`, {
          status: 404,
          code: 'NOT_FOUND',
          retryable: false,
        });
      }
      tenant.globalThreatOptIn = optIn;
      return { optIn: tenant.globalThreatOptIn };
    },
    async rotateApiKey(tenantId, keyType, env) {
      const tenant = tenants.find((t) => t.id === tenantId);
      if (!tenant) {
        throw new AdminApiError(`Tenant "${tenantId}" not found.`, {
          status: 404,
          code: 'NOT_FOUND',
          retryable: false,
        });
      }
      const list = apiKeyStore.get(tenant.id) ?? [];
      for (const k of list) {
        if (k.keyType === keyType && k.env === env && !k.revokedAt) {
          k.revokedAt = new Date().toISOString();
        }
      }
      const prefixTag = keyType === 'publishable' ? 'pub' : 'sec';
      const suffix = Math.random().toString(36).slice(2, 6);
      const next: ApiKeySummary = {
        id: `key_${prefixTag}_${env}_${Date.now()}`,
        keyType,
        env,
        keyPrefix: `fd_${prefixTag}_${env}_${suffix}`,
        label: `Rotated ${env} ${keyType} key`,
        lastUsedAt: null,
        revokedAt: null,
      };
      list.unshift(next);
      apiKeyStore.set(tenant.id, list);
      return structuredClone(next);
    },
  };
}

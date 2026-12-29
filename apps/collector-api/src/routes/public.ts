import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  AGENT_CHANNELS,
  API_ERROR_CODES,
  API_REASON_DESCRIPTIONS,
  ASN_TYPES,
  AgentChannelSchema,
  AsnTypeSchema,
  COVERAGE_GAPS,
  COVERAGE_GAP_PENALTIES,
  ClusterFeatureVectorSchema,
  CoverageGapSchema,
  DEFAULT_SIGNAL_WEIGHTS,
  FAIL_MODES,
  FROWN_HEADERS,
  FROWN_VERDICTS,
  FrownVerdictSchema,
  SIGNAL_HARD_FLOORS,
  SIGNAL_IDS,
  STEPUP_CONFIG_PROVIDERS,
  STEPUP_NODE_TYPE_MAP,
  STEPUP_PROVIDERS,
  STEPUP_REASON_CODES,
  SignalInputSchema,
  StepUpProviderSchema,
  TRIGGER_TYPES,
  TriggerTypeSchema,
  VERIFIED_AGENT_CATEGORIES,
  ZeroPiiHashesSchema,
  type AgentChannel,
  type ControlPlaneStore,
  type CoverageGap,
  type DetectionEngine,
  type FrownDecision,
  type HotStateStore,
  type RiskBreakdown,
  type SessionSnapshot,
  type SessionTokenPayload,
  type SignalId,
  type SignalInput,
  type StepUpChallengeSpec,
  type TelemetryStore,
  type VerifiedAgentInfo,
  type ZeroPiiHashes,
} from '@frown-detector/shared-types';
import {
  generateBase62,
  generateDecisionId,
  generateDeviceId,
  generatePendingToken,
  hashZeroPii,
  sha256Hex,
  signPassToken,
  signSessionToken,
  verifySessionToken,
} from '@frown-detector/shared-types/crypto';
import {
  resolveDeviceIdentity,
  selectAdaptivePowDifficulty,
  validateDeviceId,
  verifyPow,
} from '@frown-detector/detection-engine';
import {
  createPendingState,
  expirePendingState,
  resumePendingState,
  type ExtendedFlowEngine,
} from '@frown-detector/flow-engine';
import {
  AGENT_STEPUP_GENERIC_HINT,
  BASE64URL_RE,
  DEFAULT_STEPUP_POW_BITS,
  FORBIDDEN_PROTO_KEYS,
  MAGIC_LINK_AGENT_HINT,
  MAGIC_LINK_MAX_TOKEN_LEN,
  MAX_EVENT_CTX_ELAPSED_MS,
  MAX_EVENT_CTX_LEN,
  MAX_PROTO_CHECK_DEPTH,
  PASS_TOKEN_TTL_SEC,
  SESSION_TTL_SEC,
  STEPUP_RESUME_SCORES,
  TOKEN_REPLAY_TTL_SEC,
} from '../constants.js';
import {
  resolveStepUpCredential,
  resolveTenantPepper,
  type CollectorConfig,
} from '../config.js';
import type { AuditLogger } from '../logger.js';
import {
  createEdgeAuthPreHandler,
  getEdgeMetadata,
  getTransientIp,
  type ParsedEdgeMetadata,
} from '../edge-auth.js';
import { WebBotAuthVerifier } from '../web-bot-auth.js';
import {
  createApiKeyAuthPreHandler,
  getApiAuth,
  resolveTestOverrides,
} from '../api-key-auth.js';
import type { StepUpAdapterRegistry, TelegramWebhookUpdate } from '../adapters/stepup.js';
import {
  buildChallengeUiPayload,
  collectVelocityAndGtg,
  loadActiveFlowBundle,
  lookupOverrideAction,
  recordZeroPiiTelemetry,
  runShadowEvaluationIfConfigured,
} from '../helpers.js';

export interface PublicRoutesDeps {
  config: CollectorConfig;
  controlPlane: ControlPlaneStore;
  hotState: HotStateStore;
  telemetry: TelemetryStore;
  detectionEngine: DetectionEngine;
  flowEngine: ExtendedFlowEngine;
  stepUpAdapters: StepUpAdapterRegistry;
  webBotAuthVerifier?: WebBotAuthVerifier;
  audit: AuditLogger;
  now?: () => number;
}

const CollectBodySchema = z.object({
  nonce: z.string().min(8).max(128),
  powSolution: z.string().max(128).default(''),
  exp: z.number().int(),
  deviceId: z.string().optional(),
  storageState: z
    .object({
      cookie: z.string().nullable().optional(),
      localStorage: z.string().nullable().optional(),
      indexedDb: z.string().nullable().optional(),
      highUniquenessCluster: z.boolean().optional(),
    })
    .optional(),
  clusterFeatures: ClusterFeatureVectorSchema.optional(),
  signals: SignalInputSchema.partial().optional(),
  sessionId: z.string().min(8).max(128).optional(),
});

const VerifyBodySchema = z.object({
  triggerType: TriggerTypeSchema.default('form_submit'),
  token: z.string().optional(),
  deviceId: z.string().optional(),
  eventCtx: z.string().optional(),
  transientPiiHashes: ZeroPiiHashesSchema.partial().optional(),
  transientPii: z
    .object({
      phone: z.string().optional(),
      email: z.string().optional(),
    })
    .optional(),
  context: z
    .object({
      utmSource: z.string().optional(),
      utmMedium: z.string().optional(),
      utmCampaign: z.string().optional(),
      yclid: z.string().optional(),
      placement: z.string().optional(),
      agentChannel: AgentChannelSchema.optional(),
    })
    .optional(),
  honeypotFilled: z.boolean().optional(),
  signals: SignalInputSchema.partial().optional(),
  clusterFeatures: ClusterFeatureVectorSchema.optional(),
  keyEnvHint: z.string().optional(),
  testOptions: z
    .object({
      forceVerdict: z.string().optional(),
      forceScore: z.number().optional(),
    })
    .optional(),
});

const nonEmptyString = (max: number) =>
  z
    .string()
    .max(max)
    .transform((value) => (value.length > 0 ? value : undefined))
    .optional();

const DecodedEventCtxSchema = z
  .object({
    formId: nonEmptyString(128),
    elapsedMs: z.number().finite().min(0).max(MAX_EVENT_CTX_ELAPSED_MS).optional(),
    honeypotTriggered: z.boolean().optional(),
    trapClicked: z.boolean().optional(),
    utm: z
      .object({
        source: nonEmptyString(64),
        medium: nonEmptyString(64),
        campaign: nonEmptyString(128),
      })
      .strip()
      .optional(),
    yclid: nonEmptyString(128),
    triggerType: TriggerTypeSchema.optional(),
  })
  .strip();

type DecodedEventCtx = z.infer<typeof DecodedEventCtxSchema>;

function hasForbiddenProtoKey(value: unknown, depth = 0): boolean {
  if (depth > MAX_PROTO_CHECK_DEPTH || value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenProtoKey(item, depth + 1));
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return true;
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) return true;
    if (hasForbiddenProtoKey((value as Record<string, unknown>)[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

function decodeEventCtx(raw: unknown): DecodedEventCtx | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_EVENT_CTX_LEN) {
    return null;
  }
  if (!BASE64URL_RE.test(raw) || raw.length % 4 === 1) return null;

  let jsonStr: string;
  try {
    const buf = Buffer.from(raw, 'base64url');
    if (buf.toString('base64url') !== raw) return null;
    jsonStr = buf.toString('utf8');
  } catch {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonStr);
  } catch {
    return null;
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }
  if (hasForbiddenProtoKey(parsed)) {
    return null;
  }

  const validated = DecodedEventCtxSchema.safeParse(parsed);
  return validated.success ? validated.data : null;
}

function getHeaderString(
  headers: Record<string, string | string[] | undefined>,
  name: string
): string | undefined {
  const val = headers[name];
  return typeof val === 'string' ? val : undefined;
}

function compactDefined<T extends Record<string, unknown>>(obj: T): Partial<T> {
  return Object.fromEntries(
    Object.entries(obj).filter(([, value]) => value !== undefined)
  ) as Partial<T>;
}

/**
 * Additively merges two validated `DecodedEventCtx` records using spread/rest:
 * - First non-empty string field wins; later sources backfill missing keys.
 * - Boolean fraud flags (`honeypotTriggered`, `trapClicked`) latch to `true`.
 * - `elapsedMs` takes `Math.min` so benign later sources cannot hide fast submits.
 */
function mergeEventCtx(base: DecodedEventCtx, next: DecodedEventCtx): DecodedEventCtx {
  const utm =
    base.utm || next.utm
      ? { ...compactDefined(next.utm ?? {}), ...compactDefined(base.utm ?? {}) }
      : undefined;

  return {
    ...compactDefined(next),
    ...compactDefined(base),
    ...(utm && Object.keys(utm).length > 0 ? { utm } : {}),
    ...(base.honeypotTriggered || next.honeypotTriggered ? { honeypotTriggered: true } : {}),
    ...(base.trapClicked || next.trapClicked ? { trapClicked: true } : {}),
    ...(base.elapsedMs !== undefined && next.elapsedMs !== undefined
      ? { elapsedMs: Math.min(base.elapsedMs, next.elapsedMs) }
      : {}),
  };
}

/**
 * Validates all Event-Ctx sources (body + header(s), including duplicate header arrays)
 * against `DecodedEventCtxSchema` and merges them declaratively via `mergeEventCtx`.
 */
function decodeAndMergeEventCtx(sources: unknown[]): DecodedEventCtx | null {
  const decoded = sources
    .flatMap((src) => (Array.isArray(src) ? src : [src]))
    .map(decodeEventCtx)
    .filter((ctx): ctx is DecodedEventCtx => ctx !== null);

  return decoded.length > 0 ? decoded.reduce(mergeEventCtx) : null;
}

function computeConfidenceFromGaps(gaps: readonly CoverageGap[]): number {
  let penalty = 0;
  for (const gap of new Set(gaps)) {
    penalty += COVERAGE_GAP_PENALTIES[gap] ?? 0;
  }
  return Number(Math.max(0, Math.min(1, 1 - penalty)).toFixed(4));
}

const ResumeChallengeBodySchema = z.object({
  pendingToken: z.string().min(8).max(128),
  provider: StepUpProviderSchema.optional(),
  providerResponse: z.record(z.unknown()).default({}),
});

const MagicLinkConfirmBodySchema = z.object({
  token: z.string().min(16).max(MAGIC_LINK_MAX_TOKEN_LEN),
});

function isAgentAssistedChannel(
  verifiedAgent: VerifiedAgentInfo | undefined,
  agentChannel: AgentChannel | undefined
): boolean {
  return Boolean(
    verifiedAgent?.verified &&
      verifiedAgent.category === VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT
  ) ||
    agentChannel === AGENT_CHANNELS.WEBMCP ||
    agentChannel === AGENT_CHANNELS.MCP;
}

export function registerPublicRoutes(
  app: FastifyInstance,
  deps: PublicRoutesDeps
): void {
  const {
    config,
    controlPlane,
    hotState,
    telemetry,
    detectionEngine,
    flowEngine,
    stepUpAdapters,
    webBotAuthVerifier,
    audit,
  } = deps;
  const nowFn = deps.now ?? Date.now;

  const resolveVerifiedAgent = async (
    headers: Record<string, string | string[] | undefined>,
    edge: ParsedEdgeMetadata,
    allowedOrigins?: readonly string[]
  ): Promise<VerifiedAgentInfo | undefined> => {
    if (webBotAuthVerifier && WebBotAuthVerifier.hasSignatureHeaders(headers)) {
      const wbaResult = await webBotAuthVerifier.verifyRequest(
        headers,
        hotState,
        allowedOrigins ? { allowedOrigins } : undefined
      );
      if (wbaResult.verified && wbaResult.agent) {
        return wbaResult.agent;
      }
    }
    return edge.verifiedAgent;
  };

  const edgeAuth = createEdgeAuthPreHandler(config, audit, nowFn);
  const pubKeyAuth = createApiKeyAuthPreHandler(controlPlane, audit, {
    allowedTypes: ['publishable'],
    enforceOriginForPublishable: true,
  });
  const secKeyAuth = createApiKeyAuthPreHandler(controlPlane, audit, {
    allowedTypes: ['secret'],
    enforceOriginForPublishable: false,
  });
  const pubOrSecAuth = createApiKeyAuthPreHandler(controlPlane, audit, {
    allowedTypes: ['publishable', 'secret'],
    enforceOriginForPublishable: true,
  });

  // -------------------------------------------------------------------------
  // Health & Readiness (no edge/API key required for LB probes)
  // -------------------------------------------------------------------------
  app.get('/healthz', async () => ({
    status: 'ok',
    service: 'collector-api',
    ts: new Date(nowFn()).toISOString(),
  }));

  app.get('/readyz', async (_req, reply) => {
    try {
      await controlPlane.listAgencies();
      return {
        status: 'ready',
        service: 'collector-api',
        ts: new Date(nowFn()).toISOString(),
      };
    } catch {
      return reply.code(503).send({
        status: 'not_ready',
        service: 'collector-api',
      });
    }
  });

  // -------------------------------------------------------------------------
  // GET /v1/challenge — Adaptive PoW nonce bound to projectId+ja4+uaHash
  // -------------------------------------------------------------------------
  app.get(
    '/v1/challenge',
    { preHandler: [edgeAuth, pubKeyAuth] },
    async (request) => {
      const auth = getApiAuth(request)!;
      const edge = getEdgeMetadata(request);
      const nowMs = nowFn();
      const userAgent =
        typeof request.headers['user-agent'] === 'string'
          ? request.headers['user-agent']
          : '';
      const ja4Hash = sha256Hex(edge.ja4 ?? '');
      const uaHash = sha256Hex(userAgent);

      // Mild adaptive hint from passive transport layer (never penalize mobile_cgnat)
      let hintScore = 0;
      if (edge.asnType === 'datacenter') hintScore += 30;
      if (!edge.ja4) hintScore += 10;
      const difficulty = selectAdaptivePowDifficulty(hintScore, {
        minBits: 14,
        maxBits: 20,
      });

      const nonce = generateBase62(24);
      const ttlSec = 120;
      const exp = Math.floor(nowMs / 1000) + ttlSec;

      await hotState.setNonce(
        auth.project.id,
        nonce,
        { ja4: ja4Hash, uaHash, diff: difficulty },
        ttlSec
      );

      const cookies = (request as { cookies?: Record<string, string | undefined> }).cookies;
      const existingDid = cookies?.fd_did;
      const issuedDid = existingDid && validateDeviceId(existingDid) ? existingDid : generateDeviceId();

      return {
        nonce,
        difficulty,
        serverTs: nowMs,
        exp,
        ja4Hash,
        uaHash,
        issuedDid,
      };
    }
  );

  // -------------------------------------------------------------------------
  // POST /v1/collect — Atomic nonce consume + PoW verify + DetectionEngine
  // -------------------------------------------------------------------------
  app.post(
    '/v1/collect',
    { preHandler: [edgeAuth, pubKeyAuth] },
    async (request, reply) => {
      const parsed = CollectBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: API_ERROR_CODES.INVALID_PAYLOAD });
      }
      const body = parsed.data;
      const auth = getApiAuth(request)!;
      const edge = getEdgeMetadata(request);
      const nowMs = nowFn();

      const userAgent = getHeaderString(request.headers, FROWN_HEADERS.USER_AGENT) ?? '';
      const ja4Hash = sha256Hex(edge.ja4 ?? '');
      const uaHash = sha256Hex(userAgent);

      // Atomic single-use nonce consumption (prevents concurrent replay races)
      const consumed = await hotState.consumeNonce(auth.project.id, body.nonce);
      if (!consumed) {
        return reply.code(409).send({
          error: API_ERROR_CODES.NONCE_REPLAY_OR_INVALID,
          code: SIGNAL_IDS.POW_TOKEN_REPLAY,
        });
      }

      const nowSec = Math.floor(nowMs / 1000);
      const bindingMatches = consumed.ja4 === ja4Hash && consumed.uaHash === uaHash;
      const powCheck = bindingMatches
        ? verifyPow({
            projectId: auth.project.id,
            nonce: body.nonce,
            ja4Hash: consumed.ja4,
            uaHash: consumed.uaHash,
            exp: body.exp,
            difficultyBits: consumed.diff,
            solution: body.powSolution,
            nowSec,
          })
        : { valid: false, reason: API_REASON_DESCRIPTIONS.BINDING_MISMATCH };

      const powExpired = body.exp * 1000 < nowMs;
      const powValid = powCheck.valid && !powExpired;

      const tenantPepper = resolveTenantPepper(config, auth.tenant.tenantHmacPepperRef);
      const clusterId = detectionEngine.computeClusterId(
        body.clusterFeatures ?? {
          ja4Family: edge.ja4?.split('_')[0],
        },
        tenantPepper
      );

      let clusterMappedDeviceId: string | null = null;
      try {
        clusterMappedDeviceId = await hotState.getClusterDeviceMap(clusterId);
      } catch {
        // Non-fatal
      }

      const identity = resolveDeviceIdentity({
        cookie: body.storageState?.cookie ?? body.deviceId ?? undefined,
        localStorage: body.storageState?.localStorage ?? undefined,
        indexedDb: body.storageState?.indexedDb ?? undefined,
        clusterMappedDeviceId: clusterMappedDeviceId ?? undefined,
        highUniquenessCluster: body.storageState?.highUniquenessCluster ?? false,
      });

      const deviceId = identity.deviceId ?? generateDeviceId();
      const expectedOrigins = auth.project.cnameHost
        ? [...auth.project.allowedOrigins, `https://${auth.project.cnameHost}`]
        : auth.project.allowedOrigins;
      const verifiedAgent = await resolveVerifiedAgent(request.headers, edge, expectedOrigins);
      const agentChannel = body.signals?.agentChannel;
      const agentAssisted = isAgentAssistedChannel(verifiedAgent, agentChannel);

      const { verifiedAgent: _edgeVerifiedAgentObj, verifiedAgentName: edgeVerifiedAgentName, ...edgeHeaderFields } = edge;
      const { verifiedAgent: _untrustedBodyEdgeAgent, ...safeBodyEdge } = body.signals?.edge ?? {};
      const signalInput: SignalInput = {
        ...body.signals,
        // Never trust caller-supplied verifiedAgent flags in request body
        verifiedAgent,
        ...(agentChannel ? { agentChannel } : {}),
        userAgent: body.signals?.userAgent ?? userAgent,
        triggerType: TRIGGER_TYPES.PAGE_LOAD,
        edge: {
          ...safeBodyEdge,
          // Signed Go ingress edge headers strictly override untrusted body.signals.edge fields
          ...compactDefined(edgeHeaderFields),
          ...(edgeVerifiedAgentName ? { verifiedAgent: edgeVerifiedAgentName } : {}),
        },
        pow: {
          ...body.signals?.pow,
          required: true,
          valid: powValid,
          timedOut: powExpired,
          difficultyBits: consumed.diff,
        },
      };

      const breakdown = detectionEngine.evaluate(signalInput);

      const sessionId = body.sessionId ?? `fds_${generateBase62(22)}`;
      const sessionTtlSec = SESSION_TTL_SEC;

      try {
        await hotState.setSession(
          sessionId,
          {
            did: deviceId,
            cls: clusterId,
            score: breakdown.riskScore,
            gaps: breakdown.coverageGaps,
            geoRegion: edge.geoRegion ?? '',
            asnType: edge.asnType ?? ASN_TYPES.UNKNOWN,
            updatedAtMs: nowMs,
            reasonCodes: breakdown.reasonCodes,
            confidence: breakdown.confidence,
            ...(edge.ja4 ? { ja4Family: edge.ja4.split('_')[0] } : {}),
            ...(edge.tcpRttUs !== undefined ? { tcpRttUs: edge.tcpRttUs } : {}),
            ...(edge.tlsRttUs !== undefined ? { tlsRttUs: edge.tlsRttUs } : {}),
            ...(edge.asn !== undefined ? { asn: edge.asn } : {}),
            ...(edge.geoCc ? { geoCc: edge.geoCc } : {}),
          },
          sessionTtlSec
        );
        await hotState.setClusterDeviceMap(clusterId, deviceId);
      } catch {
        // Graceful degradation if hot store momentarily unavailable
      }

      const sessionToken = signSessionToken(config.sessionTokenSecret, {
        sessionId,
        projectId: auth.project.id,
        deviceId,
        clusterId,
        riskScore: breakdown.riskScore,
        iat: nowSec,
        exp: nowSec + sessionTtlSec,
      });

      return {
        sessionToken,
        sessionId,
        deviceId,
        clusterId,
        powValid,
        riskScore: breakdown.riskScore,
        confidence: breakdown.confidence,
        reasonCodes: breakdown.reasonCodes,
        coverageGaps: breakdown.coverageGaps,
        needsStorageRepair: identity.needsRepair,
        ...(verifiedAgent ? { verifiedAgent } : {}),
        ...(agentAssisted ? { agentAssisted: true } : {}),
        clientDirectives: {
          metrikaVisitParams: {
            fd_did: deviceId,
            fd_risk: Math.round(breakdown.riskScore),
          },
        },
      };
    }
  );

  // -------------------------------------------------------------------------
  // POST /v1/verify — S2S fd_sec_* check + DAG + Shadow-Mode + Zero-PII
  // -------------------------------------------------------------------------
  app.post(
    '/v1/verify',
    { preHandler: [edgeAuth, secKeyAuth] },
    async (request, reply) => {
      const startMs = nowFn();
      const parsed = VerifyBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: API_ERROR_CODES.INVALID_PAYLOAD });
      }
      const body = parsed.data;
      const auth = getApiAuth(request)!;
      const edge = getEdgeMetadata(request);
      const nowMs = nowFn();
      const nowIso = new Date(nowMs).toISOString();

      // Resolve Layer 0 agent identity: prefer cryptographic RFC 9421 verification,
      // then fall back to HMAC-signed Go edge X-FD-Verified-Agent* headers.
      const expectedOrigins = auth.project.cnameHost
        ? [...auth.project.allowedOrigins, `https://${auth.project.cnameHost}`]
        : auth.project.allowedOrigins;
      const verifiedAgent = await resolveVerifiedAgent(request.headers, edge, expectedOrigins);
      const ctxAgentChannel = body.context?.agentChannel;
      const sigAgentChannel = body.signals?.agentChannel;
      const agentChannel =
        sigAgentChannel === AGENT_CHANNELS.MCP || sigAgentChannel === AGENT_CHANNELS.WEBMCP
          ? sigAgentChannel
          : ctxAgentChannel ?? sigAgentChannel;
      const agentAssisted = isAgentAssistedChannel(verifiedAgent, agentChannel);

      // STRICT live-key test-override protection
      const testOverride = resolveTestOverrides(request, auth, audit, body.testOptions);

      // Decode & additively merge body.eventCtx and X-FD-Event-Ctx header(s)
      // (malformed/oversized/proto-polluted entries safely ignored; Node/Fastify folds
      // duplicate headers with ", ", and base64url never contains commas).
      const rawEventCtxHeader = request.headers[FROWN_HEADERS.EVENT_CTX];
      const headerEventCtxParts = Array.isArray(rawEventCtxHeader)
        ? rawEventCtxHeader.flatMap((h) => h.split(',').map((s) => s.trim()))
        : typeof rawEventCtxHeader === 'string'
          ? rawEventCtxHeader.split(',').map((s) => s.trim())
          : [];
      const decodedEventCtx = decodeAndMergeEventCtx([
        body.eventCtx,
        ...headerEventCtxParts,
      ]);
      const nonEmptyStr = (v: string | undefined): string | undefined =>
        v !== undefined && v.length > 0 ? v : undefined;
      const effectiveUtmSource =
        nonEmptyStr(body.context?.utmSource) ?? nonEmptyStr(decodedEventCtx?.utm?.source);
      const effectiveUtmMedium =
        nonEmptyStr(body.context?.utmMedium) ?? nonEmptyStr(decodedEventCtx?.utm?.medium);
      const effectiveUtmCampaign =
        nonEmptyStr(body.context?.utmCampaign) ?? nonEmptyStr(decodedEventCtx?.utm?.campaign);
      const effectiveYclid =
        nonEmptyStr(body.context?.yclid) ?? nonEmptyStr(decodedEventCtx?.yclid);
      const rawBodyObj =
        request.body && typeof request.body === 'object'
          ? (request.body as Record<string, unknown>)
          : undefined;
      const effectiveTriggerType =
        rawBodyObj?.triggerType !== undefined
          ? body.triggerType
          : (decodedEventCtx?.triggerType ?? body.triggerType);

      // Isolate S2S client-backend transport hop from visitor fingerprints:
      // never derive clusterId or IP/subnet hashes from /v1/verify's HTTP hop `edge`.
      const tenantPepper = resolveTenantPepper(config, auth.tenant.tenantHmacPepperRef);
      const rawClusterId = detectionEngine.computeClusterId(
        body.clusterFeatures ??
          (body.signals?.edge?.ja4
            ? { ja4Family: body.signals.edge.ja4.split('_')[0] }
            : {}),
        tenantPepper
      );

      // RAM-only transient PII hashing (raw phone/email immediately discarded)
      let transientPhone = body.transientPii?.phone;
      let transientEmail = body.transientPii?.email;

      const computedHashes = hashZeroPii({
        phone: transientPhone,
        email: transientEmail,
        utmCampaign: effectiveUtmCampaign,
        placement: body.context?.placement,
        rawClusterId,
        tenantPepper,
        globalPepper: auth.tenant.globalThreatOptIn ? config.globalPepper : undefined,
      });
      // Immediately clear raw email ref; phone kept strictly in local RAM var only for optional FlashCall init
      transientEmail = undefined;

      const hashes: ZeroPiiHashes = {
        ...body.transientPiiHashes,
        ...computedHashes,
        ipHmac: computedHashes.ipHmac ?? body.transientPiiHashes?.ipHmac,
        ipSubnetHmac: computedHashes.ipSubnetHmac ?? body.transientPiiHashes?.ipSubnetHmac,
      };

      try {
        const headerToken = getHeaderString(request.headers, FROWN_HEADERS.TOKEN);
        const headerDid = getHeaderString(request.headers, FROWN_HEADERS.DEVICE_ID);

        const trimmedBodyToken =
          typeof body.token === 'string' && body.token.trim().length > 0
            ? body.token.trim()
            : undefined;
        const trimmedHeaderToken =
          typeof headerToken === 'string' && headerToken.trim().length > 0
            ? headerToken.trim()
            : undefined;
        const token = trimmedBodyToken ?? trimmedHeaderToken;

        let sessionSnapshot: SessionSnapshot | null = null;
        let verifiedToken: SessionTokenPayload | null = null;
        let tokenValid = false;
        let tokenReplayed = false;
        let tokenDid: string | undefined;
        let tokenCls: string | undefined;

        if (token) {
          const verified = verifySessionToken(config.sessionTokenSecret, token, nowMs);
          if (verified && verified.projectId === auth.project.id) {
            tokenValid = true;
            verifiedToken = verified;
            tokenDid = verified.deviceId;
            tokenCls = verified.clusterId;
            try {
              const isFresh = await hotState.claimTokenReplay(sha256Hex(token), TOKEN_REPLAY_TTL_SEC);
              if (!isFresh) {
                tokenReplayed = true;
              }
              sessionSnapshot = await hotState.getSession(verified.sessionId);
            } catch {
              // Redis outage handled cleanly below; verifiedToken.riskScore remains as fallback
            }
          }
        }

        // Trust cryptographically verified tokenDid ahead of caller-supplied deviceId/header
        const candidateDid = tokenDid ?? body.deviceId ?? headerDid;
        const deviceId =
          candidateDid && validateDeviceId(candidateDid)
            ? candidateDid
            : generateDeviceId();
        const clusterId = tokenCls ?? sessionSnapshot?.cls ?? rawClusterId;

        const { redisDown, velocity, velocityCounts, globalThreat } =
          await collectVelocityAndGtg({
            hotState,
            tenant: auth.tenant,
            deviceId,
            clusterId,
            hashes,
            nowMs,
            projectId: auth.project.id,
            verifiedAgentName: verifiedAgent?.verified ? verifiedAgent.name : undefined,
            agentAssisted,
          });

        const overrideAction = await lookupOverrideAction(
          controlPlane,
          hotState,
          auth.tenant.id,
          auth.project.id,
          { deviceId, clusterId, ipSubnetHmac: hashes.ipSubnetHmac }
        );

        const userAgent = getHeaderString(request.headers, FROWN_HEADERS.USER_AGENT);

        // Additive-only fraud signals from X-FD-Event-Ctx (never downgrade server truth)
        const honeypotFilled =
          body.honeypotFilled === true ||
          body.signals?.deception?.honeypotFilled === true ||
          decodedEventCtx?.honeypotTriggered === true;
        const hiddenLinkTrapClicked =
          body.signals?.deception?.hiddenLinkTrapClicked === true ||
          decodedEventCtx?.trapClicked === true;
        const behaviorInput =
          decodedEventCtx?.elapsedMs !== undefined && body.signals?.behavior?.elapsedMs === undefined
            ? { ...body.signals?.behavior, elapsedMs: decodedEventCtx.elapsedMs }
            : body.signals?.behavior;

        const hasVisitorGeo = Boolean(body.signals?.edge?.geoRegion);
        const powInput: SignalInput['pow'] = token
          ? {
              ...body.signals?.pow,
              required: true,
              valid: tokenValid,
              ...(tokenReplayed ? { replayed: true } : {}),
            }
          : {
              ...body.signals?.pow,
              required: false,
              tokenMissing: true,
              ...(auth.project.failMode === FAIL_MODES.FAIL_CLOSED
                ? { scriptStripped: true }
                : {}),
            };

        const signalInput: SignalInput = {
          ...body.signals,
          // Never trust caller-supplied verifiedAgent flags in request body
          verifiedAgent,
          ...(agentChannel ? { agentChannel } : {}),
          userAgent: body.signals?.userAgent ?? userAgent,
          triggerType: effectiveTriggerType,
          // Never attribute S2S client-backend `edge` headers to the visitor.
          ...(body.signals?.edge ? { edge: body.signals.edge } : {}),
          ...(behaviorInput ? { behavior: behaviorInput } : {}),
          deception: {
            ...body.signals?.deception,
            ...(honeypotFilled ? { honeypotFilled: true } : {}),
            ...(hiddenLinkTrapClicked ? { hiddenLinkTrapClicked: true } : {}),
          },
          pow: powInput,
          session: {
            ...body.signals?.session,
            ...(hasVisitorGeo
              ? {
                  previousGeoRegion:
                    sessionSnapshot?.geoRegion || body.signals?.session?.previousGeoRegion,
                  previousGeoAtMs:
                    sessionSnapshot?.updatedAtMs ?? body.signals?.session?.previousGeoAtMs,
                }
              : {}),
            currentAtMs: nowMs,
            redisDown,
          },
          velocity: {
            ...body.signals?.velocity,
            ...velocity,
          },
          globalThreat: {
            ...body.signals?.globalThreat,
            ...globalThreat,
          },
        };

        const verifyBreakdown = detectionEngine.evaluate(signalInput);

        // Under fail_open, missing token adds `script_blocked` coverage gap without SCRIPT_STRIPPED_MISSING.
        let effectiveBreakdown: RiskBreakdown = verifyBreakdown;
        // When /v1/collect already captured a real visitor JA4, don't penalize S2S /v1/verify
        // with a false `ingress_ja4_missing` gap just because client-backend `edge` is excluded.
        if (
          tokenValid &&
          Boolean(sessionSnapshot?.ja4Family) &&
          !body.signals?.edge?.ja4 &&
          effectiveBreakdown.coverageGaps.includes(COVERAGE_GAPS.INGRESS_JA4_MISSING)
        ) {
          const coverageGaps = effectiveBreakdown.coverageGaps.filter(
            (g) => g !== COVERAGE_GAPS.INGRESS_JA4_MISSING
          );
          effectiveBreakdown = {
            ...effectiveBreakdown,
            coverageGaps,
            confidence: computeConfidenceFromGaps(coverageGaps),
          };
        }
        if (
          !token &&
          auth.project.failMode === FAIL_MODES.FAIL_OPEN &&
          !verifyBreakdown.coverageGaps.includes(COVERAGE_GAPS.SCRIPT_BLOCKED)
        ) {
          const coverageGaps: CoverageGap[] = [
            ...effectiveBreakdown.coverageGaps,
            COVERAGE_GAPS.SCRIPT_BLOCKED,
          ];
          effectiveBreakdown = {
            ...effectiveBreakdown,
            coverageGaps,
            confidence: computeConfidenceFromGaps(coverageGaps),
          };
        }

        // Carry over /v1/collect visitor risk (falling back to signed verifiedToken.riskScore if Redis evicted the session)
        const sanitizeScore = (v: number | undefined): number | undefined =>
          typeof v === 'number' && Number.isFinite(v)
            ? Math.max(0, Math.min(100, v))
            : undefined;
        const carriedScore = tokenValid
          ? (sanitizeScore(sessionSnapshot?.score) ?? sanitizeScore(verifiedToken?.riskScore) ?? 0)
          : 0;
        const hasSessionCarryOver =
          tokenValid &&
          (carriedScore > 0 ||
            Boolean(sessionSnapshot?.reasonCodes?.length) ||
            Boolean(sessionSnapshot?.gaps?.length));

        if (hasSessionCarryOver) {
          const sessionReasons = sessionSnapshot?.reasonCodes ?? [];
          const sessionReasonSet = new Set(sessionReasons);
          const verifySignalMap = new Map(
            effectiveBreakdown.signals
              .filter((s) => s.triggered)
              .map((s) => [s.signalId, s] as const)
          );
          const getSignalImpact = (code: string): { impact: number; delta: number } => {
            const live = verifySignalMap.get(code);
            if (live) {
              const delta = Number.isFinite(live.scoreDelta) ? live.scoreDelta : 0;
              const floor =
                live.hardFloor !== undefined && Number.isFinite(live.hardFloor)
                  ? live.hardFloor
                  : 0;
              return { impact: Math.max(floor, delta), delta };
            }
            const delta = DEFAULT_SIGNAL_WEIGHTS[code as SignalId] ?? 0;
            const floor = SIGNAL_HARD_FLOORS[code as SignalId] ?? 0;
            return { impact: Math.max(floor, delta), delta };
          };
          const mergedReasonCodes = Array.from(
            new Set([...sessionReasons, ...effectiveBreakdown.reasonCodes])
          ).sort((a, b) => {
            const ia = getSignalImpact(a);
            const ib = getSignalImpact(b);
            if (ib.impact !== ia.impact) return ib.impact - ia.impact;
            if (ib.delta !== ia.delta) return ib.delta - ia.delta;
            return a.localeCompare(b);
          });

          const sessionGaps = (sessionSnapshot?.gaps ?? []).filter((g): g is CoverageGap =>
            CoverageGapSchema.safeParse(g).success
          );
          const mergedCoverageGaps = Array.from(
            new Set([...sessionGaps, ...effectiveBreakdown.coverageGaps])
          );

          let nonDuplicateVerifyDelta = 0;
          let maxHardFloor = 0;
          for (const sig of effectiveBreakdown.signals) {
            if (!sig.triggered) continue;
            if (!sessionReasonSet.has(sig.signalId)) {
              nonDuplicateVerifyDelta += Number.isFinite(sig.scoreDelta) ? sig.scoreDelta : 0;
            }
            if (
              sig.hardFloor !== undefined &&
              Number.isFinite(sig.hardFloor) &&
              sig.hardFloor > maxHardFloor
            ) {
              maxHardFloor = sig.hardFloor;
            }
          }

          const mergedScore = Math.min(
            100,
            Math.max(0, Math.max(maxHardFloor, carriedScore + nonDuplicateVerifyDelta))
          );
          const rawSessionConfidence = sessionSnapshot?.confidence;
          const sessionConfidence =
            typeof rawSessionConfidence === 'number' && Number.isFinite(rawSessionConfidence)
              ? Math.max(0, Math.min(1, rawSessionConfidence))
              : 1;
          const mergedConfidence = Math.min(
            sessionConfidence,
            effectiveBreakdown.confidence
          );

          effectiveBreakdown = {
            ...effectiveBreakdown,
            riskScore: mergedScore,
            confidence: mergedConfidence,
            reasonCodes: mergedReasonCodes,
            coverageGaps: mergedCoverageGaps,
          };
        }

        const breakdown: RiskBreakdown =
          testOverride.applied && testOverride.score !== undefined
            ? { ...effectiveBreakdown, riskScore: testOverride.score }
            : effectiveBreakdown;

        const decisionId = generateDecisionId(nowMs);
        const activeFlow = await loadActiveFlowBundle(controlPlane, auth.project);

        const flowCtx = {
          decisionId,
          deviceId,
          clusterId,
          flowVersionId: activeFlow.flowVersionId,
          breakdown,
          isShadowEval: false,
          overrideAction,
          globalThreat: {
            clusterFraudScore: globalThreat.clusterFraudScore,
            clusterTenantsCount: globalThreat.clusterTenantsCount,
            phoneCrossTenantCount: globalThreat.phoneCrossTenantCount,
          },
          velocityCounts,
          attribution: {
            utmSource: effectiveUtmSource,
            utmMedium: effectiveUtmMedium,
            utmCampaign: effectiveUtmCampaign,
            yclid: effectiveYclid,
            placement: body.context?.placement,
          },
          payloadIntegrity: {
            missingFdToken: !token,
          },
          payloadHashes: hashes,
          avgCpaRub: auth.project.avgCpaRub,
          ...(verifiedAgent ? { verifiedAgent } : {}),
          ...(agentAssisted ? { agentAssisted: true } : {}),
          ...(agentChannel ? { agentChannel } : {}),
        };

        const pendingTokenCandidate = generatePendingToken();
        const flowResult = flowEngine.evaluate(activeFlow.graph, flowCtx, {
          passTokenSecret: config.passTokenSecret,
          projectId: auth.project.id,
          pendingToken: pendingTokenCandidate,
          nowMs,
        });

        let finalVerdict = flowResult.verdict;
        let finalAllowPixel = flowResult.allowPixel;
        let finalPassToken = flowResult.passToken;
        let challengeSpec: StepUpChallengeSpec | undefined = flowResult.challenge;

        // Apply deterministic test override ONLY when key env === 'test'
        if (testOverride.applied && testOverride.verdict) {
          const parsedVerdict = FrownVerdictSchema.parse(testOverride.verdict);
          finalVerdict = parsedVerdict;
          finalAllowPixel = parsedVerdict === FROWN_VERDICTS.ALLOW;
          if (finalAllowPixel && !finalPassToken) {
            const nowSec = Math.floor(nowMs / 1000);
            finalPassToken = signPassToken(config.passTokenSecret, {
              decisionId,
              deviceId,
              projectId: auth.project.id,
              allowPixel: true,
              iat: nowSec,
              exp: nowSec + PASS_TOKEN_TTL_SEC,
            });
          } else if (!finalAllowPixel) {
            finalPassToken = undefined;
          }
          if (parsedVerdict !== FROWN_VERDICTS.CHALLENGE) {
            challengeSpec = undefined;
          }
        }

        // Persist single-use zero-PII pending state if a step-up node was hit
        if (
          finalVerdict === FROWN_VERDICTS.CHALLENGE &&
          flowResult.pendingStepUp &&
          !testOverride.verdict
        ) {
          // Ensure every value passed to createPendingState is a strict hex digest
          // (edge headers / hmacSha256Base64Url may supply base64url HMACs)
          const pendingHashes: ZeroPiiHashes = { ...hashes };
          for (const [k, v] of Object.entries(pendingHashes) as Array<
            [keyof ZeroPiiHashes, string | undefined]
          >) {
            if (v === undefined) continue;
            const isShort =
              k === 'phoneHmacShort' || k === 'utmCampaignHash' || k === 'placementHash';
            const validHex = isShort
              ? /^[0-9a-f]{8,16}$/i.test(v)
              : /^[0-9a-f]{16,128}$/i.test(v);
            if (!validHex) {
              const digest = sha256Hex(v);
              pendingHashes[k] = isShort ? digest.slice(0, 16) : digest;
            }
          }

          const state = await createPendingState(hotState, {
            pendingToken: pendingTokenCandidate,
            projectId: auth.project.id,
            tenantId: auth.tenant.id,
            flowVersionId: activeFlow.flowVersionId,
            nodeId: flowResult.pendingStepUp.nodeId,
            deviceId,
            clusterId,
            decisionId,
            executedNodeIds: flowResult.executedNodeIds,
            payloadHashes: pendingHashes,
            ttlSec: flowResult.pendingStepUp.ttlSec,
            nowMs,
            ...(agentAssisted ? { agentAssisted: true } : {}),
            ...(verifiedAgent ? { verifiedAgent } : {}),
          });

          const uiPayload = await buildChallengeUiPayload({
            controlPlane,
            config,
            stepUpAdapters,
            tenant: auth.tenant,
            pendingToken: state.pendingToken,
            provider: flowResult.pendingStepUp.provider,
            nodeConfig: flowResult.pendingStepUp.config,
            projectId: auth.project.id,
            nowMs,
            ttlSec: flowResult.pendingStepUp.ttlSec,
            transientPhone,
          });

          const isMagicLink = flowResult.pendingStepUp.provider === STEPUP_PROVIDERS.MAGIC_LINK;
          const confirmationUrl =
            typeof uiPayload.confirmationUrl === 'string'
              ? uiPayload.confirmationUrl
              : undefined;
          const agentHint =
            typeof uiPayload.agentHint === 'string'
              ? uiPayload.agentHint
              : agentAssisted
                ? isMagicLink
                  ? MAGIC_LINK_AGENT_HINT
                  : AGENT_STEPUP_GENERIC_HINT
                : undefined;

          challengeSpec = {
            pendingToken: state.pendingToken,
            provider: flowResult.pendingStepUp.provider,
            expiresAt: state.expiresAt,
            uiPayload,
            ...(isMagicLink || agentAssisted
              ? { confirmationChannel: flowResult.pendingStepUp.provider }
              : {}),
            ...(confirmationUrl ? { confirmationUrl } : {}),
            ...(agentHint ? { agentHint } : {}),
          };
        }

        // Agent-Safe Pixel Hygiene Guard: NEVER fire conversion pixels or issue passTokens
        // for verified bots/crawlers/agents or agent-assisted submissions.
        if (verifiedAgent?.verified === true || agentAssisted) {
          finalAllowPixel = false;
          finalPassToken = undefined;
        }

        const latencyMs = Math.max(0, nowFn() - startMs);
        const parsedSessionAsnType = sessionSnapshot?.asnType
          ? AsnTypeSchema.safeParse(sessionSnapshot.asnType)
          : null;
        const telemetryAsn = sessionSnapshot?.asn ?? body.signals?.edge?.asn ?? 0;
        const telemetryAsnType =
          (parsedSessionAsnType?.success && parsedSessionAsnType.data !== ASN_TYPES.UNKNOWN
            ? parsedSessionAsnType.data
            : undefined) ??
          body.signals?.edge?.asnType ??
          ASN_TYPES.UNKNOWN;
        const telemetryGeoCc = sessionSnapshot?.geoCc || body.signals?.edge?.geoCc || '';
        const telemetryGeoRegion =
          sessionSnapshot?.geoRegion || body.signals?.edge?.geoRegion || '';
        const telemetryJa4Family =
          sessionSnapshot?.ja4Family || body.signals?.edge?.ja4?.split('_')[0] || '';
        const telemetryTcpRttUs =
          sessionSnapshot?.tcpRttUs ?? body.signals?.edge?.tcpRttUs ?? 0;
        const telemetryTlsRttUs =
          sessionSnapshot?.tlsRttUs ?? body.signals?.edge?.tlsRttUs ?? 0;

        await recordZeroPiiTelemetry({
          telemetry,
          tenant: auth.tenant,
          project: auth.project,
          decisionId,
          deviceId,
          clusterId,
          triggerType: effectiveTriggerType,
          flowVersionId: activeFlow.flowVersionId,
          isShadowEval: false,
          result: { ...flowResult, verdict: finalVerdict, allowPixel: finalAllowPixel },
          breakdown,
          asn: telemetryAsn,
          asnType: telemetryAsnType,
          geoCc: telemetryGeoCc,
          geoRegion: telemetryGeoRegion,
          ja4Family: telemetryJa4Family,
          tcpRttUs: telemetryTcpRttUs,
          tlsRttUs: telemetryTlsRttUs,
          utmSource: effectiveUtmSource,
          utmMedium: effectiveUtmMedium,
          hashes,
          latencyMs,
          nowIso,
        });

        // Parallel Shadow-Mode dry run (zero side effects!)
        await runShadowEvaluationIfConfigured({
          controlPlane,
          telemetry,
          flowEngine,
          tenant: auth.tenant,
          project: auth.project,
          decisionId,
          deviceId,
          clusterId,
          triggerType: effectiveTriggerType,
          flowCtx,
          breakdown,
          asn: telemetryAsn,
          asnType: telemetryAsnType,
          geoCc: telemetryGeoCc,
          geoRegion: telemetryGeoRegion,
          ja4Family: telemetryJa4Family,
          tcpRttUs: telemetryTcpRttUs,
          tlsRttUs: telemetryTlsRttUs,
          utmSource: effectiveUtmSource,
          utmMedium: effectiveUtmMedium,
          hashes,
          latencyMs,
          nowIso,
        });

        const decision: FrownDecision = {
          decisionId,
          deviceId,
          clusterId,
          verdict: finalVerdict,
          riskScore: Math.round(breakdown.riskScore),
          confidence: breakdown.confidence,
          reasonCodes: breakdown.reasonCodes,
          coverageGaps: breakdown.coverageGaps,
          allowPixel: finalAllowPixel,
          ...(finalPassToken ? { passToken: finalPassToken } : {}),
          ...(challengeSpec ? { challenge: challengeSpec } : {}),
          clientDirectives: flowResult.clientDirectives,
          ...(redisDown ? { degraded: true } : {}),
          flowVersion: activeFlow.version,
          executedNodeIds: flowResult.executedNodeIds,
          ...(verifiedAgent ? { verifiedAgent } : {}),
          ...(agentAssisted ? { agentAssisted: true } : {}),
        };

        return decision;
      } finally {
        transientPhone = undefined;
      }
    }
  );

  // -------------------------------------------------------------------------
  // POST /v1/challenge/resume — Atomic single-use pendingToken resume
  // -------------------------------------------------------------------------
  app.post(
    '/v1/challenge/resume',
    { preHandler: [edgeAuth, pubOrSecAuth] },
    async (request, reply) => {
      const startMs = nowFn();
      const parsed = ResumeChallengeBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: API_ERROR_CODES.INVALID_PAYLOAD });
      }
      const body = parsed.data;
      const auth = getApiAuth(request)!;
      const edge = getEdgeMetadata(request);
      const transientIp = getTransientIp(request); // WeakMap RAM only!
      const nowMs = nowFn();
      const nowIso = new Date(nowMs).toISOString();

      // Guard cross-project probing before atomic consume (does NOT consume foreign tokens)
      const preview = await hotState.getPending(body.pendingToken);
      if (!preview) {
        return reply.code(409).send({ error: API_ERROR_CODES.PENDING_NOT_FOUND_OR_CONSUMED });
      }
      if (preview.projectId !== auth.project.id || preview.tenantId !== auth.tenant.id) {
        return reply.code(403).send({ error: API_ERROR_CODES.FORBIDDEN });
      }

      // Atomically consume pendingToken BEFORE invoking external step-up adapters
      // so concurrent race requests cannot amplify external API calls/costs.
      const state = await hotState.consumePending(body.pendingToken);
      if (!state) {
        return reply.code(409).send({ error: API_ERROR_CODES.PENDING_NOT_FOUND_OR_CONSUMED });
      }
      if (state.projectId !== auth.project.id || state.tenantId !== auth.tenant.id) {
        return reply.code(403).send({ error: API_ERROR_CODES.FORBIDDEN });
      }

      const flowVersion = await controlPlane.getFlowVersion(state.flowVersionId);
      const graph = flowVersion
        ? flowVersion.graphJson
        : (await loadActiveFlowBundle(controlPlane, auth.project)).graph;
      const flowNode = graph.nodes.find((n) => n.id === state.nodeId);

      const expiresMs = Date.parse(state.expiresAt);
      const isExpired = Number.isFinite(expiresMs) && expiresMs < nowMs;

      // Determine step-up provider STRICTLY from persisted flowNode.type (never allow caller
      // body.provider to override or downgrade the required challenge node!).
      let verifiedOk = false;
      if (!isExpired) {
        const stepConfigs = await controlPlane.listStepUpConfigs(auth.tenant.id);
        const nodeType = flowNode?.type;
        const nodeTypeToProvider: Partial<Record<string, string>> = {
          [STEPUP_NODE_TYPE_MAP.SMARTCAPTCHA]: STEPUP_PROVIDERS.SMARTCAPTCHA,
          [STEPUP_NODE_TYPE_MAP.FLASHCALL_SMS]: STEPUP_PROVIDERS.FLASHCALL_SMS,
          [STEPUP_NODE_TYPE_MAP.MICRO_UX]: STEPUP_PROVIDERS.MICRO_UX,
          [STEPUP_NODE_TYPE_MAP.MAGIC_LINK]: STEPUP_PROVIDERS.MAGIC_LINK,
          [STEPUP_NODE_TYPE_MAP.POW]: STEPUP_PROVIDERS.POW,
          [STEPUP_NODE_TYPE_MAP.TELEGRAM_DEEPLINK]: STEPUP_PROVIDERS.TELEGRAM_DEEPLINK,
        };
        const expectedProvider = nodeType ? nodeTypeToProvider[nodeType] : undefined;
        const providerMatches =
          expectedProvider !== undefined &&
          (body.provider === undefined || body.provider === expectedProvider);

        if (providerMatches && expectedProvider === STEPUP_PROVIDERS.SMARTCAPTCHA) {
          const scCfg = stepConfigs.find(
            (c) => c.provider === STEPUP_CONFIG_PROVIDERS.SMARTCAPTCHA && c.enabled
          );
          const secretKey = scCfg ? resolveStepUpCredential(config, scCfg.credentialsRef) : undefined;
          const token =
            typeof body.providerResponse.token === 'string'
              ? body.providerResponse.token
              : typeof body.providerResponse.smartToken === 'string'
                ? body.providerResponse.smartToken
                : '';
          const res = await stepUpAdapters.smartcaptcha.validate({
            token,
            transientIp,
            secretKey,
            config: scCfg?.configJson,
          });
          verifiedOk = res.ok;
        } else if (providerMatches && expectedProvider === STEPUP_PROVIDERS.FLASHCALL_SMS) {
          const fcProvider =
            flowNode?.config?.provider === STEPUP_CONFIG_PROVIDERS.FLASHCALL_UCALLER ||
            flowNode?.config?.provider === STEPUP_CONFIG_PROVIDERS.SMS_RU
              ? flowNode.config.provider
              : STEPUP_CONFIG_PROVIDERS.FLASHCALL_ZVONOK;
          const fcCfg = stepConfigs.find((c) => c.provider === fcProvider && c.enabled);
          const credentials = fcCfg ? resolveStepUpCredential(config, fcCfg.credentialsRef) : undefined;
          const code = typeof body.providerResponse.code === 'string' ? body.providerResponse.code : '';
          const challengeId =
            typeof body.providerResponse.challengeId === 'string'
              ? body.providerResponse.challengeId
              : undefined;
          const res = await stepUpAdapters.flashcall.verify({
            provider: fcProvider,
            code,
            challengeId,
            pendingToken: body.pendingToken,
            credentials,
            config: fcCfg?.configJson,
          });
          verifiedOk = res.ok;
        } else if (providerMatches && expectedProvider === STEPUP_PROVIDERS.MICRO_UX) {
          const res = await stepUpAdapters.microUx.verify({
            payload: body.providerResponse,
            config: flowNode?.config,
          });
          verifiedOk = res.ok;
        } else if (providerMatches && expectedProvider === STEPUP_PROVIDERS.MAGIC_LINK) {
          const mlToken =
            typeof body.providerResponse.token === 'string' ? body.providerResponse.token : '';
          const verifiedMl = stepUpAdapters.magicLink.verifyToken(mlToken, nowMs);
          verifiedOk = Boolean(
            verifiedMl &&
              verifiedMl.pendingToken === body.pendingToken &&
              verifiedMl.projectId === auth.project.id
          );
        } else if (providerMatches && expectedProvider === STEPUP_PROVIDERS.POW) {
          const bits =
            typeof flowNode?.config?.bits === 'number'
              ? flowNode.config.bits
              : DEFAULT_STEPUP_POW_BITS;
          const solution =
            typeof body.providerResponse.solution === 'string' ? body.providerResponse.solution : '';
          const exp =
            typeof body.providerResponse.exp === 'number'
              ? body.providerResponse.exp
              : Math.floor(Date.parse(state.expiresAt) / 1000);
          const powCheck = verifyPow({
            projectId: auth.project.id,
            nonce: body.pendingToken,
            ja4Hash: sha256Hex(edge.ja4 ?? ''),
            uaHash: sha256Hex(getHeaderString(request.headers, FROWN_HEADERS.USER_AGENT) ?? ''),
            exp,
            difficultyBits: bits,
            solution,
            nowSec: Math.floor(nowMs / 1000),
          });
          verifiedOk = powCheck.valid;
        } else {
          verifiedOk = false;
        }
      }

      const stateIsAgentAssisted = Boolean(
        state.agentAssisted === true || state.verifiedAgent?.verified === true
      );

      const emptyBreakdown: RiskBreakdown = {
        riskScore: verifiedOk ? STEPUP_RESUME_SCORES.PASSED : STEPUP_RESUME_SCORES.FAILED,
        confidence: 1,
        reasonCodes: isExpired
          ? [STEPUP_REASON_CODES.TIMEOUT]
          : verifiedOk
            ? []
            : [STEPUP_REASON_CODES.VERIFICATION_FAILED],
        coverageGaps: [],
        signals: [],
      };

      const resumeCtx = {
        decisionId: state.decisionId,
        deviceId: state.deviceId,
        clusterId: state.clusterId,
        flowVersionId: state.flowVersionId,
        breakdown: emptyBreakdown,
        payloadHashes: state.payloadHashes,
        avgCpaRub: auth.project.avgCpaRub,
        ...(state.verifiedAgent ? { verifiedAgent: state.verifiedAgent } : {}),
        ...(stateIsAgentAssisted ? { agentAssisted: true } : {}),
      };

      const evalRes = isExpired
        ? expirePendingState(flowEngine, graph, state, resumeCtx)
        : flowEngine.resume(graph, state, verifiedOk ? 'pass' : 'fail', resumeCtx);

      const isMagicLinkNode = flowNode?.type === STEPUP_NODE_TYPE_MAP.MAGIC_LINK;
      const nowSec = Math.floor(nowMs / 1000);
      const effectiveAllowPixel =
        isMagicLinkNode || stateIsAgentAssisted ? false : evalRes.allowPixel;
      const passToken =
        effectiveAllowPixel
          ? evalRes.passToken ??
            signPassToken(config.passTokenSecret, {
              decisionId: state.decisionId,
              deviceId: state.deviceId,
              projectId: auth.project.id,
              allowPixel: true,
              iat: nowSec,
              exp: nowSec + PASS_TOKEN_TTL_SEC,
            })
          : undefined;

      await recordZeroPiiTelemetry({
        telemetry,
        tenant: auth.tenant,
        project: auth.project,
        decisionId: state.decisionId,
        deviceId: state.deviceId,
        clusterId: state.clusterId,
        triggerType: TRIGGER_TYPES.FORM_SUBMIT,
        flowVersionId: state.flowVersionId,
        isShadowEval: false,
        result: { ...evalRes, allowPixel: effectiveAllowPixel },
        breakdown: emptyBreakdown,
        asn: edge.asn,
        asnType: edge.asnType,
        geoCc: edge.geoCc,
        geoRegion: edge.geoRegion,
        ja4Family: edge.ja4?.split('_')[0],
        tcpRttUs: edge.tcpRttUs,
        tlsRttUs: edge.tlsRttUs,
        hashes: state.payloadHashes,
        latencyMs: Math.max(0, nowFn() - startMs),
        nowIso,
      });

      const decision: FrownDecision = {
        decisionId: state.decisionId,
        deviceId: state.deviceId,
        clusterId: state.clusterId,
        verdict: evalRes.verdict,
        riskScore: emptyBreakdown.riskScore,
        confidence: emptyBreakdown.confidence,
        reasonCodes: emptyBreakdown.reasonCodes,
        coverageGaps: emptyBreakdown.coverageGaps,
        allowPixel: effectiveAllowPixel,
        ...(passToken ? { passToken } : {}),
        ...(state.verifiedAgent ? { verifiedAgent: state.verifiedAgent } : {}),
        ...(stateIsAgentAssisted ? { agentAssisted: true } : {}),
        clientDirectives: evalRes.clientDirectives,
        executedNodeIds: evalRes.executedNodeIds,
      };

      return decision;
    }
  );

  // -------------------------------------------------------------------------
  // GET / POST /v1/stepup/magic-link/confirm — OOB human confirmation for agent-assisted sessions
  // Returns clean JSON only (zero HTML/XSS), atomic GETDEL consume, zero PII.
  // -------------------------------------------------------------------------
  const handleMagicLinkConfirm = async (
    rawToken: string | undefined,
    reply: { code: (status: number) => { send: (payload: unknown) => unknown } }
  ) => {
    const startMs = nowFn();
    const nowMs = nowFn();
    const nowIso = new Date(nowMs).toISOString();

    if (
      typeof rawToken !== 'string' ||
      rawToken.length < 16 ||
      rawToken.length > MAGIC_LINK_MAX_TOKEN_LEN
    ) {
      return reply.code(400).send({
        ok: false,
        error: API_ERROR_CODES.INVALID_MAGIC_LINK_TOKEN,
        reason: API_REASON_DESCRIPTIONS.MAGIC_LINK_EXPIRED_OR_CONSUMED,
      });
    }

    const tokenPayload = stepUpAdapters.magicLink.verifyToken(rawToken, nowMs);
    if (!tokenPayload) {
      return reply.code(400).send({
        ok: false,
        error: API_ERROR_CODES.INVALID_MAGIC_LINK_TOKEN,
        reason: API_REASON_DESCRIPTIONS.MAGIC_LINK_EXPIRED_OR_CONSUMED,
      });
    }

    const preview = await hotState.getPending(tokenPayload.pendingToken);
    if (!preview) {
      return reply.code(409).send({
        ok: false,
        error: API_ERROR_CODES.INVALID_MAGIC_LINK_TOKEN,
        reason: API_REASON_DESCRIPTIONS.MAGIC_LINK_EXPIRED_OR_CONSUMED,
      });
    }
    if (preview.projectId !== tokenPayload.projectId) {
      return reply.code(403).send({
        ok: false,
        error: API_ERROR_CODES.FORBIDDEN,
      });
    }

    // Atomic single-use GETDEL consume prevents concurrent replay races
    const state = await hotState.consumePending(tokenPayload.pendingToken);
    if (!state) {
      return reply.code(409).send({
        ok: false,
        error: API_ERROR_CODES.INVALID_MAGIC_LINK_TOKEN,
        reason: API_REASON_DESCRIPTIONS.MAGIC_LINK_EXPIRED_OR_CONSUMED,
      });
    }
    if (state.projectId !== tokenPayload.projectId) {
      return reply.code(403).send({
        ok: false,
        error: API_ERROR_CODES.FORBIDDEN,
      });
    }

    const project = await controlPlane.getProject(state.projectId);
    if (!project) {
      return reply.code(404).send({
        ok: false,
        error: API_ERROR_CODES.PROJECT_NOT_FOUND,
      });
    }
    const tenant = await controlPlane.getTenant(state.tenantId);
    if (!tenant || tenant.status !== 'active') {
      return reply.code(404).send({
        ok: false,
        error: API_ERROR_CODES.TENANT_NOT_FOUND,
      });
    }

    const flowVersion = await controlPlane.getFlowVersion(state.flowVersionId);
    const graph = flowVersion
      ? flowVersion.graphJson
      : (await loadActiveFlowBundle(controlPlane, project)).graph;

    const expiresMs = Date.parse(state.expiresAt);
    const isExpired = Number.isFinite(expiresMs) && expiresMs < nowMs;

    const emptyBreakdown: RiskBreakdown = {
      riskScore: isExpired ? STEPUP_RESUME_SCORES.FAILED : STEPUP_RESUME_SCORES.PASSED,
      confidence: 1,
      reasonCodes: isExpired ? [STEPUP_REASON_CODES.TIMEOUT] : [],
      coverageGaps: [],
      signals: [],
    };

    const resumeCtx = {
      decisionId: state.decisionId,
      deviceId: state.deviceId,
      clusterId: state.clusterId,
      flowVersionId: state.flowVersionId,
      breakdown: emptyBreakdown,
      payloadHashes: state.payloadHashes,
      avgCpaRub: project.avgCpaRub,
      ...(state.verifiedAgent ? { verifiedAgent: state.verifiedAgent } : {}),
      agentAssisted: true,
    };

    const evalRes = isExpired
      ? expirePendingState(flowEngine, graph, state, resumeCtx)
      : flowEngine.resume(graph, state, 'pass', resumeCtx);

    await recordZeroPiiTelemetry({
      telemetry,
      tenant,
      project,
      decisionId: state.decisionId,
      deviceId: state.deviceId,
      clusterId: state.clusterId,
      triggerType: TRIGGER_TYPES.FORM_SUBMIT,
      flowVersionId: state.flowVersionId,
      isShadowEval: false,
      // Magic-link confirms agent-assisted human intent; never fire ad conversion pixels
      result: { ...evalRes, allowPixel: false },
      breakdown: emptyBreakdown,
      hashes: state.payloadHashes,
      latencyMs: Math.max(0, nowFn() - startMs),
      nowIso,
    });

    return reply.code(200).send({
      ok: true,
      confirmed: !isExpired,
      status: isExpired ? 'expired' : 'confirmed',
      decisionId: state.decisionId,
      deviceId: state.deviceId,
      verdict: evalRes.verdict,
      allowPixel: false,
      executedNodeIds: evalRes.executedNodeIds,
    });
  };

  app.get('/v1/stepup/magic-link/confirm', async (request, reply) => {
    const query = (request.query ?? {}) as { token?: unknown };
    const token = typeof query.token === 'string' ? query.token : undefined;
    return handleMagicLinkConfirm(token, reply);
  });

  app.post('/v1/stepup/magic-link/confirm', async (request, reply) => {
    const parsed = MagicLinkConfirmBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        ok: false,
        error: API_ERROR_CODES.INVALID_MAGIC_LINK_TOKEN,
        reason: API_REASON_DESCRIPTIONS.MAGIC_LINK_EXPIRED_OR_CONSUMED,
      });
    }
    return handleMagicLinkConfirm(parsed.data.token, reply);
  });

  // -------------------------------------------------------------------------
  // POST /v1/webhooks/telegram/:tenantSlug/:secret — Bot callback resume
  // -------------------------------------------------------------------------
  app.post<{ Params: { tenantSlug: string; secret: string } }>(
    '/v1/webhooks/telegram/:tenantSlug/:secret',
    async (request, reply) => {
      const startMs = nowFn();
      const { tenantSlug, secret } = request.params;
      const tenant = await controlPlane.getTenantBySlug(tenantSlug);
      if (!tenant || tenant.status !== 'active') {
        return reply.code(404).send({ error: API_ERROR_CODES.TENANT_NOT_FOUND });
      }

      const stepConfigs = await controlPlane.listStepUpConfigs(tenant.id);
      const tgCfg = stepConfigs.find(
        (c) => c.provider === STEPUP_CONFIG_PROVIDERS.TELEGRAM_BOT && c.enabled
      );
      if (!tgCfg) {
        return reply.code(404).send({ error: API_ERROR_CODES.TELEGRAM_NOT_CONFIGURED });
      }

      const expectedSecret = resolveStepUpCredential(config, tgCfg.credentialsRef);
      if (!expectedSecret || !stepUpAdapters.telegram.verifyWebhookSecret(expectedSecret, secret)) {
        return reply.code(401).send({ error: API_ERROR_CODES.INVALID_WEBHOOK_SECRET });
      }

      const tenantPepper = resolveTenantPepper(config, tenant.tenantHmacPepperRef);
      const parsedStart = stepUpAdapters.telegram.parseStartUpdate(
        (request.body ?? {}) as TelegramWebhookUpdate,
        tenantPepper
      );
      if (!parsedStart.ok || !parsedStart.pendingToken) {
        // Non-/start updates are acknowledged silently (Telegram expects 200)
        return { ok: true, ignored: true };
      }

      const preview = await hotState.getPending(parsedStart.pendingToken);
      if (!preview) {
        return {
          ok: true,
          resumed: false,
          reason: API_REASON_DESCRIPTIONS.NOT_FOUND_OR_CONSUMED,
        };
      }
      if (preview.tenantId !== tenant.id) {
        return reply.code(403).send({ error: API_ERROR_CODES.FORBIDDEN });
      }

      const project = await controlPlane.getProject(preview.projectId);
      if (!project) {
        return reply.code(404).send({ error: API_ERROR_CODES.PROJECT_NOT_FOUND });
      }

      const flowVersion = await controlPlane.getFlowVersion(preview.flowVersionId);
      const graph = flowVersion
        ? flowVersion.graphJson
        : (await loadActiveFlowBundle(controlPlane, project)).graph;

      const nowMs = nowFn();
      const nowIso = new Date(nowMs).toISOString();
      const breakdown: RiskBreakdown = {
        riskScore: 0,
        confidence: 1,
        reasonCodes: [],
        coverageGaps: [],
        signals: [],
      };

      const previewIsAgent = Boolean(
        preview.agentAssisted === true || preview.verifiedAgent?.verified === true
      );

      const resumeResult = await resumePendingState(hotState, flowEngine, graph, {
        pendingToken: parsedStart.pendingToken,
        outcome: 'pass',
        nowMs,
        ctx: {
          decisionId: preview.decisionId,
          deviceId: preview.deviceId,
          clusterId: preview.clusterId,
          flowVersionId: preview.flowVersionId,
          breakdown,
          payloadHashes: preview.payloadHashes,
          avgCpaRub: project.avgCpaRub,
          ...(preview.verifiedAgent ? { verifiedAgent: preview.verifiedAgent } : {}),
          ...(previewIsAgent ? { agentAssisted: true } : {}),
        },
      });

      if (resumeResult.status === API_REASON_DESCRIPTIONS.NOT_FOUND_OR_CONSUMED) {
        return {
          ok: true,
          resumed: false,
          reason: API_REASON_DESCRIPTIONS.NOT_FOUND_OR_CONSUMED,
        };
      }

      const resumedIsAgent = Boolean(
        resumeResult.state.agentAssisted === true ||
          resumeResult.state.verifiedAgent?.verified === true
      );
      const effectiveTgAllowPixel = resumedIsAgent
        ? false
        : resumeResult.evaluation.allowPixel;

      await recordZeroPiiTelemetry({
        telemetry,
        tenant,
        project,
        decisionId: resumeResult.state.decisionId,
        deviceId: resumeResult.state.deviceId,
        clusterId: resumeResult.state.clusterId,
        triggerType: TRIGGER_TYPES.FORM_SUBMIT,
        flowVersionId: resumeResult.state.flowVersionId,
        isShadowEval: false,
        result: { ...resumeResult.evaluation, allowPixel: effectiveTgAllowPixel },
        breakdown,
        hashes: resumeResult.state.payloadHashes,
        latencyMs: Math.max(0, nowFn() - startMs),
        nowIso,
      });

      // Never return raw Telegram user ID/name/chat data
      return {
        ok: true,
        resumed: resumeResult.status === API_REASON_DESCRIPTIONS.RESUMED,
        status: resumeResult.status,
        decisionId: resumeResult.state.decisionId,
        verdict: resumeResult.evaluation.verdict,
      };
    }
  );
}

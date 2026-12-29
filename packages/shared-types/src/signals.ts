import { z } from 'zod';

// ---------------------------------------------------------------------------
// Core Verdicts, Enums & Constants (strictly browser-safe)
// ---------------------------------------------------------------------------

export const FrownVerdictSchema = z.enum([
  'allow',
  'challenge',
  'quarantine_crm',
  'shadowban',
  'tarpit',
]);
export type FrownVerdict = z.infer<typeof FrownVerdictSchema>;

export const TriggerTypeSchema = z.enum([
  'page_load',
  'form_submit',
  'cta_click',
  'quiz_step',
  'webhook_inbound',
  'api_check',
]);
export type TriggerType = z.infer<typeof TriggerTypeSchema>;

export const CoverageGapSchema = z.enum([
  'worker_unavailable',
  'ios_motion_gated',
  'webrtc_disabled',
  'script_blocked',
  'ingress_ja4_missing',
  'redis_down',
  'pow_timed_out',
]);
export type CoverageGap = z.infer<typeof CoverageGapSchema>;

export const AsnTypeSchema = z.enum([
  'datacenter',
  'residential',
  'mobile_cgnat',
  'corporate',
  'education',
  'unknown',
]);
export type AsnType = z.infer<typeof AsnTypeSchema>;

export const HumanLabelSchema = z.enum([
  'unlabeled',
  'confirmed_human',
  'confirmed_fraud',
]);
export type HumanLabel = z.infer<typeof HumanLabelSchema>;

export const TenantRoleSchema = z.enum([
  'agency_owner',
  'agency_engineer',
  'agency_marketer',
  'client_admin',
  'client_viewer',
]);
export type TenantRole = z.infer<typeof TenantRoleSchema>;

export const StepUpProviderSchema = z.enum([
  'pow',
  'smartcaptcha',
  'micro_ux',
  'flashcall_sms',
  'telegram_deeplink',
  'magic_link',
]);
export type StepUpProvider = z.infer<typeof StepUpProviderSchema>;

export const StepUpConfigProviderSchema = z.enum([
  'smartcaptcha',
  'flashcall_zvonok',
  'flashcall_ucaller',
  'sms_ru',
  'telegram_bot',
  'magic_link',
]);
export type StepUpConfigProvider = z.infer<typeof StepUpConfigProviderSchema>;

export const VerifiedAgentCategorySchema = z.enum([
  'search_crawler',
  'geo_crawler',
  'user_fetcher',
  'user_action_agent',
  'ad_verifier',
]);
export type VerifiedAgentCategory = z.infer<typeof VerifiedAgentCategorySchema>;

export const VerifiedAgentMethodSchema = z.enum([
  'web_bot_auth',
  'fcrdns',
  'cidr_feed',
]);
export type VerifiedAgentMethod = z.infer<typeof VerifiedAgentMethodSchema>;

export const VerifiedAgentInfoSchema = z
  .object({
    verified: z.boolean(),
    name: z.string(),
    category: VerifiedAgentCategorySchema,
    method: VerifiedAgentMethodSchema,
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.verified && val.name.trim().length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['name'],
        message: 'Verified agent name must be non-empty when verified=true',
      });
    }
  });
export type VerifiedAgentInfo = z.infer<typeof VerifiedAgentInfoSchema>;

export const AgentChannelSchema = z.enum(['browser', 'webmcp', 'mcp']);
export type AgentChannel = z.infer<typeof AgentChannelSchema>;

export const FlowVersionStatusSchema = z.enum([
  'draft',
  'shadow',
  'published',
  'archived',
]);
export type FlowVersionStatus = z.infer<typeof FlowVersionStatusSchema>;

export const OverrideTargetTypeSchema = z.enum([
  'device_id',
  'cluster_id',
  'ip_subnet_hmac',
]);
export type OverrideTargetType = z.infer<typeof OverrideTargetTypeSchema>;

export const OverrideActionSchema = z.enum(['allow', 'block', 'challenge']);
export type OverrideAction = z.infer<typeof OverrideActionSchema>;

export const FailModeSchema = z.enum(['fail_open', 'fail_closed']);
export type FailMode = z.infer<typeof FailModeSchema>;

export const ApiKeyTypeSchema = z.enum(['publishable', 'secret']);
export type ApiKeyType = z.infer<typeof ApiKeyTypeSchema>;

export const ApiKeyEnvSchema = z.enum(['live', 'test']);
export type ApiKeyEnv = z.infer<typeof ApiKeyEnvSchema>;

export const WebhookDirectionSchema = z.enum(['inbound', 'outbound']);
export type WebhookDirection = z.infer<typeof WebhookDirectionSchema>;

export const InboundSourceSchema = z.enum(['tilda', 'marquiz', 'bitrix', 'custom']);
export type InboundSource = z.infer<typeof InboundSourceSchema>;

export const BlueprintCategorySchema = z.enum([
  'tilda_lead',
  'b2b_nextjs',
  'messenger',
  'quiz_pii',
  'geo_agent_safe',
]);
export type BlueprintCategory = z.infer<typeof BlueprintCategorySchema>;

export const TenantStatusSchema = z.enum(['active', 'suspended', 'archived']);
export type TenantStatus = z.infer<typeof TenantStatusSchema>;

// ---------------------------------------------------------------------------
// 5-Layer Signal Catalog (Tiered Risk Escalation & Multi-Layer Scoring)
// ---------------------------------------------------------------------------

export const SignalIdSchema = z.enum([
  // Layer 1: Network & Transport Forensics
  'NET_JA4_UA_MISMATCH',
  'NET_H2_JA4H_MISMATCH',
  'NET_TCP_TTL_OS_MISMATCH',
  'NET_ASN_DATACENTER',
  'NET_MOBILE_CGNAT_FLAG',
  'NET_RTT_PROXY_DELTA',
  'NET_GEO_TZ_MISMATCH',
  'NET_MID_SESSION_GEO_JUMP',
  // Layer 2: Browser, Cross-Realm & Anti-Detect Integrity
  'BRW_WORKER_DIFF',
  'BRW_CDP_RUNTIME_LEAK',
  'BRW_WEBDRIVER_ARTIFACTS',
  'BRW_WEBGL_SWIFTSHADER',
  'BRW_PROTO_LIE_DETECT',
  'BRW_CANVAS_AUDIO_NOISE',
  'BRW_CLIENT_HINTS_MISMATCH',
  'BRW_WEBRTC_LEAK_OR_EMPTY',
  'BRW_WASM_MATH_ENGINE',
  // Layer 3: Behavioral Biometrics & Active Deception
  'BEH_UNTRUSTED_EVENT',
  'BEH_POINTER_KINEMATICS',
  'BEH_SCROLL_ANOMALY',
  'BEH_KEYSTROKE_VELOCITY',
  'BEH_FAST_SUBMIT',
  'BEH_MOBILE_TOUCH_MOTION',
  'DEC_HONEYPOT_FILLED',
  'DEC_HIDDEN_LINK_TRAP',
  'DEC_DOM_MUTATION_STALE',
  // Layer 4: Dynamic Proof-of-Work & Session Binding
  'POW_INVALID_OR_MISSING',
  'POW_TOKEN_REPLAY',
  'SCRIPT_STRIPPED_MISSING',
  // Layer 5: Velocity & Global Threat Graph
  'VEL_DEVICE_BURST',
  'VEL_CLUSTER_BURST',
  'VEL_PHONE_DUPLICATE',
  'VEL_SUBNET_CORRELATED',
  'GTG_CLUSTER_REPUTATION',
  'GTG_PHONE_CROSS_TENANT',
]);
export type SignalId = z.infer<typeof SignalIdSchema>;

export const DEFAULT_SIGNAL_WEIGHTS: Readonly<Record<SignalId, number>> = {
  NET_JA4_UA_MISMATCH: 35,
  NET_H2_JA4H_MISMATCH: 30,
  NET_TCP_TTL_OS_MISMATCH: 18,
  NET_ASN_DATACENTER: 25,
  NET_MOBILE_CGNAT_FLAG: 0,
  NET_RTT_PROXY_DELTA: 22,
  NET_GEO_TZ_MISMATCH: 12,
  NET_MID_SESSION_GEO_JUMP: 28,
  BRW_WORKER_DIFF: 40,
  BRW_CDP_RUNTIME_LEAK: 70,
  BRW_WEBDRIVER_ARTIFACTS: 55,
  BRW_WEBGL_SWIFTSHADER: 35,
  BRW_PROTO_LIE_DETECT: 32,
  BRW_CANVAS_AUDIO_NOISE: 18,
  BRW_CLIENT_HINTS_MISMATCH: 24,
  BRW_WEBRTC_LEAK_OR_EMPTY: 12,
  BRW_WASM_MATH_ENGINE: 32,
  BEH_UNTRUSTED_EVENT: 50,
  BEH_POINTER_KINEMATICS: 22,
  BEH_SCROLL_ANOMALY: 14,
  BEH_KEYSTROKE_VELOCITY: 18,
  BEH_FAST_SUBMIT: 30,
  BEH_MOBILE_TOUCH_MOTION: 18,
  DEC_HONEYPOT_FILLED: 85,
  DEC_HIDDEN_LINK_TRAP: 90,
  DEC_DOM_MUTATION_STALE: 30,
  POW_INVALID_OR_MISSING: 60,
  POW_TOKEN_REPLAY: 95,
  SCRIPT_STRIPPED_MISSING: 65,
  VEL_DEVICE_BURST: 40,
  VEL_CLUSTER_BURST: 35,
  VEL_PHONE_DUPLICATE: 30,
  VEL_SUBNET_CORRELATED: 20,
  GTG_CLUSTER_REPUTATION: 35,
  GTG_PHONE_CROSS_TENANT: 40,
};

export const SIGNAL_HARD_FLOORS: Readonly<Partial<Record<SignalId, number>>> = {
  BRW_CDP_RUNTIME_LEAK: 70,
  DEC_HONEYPOT_FILLED: 85,
  DEC_HIDDEN_LINK_TRAP: 90,
  POW_TOKEN_REPLAY: 95,
};

export const COVERAGE_GAP_PENALTIES: Readonly<Record<CoverageGap, number>> = {
  worker_unavailable: 0.15,
  ios_motion_gated: 0.0,
  webrtc_disabled: 0.05,
  script_blocked: 0.35,
  ingress_ja4_missing: 0.25,
  redis_down: 0.2,
  pow_timed_out: 0.1,
};

// ---------------------------------------------------------------------------
// Evaluation & Risk Breakdown Contracts
// ---------------------------------------------------------------------------

export const SignalEvaluationSchema = z.object({
  signalId: z.string().min(1),
  layer: z.union([z.literal(1), z.literal(2), z.literal(3), z.literal(4), z.literal(5)]),
  triggered: z.boolean(),
  scoreDelta: z.number().int(),
  hardFloor: z.number().min(0).max(100).optional(),
  evidence: z.record(z.union([z.string(), z.number(), z.boolean()])).optional(),
});
export type SignalEvaluation = z.infer<typeof SignalEvaluationSchema>;

export const RiskBreakdownSchema = z.object({
  riskScore: z.number().min(0).max(100),
  confidence: z.number().min(0).max(1),
  reasonCodes: z.array(z.string()),
  coverageGaps: z.array(CoverageGapSchema),
  signals: z.array(SignalEvaluationSchema),
});
export type RiskBreakdown = z.infer<typeof RiskBreakdownSchema>;

// ---------------------------------------------------------------------------
// Edge Ingress Signed Internal Headers (shared contract with Go tls-ingress)
// ---------------------------------------------------------------------------

export const EDGE_HEADER_NAMES = {
  ts: 'x-fd-edge-ts',
  sig: 'x-fd-edge-sig',
  ja4: 'x-fd-ja4',
  ja4h: 'x-fd-ja4h',
  h2: 'x-fd-h2',
  ja4t: 'x-fd-ja4t',
  tcpTtl: 'x-fd-tcp-ttl',
  tcpRttUs: 'x-fd-tcp-rtt-us',
  tlsRttUs: 'x-fd-tls-rtt-us',
  ipHmac: 'x-fd-ip-hmac',
  ipSubnetHmac: 'x-fd-ip-subnet-hmac',
  asn: 'x-fd-asn',
  asnType: 'x-fd-asn-type',
  geoCc: 'x-fd-geo-cc',
  geoRegion: 'x-fd-geo-region',
  transientIp: 'x-fd-transient-ip',
  verifiedAgent: 'x-fd-verified-agent',
  verifiedAgentCategory: 'x-fd-verified-agent-category',
  verifiedAgentMethod: 'x-fd-verified-agent-method',
} as const;

export const EdgeIngressHeadersSchema = z.object({
  ts: z.string(),
  sig: z.string(),
  ja4: z.string().optional(),
  ja4h: z.string().optional(),
  h2: z.string().optional(),
  ja4t: z.string().optional(),
  tcpTtl: z.number().int().min(0).max(255).optional(),
  tcpRttUs: z.number().int().min(0).optional(),
  tlsRttUs: z.number().int().min(0).optional(),
  ipHmac: z.string().optional(),
  ipSubnetHmac: z.string().optional(),
  asn: z.number().int().min(0).optional(),
  asnType: AsnTypeSchema.default('unknown'),
  geoCc: z.string().length(2).optional(),
  geoRegion: z.string().optional(),
  /** RAM-only, strictly never logged or persisted. */
  transientIp: z.string().optional(),
  verifiedAgent: z.string().optional(),
  verifiedAgentCategory: VerifiedAgentCategorySchema.optional(),
  verifiedAgentMethod: VerifiedAgentMethodSchema.optional(),
});
export type EdgeIngressHeaders = z.infer<typeof EdgeIngressHeadersSchema>;

/** Ordered fields used to construct the canonical HMAC signing string. */
export interface EdgeIngressSigningInput {
  ts: string;
  ja4?: string;
  ja4h?: string;
  h2?: string;
  ja4t?: string;
  tcpTtl?: number | string;
  tcpRttUs?: number | string;
  tlsRttUs?: number | string;
  ipHmac?: string;
  ipSubnetHmac?: string;
  asn?: number | string;
  asnType?: string;
  geoCc?: string;
  geoRegion?: string;
  verifiedAgent?: string;
  verifiedAgentCategory?: string;
  verifiedAgentMethod?: string;
}

// ---------------------------------------------------------------------------
// Zero-PII Hash Bundle (Strict Zero-PII Pass-Through / 152-FZ)
// ---------------------------------------------------------------------------

export const ZeroPiiHashesSchema = z.object({
  phoneHash: z.string().optional(),
  phoneHmacShort: z.string().max(16).optional(),
  globalPhoneHmac: z.string().optional(),
  emailHash: z.string().optional(),
  ipHmac: z.string().optional(),
  ipSubnetHmac: z.string().optional(),
  globalClusterHmac: z.string().optional(),
  utmCampaignHash: z.string().max(16).optional(),
  placementHash: z.string().max(16).optional(),
});
export type ZeroPiiHashes = z.infer<typeof ZeroPiiHashesSchema>;

// ---------------------------------------------------------------------------
// Fuzzy Cluster Feature Vector (SimHash fd_cls_*)
// ---------------------------------------------------------------------------

export const ClusterFeatureVectorSchema = z.object({
  webglExtDigest: z.string().optional(),
  gpuFamily: z.string().optional(),
  cpuMemBucket: z.string().optional(),
  screenRatioDepth: z.string().optional(),
  audioHwCaps: z.string().optional(),
  fontBitvec64: z.string().optional(),
  ja4Family: z.string().optional(),
  engineMathSig: z.string().optional(),
});
export type ClusterFeatureVector = z.infer<typeof ClusterFeatureVectorSchema>;

// ---------------------------------------------------------------------------
// Detection Engine SignalInput
// ---------------------------------------------------------------------------

export const PointerSampleSchema = z.object({
  x: z.number(),
  y: z.number(),
  t: z.number(),
  type: z.enum(['mouse', 'touch', 'pen']).optional(),
});
export type PointerSample = z.infer<typeof PointerSampleSchema>;

export const SignalInputSchema = z.object({
  userAgent: z.string().optional(),
  triggerType: TriggerTypeSchema.default('form_submit'),
  verifiedAgent: VerifiedAgentInfoSchema.optional(),
  agentChannel: AgentChannelSchema.optional(),
  edge: EdgeIngressHeadersSchema.partial().optional(),
  browser: z
    .object({
      webdriver: z.boolean().optional(),
      cdcArtifacts: z.boolean().optional(),
      automationGlobals: z.array(z.string()).optional(),
      cdpRuntimeLeak: z.boolean().optional(),
      cdpLeakConfirmCount: z.number().int().min(0).optional(),
      workerUnavailable: z.boolean().optional(),
      workerNavigatorDiff: z.boolean().optional(),
      workerPlatformDiff: z.boolean().optional(),
      workerHardwareDiff: z.boolean().optional(),
      workerCanvasDiff: z.boolean().optional(),
      webglRenderer: z.string().optional(),
      webglVendor: z.string().optional(),
      webglExtDigest: z.string().optional(),
      protoLieDetected: z.boolean().optional(),
      protoLieCount: z.number().int().min(0).optional(),
      canvasNoiseDetected: z.boolean().optional(),
      audioNoiseDetected: z.boolean().optional(),
      timezone: z.string().optional(),
      language: z.string().optional(),
      platform: z.string().optional(),
      hardwareConcurrency: z.number().int().min(0).optional(),
      deviceMemory: z.number().min(0).optional(),
      screenWidth: z.number().int().min(0).optional(),
      screenHeight: z.number().int().min(0).optional(),
      devicePixelRatio: z.number().min(0).optional(),
      colorDepth: z.number().int().min(0).optional(),
      audioSampleRate: z.number().min(0).optional(),
      audioChannels: z.number().int().min(0).optional(),
      audioBaseLatency: z.number().min(0).optional(),
      fontBitvec64: z.string().optional(),
      clientHintsPlatform: z.string().optional(),
      clientHintsArchitecture: z.string().optional(),
      clientHintsBrands: z.array(z.string()).optional(),
      secChUa: z.string().optional(),
      secChUaPlatform: z.string().optional(),
      webrtcDisabled: z.boolean().optional(),
      webrtcEmptyCandidates: z.boolean().optional(),
      webrtcIpMismatch: z.boolean().optional(),
      wasmMathEngine: z.enum(['v8', 'spidermonkey', 'jsc', 'unknown']).optional(),
      isTouchOnly: z.boolean().optional(),
      iosMotionPermissionGated: z.boolean().optional(),
    })
    .optional(),
  behavior: z
    .object({
      elapsedMs: z.number().min(0).optional(),
      focusEvents: z.number().int().min(0).optional(),
      autofillDetected: z.boolean().optional(),
      untrustedEventDetected: z.boolean().optional(),
      isTrustedGetterTampered: z.boolean().optional(),
      pointerSamples: z.array(PointerSampleSchema).max(128).optional(),
      pointerClickTeleport: z.boolean().optional(),
      scrollEvents: z.number().int().min(0).optional(),
      scrollDeltaVariance: z.number().min(0).optional(),
      scrollPauseVariance: z.number().min(0).optional(),
      keystrokeCount: z.number().int().min(0).optional(),
      keystrokeDwellVariance: z.number().min(0).optional(),
      keystrokeFlightVariance: z.number().min(0).optional(),
      pasteFieldCount: z.number().int().min(0).optional(),
      totalFilledFields: z.number().int().min(0).optional(),
      touchRadiusZeroRatio: z.number().min(0).max(1).optional(),
      deviceMotionVariance: z.number().min(0).optional(),
    })
    .optional(),
  deception: z
    .object({
      honeypotFilled: z.boolean().optional(),
      hiddenLinkTrapClicked: z.boolean().optional(),
      staleDomMutationClicked: z.boolean().optional(),
    })
    .optional(),
  pow: z
    .object({
      required: z.boolean().optional(),
      valid: z.boolean().optional(),
      timedOut: z.boolean().optional(),
      replayed: z.boolean().optional(),
      tokenMissing: z.boolean().optional(),
      scriptStripped: z.boolean().optional(),
      difficultyBits: z.number().int().min(0).max(32).optional(),
    })
    .optional(),
  session: z
    .object({
      previousGeoRegion: z.string().optional(),
      previousGeoAtMs: z.number().optional(),
      currentAtMs: z.number().optional(),
      redisDown: z.boolean().optional(),
      geoDistanceKm: z.number().min(0).optional(),
    })
    .optional(),
  velocity: z
    .object({
      deviceCount1h: z.number().int().min(0).optional(),
      deviceCount24h: z.number().int().min(0).optional(),
      clusterCount1h: z.number().int().min(0).optional(),
      clusterCount24h: z.number().int().min(0).optional(),
      phoneCount24h: z.number().int().min(0).optional(),
      subnetCount1h: z.number().int().min(0).optional(),
      deviceBurstThreshold: z.number().int().min(1).optional(),
      clusterBurstThreshold: z.number().int().min(1).optional(),
      phoneDuplicateThreshold: z.number().int().min(1).optional(),
      subnetBurstThreshold: z.number().int().min(1).optional(),
    })
    .optional(),
  globalThreat: z
    .object({
      optIn: z.boolean().optional(),
      clusterFraudScore: z.number().min(0).max(100).optional(),
      clusterTenantsCount: z.number().int().min(0).optional(),
      phoneCrossTenantCount: z.number().int().min(0).optional(),
      minClusterFraudScore: z.number().min(0).max(100).optional(),
      minTenantsPhoneBurst: z.number().int().min(1).optional(),
    })
    .optional(),
});
export type SignalInput = z.infer<typeof SignalInputSchema>;

// ---------------------------------------------------------------------------
// SDK Decision & Step-Up Contracts (Spec 05)
// ---------------------------------------------------------------------------

export const StepUpChallengeSpecSchema = z.object({
  pendingToken: z.string().min(1),
  provider: StepUpProviderSchema,
  expiresAt: z.string(),
  uiPayload: z.record(z.unknown()),
  agentHint: z.string().optional(),
  confirmationChannel: StepUpProviderSchema.optional(),
  confirmationUrl: z.string().optional(),
});
export type StepUpChallengeSpec = z.infer<typeof StepUpChallengeSpecSchema>;

export const ClientDirectivesSchema = z.object({
  shadowbanMessage: z.string().optional(),
  tarpitDelayMs: z.number().int().min(0).optional(),
  tarpitPowBits: z.number().int().min(0).max(32).optional(),
  maskDomSelectors: z.array(z.string()).optional(),
  swapContactBlock: z.boolean().optional(),
  metrikaVisitParams: z.record(z.union([z.string(), z.number(), z.boolean()])).optional(),
});
export type ClientDirectives = z.infer<typeof ClientDirectivesSchema>;

export const FrownDecisionSchema = z.object({
  decisionId: z.string(),
  deviceId: z.string(),
  clusterId: z.string(),
  verdict: FrownVerdictSchema,
  riskScore: z.number().min(0).max(100),
  confidence: z.number().min(0).max(1),
  reasonCodes: z.array(z.string()),
  coverageGaps: z.array(CoverageGapSchema),
  allowPixel: z.boolean(),
  passToken: z.string().optional(),
  challenge: StepUpChallengeSpecSchema.optional(),
  clientDirectives: ClientDirectivesSchema.optional(),
  degraded: z.boolean().optional(),
  flowVersion: z.number().int().optional(),
  executedNodeIds: z.array(z.string()).optional(),
  verifiedAgent: VerifiedAgentInfoSchema.optional(),
  agentAssisted: z.boolean().optional(),
});
export type FrownDecision = z.infer<typeof FrownDecisionSchema>;

// ---------------------------------------------------------------------------
// Outbound CRM Webhook Payload (Spec 05 §4.2)
// ---------------------------------------------------------------------------

export const OutboundWebhookPayloadSchema = z.object({
  event: z.literal('lead.evaluated'),
  frown: z.object({
    decision_id: z.string(),
    device_id: z.string(),
    cluster_id: z.string(),
    verdict: FrownVerdictSchema,
    crm_stage: z.string(),
    risk_score: z.number().min(0).max(100),
    confidence: z.number().min(0).max(1),
    reason_codes: z.array(z.string()),
    coverage_gaps: z.array(z.string()),
    allow_pixel: z.boolean(),
    flow_version: z.number().int(),
    admin_inspect_url: z.string(),
    agent_assisted: z.boolean().optional(),
    verified_agent_name: z.string().optional(),
    verified_agent_category: VerifiedAgentCategorySchema.optional(),
  }),
  lead: z.object({
    form_name: z.string().optional(),
    fields: z.record(z.unknown()),
    attribution: z
      .object({
        utm_source: z.string().optional(),
        utm_medium: z.string().optional(),
        utm_campaign: z.string().optional(),
        yclid: z.string().optional(),
        placement: z.string().optional(),
      })
      .optional(),
  }),
});
export type OutboundWebhookPayload = z.infer<typeof OutboundWebhookPayloadSchema>;

// ---------------------------------------------------------------------------
// Signed Token Payloads (browser-safe shapes; signing lives in ./crypto)
// ---------------------------------------------------------------------------

export const PassTokenPayloadSchema = z.object({
  decisionId: z.string(),
  deviceId: z.string(),
  projectId: z.string(),
  allowPixel: z.literal(true),
  iat: z.number().int(),
  exp: z.number().int(),
});
export type PassTokenPayload = z.infer<typeof PassTokenPayloadSchema>;

export const SessionTokenPayloadSchema = z.object({
  sessionId: z.string(),
  projectId: z.string(),
  deviceId: z.string(),
  clusterId: z.string(),
  riskScore: z.number().min(0).max(100),
  iat: z.number().int(),
  exp: z.number().int(),
});
export type SessionTokenPayload = z.infer<typeof SessionTokenPayloadSchema>;

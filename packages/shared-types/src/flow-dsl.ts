import { z } from 'zod';
import {
  InboundSourceSchema,
  StepUpConfigProviderSchema,
  VerifiedAgentInfoSchema,
  ZeroPiiHashesSchema,
} from './signals.js';

// ---------------------------------------------------------------------------
// Flow Builder Node Catalog (Spec 04 §2 & §3)
// All 27 canonical node types (incl. Layer 0 verified-agent & OOB magic-link confirmation nodes)
// ---------------------------------------------------------------------------

export const TRIGGER_NODE_TYPES = [
  'on_page_load',
  'on_form_submit',
  'on_cta_click',
  'on_quiz_step',
  'on_webhook_inbound',
  'on_api_check',
] as const;

export const CONDITION_NODE_TYPES = [
  'device_override_check',
  'global_threat_check',
  'utm_source_branch',
  'risk_score_branch',
  'reason_code_match',
  'velocity_gate',
  'payload_integrity_check',
  'verified_agent_branch',
] as const;

export const STEPUP_NODE_TYPES = [
  'challenge_pow',
  'challenge_smartcaptcha',
  'challenge_micro_ux',
  'challenge_flashcall_sms',
  'challenge_telegram_deeplink',
  'challenge_magic_link',
] as const;

export const ACTION_NODE_TYPES = [
  'allow_and_gate_pixel',
  'shadowban',
  'quarantine_crm',
  'tarpit',
  'mask_or_swap_dom',
  'emit_webhook',
  'tag_metrika_param',
] as const;

export const TERMINAL_NODE_TYPES = [
  'allow_and_gate_pixel',
  'shadowban',
  'quarantine_crm',
] as const;

export const ALL_FLOW_NODE_TYPES = [
  ...TRIGGER_NODE_TYPES,
  ...CONDITION_NODE_TYPES,
  ...STEPUP_NODE_TYPES,
  ...ACTION_NODE_TYPES,
] as const;

export const FlowNodeTypeSchema = z.enum(ALL_FLOW_NODE_TYPES);
export type FlowNodeType = z.infer<typeof FlowNodeTypeSchema>;

export const FlowNodePositionSchema = z.object({
  x: z.number(),
  y: z.number(),
});
export type FlowNodePosition = z.infer<typeof FlowNodePositionSchema>;

export const FlowNodeSchema = z.object({
  id: z.string().min(1),
  type: FlowNodeTypeSchema,
  label: z.string().min(1),
  position: FlowNodePositionSchema,
  config: z.record(z.unknown()).default({}),
});
export type FlowNode = z.infer<typeof FlowNodeSchema>;

export const FlowEdgeSchema = z.object({
  id: z.string().min(1),
  source: z.string().min(1),
  sourceHandle: z.string().min(1),
  target: z.string().min(1),
});
export type FlowEdge = z.infer<typeof FlowEdgeSchema>;

export const FlowGraphDocumentSchema = z.object({
  schemaVersion: z.literal('1.0'),
  flowId: z.string().min(1),
  version: z.number().int().min(1),
  name: z.string().min(1),
  entryNodeId: z.string().min(1),
  maxSteps: z.number().int().min(1).max(25).default(25),
  nodes: z.array(FlowNodeSchema).min(1).max(60),
  edges: z.array(FlowEdgeSchema),
});
export type FlowGraphDocument = z.infer<typeof FlowGraphDocumentSchema>;

// ---------------------------------------------------------------------------
// Per-Node Config Zod Schemas
// ---------------------------------------------------------------------------

export const OnPageLoadConfigSchema = z.object({
  issuePassCookie: z.boolean().optional(),
  defaultPowBits: z.number().int().min(10).max(22).optional(),
});

export const OnFormSubmitConfigSchema = z.object({
  formIdPattern: z.string().optional(),
  requirePhoneHash: z.boolean().optional(),
});

export const OnCtaClickConfigSchema = z.object({
  ctaType: z.enum(['phone', 'whatsapp', 'telegram', 'custom']).optional(),
});

export const OnQuizStepConfigSchema = z.object({
  stepRange: z.tuple([z.number().int(), z.number().int()]).optional(),
});

export const OnWebhookInboundConfigSchema = z.object({
  source: InboundSourceSchema.optional(),
});

export const OnApiCheckConfigSchema = z.object({
  routePattern: z.string().optional(),
});

export const UtmSourceBranchConfigSchema = z.object({
  field: z.enum(['utm_source', 'utm_medium', 'utm_campaign', 'placement']).default('utm_medium'),
  cases: z.array(
    z.object({
      handle: z.string().min(1),
      equals: z.array(z.string().min(1)).min(1),
    })
  ),
});

export const RiskScoreBranchConfigSchema = z.object({
  branches: z.array(
    z.object({
      handle: z.string().min(1),
      minScore: z.number().min(0).max(100),
    })
  ),
  lowConfidenceTo: z.string().optional(),
  minConfidence: z.number().min(0).max(1).optional(),
});

export const ReasonCodeMatchConfigSchema = z.object({
  match: z.enum(['any', 'all']).default('any'),
  codes: z.array(z.string().min(1)).min(1),
});

export const GlobalThreatCheckConfigSchema = z.object({
  minTenantsPhoneBurst: z.number().int().min(1).default(3),
  minClusterFraudScore: z.number().min(0).max(100).default(70),
});

export const VelocityGateConfigSchema = z.object({
  dimension: z.enum([
    'device_id',
    'cluster_id',
    'phone_hash',
    'email_hash',
    'ip_subnet',
    'verified_agent',
    'agent_assisted_session',
  ]),
  limit: z.number().int().min(1),
  windowSec: z.number().int().min(1),
});

export const VerifiedAgentBranchConfigSchema = z.object({
  enforceStrictRateLimit: z.boolean().optional(),
});

export const PayloadIntegrityCheckConfigSchema = z.object({
  requireValidRuPhone: z.boolean().optional(),
  blockDisposableEmailHash: z.boolean().optional(),
  rejectMissingFdToken: z.boolean().optional(),
});

export const ChallengePowConfigSchema = z.object({
  bits: z.number().int().min(14).max(24).default(18),
  ttlSec: z.number().int().min(30).max(900).default(300),
});

export const ChallengeSmartCaptchaConfigSchema = z.object({
  mode: z.enum(['invisible_with_fallback', 'visible', 'invisible']).default('invisible_with_fallback'),
  ttlSec: z.number().int().min(60).max(900).default(600),
  provider: StepUpConfigProviderSchema.optional(),
});

export const ChallengeMicroUxConfigSchema = z.object({
  variant: z.enum(['slider', 'hold', 'gesture']).default('slider'),
  ttlSec: z.number().int().min(60).max(900).default(300),
});

export const ChallengeFlashcallSmsConfigSchema = z.object({
  provider: z.enum(['flashcall_zvonok', 'flashcall_ucaller', 'sms_ru']).default('flashcall_zvonok'),
  fallbackSms: z.boolean().default(true),
  ttlSec: z.number().int().min(60).max(900).default(600),
});

export const ChallengeTelegramDeeplinkConfigSchema = z.object({
  provider: z.literal('telegram_bot').default('telegram_bot'),
  botUsername: z.string().optional(),
  ttlSec: z.number().int().min(60).max(900).default(600),
});

const CONFIRM_URL_CTRL_OR_WS_RE = /[\s\u0000-\u001f\u007f]/;
const IPV4_HOST_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function isPrivateOrLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.localhost')) {
    return true;
  }
  // IPv6 literals arrive bracketed from URL.hostname
  if (lower.startsWith('[') && lower.endsWith(']')) {
    const v6 = lower.slice(1, -1);
    if (
      v6 === '::1' ||
      v6 === '::' ||
      v6.startsWith('fc') ||
      v6.startsWith('fd') ||
      v6.startsWith('fe80:') ||
      v6.startsWith('::ffff:127.') ||
      v6.startsWith('::ffff:10.') ||
      v6.startsWith('::ffff:192.168.') ||
      v6.startsWith('::ffff:0.')
    ) {
      return true;
    }
    return false;
  }
  const m = IPV4_HOST_RE.exec(lower);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
  }
  return false;
}

/**
 * Validates that an optional `challenge_magic_link.confirmUrlBase` is either empty
 * or a strict `https:` URL with no userinfo, no control/whitespace chars, and no
 * loopback/private/CGNAT host literal.
 */
function isSafeConfirmUrlBase(raw: string): boolean {
  if (raw === '') return true;
  if (CONFIRM_URL_CTRL_OR_WS_RE.test(raw)) return false;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:') return false;
  if (parsed.username !== '' || parsed.password !== '') return false;
  if (!parsed.hostname || isPrivateOrLoopbackHost(parsed.hostname)) return false;
  return true;
}

export const ChallengeMagicLinkConfigSchema = z.object({
  provider: z.literal('magic_link').default('magic_link'),
  ttlSec: z.number().int().min(60).max(900).default(600),
  confirmUrlBase: z
    .string()
    .refine(isSafeConfirmUrlBase, {
      message: 'confirmUrlBase must be a valid https:// URL without userinfo or loopback/private hosts',
    })
    .optional(),
});

export const AllowAndGatePixelConfigSchema = z.object({
  passTokenTtlSec: z.number().int().min(30).max(3600).default(300),
  emitWebhook: z.boolean().optional(),
});

export const ShadowbanConfigSchema = z.object({
  message: z.string().optional(),
  countSavedRub: z.boolean().default(true),
});

export const QuarantineCrmConfigSchema = z.object({
  crmStage: z.string().default('quarantine'),
  countSavedRub: z.boolean().default(false),
});

export const TarpitConfigSchema = z.object({
  delayMs: z.number().int().min(0).max(30000).default(8000),
  powBits: z.number().int().min(0).max(24).default(21),
});

export const MaskOrSwapDomConfigSchema = z.object({
  selectors: z.array(z.string()).default([]),
  swapContactBlock: z.boolean().default(false),
});

export const EmitWebhookConfigSchema = z.object({
  endpointId: z.string().optional(),
});

export const TagMetrikaParamConfigSchema = z.object({
  params: z.record(z.union([z.string(), z.number(), z.boolean()])).default({}),
});

export const FLOW_NODE_CONFIG_SCHEMAS: Readonly<Record<FlowNodeType, z.ZodTypeAny>> = {
  on_page_load: OnPageLoadConfigSchema,
  on_form_submit: OnFormSubmitConfigSchema,
  on_cta_click: OnCtaClickConfigSchema,
  on_quiz_step: OnQuizStepConfigSchema,
  on_webhook_inbound: OnWebhookInboundConfigSchema,
  on_api_check: OnApiCheckConfigSchema,
  device_override_check: z.record(z.unknown()),
  global_threat_check: GlobalThreatCheckConfigSchema,
  utm_source_branch: UtmSourceBranchConfigSchema,
  risk_score_branch: RiskScoreBranchConfigSchema,
  reason_code_match: ReasonCodeMatchConfigSchema,
  velocity_gate: VelocityGateConfigSchema,
  payload_integrity_check: PayloadIntegrityCheckConfigSchema,
  verified_agent_branch: VerifiedAgentBranchConfigSchema,
  challenge_pow: ChallengePowConfigSchema,
  challenge_smartcaptcha: ChallengeSmartCaptchaConfigSchema,
  challenge_micro_ux: ChallengeMicroUxConfigSchema,
  challenge_flashcall_sms: ChallengeFlashcallSmsConfigSchema,
  challenge_telegram_deeplink: ChallengeTelegramDeeplinkConfigSchema,
  challenge_magic_link: ChallengeMagicLinkConfigSchema,
  allow_and_gate_pixel: AllowAndGatePixelConfigSchema,
  shadowban: ShadowbanConfigSchema,
  quarantine_crm: QuarantineCrmConfigSchema,
  tarpit: TarpitConfigSchema,
  mask_or_swap_dom: MaskOrSwapDomConfigSchema,
  emit_webhook: EmitWebhookConfigSchema,
  tag_metrika_param: TagMetrikaParamConfigSchema,
};

// ---------------------------------------------------------------------------
// Async Step-Up Pending State (Redis fd:pending:{token}, Zero raw PII)
// ---------------------------------------------------------------------------

export const PendingStepUpStateSchema = z.object({
  pendingToken: z.string().min(1),
  projectId: z.string().min(1),
  tenantId: z.string().min(1),
  flowVersionId: z.string().min(1),
  nodeId: z.string().min(1),
  deviceId: z.string().min(1),
  clusterId: z.string().min(1),
  decisionId: z.string().min(1),
  expiresAt: z.string(),
  executedNodeIds: z.array(z.string()),
  payloadHashes: ZeroPiiHashesSchema,
  agentAssisted: z.boolean().optional(),
  verifiedAgent: VerifiedAgentInfoSchema.optional(),
});
export type PendingStepUpState = z.infer<typeof PendingStepUpStateSchema>;

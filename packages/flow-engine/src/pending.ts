import {
  VERIFIED_AGENT_CATEGORIES,
  ZeroPiiHashesSchema,
  type FlowEngine,
  type FlowEvaluationContext,
  type FlowGraphDocument,
  type HotStateStore,
  type PendingStepUpState,
  type VerifiedAgentInfo,
  type ZeroPiiHashes,
} from '@frown-detector/shared-types';
import { generatePendingToken } from '@frown-detector/shared-types/crypto';
import type { ExtendedFlowEvaluationResult, FlowEvaluateOptions } from './evaluator.js';

export const DEFAULT_PENDING_TTL_SEC = 600; // 10 minutes (Spec 04 §4.2)
export const MIN_PENDING_TTL_SEC = 60;
export const MAX_PENDING_TTL_SEC = 900; // 15 minutes (Spec 04 §4.2)

const StrictZeroPiiHashesSchema = ZeroPiiHashesSchema.strict();
const SHORT_HASH_KEYS = new Set(['phoneHmacShort', 'utmCampaignHash', 'placementHash']);
const HEX_HASH_PATTERN = /^[0-9a-f]{16,128}$/i;
const SHORT_HEX_HASH_PATTERN = /^[0-9a-f]{8,16}$/i;
const RAW_EMAIL_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const RAW_IPV4_PATTERN = /(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)/;
const RAW_PHONE_PATTERN = /(?<![A-Za-z0-9])(?:\+?7|8)[\s()-]*(?:\d[\s()-]*){9}\d(?![A-Za-z0-9])/;

type ResumableEngine = FlowEngine & {
  resume(
    graph: FlowGraphDocument,
    pending: PendingStepUpState,
    outcome: 'pass' | 'fail' | 'timeout',
    ctx: FlowEvaluationContext,
    options?: FlowEvaluateOptions
  ): FlowEvaluationResultLike;
};

type FlowEvaluationResultLike = ExtendedFlowEvaluationResult;

export interface CreatePendingStateInput {
  projectId: string;
  tenantId: string;
  flowVersionId: string;
  nodeId: string;
  deviceId: string;
  clusterId: string;
  decisionId: string;
  executedNodeIds: string[];
  payloadHashes?: ZeroPiiHashes;
  ttlSec?: number;
  nowMs?: number;
  pendingToken?: string;
  agentAssisted?: boolean;
  verifiedAgent?: VerifiedAgentInfo;
}

export type ResumePendingResult =
  | {
      status: 'resumed';
      state: PendingStepUpState;
      evaluation: ExtendedFlowEvaluationResult;
    }
  | {
      status: 'expired';
      state: PendingStepUpState;
      evaluation: ExtendedFlowEvaluationResult;
    }
  | {
      status: 'not_found_or_consumed';
      pendingToken: string;
    };

/**
 * Validates that payloadHashes contains ZERO raw PII fields and conforms
 * strictly to ZeroPiiHashesSchema + hex digest format before storing in HotStateStore.
 */
export function assertZeroPiiHashes(hashes: ZeroPiiHashes | undefined): ZeroPiiHashes {
  if (hashes === undefined) return {};
  const parsed = StrictZeroPiiHashesSchema.safeParse(hashes);
  if (!parsed.success) {
    throw new Error(
      `[ZERO_PII_VIOLATION] Pending step-up payloadHashes rejected: ${parsed.error.issues
        .map((i) => `${i.path.join('.') || 'root'}: ${i.message}`)
        .join('; ')}`
    );
  }
  for (const [key, value] of Object.entries(parsed.data)) {
    if (value === undefined) continue;
    if (
      RAW_EMAIL_PATTERN.test(value) ||
      RAW_IPV4_PATTERN.test(value) ||
      RAW_PHONE_PATTERN.test(value)
    ) {
      throw new Error(
        `[ZERO_PII_VIOLATION] Pending step-up payloadHashes.${key} contains raw PII value`
      );
    }
    const pattern = SHORT_HASH_KEYS.has(key) ? SHORT_HEX_HASH_PATTERN : HEX_HASH_PATTERN;
    if (!pattern.test(value)) {
      throw new Error(
        `[ZERO_PII_VIOLATION] Pending step-up payloadHashes.${key} must be a valid hex hash digest`
      );
    }
  }
  return { ...parsed.data };
}

function clampPendingTtl(ttlSec?: number): number {
  if (typeof ttlSec !== 'number' || !Number.isFinite(ttlSec)) {
    return DEFAULT_PENDING_TTL_SEC;
  }
  return Math.min(Math.max(Math.round(ttlSec), MIN_PENDING_TTL_SEC), MAX_PENDING_TTL_SEC);
}

/**
 * Creates and persists a single-use async step-up `pendingToken` state
 * (`fd:pending:{token}`) with 10-15 min TTL and zero raw PII.
 */
export async function createPendingState(
  store: HotStateStore,
  input: CreatePendingStateInput
): Promise<PendingStepUpState> {
  const safeHashes = assertZeroPiiHashes(input.payloadHashes);
  const ttlSec = clampPendingTtl(input.ttlSec);
  const nowMs = input.nowMs ?? Date.now();
  const pendingToken = input.pendingToken ?? generatePendingToken();

  const isVerifiedUserActionAgent =
    input.verifiedAgent?.verified === true &&
    input.verifiedAgent.category === VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT;
  const persistedAgentAssisted = input.agentAssisted === true || isVerifiedUserActionAgent;

  const state: PendingStepUpState = {
    pendingToken,
    projectId: input.projectId,
    tenantId: input.tenantId,
    flowVersionId: input.flowVersionId,
    nodeId: input.nodeId,
    deviceId: input.deviceId,
    clusterId: input.clusterId,
    decisionId: input.decisionId,
    expiresAt: new Date(nowMs + ttlSec * 1000).toISOString(),
    executedNodeIds: [...input.executedNodeIds],
    payloadHashes: safeHashes,
    ...(persistedAgentAssisted ? { agentAssisted: true } : {}),
    ...(input.verifiedAgent !== undefined ? { verifiedAgent: input.verifiedAgent } : {}),
  };

  await store.setPending(state, ttlSec);
  return state;
}

/**
 * Evaluates the timeout fallback branch for an expired pending step-up state.
 * Defaults safely to `quarantine_crm` with `allowPixel: false` if the step-up
 * node has no explicit `timeout` edge, and strips any leaked `passToken` or
 * `emitWebhook` on misconfigured `timeout -> allow_and_gate_pixel` graphs.
 */
export function expirePendingState(
  engine: FlowEngine,
  graph: FlowGraphDocument,
  state: PendingStepUpState,
  ctx: FlowEvaluationContext,
  options?: Pick<FlowEvaluateOptions, 'nowMs' | 'passTokenSecret' | 'projectId'>
): ExtendedFlowEvaluationResult {
  const resumeOptions: FlowEvaluateOptions | undefined = options
    ? {
        nowMs: options.nowMs,
        passTokenSecret: options.passTokenSecret,
        projectId: options.projectId ?? state.projectId,
      }
    : undefined;
  const result = (engine as ResumableEngine).resume(
    graph,
    state,
    'timeout',
    ctx,
    resumeOptions
  ) as ExtendedFlowEvaluationResult;
  if (result.allowPixel || result.verdict === 'allow' || result.passToken !== undefined) {
    // Safety invariant: timeout path must never fire ad-network conversion pixels,
    // mint/leak a signed passToken, or emit outbound webhooks.
    const {
      passToken: _droppedPassToken,
      pendingStepUp: _droppedPending,
      challenge: _droppedChallenge,
      ...safe
    } = result;
    return {
      ...safe,
      verdict: 'quarantine_crm',
      allowPixel: false,
      emitWebhook: false,
      crmStage: result.crmStage ?? 'quarantine_timeout',
    };
  }
  return result;
}

/**
 * Atomically consumes `fd:pending:{pendingToken}` (Redis GETDEL / InMemory
 * atomic delete-and-return) so concurrent callbacks can NEVER double-resume.
 */
export async function resumePendingState(
  store: HotStateStore,
  engine: FlowEngine,
  graph: FlowGraphDocument,
  params: {
    pendingToken: string;
    outcome: 'pass' | 'fail' | 'timeout';
    ctx: FlowEvaluationContext;
    nowMs?: number;
    passTokenSecret?: string;
    projectId?: string;
  }
): Promise<ResumePendingResult> {
  if (!params.pendingToken) {
    return { status: 'not_found_or_consumed', pendingToken: '' };
  }

  const state = await store.consumePending(params.pendingToken);
  if (!state) {
    return { status: 'not_found_or_consumed', pendingToken: params.pendingToken };
  }

  // Enforce session/device/flow binding to prevent cross-device token fixation.
  if (
    state.deviceId !== params.ctx.deviceId ||
    state.clusterId !== params.ctx.clusterId ||
    state.decisionId !== params.ctx.decisionId ||
    state.flowVersionId !== params.ctx.flowVersionId
  ) {
    return { status: 'not_found_or_consumed', pendingToken: params.pendingToken };
  }

  const nowMs = params.nowMs ?? Date.now();
  const expiresMs = Date.parse(state.expiresAt);
  const effectiveCtx: FlowEvaluationContext = {
    ...params.ctx,
    ...(params.ctx.verifiedAgent === undefined && state.verifiedAgent !== undefined
      ? { verifiedAgent: state.verifiedAgent }
      : {}),
    ...(state.agentAssisted === true || params.ctx.agentAssisted === true
      ? { agentAssisted: true }
      : {}),
  };
  const resumeOptions: FlowEvaluateOptions = {
    nowMs,
    passTokenSecret: params.passTokenSecret,
    projectId: params.projectId ?? state.projectId,
  };

  if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
    return {
      status: 'expired',
      state,
      evaluation: expirePendingState(engine, graph, state, effectiveCtx, resumeOptions),
    };
  }

  if (params.outcome === 'timeout') {
    return {
      status: 'expired',
      state,
      evaluation: expirePendingState(engine, graph, state, effectiveCtx, resumeOptions),
    };
  }

  const evaluation = (engine as ResumableEngine).resume(
    graph,
    state,
    params.outcome,
    effectiveCtx,
    resumeOptions
  ) as ExtendedFlowEvaluationResult;

  return {
    status: 'resumed',
    state,
    evaluation,
  };
}

import {
  TRIGGER_NODE_TYPES,
  type ClientDirectives,
  type FlowEdge,
  type FlowEvaluationContext,
  type FlowEvaluationResult,
  type FlowGraphDocument,
  type FlowNode,
  type FlowNodeType,
  type PendingStepUpState,
  type StepUpChallengeSpec,
  type StepUpProvider,
} from '@frown-detector/shared-types';
import { signPassToken } from '@frown-detector/shared-types/crypto';
import { MAX_FLOW_STEPS } from './validator.js';

const TRIGGER_TYPE_SET = new Set<string>(TRIGGER_NODE_TYPES);

export const STEPUP_NODE_TO_PROVIDER: Readonly<Partial<Record<FlowNodeType, StepUpProvider>>> = {
  challenge_pow: 'pow',
  challenge_smartcaptcha: 'smartcaptcha',
  challenge_micro_ux: 'micro_ux',
  challenge_flashcall_sms: 'flashcall_sms',
  challenge_telegram_deeplink: 'telegram_deeplink',
};

export const STEPUP_NODE_TO_SHADOW_LABEL: Readonly<Partial<Record<FlowNodeType, string>>> = {
  challenge_pow: 'would_challenge_pow',
  challenge_smartcaptcha: 'would_challenge_smartcaptcha',
  challenge_micro_ux: 'would_challenge_micro_ux',
  challenge_flashcall_sms: 'would_challenge_flashcall',
  challenge_telegram_deeplink: 'would_challenge_telegram',
};

const HARD_ANOMALY_PREFIXES = ['BRW_', 'DEC_', 'POW_'] as const;
const HARD_ANOMALY_EXACT_CODES = new Set<string>(['SCRIPT_STRIPPED_MISSING']);
const SOFT_PRIVACY_SIGNAL_CODES = new Set<string>(['BRW_WEBRTC_LEAK_OR_EMPTY']);
const MAX_PASS_TOKEN_TTL_SEC = 3600;
const DEFAULT_PASS_TOKEN_TTL_SEC = 300;

export interface FlowEvaluateOptions {
  /** Secret used to HMAC-sign passToken when reaching allow_and_gate_pixel. */
  passTokenSecret?: string;
  /** Project ID embedded inside the signed passToken payload. */
  projectId?: string;
  /** Optional pendingToken to populate `challenge` spec on step-up nodes. */
  pendingToken?: string;
  /** Optional clock override for deterministic unit tests (Unix ms). */
  nowMs?: number;
}

export interface ExtendedFlowEvaluationResult extends FlowEvaluationResult {
  passToken?: string;
  challenge?: StepUpChallengeSpec;
}

// ---------------------------------------------------------------------------
// Internal Graph Indexing & Condition Evaluators
// ---------------------------------------------------------------------------

function buildGraphIndex(graph: FlowGraphDocument): {
  nodesById: Map<string, FlowNode>;
  edgesBySourceHandle: Map<string, Map<string, FlowEdge>>;
} {
  const nodesById = new Map<string, FlowNode>();
  const edgesBySourceHandle = new Map<string, Map<string, FlowEdge>>();

  for (const node of graph.nodes) {
    nodesById.set(node.id, node);
    edgesBySourceHandle.set(node.id, new Map());
  }
  for (const edge of graph.edges) {
    const map = edgesBySourceHandle.get(edge.source);
    if (map && !map.has(edge.sourceHandle)) {
      map.set(edge.sourceHandle, edge);
    }
  }
  return { nodesById, edgesBySourceHandle };
}

function getNextNodeId(
  edgesBySourceHandle: Map<string, Map<string, FlowEdge>>,
  sourceId: string,
  handle: string
): string | undefined {
  return edgesBySourceHandle.get(sourceId)?.get(handle)?.target;
}

function evaluateUtmSourceBranch(node: FlowNode, ctx: FlowEvaluationContext): string {
  const cfg = (node.config ?? {}) as {
    field?: 'utm_source' | 'utm_medium' | 'utm_campaign' | 'placement';
    cases?: Array<{ handle: string; equals: string[] }>;
  };

  const field = cfg.field ?? 'utm_medium';
  const raw =
    field === 'utm_source'
      ? ctx.attribution?.utmSource
      : field === 'utm_campaign'
        ? ctx.attribution?.utmCampaign
        : field === 'placement'
          ? ctx.attribution?.placement
          : ctx.attribution?.utmMedium;

  const value = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (value && Array.isArray(cfg.cases)) {
    for (const c of cfg.cases) {
      if (c.equals.some((candidate) => candidate.trim().toLowerCase() === value)) {
        return c.handle;
      }
    }
  }
  return 'default';
}

function evaluateRiskScoreBranch(node: FlowNode, ctx: FlowEvaluationContext): string | null {
  const cfg = (node.config ?? {}) as {
    branches?: Array<{ handle: string; minScore: number }>;
    lowConfidenceTo?: string;
    minConfidence?: number;
  };

  if (
    !Number.isFinite(ctx.breakdown.riskScore) ||
    !Number.isFinite(ctx.breakdown.confidence)
  ) {
    return null;
  }

  if (
    cfg.lowConfidenceTo &&
    typeof cfg.minConfidence === 'number' &&
    ctx.breakdown.confidence < cfg.minConfidence
  ) {
    return cfg.lowConfidenceTo;
  }

  const branches = Array.isArray(cfg.branches)
    ? [...cfg.branches].sort((a, b) => b.minScore - a.minScore)
    : [];

  for (const branch of branches) {
    if (ctx.breakdown.riskScore >= branch.minScore) {
      return branch.handle;
    }
  }
  return 'else';
}

function evaluateReasonCodeMatch(node: FlowNode, ctx: FlowEvaluationContext): string {
  const cfg = (node.config ?? {}) as {
    match?: 'any' | 'all';
    codes?: string[];
  };
  const codes = Array.isArray(cfg.codes) ? cfg.codes : [];
  if (codes.length === 0) return 'unmatched';

  const fired = new Set(ctx.breakdown.reasonCodes);
  const mode = cfg.match ?? 'any';
  const matched =
    mode === 'all' ? codes.every((c) => fired.has(c)) : codes.some((c) => fired.has(c));
  return matched ? 'matched' : 'unmatched';
}

function evaluateGlobalThreatCheck(node: FlowNode, ctx: FlowEvaluationContext): string {
  const cfg = (node.config ?? {}) as {
    minTenantsPhoneBurst?: number;
    minClusterFraudScore?: number;
  };
  const gtg = ctx.globalThreat;
  if (!gtg) return 'clean';

  if (
    !Number.isFinite(gtg.phoneCrossTenantCount) ||
    !Number.isFinite(gtg.clusterFraudScore)
  ) {
    return 'flagged';
  }

  const minTenants = typeof cfg.minTenantsPhoneBurst === 'number' ? cfg.minTenantsPhoneBurst : 3;
  const minScore = typeof cfg.minClusterFraudScore === 'number' ? cfg.minClusterFraudScore : 70;

  if (gtg.phoneCrossTenantCount >= minTenants || gtg.clusterFraudScore >= minScore) {
    return 'flagged';
  }
  return 'clean';
}

function evaluateVelocityGate(node: FlowNode, ctx: FlowEvaluationContext): string {
  const cfg = (node.config ?? {}) as {
    dimension?: 'device_id' | 'cluster_id' | 'phone_hash' | 'email_hash' | 'ip_subnet';
    limit?: number;
  };
  const dimension = cfg.dimension ?? 'device_id';
  const limit = typeof cfg.limit === 'number' ? cfg.limit : 1;
  const count = ctx.velocityCounts?.[dimension] ?? 0;

  if (!Number.isFinite(count) || !Number.isFinite(limit)) {
    return 'exceeded';
  }

  if (dimension === 'ip_subnet' && ctx.breakdown.reasonCodes.includes('NET_MOBILE_CGNAT_FLAG')) {
    const hasHardAnomaly = ctx.breakdown.reasonCodes.some(
      (code) =>
        HARD_ANOMALY_EXACT_CODES.has(code) ||
        (!SOFT_PRIVACY_SIGNAL_CODES.has(code) &&
          HARD_ANOMALY_PREFIXES.some((prefix) => code.startsWith(prefix)))
    );
    if (!hasHardAnomaly) {
      return 'ok';
    }
  }

  return count > limit ? 'exceeded' : 'ok';
}

function evaluatePayloadIntegrity(node: FlowNode, ctx: FlowEvaluationContext): string {
  const cfg = (node.config ?? {}) as {
    requireValidRuPhone?: boolean;
    blockDisposableEmailHash?: boolean;
    rejectMissingFdToken?: boolean;
  };
  const integrity = ctx.payloadIntegrity;
  if (!integrity) return 'valid';

  if (cfg.requireValidRuPhone && integrity.validRuPhone === false) return 'invalid';
  if (cfg.blockDisposableEmailHash && integrity.disposableEmail === true) return 'invalid';
  if (cfg.rejectMissingFdToken && integrity.missingFdToken === true) return 'invalid';
  return 'valid';
}

// ---------------------------------------------------------------------------
// Core Deterministic Traversal
// ---------------------------------------------------------------------------

function buildQuarantineFallback(
  executedNodeIds: string[],
  clientDirectives: ClientDirectives,
  emitWebhook: boolean,
  shadowSimulatedStepUp?: string
): ExtendedFlowEvaluationResult {
  return {
    verdict: 'quarantine_crm',
    allowPixel: false,
    executedNodeIds,
    emitWebhook,
    estSavedRub: 0,
    crmStage: 'quarantine',
    clientDirectives,
    ...(shadowSimulatedStepUp ? { shadowSimulatedStepUp } : {}),
  };
}

function runTraversal(
  graph: FlowGraphDocument,
  startNodeId: string,
  ctx: FlowEvaluationContext,
  initialExecutedNodeIds: string[],
  options?: FlowEvaluateOptions
): ExtendedFlowEvaluationResult {
  const { nodesById, edgesBySourceHandle } = buildGraphIndex(graph);
  const executedNodeIds = [...initialExecutedNodeIds];
  const stepLimit =
    typeof graph.maxSteps === 'number' && Number.isFinite(graph.maxSteps)
      ? Math.min(Math.max(1, Math.floor(graph.maxSteps)), MAX_FLOW_STEPS)
      : MAX_FLOW_STEPS;
  const isShadow = ctx.isShadowEval === true;
  const nowMs = options?.nowMs ?? Date.now();
  const avgCpaRub = typeof ctx.avgCpaRub === 'number' && Number.isFinite(ctx.avgCpaRub) ? Math.max(0, ctx.avgCpaRub) : 0;

  const clientDirectives: ClientDirectives = {};
  let emitWebhook = false;
  let allowSetEmitWebhook = false;
  let shadowSimulatedStepUp: string | undefined;
  let sawTarpit = false;
  let pendingPassTokenTtlSec: number | undefined;
  let terminalVerdict: 'allow' | 'shadowban' | 'quarantine_crm' | undefined;
  let allowPixel = false;
  let estSavedRub = 0;
  let crmStage: string | undefined;

  let currentNodeId: string | undefined = startNodeId;
  let steps = 0;

  while (currentNodeId !== undefined) {
    steps += 1;
    if (steps > stepLimit) {
      // Strict loop / maxSteps guard — fail safely to quarantine without pixel
      return buildQuarantineFallback(
        executedNodeIds,
        clientDirectives,
        isShadow ? false : emitWebhook,
        shadowSimulatedStepUp
      );
    }

    const node = nodesById.get(currentNodeId);
    if (!node) {
      return buildQuarantineFallback(
        executedNodeIds,
        clientDirectives,
        isShadow ? false : emitWebhook,
        shadowSimulatedStepUp
      );
    }

    executedNodeIds.push(node.id);
    const cfg = (node.config ?? {}) as Record<string, unknown>;

    // Trigger nodes
    if (TRIGGER_TYPE_SET.has(node.type)) {
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, 'next');
      continue;
    }

    // Condition & Rule nodes
    if (node.type === 'device_override_check') {
      const action = ctx.overrideAction ?? 'none';
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, action);
      continue;
    }
    if (node.type === 'global_threat_check') {
      const handle = evaluateGlobalThreatCheck(node, ctx);
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, handle);
      continue;
    }
    if (node.type === 'utm_source_branch') {
      const handle = evaluateUtmSourceBranch(node, ctx);
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, handle);
      continue;
    }
    if (node.type === 'risk_score_branch') {
      const handle = evaluateRiskScoreBranch(node, ctx);
      if (handle === null) {
        return buildQuarantineFallback(
          executedNodeIds,
          clientDirectives,
          isShadow ? false : emitWebhook,
          shadowSimulatedStepUp
        );
      }
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, handle);
      continue;
    }
    if (node.type === 'reason_code_match') {
      const handle = evaluateReasonCodeMatch(node, ctx);
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, handle);
      continue;
    }
    if (node.type === 'velocity_gate') {
      const handle = evaluateVelocityGate(node, ctx);
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, handle);
      continue;
    }
    if (node.type === 'payload_integrity_check') {
      const handle = evaluatePayloadIntegrity(node, ctx);
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, handle);
      continue;
    }

    // Pluggable Step-Up Challenge nodes
    const stepUpProvider = STEPUP_NODE_TO_PROVIDER[node.type];
    if (stepUpProvider) {
      if (isShadow) {
        const simulated = STEPUP_NODE_TO_SHADOW_LABEL[node.type] ?? `would_challenge_${stepUpProvider}`;
        shadowSimulatedStepUp = simulated;
        executedNodeIds.push(simulated);
        return {
          verdict: 'challenge',
          allowPixel: false,
          executedNodeIds,
          emitWebhook: false,
          estSavedRub: 0,
          clientDirectives,
          shadowSimulatedStepUp: simulated,
        };
      }

      const ttlSec = typeof cfg.ttlSec === 'number' && cfg.ttlSec > 0 ? Math.min(cfg.ttlSec, 900) : 600;
      const result: ExtendedFlowEvaluationResult = {
        verdict: 'challenge',
        allowPixel: false,
        executedNodeIds,
        emitWebhook,
        estSavedRub: 0,
        pendingStepUp: {
          nodeId: node.id,
          provider: stepUpProvider,
          ttlSec,
          config: { ...cfg },
        },
        clientDirectives,
      };

      if (options?.pendingToken) {
        result.challenge = {
          pendingToken: options.pendingToken,
          provider: stepUpProvider,
          expiresAt: new Date(nowMs + ttlSec * 1000).toISOString(),
          uiPayload: { ...cfg },
        };
      }
      return result;
    }

    // Non-terminal action & directive nodes
    if (node.type === 'tarpit') {
      sawTarpit = true;
      if (typeof cfg.delayMs === 'number' && cfg.delayMs >= 0) {
        clientDirectives.tarpitDelayMs = Math.min(Math.round(cfg.delayMs), 30_000);
      }
      if (typeof cfg.powBits === 'number' && cfg.powBits >= 0) {
        clientDirectives.tarpitPowBits = Math.min(Math.round(cfg.powBits), 32);
      }
      const nextId = getNextNodeId(edgesBySourceHandle, node.id, 'next');
      if (!nextId) {
        return {
          verdict: 'tarpit',
          allowPixel: false,
          executedNodeIds,
          emitWebhook: isShadow ? false : emitWebhook,
          estSavedRub: avgCpaRub,
          clientDirectives,
          ...(shadowSimulatedStepUp ? { shadowSimulatedStepUp } : {}),
        };
      }
      currentNodeId = nextId;
      continue;
    }

    if (node.type === 'mask_or_swap_dom') {
      if (Array.isArray(cfg.selectors)) {
        const merged = new Set([
          ...(clientDirectives.maskDomSelectors ?? []),
          ...cfg.selectors.filter((s): s is string => typeof s === 'string'),
        ]);
        clientDirectives.maskDomSelectors = Array.from(merged);
      }
      if (cfg.swapContactBlock === true) {
        clientDirectives.swapContactBlock = true;
      }
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, 'next');
      continue;
    }

    if (node.type === 'emit_webhook') {
      if (!isShadow) {
        emitWebhook = true;
        allowSetEmitWebhook = false;
      }
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, 'next');
      continue;
    }

    if (node.type === 'tag_metrika_param') {
      if (cfg.params && typeof cfg.params === 'object') {
        const nextParams: Record<string, string | number | boolean> = {
          ...(clientDirectives.metrikaVisitParams ?? {}),
        };
        for (const [k, v] of Object.entries(cfg.params as Record<string, unknown>)) {
          if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
            nextParams[k] = v;
          }
        }
        clientDirectives.metrikaVisitParams = nextParams;
      }
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, 'next');
      continue;
    }

    // Terminal nodes
    if (node.type === 'allow_and_gate_pixel') {
      terminalVerdict = 'allow';
      allowPixel = true;
      estSavedRub = 0;
      delete clientDirectives.tarpitDelayMs;
      delete clientDirectives.tarpitPowBits;
      if (!isShadow && cfg.emitWebhook === true) {
        emitWebhook = true;
        allowSetEmitWebhook = true;
      }
      if (!isShadow && options?.passTokenSecret) {
        const rawTtl = cfg.passTokenTtlSec;
        pendingPassTokenTtlSec =
          typeof rawTtl === 'number' && Number.isFinite(rawTtl) && rawTtl > 0
            ? Math.min(Math.round(rawTtl), MAX_PASS_TOKEN_TTL_SEC)
            : DEFAULT_PASS_TOKEN_TTL_SEC;
      }
      // Allow optional trailing non-terminal chain (e.g. allow -> emit_webhook / tag_metrika_param)
      currentNodeId = getNextNodeId(edgesBySourceHandle, node.id, 'next');
      continue;
    }

    if (node.type === 'shadowban') {
      terminalVerdict = 'shadowban';
      allowPixel = false;
      emitWebhook = false;
      allowSetEmitWebhook = false;
      pendingPassTokenTtlSec = undefined;
      const countSaved = cfg.countSavedRub !== false;
      estSavedRub = countSaved ? avgCpaRub : 0;
      if (typeof cfg.message === 'string') {
        clientDirectives.shadowbanMessage = cfg.message;
      }
      currentNodeId = undefined;
      continue;
    }

    if (node.type === 'quarantine_crm') {
      if (terminalVerdict === 'allow' && allowSetEmitWebhook) {
        emitWebhook = false;
        allowSetEmitWebhook = false;
      }
      terminalVerdict = 'quarantine_crm';
      allowPixel = false;
      pendingPassTokenTtlSec = undefined;
      crmStage = typeof cfg.crmStage === 'string' ? cfg.crmStage : 'quarantine';
      const countSaved = cfg.countSavedRub === true;
      estSavedRub = countSaved ? avgCpaRub : 0;
      currentNodeId = undefined;
      continue;
    }
  }

  if (terminalVerdict) {
    let passToken: string | undefined;
    if (
      terminalVerdict === 'allow' &&
      allowPixel &&
      !isShadow &&
      options?.passTokenSecret &&
      pendingPassTokenTtlSec !== undefined
    ) {
      const iat = Math.floor(nowMs / 1000);
      passToken = signPassToken(options.passTokenSecret, {
        decisionId: ctx.decisionId,
        deviceId: ctx.deviceId,
        projectId: options.projectId ?? '',
        allowPixel: true,
        iat,
        exp: iat + pendingPassTokenTtlSec,
      });
    }
    return {
      verdict: terminalVerdict,
      allowPixel,
      executedNodeIds,
      emitWebhook: isShadow || terminalVerdict === 'shadowban' ? false : emitWebhook,
      estSavedRub,
      ...(crmStage ? { crmStage } : {}),
      ...(passToken ? { passToken } : {}),
      clientDirectives,
      ...(shadowSimulatedStepUp ? { shadowSimulatedStepUp } : {}),
    };
  }

  if (sawTarpit) {
    return {
      verdict: 'tarpit',
      allowPixel: false,
      executedNodeIds,
      emitWebhook: isShadow ? false : emitWebhook,
      estSavedRub: avgCpaRub,
      clientDirectives,
      ...(shadowSimulatedStepUp ? { shadowSimulatedStepUp } : {}),
    };
  }

  // Missing edge / dead-end safety net
  return buildQuarantineFallback(
    executedNodeIds,
    clientDirectives,
    isShadow ? false : emitWebhook,
    shadowSimulatedStepUp
  );
}

// ---------------------------------------------------------------------------
// Public Evaluators
// ---------------------------------------------------------------------------

export function evaluateFlow(
  graph: FlowGraphDocument,
  ctx: FlowEvaluationContext,
  options?: FlowEvaluateOptions
): ExtendedFlowEvaluationResult {
  return runTraversal(graph, graph.entryNodeId, ctx, [], options);
}

export function resumeFlow(
  graph: FlowGraphDocument,
  pending: PendingStepUpState,
  outcome: 'pass' | 'fail' | 'timeout',
  ctx: FlowEvaluationContext,
  options?: FlowEvaluateOptions
): ExtendedFlowEvaluationResult {
  const { edgesBySourceHandle } = buildGraphIndex(graph);
  const nextNodeId = getNextNodeId(edgesBySourceHandle, pending.nodeId, outcome);

  if (!nextNodeId) {
    // Spec 04 §4.2: default timeout / missing branch safely falls back to quarantine_crm (no pixel)
    return {
      verdict: 'quarantine_crm',
      allowPixel: false,
      executedNodeIds: [...pending.executedNodeIds],
      emitWebhook: false,
      estSavedRub: 0,
      crmStage: outcome === 'timeout' ? 'quarantine_timeout' : 'quarantine',
      clientDirectives: {},
    };
  }

  return runTraversal(
    graph,
    nextNodeId,
    ctx,
    pending.executedNodeIds,
    {
      ...options,
      projectId: options?.projectId ?? pending.projectId,
    }
  );
}

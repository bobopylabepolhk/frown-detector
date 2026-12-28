import {
  ACTION_NODE_TYPES,
  CONDITION_NODE_TYPES,
  FLOW_NODE_CONFIG_SCHEMAS,
  FlowGraphDocumentSchema,
  STEPUP_NODE_TYPES,
  TERMINAL_NODE_TYPES,
  TRIGGER_NODE_TYPES,
  type FlowEdge,
  type FlowGraphDocument,
  type FlowNode,
  type FlowNodeType,
  type FlowValidationIssue,
  type FlowValidationResult,
  type StepUpConfigProvider,
} from '@frown-detector/shared-types';

// ---------------------------------------------------------------------------
// 25-Node Categorized Palette Catalog (Spec 04 §2)
// ---------------------------------------------------------------------------

export type FlowNodeCategory = 'trigger' | 'condition' | 'stepup' | 'action';

export interface FlowNodeMeta {
  type: FlowNodeType;
  category: FlowNodeCategory;
  title: string;
  description: string;
  isTerminal: boolean;
  defaultHandles: string[];
  defaultConfig: Record<string, unknown>;
  requiredProvider?: StepUpConfigProvider;
}

export const CATEGORY_META: Readonly<
  Record<FlowNodeCategory, { label: string; color: string; bg: string; border: string }>
> = {
  trigger: {
    label: 'Triggers',
    color: '#0f62fe',
    bg: '#edf5ff',
    border: '#a6c8ff',
  },
  condition: {
    label: 'Conditions',
    color: '#8a3ffc',
    bg: '#f6f2ff',
    border: '#d4bbff',
  },
  stepup: {
    label: 'Step-Ups',
    color: '#b28600',
    bg: '#fcf4d6',
    border: '#f1c21b',
  },
  action: {
    label: 'Actions',
    color: '#0e6027',
    bg: '#defbe6',
    border: '#6fdc8c',
  },
};

const TERMINAL_SET = new Set<string>(TERMINAL_NODE_TYPES);
const TRIGGER_SET = new Set<string>(TRIGGER_NODE_TYPES);

export const FLOW_NODE_CATALOG: Readonly<Record<FlowNodeType, FlowNodeMeta>> = {
  // Triggers (6)
  on_page_load: {
    type: 'on_page_load',
    category: 'trigger',
    title: 'On Page Load',
    description: 'Initial /v1/collect evaluation and pass-cookie issuance.',
    isTerminal: false,
    defaultHandles: ['next'],
    defaultConfig: { issuePassCookie: true, defaultPowBits: 16 },
  },
  on_form_submit: {
    type: 'on_form_submit',
    category: 'trigger',
    title: 'On Form Submit',
    description: 'Protected form submit via SDK verifyRequest() or drop-in script.',
    isTerminal: false,
    defaultHandles: ['next'],
    defaultConfig: { formIdPattern: '*', requirePhoneHash: true },
  },
  on_cta_click: {
    type: 'on_cta_click',
    category: 'trigger',
    title: 'On CTA Click',
    description: 'tel:, wa.me, t.me, or callback button click.',
    isTerminal: false,
    defaultHandles: ['next'],
    defaultConfig: { ctaType: 'whatsapp' },
  },
  on_quiz_step: {
    type: 'on_quiz_step',
    category: 'trigger',
    title: 'On Quiz Step',
    description: 'Marquiz or custom quiz progression trigger.',
    isTerminal: false,
    defaultHandles: ['next'],
    defaultConfig: { stepRange: [3, 10] },
  },
  on_webhook_inbound: {
    type: 'on_webhook_inbound',
    category: 'trigger',
    title: 'Inbound Webhook',
    description: 'Tilda, Marquiz, Bitrix, or custom server-to-server webhook.',
    isTerminal: false,
    defaultHandles: ['next'],
    defaultConfig: { source: 'tilda' },
  },
  on_api_check: {
    type: 'on_api_check',
    category: 'trigger',
    title: 'On API Check',
    description: 'Custom protected checkout/signup API endpoint.',
    isTerminal: false,
    defaultHandles: ['next'],
    defaultConfig: { routePattern: '/api/*' },
  },

  // Conditions (7)
  device_override_check: {
    type: 'device_override_check',
    category: 'condition',
    title: 'Device Override',
    description: 'Checks manual allow/block/challenge overrides for fd_did_*/fd_cls_*.',
    isTerminal: false,
    defaultHandles: ['allow', 'block', 'challenge', 'none'],
    defaultConfig: {},
  },
  global_threat_check: {
    type: 'global_threat_check',
    category: 'condition',
    title: 'Global Threat Pool',
    description: 'Queries opt-in anonymized cross-tenant HLL cluster/phone signals.',
    isTerminal: false,
    defaultHandles: ['flagged', 'clean'],
    defaultConfig: { minTenantsPhoneBurst: 3, minClusterFraudScore: 70 },
  },
  utm_source_branch: {
    type: 'utm_source_branch',
    category: 'condition',
    title: 'UTM / Channel Branch',
    description: 'Splits RSYA vs Search (cpc) or campaign/placement values.',
    isTerminal: false,
    defaultHandles: ['rsya', 'default'],
    defaultConfig: { field: 'utm_medium', cases: [{ handle: 'rsya', equals: ['rsya', 'yan'] }] },
  },
  risk_score_branch: {
    type: 'risk_score_branch',
    category: 'condition',
    title: 'Risk Score Branch',
    description: 'Ordered thresholds on 0–100 riskScore plus confidence floor.',
    isTerminal: false,
    defaultHandles: ['high', 'gray', 'else'],
    defaultConfig: {
      branches: [
        { handle: 'high', minScore: 70 },
        { handle: 'gray', minScore: 35 },
      ],
      lowConfidenceTo: 'gray',
      minConfidence: 0.6,
    },
  },
  reason_code_match: {
    type: 'reason_code_match',
    category: 'condition',
    title: 'Reason Code Match',
    description: 'Matches specific hard-trap or behavioral reason codes.',
    isTerminal: false,
    defaultHandles: ['matched', 'unmatched'],
    defaultConfig: { match: 'any', codes: ['DEC_HONEYPOT_FILLED', 'BRW_CDP_RUNTIME_LEAK'] },
  },
  velocity_gate: {
    type: 'velocity_gate',
    category: 'condition',
    title: 'Velocity Gate',
    description: 'Redis sliding-window limit (device, cluster, phone_hash, subnet).',
    isTerminal: false,
    defaultHandles: ['exceeded', 'ok'],
    defaultConfig: { dimension: 'phone_hash', limit: 2, windowSec: 86400 },
  },
  payload_integrity_check: {
    type: 'payload_integrity_check',
    category: 'condition',
    title: 'Payload Integrity',
    description: 'Checks RU phone format plausibility, disposable email hash, _fd_token.',
    isTerminal: false,
    defaultHandles: ['valid', 'invalid'],
    defaultConfig: {
      requireValidRuPhone: true,
      blockDisposableEmailHash: true,
      rejectMissingFdToken: true,
    },
  },

  // Step-Ups (5)
  challenge_pow: {
    type: 'challenge_pow',
    category: 'stepup',
    title: 'PoW Step-Up',
    description: 'Escalates Web Worker SHA-256 PoW (18–22 bits).',
    isTerminal: false,
    defaultHandles: ['pass', 'fail'],
    defaultConfig: { bits: 18, ttlSec: 300 },
  },
  challenge_smartcaptcha: {
    type: 'challenge_smartcaptcha',
    category: 'stepup',
    title: 'Yandex SmartCaptcha',
    description: 'Lazy-loaded invisible-with-fallback captcha (billed only on ok).',
    isTerminal: false,
    defaultHandles: ['pass', 'fail'],
    defaultConfig: { mode: 'invisible_with_fallback', ttlSec: 600, provider: 'smartcaptcha' },
    requiredProvider: 'smartcaptcha',
  },
  challenge_micro_ux: {
    type: 'challenge_micro_ux',
    category: 'stepup',
    title: 'Micro-UX Gesture',
    description: 'Lightweight RU slider/hold/gesture with isTrusted kinematics.',
    isTerminal: false,
    defaultHandles: ['pass', 'fail'],
    defaultConfig: { variant: 'slider', ttlSec: 300 },
  },
  challenge_flashcall_sms: {
    type: 'challenge_flashcall_sms',
    category: 'stepup',
    title: 'FlashCall / SMS OTP',
    description: 'Verifies phone ownership via Zvonok, Ucaller, or SMS.ru.',
    isTerminal: false,
    defaultHandles: ['pass', 'fail', 'timeout'],
    defaultConfig: { provider: 'flashcall_zvonok', fallbackSms: true, ttlSec: 600 },
    requiredProvider: 'flashcall_zvonok',
  },
  challenge_telegram_deeplink: {
    type: 'challenge_telegram_deeplink',
    category: 'stepup',
    title: 'Telegram Deep-Link',
    description: 'Zero-cost TG bot start link verification bound to pendingToken.',
    isTerminal: false,
    defaultHandles: ['pass', 'fail', 'timeout'],
    defaultConfig: { provider: 'telegram_bot', ttlSec: 600 },
    requiredProvider: 'telegram_bot',
  },

  // Actions (7)
  allow_and_gate_pixel: {
    type: 'allow_and_gate_pixel',
    category: 'action',
    title: 'Allow + Fire Pixel',
    description: 'Issues signed passToken allowing gated Metrika/VK conversions.',
    isTerminal: true,
    defaultHandles: [],
    defaultConfig: { passTokenTtlSec: 300, emitWebhook: true },
  },
  shadowban: {
    type: 'shadowban',
    category: 'action',
    title: 'Shadowban (Fake OK)',
    description: 'Returns fake 200 OK, zero pixel, zero CRM write, logs saved ₽.',
    isTerminal: true,
    defaultHandles: [],
    defaultConfig: { message: 'Спасибо! Ваша заявка принята.', countSavedRub: true },
  },
  quarantine_crm: {
    type: 'quarantine_crm',
    category: 'action',
    title: 'CRM Quarantine',
    description: 'Blocks ad-network pixel; forwards lead tagged for manual review.',
    isTerminal: true,
    defaultHandles: [],
    defaultConfig: { crmStage: 'quarantine', countSavedRub: false },
  },
  tarpit: {
    type: 'tarpit',
    category: 'action',
    title: 'CPU Tarpit',
    description: 'Burns attacker CPU/time before chaining to shadowban.',
    isTerminal: false,
    defaultHandles: ['next'],
    defaultConfig: { delayMs: 8000, powBits: 21 },
  },
  mask_or_swap_dom: {
    type: 'mask_or_swap_dom',
    category: 'action',
    title: 'Mask / Swap DOM',
    description: 'Hides or swaps tel:/wa.me/t.me links for flagged sessions.',
    isTerminal: false,
    defaultHandles: ['next'],
    defaultConfig: { selectors: ['a[href^="tel:"]'], swapContactBlock: true },
  },
  emit_webhook: {
    type: 'emit_webhook',
    category: 'action',
    title: 'Emit Webhook',
    description: 'Dispatches HMAC-signed zero-PII verdict webhook.',
    isTerminal: false,
    defaultHandles: ['next'],
    defaultConfig: {},
  },
  tag_metrika_param: {
    type: 'tag_metrika_param',
    category: 'action',
    title: 'Tag Metrika Param',
    description: 'Attaches visit params without firing conversion goals.',
    isTerminal: false,
    defaultHandles: ['next'],
    defaultConfig: { params: { fd_verdict: 'clean' } },
  },
};

export const PALETTE_GROUPS: ReadonlyArray<{ category: FlowNodeCategory; types: readonly FlowNodeType[] }> = [
  { category: 'trigger', types: TRIGGER_NODE_TYPES },
  { category: 'condition', types: CONDITION_NODE_TYPES },
  { category: 'stepup', types: STEPUP_NODE_TYPES },
  { category: 'action', types: ACTION_NODE_TYPES },
];

export function getOutgoingHandlesForNode(node: FlowNode): string[] {
  const cfg = (node.config ?? {}) as Record<string, unknown>;
  if (TRIGGER_SET.has(node.type)) return ['next'];
  switch (node.type) {
    case 'device_override_check':
      return ['allow', 'block', 'challenge', 'none'];
    case 'global_threat_check':
      return ['flagged', 'clean'];
    case 'utm_source_branch': {
      const handles = new Set<string>(['default']);
      if (Array.isArray(cfg.cases)) {
        for (const c of cfg.cases) {
          if (c && typeof c === 'object' && typeof (c as { handle?: unknown }).handle === 'string') {
            const h = (c as { handle: string }).handle;
            if (h) handles.add(h);
          }
        }
      }
      return Array.from(handles);
    }
    case 'risk_score_branch': {
      const handles = new Set<string>(['else']);
      if (Array.isArray(cfg.branches)) {
        for (const b of cfg.branches) {
          if (b && typeof b === 'object' && typeof (b as { handle?: unknown }).handle === 'string') {
            const h = (b as { handle: string }).handle;
            if (h) handles.add(h);
          }
        }
      }
      if (typeof cfg.lowConfidenceTo === 'string' && cfg.lowConfidenceTo.length > 0) {
        handles.add(cfg.lowConfidenceTo);
      }
      return Array.from(handles);
    }
    case 'reason_code_match':
      return ['matched', 'unmatched'];
    case 'velocity_gate':
      return ['exceeded', 'ok'];
    case 'payload_integrity_check':
      return ['valid', 'invalid'];
    case 'challenge_pow':
    case 'challenge_smartcaptcha':
    case 'challenge_micro_ux':
      return ['pass', 'fail'];
    case 'challenge_flashcall_sms':
    case 'challenge_telegram_deeplink':
      return ['pass', 'fail', 'timeout'];
    case 'tarpit':
    case 'mask_or_swap_dom':
    case 'emit_webhook':
    case 'tag_metrika_param':
      return ['next'];
    default:
      return [];
  }
}

export function isTerminalNodeType(type: FlowNodeType): boolean {
  return TERMINAL_SET.has(type);
}

export function isTriggerNodeType(type: FlowNodeType): boolean {
  return TRIGGER_SET.has(type);
}

// ---------------------------------------------------------------------------
// Browser-Safe Defensive Flow Validator (mirrors @frown-detector/flow-engine)
// Used for instant client feedback & offline fallback; server route calls the
// canonical validateFlow() from @frown-detector/flow-engine/validator.
// ---------------------------------------------------------------------------

export interface ClientFlowValidationResult extends FlowValidationResult {
  compiledHash?: string;
  source: 'flow-engine-api' | 'browser-fallback';
}

const MAX_FLOW_STEPS = 25;
const MAX_FLOW_NODES = 60;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function findPrototypePollutionKey(value: unknown, seen = new Set<object>()): string | null {
  if (!value || typeof value !== 'object') return null;
  if (seen.has(value as object)) return null;
  seen.add(value as object);
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = findPrototypePollutionKey(item, seen);
      if (hit) return hit;
    }
    return null;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) return key;
    const hit = findPrototypePollutionKey((value as Record<string, unknown>)[key], seen);
    if (hit) return hit;
  }
  return null;
}

export function validateFlowBrowserSafe(
  rawGraph: unknown,
  enabledProviders?: StepUpConfigProvider[]
): ClientFlowValidationResult {
  const issues: FlowValidationIssue[] = [];

  if (!rawGraph || typeof rawGraph !== 'object') {
    return {
      valid: false,
      issues: [{ code: 'INVALID_SCHEMA', message: 'Flow graph must be a non-null object.' }],
      topologicalOrder: [],
      maxDepth: 0,
      source: 'browser-fallback',
    };
  }

  const graph = rawGraph as Partial<FlowGraphDocument>;

  // Check graph root keys (excluding nodes/edges which are checked per-item with ids)
  for (const key of Object.getOwnPropertyNames(rawGraph)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      issues.push({
        code: 'INVALID_SCHEMA',
        message: `[PROTOTYPE_POLLUTION] Forbidden key "${key}" on flow graph root.`,
      });
    } else if (key !== 'nodes' && key !== 'edges') {
      const hit = findPrototypePollutionKey((rawGraph as Record<string, unknown>)[key]);
      if (hit) {
        issues.push({
          code: 'INVALID_SCHEMA',
          message: `[PROTOTYPE_POLLUTION] Forbidden key "${hit}" in flow graph field "${key}".`,
        });
      }
    }
  }

  if (typeof graph.maxSteps === 'number' && !Number.isFinite(graph.maxSteps)) {
    issues.push({
      code: 'INVALID_SCHEMA',
      message: `maxSteps must be a finite number between 1 and ${MAX_FLOW_STEPS}.`,
    });
  } else if (typeof graph.maxSteps === 'number' && graph.maxSteps > MAX_FLOW_STEPS) {
    issues.push({
      code: 'MAX_STEPS_EXCEEDED',
      message: `maxSteps (${graph.maxSteps}) exceeds hard limit of ${MAX_FLOW_STEPS}.`,
    });
  }
  if (Array.isArray(graph.nodes) && graph.nodes.length > MAX_FLOW_NODES) {
    issues.push({
      code: 'MAX_NODES_EXCEEDED',
      message: `Node count (${graph.nodes.length}) exceeds hard limit of ${MAX_FLOW_NODES}.`,
    });
  }

  const parsed = FlowGraphDocumentSchema.safeParse(rawGraph);
  if (!parsed.success) {
    for (const err of parsed.error.issues) {
      issues.push({
        code: 'INVALID_SCHEMA',
        message: `${err.path.length ? `${err.path.join('.')}: ` : ''}${err.message}`,
      });
    }
  }

  if (!Array.isArray(graph.nodes) || !Array.isArray(graph.edges)) {
    return {
      valid: false,
      issues,
      topologicalOrder: [],
      maxDepth: 0,
      source: 'browser-fallback',
    };
  }

  const nodesById = new Map<string, FlowNode>();
  for (const node of graph.nodes) {
    if (!node || typeof node !== 'object') continue;
    const nodeId = typeof node.id === 'string' && node.id ? node.id : undefined;
    const protoHit = findPrototypePollutionKey(node);
    if (protoHit) {
      issues.push({
        code: 'INVALID_NODE_CONFIG',
        nodeId,
        message: `[PROTOTYPE_POLLUTION] Forbidden key "${protoHit}" in node${nodeId ? ` "${nodeId}"` : ''}.`,
      });
    }
    if (!nodeId) continue;
    if (nodesById.has(nodeId)) {
      issues.push({
        code: 'INVALID_SCHEMA',
        nodeId,
        message: `Duplicate node id "${nodeId}".`,
      });
      continue;
    }
    nodesById.set(nodeId, node);
  }

  const entryNode = typeof graph.entryNodeId === 'string' ? nodesById.get(graph.entryNodeId) : undefined;
  if (!entryNode) {
    issues.push({
      code: 'MISSING_ENTRY_NODE',
      message: `entryNodeId "${String(graph.entryNodeId ?? '')}" does not match any node.`,
    });
  } else if (!isTriggerNodeType(entryNode.type)) {
    issues.push({
      code: 'INVALID_ENTRY_TYPE',
      nodeId: entryNode.id,
      message: `Entry node "${entryNode.id}" must be a trigger node.`,
    });
  }

  const providerSet = enabledProviders ? new Set(enabledProviders) : null;
  for (const node of nodesById.values()) {
    const schema = FLOW_NODE_CONFIG_SCHEMAS[node.type];
    if (!schema) {
      issues.push({
        code: 'INVALID_NODE_CONFIG',
        nodeId: node.id,
        message: `Unknown node type "${String(node.type)}".`,
      });
      continue;
    }
    const cfgCheck = schema.safeParse(node.config ?? {});
    if (!cfgCheck.success) {
      issues.push({
        code: 'INVALID_NODE_CONFIG',
        nodeId: node.id,
        message: cfgCheck.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; '),
      });
    }
    if (providerSet) {
      const meta = FLOW_NODE_CATALOG[node.type];
      const reqProvider =
        typeof (node.config as Record<string, unknown> | undefined)?.provider === 'string'
          ? ((node.config as Record<string, unknown>).provider as StepUpConfigProvider)
          : meta?.requiredProvider;
      if (reqProvider && !providerSet.has(reqProvider)) {
        issues.push({
          code: 'MISSING_PROVIDER_CONFIG',
          nodeId: node.id,
          message: `Node "${node.id}" requires enabled provider "${reqProvider}".`,
        });
      }
    }
  }

  const outgoing = new Map<string, Map<string, FlowEdge>>();
  for (const id of nodesById.keys()) outgoing.set(id, new Map());

  const validEdges: FlowEdge[] = [];
  for (const edge of graph.edges) {
    if (!edge || typeof edge !== 'object') continue;
    const edgeProtoHit = findPrototypePollutionKey(edge);
    if (edgeProtoHit) {
      issues.push({
        code: 'INVALID_SCHEMA',
        edgeId: typeof edge.id === 'string' ? edge.id : undefined,
        message: `[PROTOTYPE_POLLUTION] Forbidden key "${edgeProtoHit}" in edge${typeof edge.id === 'string' && edge.id ? ` "${edge.id}"` : ''}.`,
      });
    }
    if (!nodesById.has(edge.source) || !nodesById.has(edge.target)) {
      issues.push({
        code: 'MISSING_TARGET',
        edgeId: edge.id,
        message: `Edge "${edge.id}" references missing node.`,
      });
      continue;
    }
    const map = outgoing.get(edge.source)!;
    if (map.has(edge.sourceHandle)) {
      issues.push({
        code: 'INVALID_SCHEMA',
        edgeId: edge.id,
        nodeId: edge.source,
        message: `Duplicate outgoing handle "${edge.sourceHandle}" on node "${edge.source}".`,
      });
    } else {
      map.set(edge.sourceHandle, edge);
    }
    validEdges.push(edge);
  }

  // Kahn's topological sort
  const inDegree = new Map<string, number>();
  const adj = new Map<string, string[]>();
  for (const id of nodesById.keys()) {
    inDegree.set(id, 0);
    adj.set(id, []);
  }
  for (const e of validEdges) {
    adj.get(e.source)!.push(e.target);
    inDegree.set(e.target, (inDegree.get(e.target) ?? 0) + 1);
  }
  const queue = Array.from(nodesById.keys())
    .filter((id) => (inDegree.get(id) ?? 0) === 0)
    .sort();
  const topo: string[] = [];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    topo.push(cur);
    for (const next of adj.get(cur) ?? []) {
      const d = (inDegree.get(next) ?? 0) - 1;
      inDegree.set(next, d);
      if (d === 0) {
        queue.push(next);
        queue.sort();
      }
    }
  }
  const hasCycle = topo.length < nodesById.size;
  if (hasCycle) {
    const visited = new Set(topo);
    const cycleIds = Array.from(nodesById.keys()).filter((id) => !visited.has(id));
    issues.push({
      code: 'CYCLE_DETECTED',
      nodeId: cycleIds[0],
      message: `Cycle detected involving nodes: ${cycleIds.join(', ')}`,
    });
  }

  // Reachability
  if (entryNode) {
    const reachable = new Set<string>([entryNode.id]);
    const bfs = [entryNode.id];
    while (bfs.length > 0) {
      const cur = bfs.shift()!;
      for (const e of outgoing.get(cur)?.values() ?? []) {
        if (!reachable.has(e.target)) {
          reachable.add(e.target);
          bfs.push(e.target);
        }
      }
    }
    for (const id of nodesById.keys()) {
      if (!reachable.has(id)) {
        issues.push({
          code: 'UNREACHABLE_NODE',
          nodeId: id,
          message: `Node "${id}" is unreachable from entry "${entryNode.id}".`,
        });
      }
    }
  }

  // Dead ends & missing handles
  for (const node of nodesById.values()) {
    const handles = outgoing.get(node.id) ?? new Map<string, FlowEdge>();
    const required = getOutgoingHandlesForNode(node);
    if (!isTerminalNodeType(node.type) && handles.size === 0) {
      issues.push({
        code: 'DEAD_END_NODE',
        nodeId: node.id,
        message: `Non-terminal node "${node.id}" has no outgoing edges.`,
      });
    }
    for (const h of required) {
      if (!handles.has(h)) {
        issues.push({
          code: 'MISSING_REQUIRED_HANDLE',
          nodeId: node.id,
          message: `Node "${node.id}" is missing required outgoing handle "${h}".`,
        });
      }
    }
  }

  // Max depth
  let maxDepth = 0;
  if (!hasCycle && entryNode) {
    const dist = new Map<string, number>([[entryNode.id, 1]]);
    maxDepth = 1;
    for (const id of topo) {
      const d = dist.get(id);
      if (d === undefined) continue;
      if (d > maxDepth) maxDepth = d;
      for (const e of outgoing.get(id)?.values() ?? []) {
        const prev = dist.get(e.target) ?? 0;
        if (d + 1 > prev) dist.set(e.target, d + 1);
      }
    }
    const safeRawMaxSteps =
      typeof graph.maxSteps === 'number' && Number.isFinite(graph.maxSteps)
        ? graph.maxSteps
        : MAX_FLOW_STEPS;
    const maxSteps = Math.min(Math.max(1, safeRawMaxSteps), MAX_FLOW_STEPS);
    if (maxDepth > maxSteps) {
      issues.push({
        code: 'MAX_STEPS_EXCEEDED',
        message: `Longest path depth (${maxDepth}) exceeds maxSteps (${maxSteps}).`,
      });
    }
  }

  return {
    valid: issues.length === 0,
    issues,
    topologicalOrder: hasCycle ? [] : topo,
    maxDepth,
    source: 'browser-fallback',
  };
}

/**
 * Safely parses user-supplied JSON into a FlowGraphDocument candidate without throwing.
 */
export function safeParseFlowJson(rawJson: string): {
  ok: true;
  data: unknown;
} | {
  ok: false;
  error: string;
} {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, error: 'Flow JSON must be an object with nodes and edges arrays.' };
    }
    return { ok: true, data: parsed };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Invalid JSON syntax.',
    };
  }
}

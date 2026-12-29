import {
  FLOW_NODE_CONFIG_SCHEMAS,
  FlowGraphDocumentSchema,
  STEPUP_CONFIG_PROVIDERS,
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
import { sha256Hex } from '@frown-detector/shared-types/crypto';

// ---------------------------------------------------------------------------
// Constants & Limits (Spec 04 §4.1)
// ---------------------------------------------------------------------------

export const MAX_FLOW_STEPS = 25;
export const MAX_FLOW_NODES = 60;
const MAX_SCAN_DEPTH = 64;

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Config keys that indicate raw PII inspection/persistence (Strict Zero-PII Pass-Through / 152-FZ).
 * Explicitly allowed hashed/boolean keys (phoneHash, requirePhoneHash,
 * requireValidRuPhone, blockDisposableEmailHash, etc.) are exempted.
 */
const ALLOWED_PII_ADJACENT_KEYS = new Set([
  'phonehash',
  'phone_hash',
  'emailhash',
  'email_hash',
  'requirephonehash',
  'require_phone_hash',
  'requirevalidruphone',
  'require_valid_ru_phone',
  'blockdisposableemailhash',
  'block_disposable_email_hash',
  'phonehmac',
  'phone_hmac',
  'phonehmacshort',
  'phone_hmac_short',
  'globalphonehmac',
  'global_phone_hmac',
  'ipsubnet',
  'ip_subnet',
  'ipsubnethmac',
  'ip_subnet_hmac',
  'iphmac',
  'ip_hmac',
  'botusername',
  'bot_username',
]);

const FORBIDDEN_RAW_PII_KEY_PATTERN =
  /^(?:raw_?pii|persist_?(?:raw_?)?pii|log_?raw_?(?:phone|email|ip)|store_?raw_?(?:phone|email|ip)|raw_?lead|passport|snils|inn|address|birth_?date|dob|fio|surname|middle_?name|first_?name|last_?name|full_?name|phone_?number|telephone|mobile|msisdn|email_?address|e_?mail|ip_?address|ip_?addr)$|(?:^|_)(?:raw|user|client|customer|lead|visitor|contact|remote|source|src|dst|dest|real|original|plain|plaintext)?_?(?:phone|tel|email|mail|ip|name|pii)(?:_?(?:raw|num|number|addr|address|val|value|str|text))?$/i;

const RAW_EMAIL_VALUE_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const RAW_RU_PHONE_VALUE_PATTERN =
  /(?<![A-Za-z0-9])(?:\+7|[78])[\s()-]*(?:\d[\s()-]*){9}\d(?![A-Za-z0-9])/;
const RAW_INTL_PHONE_VALUE_PATTERN = /(?<![A-Za-z0-9])\+[1-9]\d{6,14}(?![A-Za-z0-9])/;
const RAW_IPV4_VALUE_PATTERN =
  /(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)/;

const TRIGGER_TYPE_SET = new Set<string>(TRIGGER_NODE_TYPES);
const TERMINAL_TYPE_SET = new Set<string>(TERMINAL_NODE_TYPES);
const ALLOWED_AFTER_ALLOW_NODE_TYPES = new Set<FlowNodeType>([
  'emit_webhook',
  'tag_metrika_param',
]);

function compareStringsDeterministic(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export interface FlowValidationOptions {
  enabledProviders?: StepUpConfigProvider[];
}

export interface CompiledFlowValidationResult extends FlowValidationResult {
  compiledHash?: string;
}

// ---------------------------------------------------------------------------
// Canonical Hashing
// ---------------------------------------------------------------------------

function canonicalizeValue(value: unknown, depth = 0): unknown {
  if (depth > MAX_SCAN_DEPTH) {
    return null;
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item, depth + 1));
  }
  const obj = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort(compareStringsDeterministic)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) continue;
    const v = obj[key];
    if (v !== undefined) {
      sorted[key] = canonicalizeValue(v, depth + 1);
    }
  }
  return sorted;
}

function canonicalizeNodeConfig(nodeType: FlowNodeType, rawConfig: unknown): unknown {
  const cfg = canonicalizeValue(rawConfig ?? {});
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) {
    return cfg;
  }
  const rec = { ...(cfg as Record<string, unknown>) };

  if (nodeType === 'reason_code_match' && Array.isArray(rec.codes)) {
    const dedup = new Set<string>();
    for (const c of rec.codes) {
      if (typeof c === 'string') dedup.add(c);
    }
    rec.codes = Array.from(dedup).sort(compareStringsDeterministic);
  } else if (nodeType === 'risk_score_branch' && Array.isArray(rec.branches)) {
    rec.branches = [...rec.branches].sort((a, b) => {
      const ba = a as { minScore?: number; handle?: string };
      const bb = b as { minScore?: number; handle?: string };
      const scoreDiff = (bb.minScore ?? 0) - (ba.minScore ?? 0);
      if (scoreDiff !== 0) return scoreDiff;
      return compareStringsDeterministic(String(ba.handle ?? ''), String(bb.handle ?? ''));
    });
  } else if (nodeType === 'utm_source_branch' && Array.isArray(rec.cases)) {
    rec.cases = rec.cases.map((c) => {
      if (!c || typeof c !== 'object' || Array.isArray(c)) return c;
      const caseRec = { ...(c as Record<string, unknown>) };
      if (Array.isArray(caseRec.equals)) {
        const dedup = new Set<string>();
        for (const eq of caseRec.equals) {
          if (typeof eq === 'string') dedup.add(eq.trim().toLowerCase());
        }
        caseRec.equals = Array.from(dedup).sort(compareStringsDeterministic);
      }
      return caseRec;
    });
  } else if (nodeType === 'mask_or_swap_dom' && Array.isArray(rec.selectors)) {
    const dedup = new Set<string>();
    for (const s of rec.selectors) {
      if (typeof s === 'string') dedup.add(s);
    }
    rec.selectors = Array.from(dedup).sort(compareStringsDeterministic);
  }

  return canonicalizeValue(rec);
}

/**
 * Computes a deterministic SHA-256 hash over a semantically canonicalized
 * FlowGraphDocument. Layout coordinates (`position`), serialization order,
 * locale settings, and order-independent config arrays do not affect the hash.
 */
export function computeCompiledHash(graph: FlowGraphDocument): string {
  const canonicalGraph = {
    schemaVersion: graph.schemaVersion,
    flowId: graph.flowId,
    version: graph.version,
    name: graph.name,
    entryNodeId: graph.entryNodeId,
    maxSteps: graph.maxSteps,
    nodes: [...graph.nodes]
      .sort((a, b) => compareStringsDeterministic(a.id, b.id))
      .map((n) => ({
        id: n.id,
        type: n.type,
        label: n.label,
        config: canonicalizeNodeConfig(n.type, n.config),
      })),
    edges: [...graph.edges]
      .sort(
        (a, b) =>
          compareStringsDeterministic(a.source, b.source) ||
          compareStringsDeterministic(a.sourceHandle, b.sourceHandle) ||
          compareStringsDeterministic(a.target, b.target) ||
          compareStringsDeterministic(a.id, b.id)
      )
      .map((e) => ({
        id: e.id,
        source: e.source,
        sourceHandle: e.sourceHandle,
        target: e.target,
      })),
  };

  return sha256Hex(JSON.stringify(canonicalGraph));
}

// ---------------------------------------------------------------------------
// Security Guards: Prototype Pollution & Zero-PII (Iterative + Depth-Bounded)
// ---------------------------------------------------------------------------

type ProtoScanHit = { kind: 'proto' | 'depth'; message: string };

function findPrototypePollutionKey(value: unknown, rootPath = 'config'): ProtoScanHit | null {
  const seen = new Set<object>();
  const stack: Array<{ value: unknown; path: string; depth: number }> = [
    { value, path: rootPath, depth: 0 },
  ];

  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.value === null || typeof frame.value !== 'object') continue;
    if (frame.depth > MAX_SCAN_DEPTH) {
      return {
        kind: 'depth',
        message: `Maximum config nesting depth (${MAX_SCAN_DEPTH}) exceeded at ${frame.path}`,
      };
    }
    const obj = frame.value as object;
    if (seen.has(obj)) continue;
    seen.add(obj);

    if (Array.isArray(obj)) {
      for (let i = obj.length - 1; i >= 0; i--) {
        stack.push({
          value: obj[i],
          path: `${frame.path}[${i}]`,
          depth: frame.depth + 1,
        });
      }
      continue;
    }

    const keys = Object.getOwnPropertyNames(obj);
    for (const key of keys) {
      if (FORBIDDEN_PROTO_KEYS.has(key)) {
        return {
          kind: 'proto',
          message: `[PROTOTYPE_POLLUTION] Forbidden key detected at ${frame.path}.${key}`,
        };
      }
      const child = (obj as Record<string, unknown>)[key];
      if (child !== null && typeof child === 'object') {
        stack.push({
          value: child,
          path: `${frame.path}.${key}`,
          depth: frame.depth + 1,
        });
      }
    }
  }
  return null;
}

function decodePercentEncodedSafe(raw: string): string {
  let current = raw;
  for (let pass = 0; pass < 2; pass++) {
    if (!current.includes('%')) break;
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      next = current.replace(/%([0-9a-fA-F]{2})/g, (_m, hex: string) =>
        String.fromCharCode(parseInt(hex, 16))
      );
    }
    if (next === current) break;
    current = next;
  }
  return current;
}

function findRawPiiStringViolation(
  value: string,
  path: string,
  allowFieldRefLiterals = false
): string | null {
  const candidates = value.includes('%') ? [value, decodePercentEncodedSafe(value)] : [value];
  for (const candidate of candidates) {
    if (RAW_EMAIL_VALUE_PATTERN.test(candidate)) {
      return `Literal email address detected at ${path}`;
    }
    if (RAW_RU_PHONE_VALUE_PATTERN.test(candidate) || RAW_INTL_PHONE_VALUE_PATTERN.test(candidate)) {
      return `Literal phone number detected at ${path}`;
    }
    if (RAW_IPV4_VALUE_PATTERN.test(candidate)) {
      return `Literal IPv4 address detected at ${path}`;
    }
  }
  if (
    !allowFieldRefLiterals &&
    /^(?:raw_?phone|raw_?email|raw_?name|raw_?ip|passport|snils|inn)$/i.test(value.trim())
  ) {
    return `Raw PII field reference "${value}" detected at ${path}`;
  }
  return null;
}

function findRawPiiViolation(
  nodeType: FlowNodeType,
  rootValue: unknown,
  rootPath = 'config'
): string | null {
  const seen = new Set<object>();
  const stack: Array<{ value: unknown; path: string; depth: number }> = [
    { value: rootValue, path: rootPath, depth: 0 },
  ];
  const allowFieldRefLiterals = nodeType === 'shadowban' || nodeType === 'on_form_submit';

  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.value === null || frame.value === undefined) continue;

    if (typeof frame.value === 'string') {
      const hit = findRawPiiStringViolation(frame.value, frame.path, allowFieldRefLiterals);
      if (hit) return hit;
      continue;
    }

    if (typeof frame.value !== 'object') continue;
    if (frame.depth > MAX_SCAN_DEPTH) {
      return `Maximum config nesting depth (${MAX_SCAN_DEPTH}) exceeded at ${frame.path}`;
    }
    const obj = frame.value as object;
    if (seen.has(obj)) continue;
    seen.add(obj);

    if (Array.isArray(obj)) {
      for (let i = obj.length - 1; i >= 0; i--) {
        stack.push({
          value: obj[i],
          path: `${frame.path}[${i}]`,
          depth: frame.depth + 1,
        });
      }
      continue;
    }

    const record = obj as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      const normalized = key.toLowerCase();
      if (!ALLOWED_PII_ADJACENT_KEYS.has(normalized) && FORBIDDEN_RAW_PII_KEY_PATTERN.test(key)) {
        return `Raw PII config key "${key}" is forbidden at ${frame.path}.${key}`;
      }
      stack.push({
        value: record[key],
        path: `${frame.path}.${key}`,
        depth: frame.depth + 1,
      });
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Required Outgoing Handles per Node Type
// ---------------------------------------------------------------------------

export function getRequiredHandlesForNode(node: FlowNode): string[] {
  const cfg = (node.config ?? {}) as Record<string, unknown>;

  if (TRIGGER_TYPE_SET.has(node.type)) {
    return ['next'];
  }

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
            if (h.length > 0) handles.add(h);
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
            if (h.length > 0) handles.add(h);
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
    case 'verified_agent_branch':
      return ['geo_crawler', 'ad_verifier', 'user_action_agent', 'unverified'];
    case 'challenge_pow':
    case 'challenge_smartcaptcha':
    case 'challenge_micro_ux':
      return ['pass', 'fail'];
    case 'challenge_flashcall_sms':
    case 'challenge_telegram_deeplink':
    case 'challenge_magic_link':
      return ['pass', 'fail', 'timeout'];
    case 'tarpit':
    case 'mask_or_swap_dom':
    case 'emit_webhook':
    case 'tag_metrika_param':
      return ['next'];
    case 'allow_and_gate_pixel':
    case 'shadowban':
    case 'quarantine_crm':
      return [];
    default:
      return [];
  }
}

export function getRequiredProviderForNode(node: FlowNode): StepUpConfigProvider | null {
  const cfg = (node.config ?? {}) as Record<string, unknown>;
  switch (node.type) {
    case 'challenge_smartcaptcha': {
      const p = cfg.provider;
      return (typeof p === 'string' ? p : 'smartcaptcha') as StepUpConfigProvider;
    }
    case 'challenge_flashcall_sms': {
      const p = cfg.provider;
      return (typeof p === 'string' ? p : 'flashcall_zvonok') as StepUpConfigProvider;
    }
    case 'challenge_telegram_deeplink': {
      const p = cfg.provider;
      return (typeof p === 'string' ? p : STEPUP_CONFIG_PROVIDERS.TELEGRAM_BOT) as StepUpConfigProvider;
    }
    case 'challenge_magic_link': {
      const p = cfg.provider;
      return (typeof p === 'string' ? p : STEPUP_CONFIG_PROVIDERS.MAGIC_LINK) as StepUpConfigProvider;
    }
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// Kahn's Topological Sort & Longest Path Depth
// ---------------------------------------------------------------------------

function runKahnTopologicalSort(
  nodeIds: string[],
  edges: FlowEdge[]
): { topologicalOrder: string[]; hasCycle: boolean; cycleNodeIds: string[] } {
  const nodeSet = new Set(nodeIds);
  const inDegree = new Map<string, number>();
  const adjacency = new Map<string, string[]>();

  for (const id of nodeIds) {
    inDegree.set(id, 0);
    adjacency.set(id, []);
  }

  for (const edge of edges) {
    if (!nodeSet.has(edge.source) || !nodeSet.has(edge.target)) continue;
    adjacency.get(edge.source)!.push(edge.target);
    inDegree.set(edge.target, (inDegree.get(edge.target) ?? 0) + 1);
  }

  // Deterministic queue order using lexicographical sort
  const queue: string[] = [];
  for (const id of nodeIds) {
    if ((inDegree.get(id) ?? 0) === 0) {
      queue.push(id);
    }
  }
  queue.sort(compareStringsDeterministic);

  const topologicalOrder: string[] = [];
  while (queue.length > 0) {
    const current = queue.shift()!;
    topologicalOrder.push(current);

    for (const next of adjacency.get(current) ?? []) {
      const deg = (inDegree.get(next) ?? 0) - 1;
      inDegree.set(next, deg);
      if (deg === 0) {
        queue.push(next);
        queue.sort(compareStringsDeterministic);
      }
    }
  }

  const hasCycle = topologicalOrder.length < nodeIds.length;
  const visited = new Set(topologicalOrder);
  const cycleNodeIds = hasCycle ? nodeIds.filter((id) => !visited.has(id)) : [];
  return { topologicalOrder, hasCycle, cycleNodeIds };
}

function computeMaxDepthFromEntry(
  entryNodeId: string,
  topologicalOrder: string[],
  edges: FlowEdge[]
): number {
  const nodeSet = new Set(topologicalOrder);
  if (!nodeSet.has(entryNodeId)) return 0;

  const outgoing = new Map<string, string[]>();
  for (const id of topologicalOrder) outgoing.set(id, []);
  for (const e of edges) {
    if (nodeSet.has(e.source) && nodeSet.has(e.target)) {
      outgoing.get(e.source)!.push(e.target);
    }
  }

  const dist = new Map<string, number>();
  dist.set(entryNodeId, 1);

  let maxDepth = 1;
  for (const id of topologicalOrder) {
    const d = dist.get(id);
    if (d === undefined) continue;
    if (d > maxDepth) maxDepth = d;
    for (const target of outgoing.get(id) ?? []) {
      const prev = dist.get(target) ?? 0;
      if (d + 1 > prev) {
        dist.set(target, d + 1);
      }
    }
  }

  return maxDepth;
}

// ---------------------------------------------------------------------------
// Public DAG Validator & Compiler
// ---------------------------------------------------------------------------

export function validateFlow(
  graph: FlowGraphDocument,
  options?: FlowValidationOptions
): CompiledFlowValidationResult {
  const issues: FlowValidationIssue[] = [];

  if (!graph || typeof graph !== 'object') {
    return {
      valid: false,
      issues: [{ code: 'INVALID_SCHEMA', message: 'Flow graph must be a non-null object' }],
      topologicalOrder: [],
      maxDepth: 0,
    };
  }

  // Raw security scan BEFORE Zod parses/strips keys (root graph, nodes, edges)
  for (const key of Object.getOwnPropertyNames(graph)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      issues.push({
        code: 'INVALID_NODE_CONFIG',
        message: `[PROTOTYPE_POLLUTION] Forbidden key detected at graph.${key}`,
      });
      continue;
    }
    if (key === 'nodes' || key === 'edges') continue;
    const hit = findPrototypePollutionKey(
      (graph as unknown as Record<string, unknown>)[key],
      `graph.${key}`
    );
    if (hit) {
      issues.push({
        code: 'INVALID_NODE_CONFIG',
        message: hit.message,
      });
    }
  }

  if (typeof graph.name === 'string') {
    const namePii = findRawPiiStringViolation(graph.name, 'graph.name', true);
    if (namePii) {
      issues.push({
        code: 'INVALID_NODE_CONFIG',
        message: `[ZERO_PII_VIOLATION] ${namePii}`,
      });
    }
  }

  if (Array.isArray(graph.nodes)) {
    for (const node of graph.nodes) {
      if (!node || typeof node !== 'object') continue;
      const nodeIdStr = typeof node.id === 'string' ? node.id : undefined;
      const nodeProtoHit = findPrototypePollutionKey(node, `nodes.${String(node.id ?? '')}`);
      if (nodeProtoHit) {
        issues.push({
          code: 'INVALID_NODE_CONFIG',
          nodeId: nodeIdStr,
          message: nodeProtoHit.message,
        });
      }
    }
  }

  if (Array.isArray(graph.edges)) {
    for (const edge of graph.edges) {
      if (!edge || typeof edge !== 'object') continue;
      const edgeIdStr = typeof edge.id === 'string' ? edge.id : undefined;
      const edgeProtoHit = findPrototypePollutionKey(edge, `edges.${String(edge.id ?? '')}`);
      if (edgeProtoHit) {
        issues.push({
          code: 'INVALID_NODE_CONFIG',
          edgeId: edgeIdStr,
          message: edgeProtoHit.message,
        });
      }
    }
  }

  // Check hard cardinality limits early for clear diagnostic codes
  if (typeof graph.maxSteps === 'number' && graph.maxSteps > MAX_FLOW_STEPS) {
    issues.push({
      code: 'MAX_STEPS_EXCEEDED',
      message: `maxSteps (${graph.maxSteps}) exceeds hard limit of ${MAX_FLOW_STEPS}`,
    });
  }
  if (Array.isArray(graph.nodes) && graph.nodes.length > MAX_FLOW_NODES) {
    issues.push({
      code: 'MAX_NODES_EXCEEDED',
      message: `Node count (${graph.nodes.length}) exceeds hard limit of ${MAX_FLOW_NODES}`,
    });
  }

  // Full AST schema validation
  const parsed = FlowGraphDocumentSchema.safeParse(graph);
  if (!parsed.success) {
    for (const err of parsed.error.issues) {
      const pathStr = err.path.join('.');
      if (pathStr === 'maxSteps' && typeof graph.maxSteps === 'number' && graph.maxSteps > MAX_FLOW_STEPS) {
        continue;
      }
      if (pathStr === 'nodes' && Array.isArray(graph.nodes) && graph.nodes.length > MAX_FLOW_NODES) {
        continue;
      }
      issues.push({
        code: 'INVALID_SCHEMA',
        message: `${pathStr ? `${pathStr}: ` : ''}${err.message}`,
      });
    }
  }

  // If nodes or edges aren't valid arrays, stop early
  if (!Array.isArray(graph.nodes) || !Array.isArray(graph.edges)) {
    return {
      valid: false,
      issues,
      topologicalOrder: [],
      maxDepth: 0,
    };
  }

  const nodesById = new Map<string, FlowNode>();
  const duplicateNodeIds = new Set<string>();

  for (const node of graph.nodes) {
    if (!node || typeof node.id !== 'string' || !node.id) continue;
    if (nodesById.has(node.id)) {
      duplicateNodeIds.add(node.id);
      issues.push({
        code: 'INVALID_SCHEMA',
        nodeId: node.id,
        message: `Duplicate node id "${node.id}"`,
      });
      continue;
    }
    nodesById.set(node.id, node);
  }

  // Entry node checks
  const entryNode = typeof graph.entryNodeId === 'string' ? nodesById.get(graph.entryNodeId) : undefined;
  if (!entryNode) {
    issues.push({
      code: 'MISSING_ENTRY_NODE',
      nodeId: typeof graph.entryNodeId === 'string' ? graph.entryNodeId : undefined,
      message: `entryNodeId "${String(graph.entryNodeId ?? '')}" does not match any node`,
    });
  } else if (!TRIGGER_TYPE_SET.has(entryNode.type)) {
    issues.push({
      code: 'INVALID_ENTRY_TYPE',
      nodeId: entryNode.id,
      message: `Entry node "${entryNode.id}" has type "${entryNode.type}", expected a trigger node`,
    });
  }

  // Per-node config Zod schema, Zero-PII guard, and provider dependency checks
  const enabledProviderSet =
    options?.enabledProviders !== undefined ? new Set(options.enabledProviders) : null;

  for (const node of nodesById.values()) {
    const schema = FLOW_NODE_CONFIG_SCHEMAS[node.type];
    if (!schema) {
      issues.push({
        code: 'INVALID_NODE_CONFIG',
        nodeId: node.id,
        message: `Unknown node type "${String(node.type)}"`,
      });
      continue;
    }

    if (typeof node.label === 'string') {
      const labelPii = findRawPiiStringViolation(node.label, `nodes.${node.id}.label`, true);
      if (labelPii) {
        issues.push({
          code: 'INVALID_NODE_CONFIG',
          nodeId: node.id,
          message: `[ZERO_PII_VIOLATION] ${labelPii}`,
        });
      }
    }

    const rawConfig = node.config ?? {};
    const piiViolation = findRawPiiViolation(node.type, rawConfig, `nodes.${node.id}.config`);
    if (piiViolation) {
      issues.push({
        code: 'INVALID_NODE_CONFIG',
        nodeId: node.id,
        message: `[ZERO_PII_VIOLATION] ${piiViolation}`,
      });
    }

    // Strict node-specific invariants not enforced by base shared-types Zod schemas
    if (node.type === 'challenge_smartcaptcha' && rawConfig && typeof rawConfig === 'object') {
      const p = (rawConfig as Record<string, unknown>).provider;
      if (p !== undefined && p !== 'smartcaptcha') {
        issues.push({
          code: 'INVALID_NODE_CONFIG',
          nodeId: node.id,
          message: `Node "${node.id}" (challenge_smartcaptcha) requires provider "smartcaptcha", got "${String(p)}"`,
        });
      }
    }

    if (node.type === 'on_quiz_step' && rawConfig && typeof rawConfig === 'object') {
      const stepRange = (rawConfig as Record<string, unknown>).stepRange;
      if (
        Array.isArray(stepRange) &&
        stepRange.length === 2 &&
        typeof stepRange[0] === 'number' &&
        typeof stepRange[1] === 'number' &&
        stepRange[0] > stepRange[1]
      ) {
        issues.push({
          code: 'INVALID_NODE_CONFIG',
          nodeId: node.id,
          message: `Node "${node.id}" (on_quiz_step) has inverted stepRange [${stepRange[0]}, ${stepRange[1]}]`,
        });
      }
    }

    const cfgResult = schema.safeParse(rawConfig);
    if (!cfgResult.success) {
      issues.push({
        code: 'INVALID_NODE_CONFIG',
        nodeId: node.id,
        message: cfgResult.error.issues
          .map((i) => `${i.path.length ? `${i.path.join('.')}: ` : ''}${i.message}`)
          .join('; '),
      });
    }

    if (enabledProviderSet !== null) {
      const requiredProvider = getRequiredProviderForNode(node);
      if (requiredProvider && !enabledProviderSet.has(requiredProvider)) {
        issues.push({
          code: 'MISSING_PROVIDER_CONFIG',
          nodeId: node.id,
          message: `Node "${node.id}" (${node.type}) requires enabled step-up provider "${requiredProvider}"`,
        });
      }
    }
  }

  // Validate edges (missing source/target, duplicate edge ids, duplicate source+handle)
  const seenEdgeIds = new Set<string>();
  const outgoingByNode = new Map<string, Map<string, FlowEdge>>();
  for (const id of nodesById.keys()) outgoingByNode.set(id, new Map());

  const validEdges: FlowEdge[] = [];
  for (const edge of graph.edges) {
    if (!edge || typeof edge !== 'object') continue;
    if (seenEdgeIds.has(edge.id)) {
      issues.push({
        code: 'INVALID_SCHEMA',
        edgeId: edge.id,
        message: `Duplicate edge id "${edge.id}"`,
      });
    } else {
      seenEdgeIds.add(edge.id);
    }

    const hasSource = nodesById.has(edge.source);
    const hasTarget = nodesById.has(edge.target);
    if (!hasSource || !hasTarget) {
      issues.push({
        code: 'MISSING_TARGET',
        edgeId: edge.id,
        nodeId: hasSource ? edge.source : undefined,
        message: `Edge "${edge.id}" references missing node (${!hasSource ? `source="${edge.source}"` : `target="${edge.target}"`})`,
      });
      continue;
    }

    const nodeHandles = outgoingByNode.get(edge.source)!;
    if (nodeHandles.has(edge.sourceHandle)) {
      issues.push({
        code: 'INVALID_SCHEMA',
        edgeId: edge.id,
        nodeId: edge.source,
        message: `Duplicate outgoing handle "${edge.sourceHandle}" on node "${edge.source}"`,
      });
    } else {
      nodeHandles.set(edge.sourceHandle, edge);
    }

    validEdges.push(edge);
  }

  // Kahn's topological sort (DAG cycle check)
  const uniqueNodeIds = Array.from(nodesById.keys());
  const { topologicalOrder, hasCycle, cycleNodeIds } = runKahnTopologicalSort(
    uniqueNodeIds,
    validEdges
  );

  if (hasCycle) {
    issues.push({
      code: 'CYCLE_DETECTED',
      nodeId: cycleNodeIds[0],
      message: `Cycle detected involving nodes: ${cycleNodeIds.join(', ')}`,
    });
  }

  // Reachability BFS from entryNodeId
  const reachable = new Set<string>();
  if (entryNode) {
    const queue: string[] = [entryNode.id];
    reachable.add(entryNode.id);
    while (queue.length > 0) {
      const current = queue.shift()!;
      const handles = outgoingByNode.get(current);
      if (!handles) continue;
      for (const edge of handles.values()) {
        if (!reachable.has(edge.target)) {
          reachable.add(edge.target);
          queue.push(edge.target);
        }
      }
    }

    for (const nodeId of uniqueNodeIds) {
      if (!reachable.has(nodeId)) {
        issues.push({
          code: 'UNREACHABLE_NODE',
          nodeId,
          message: `Node "${nodeId}" is unreachable from entry node "${entryNode.id}"`,
        });
      }
    }
  }

  // Handle exhaustiveness, unexpected/unknown handles, terminal chaining & dead-end check
  for (const node of nodesById.values()) {
    const handles = outgoingByNode.get(node.id) ?? new Map<string, FlowEdge>();
    const required = getRequiredHandlesForNode(node);
    const isTerminal = TERMINAL_TYPE_SET.has(node.type);

    const allowedHandles =
      node.type === 'allow_and_gate_pixel'
        ? new Set<string>(['next'])
        : isTerminal
          ? new Set<string>()
          : new Set<string>(required);

    if (!isTerminal && handles.size === 0) {
      issues.push({
        code: 'DEAD_END_NODE',
        nodeId: node.id,
        message: `Non-terminal node "${node.id}" (${node.type}) has no outgoing edges`,
      });
    }

    for (const handle of required) {
      if (!handles.has(handle)) {
        issues.push({
          code: 'MISSING_REQUIRED_HANDLE',
          nodeId: node.id,
          message: `Node "${node.id}" (${node.type}) is missing required outgoing handle "${handle}"`,
        });
      }
    }

    for (const [handle, edge] of handles.entries()) {
      if (!allowedHandles.has(handle)) {
        issues.push({
          code: 'INVALID_SCHEMA',
          nodeId: node.id,
          edgeId: edge.id,
          message: isTerminal
            ? `Terminal node "${node.id}" (${node.type}) must not have outgoing edge on handle "${handle}"`
            : `Node "${node.id}" (${node.type}) has unexpected outgoing handle "${handle}"`,
        });
      }
    }

    // Restrict optional trailing chain after allow_and_gate_pixel to non-terminal
    // side-effect nodes (`emit_webhook`, `tag_metrika_param`) only.
    if (node.type === 'allow_and_gate_pixel' && handles.has('next')) {
      const startTarget = handles.get('next')!.target;
      const visitedAfterAllow = new Set<string>();
      const queue: string[] = [startTarget];
      while (queue.length > 0) {
        const curId = queue.shift()!;
        if (visitedAfterAllow.has(curId)) continue;
        visitedAfterAllow.add(curId);
        const curNode = nodesById.get(curId);
        if (!curNode) continue;
        if (!ALLOWED_AFTER_ALLOW_NODE_TYPES.has(curNode.type)) {
          issues.push({
            code: 'INVALID_SCHEMA',
            nodeId: node.id,
            message: `Node "${node.id}" (allow_and_gate_pixel) may only chain into side-effect nodes (emit_webhook, tag_metrika_param), not "${curNode.id}" (${curNode.type})`,
          });
          continue;
        }
        const curHandles = outgoingByNode.get(curId);
        if (!curHandles) continue;
        for (const nextEdge of curHandles.values()) {
          if (!visitedAfterAllow.has(nextEdge.target)) {
            queue.push(nextEdge.target);
          }
        }
      }
    }
  }

  // Max path depth guard (only meaningful on acyclic graph with valid maxSteps >= 1)
  let maxDepth = 0;
  if (!hasCycle && entryNode) {
    maxDepth = computeMaxDepthFromEntry(entryNode.id, topologicalOrder, validEdges);
    if (
      typeof graph.maxSteps === 'number' &&
      Number.isFinite(graph.maxSteps) &&
      graph.maxSteps >= 1
    ) {
      const effectiveMaxSteps = Math.min(graph.maxSteps, MAX_FLOW_STEPS);
      if (maxDepth > effectiveMaxSteps) {
        issues.push({
          code: 'MAX_STEPS_EXCEEDED',
          message: `Longest path depth (${maxDepth}) exceeds flow maxSteps (${effectiveMaxSteps})`,
        });
      }
    }
  }

  const valid = issues.length === 0;
  return {
    valid,
    issues,
    topologicalOrder: hasCycle ? [] : topologicalOrder,
    maxDepth,
    compiledHash: valid ? computeCompiledHash(graph) : undefined,
  };
}

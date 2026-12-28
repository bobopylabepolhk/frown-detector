import { describe, expect, it } from 'vitest';
import type {
  FlowEdge,
  FlowGraphDocument,
  FlowNode,
  FlowNodeType,
} from '@frown-detector/shared-types';
import {
  MAX_FLOW_NODES,
  MAX_FLOW_STEPS,
  computeCompiledHash,
  validateFlow,
} from '../validator.js';

function makeNode(
  id: string,
  type: FlowNodeType,
  config: Record<string, unknown> = {},
  overrides: Partial<FlowNode> = {}
): FlowNode {
  return {
    id,
    type,
    label: id,
    position: { x: 0, y: 0 },
    config,
    ...overrides,
  };
}

function makeEdge(source: string, sourceHandle: string, target: string, id?: string): FlowEdge {
  return {
    id: id ?? `e_${source}_${sourceHandle}_${target}`,
    source,
    sourceHandle,
    target,
  };
}

function makeBaseGraph(overrides: Partial<FlowGraphDocument> = {}): FlowGraphDocument {
  return {
    schemaVersion: '1.0',
    flowId: 'test_flow',
    version: 1,
    name: 'Test Flow',
    entryNodeId: 't1',
    maxSteps: 20,
    nodes: [makeNode('t1', 'on_form_submit'), makeNode('a1', 'allow_and_gate_pixel')],
    edges: [makeEdge('t1', 'next', 'a1')],
    ...overrides,
  };
}

function issueCodes(graph: FlowGraphDocument, enabledProviders?: Parameters<typeof validateFlow>[1]): string[] {
  return validateFlow(graph, enabledProviders).issues.map((i) => i.code);
}

describe('DAG Validation Attacks (validator.ts)', () => {
  it('VAL-01: validates a minimal trigger -> allow graph and returns 64-char sha256 compiledHash', () => {
    const res = validateFlow(makeBaseGraph());
    expect(res.valid).toBe(true);
    expect(res.issues).toEqual([]);
    expect(res.topologicalOrder).toEqual(['t1', 'a1']);
    expect(res.maxDepth).toBe(2);
    expect(res.compiledHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('VAL-02: rejects missing entryNodeId or unknown entryNodeId', () => {
    const missing = makeBaseGraph({ entryNodeId: '' });
    const missingRes = validateFlow(missing);
    expect(missingRes.valid).toBe(false);
    expect(missingRes.issues.some((i) => i.code === 'MISSING_ENTRY_NODE')).toBe(true);

    const unknown = makeBaseGraph({ entryNodeId: 'does_not_exist' });
    const unknownRes = validateFlow(unknown);
    expect(unknownRes.valid).toBe(false);
    expect(unknownRes.issues.some((i) => i.code === 'MISSING_ENTRY_NODE')).toBe(true);
  });

  it('VAL-03: rejects non-trigger entryNodeId (condition or terminal)', () => {
    const g1 = makeBaseGraph({ entryNodeId: 'a1' });
    expect(issueCodes(g1)).toContain('INVALID_ENTRY_TYPE');

    const g2 = makeBaseGraph({
      entryNodeId: 'r1',
      nodes: [
        makeNode('r1', 'risk_score_branch', { branches: [{ handle: 'high', minScore: 70 }] }),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('s1', 'shadowban'),
      ],
      edges: [makeEdge('r1', 'high', 's1'), makeEdge('r1', 'else', 'a1')],
    });
    expect(issueCodes(g2)).toContain('INVALID_ENTRY_TYPE');
  });

  it('VAL-04: detects self-loop without stack overflow', () => {
    const g = makeBaseGraph({
      nodes: [makeNode('t1', 'on_form_submit'), makeNode('tp', 'tarpit')],
      edges: [makeEdge('t1', 'next', 'tp'), makeEdge('tp', 'next', 'tp')],
    });
    const res = validateFlow(g);
    expect(res.valid).toBe(false);
    expect(res.issues.some((i) => i.code === 'CYCLE_DETECTED')).toBe(true);
    expect(res.topologicalOrder).toEqual([]);
  });

  it('VAL-05: detects 2-node cycle (A -> B -> A)', () => {
    const g = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('m1', 'mask_or_swap_dom'),
        makeNode('w1', 'emit_webhook'),
      ],
      edges: [
        makeEdge('t1', 'next', 'm1'),
        makeEdge('m1', 'next', 'w1'),
        makeEdge('w1', 'next', 'm1'),
      ],
    });
    const res = validateFlow(g);
    expect(res.valid).toBe(false);
    expect(res.issues.some((i) => i.code === 'CYCLE_DETECTED')).toBe(true);
    expect(res.topologicalOrder).toEqual([]);
  });

  it('VAL-06: detects diamond with back-edge', () => {
    const g = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('r1', 'reason_code_match', { match: 'any', codes: ['X'] }),
        makeNode('m1', 'mask_or_swap_dom'),
        makeNode('w1', 'emit_webhook'),
        makeNode('u1', 'tag_metrika_param', { params: { a: 1 } }),
      ],
      edges: [
        makeEdge('t1', 'next', 'r1'),
        makeEdge('r1', 'matched', 'm1'),
        makeEdge('r1', 'unmatched', 'w1'),
        makeEdge('m1', 'next', 'u1'),
        makeEdge('w1', 'next', 'u1'),
        makeEdge('u1', 'next', 'r1'),
      ],
    });
    const res = validateFlow(g);
    expect(res.valid).toBe(false);
    expect(res.issues.some((i) => i.code === 'CYCLE_DETECTED')).toBe(true);
  });

  it('VAL-07: accepts valid diamond DAG and computes longest path depth = 4', () => {
    const g = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('r1', 'reason_code_match', { match: 'any', codes: ['X'] }),
        makeNode('m1', 'mask_or_swap_dom'),
        makeNode('a1', 'allow_and_gate_pixel'),
      ],
      edges: [
        makeEdge('t1', 'next', 'r1'),
        makeEdge('r1', 'matched', 'm1'),
        makeEdge('r1', 'unmatched', 'a1'),
        makeEdge('m1', 'next', 'a1'),
      ],
    });
    const res = validateFlow(g);
    expect(res.valid).toBe(true);
    expect(res.maxDepth).toBe(4);
  });

  it('VAL-08: detects disconnected cyclic island (both CYCLE_DETECTED and UNREACHABLE_NODE)', () => {
    const g = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('x1', 'emit_webhook'),
        makeNode('x2', 'mask_or_swap_dom'),
      ],
      edges: [
        makeEdge('t1', 'next', 'a1'),
        makeEdge('x1', 'next', 'x2'),
        makeEdge('x2', 'next', 'x1'),
      ],
    });
    const res = validateFlow(g);
    expect(res.valid).toBe(false);
    expect(res.issues.some((i) => i.code === 'CYCLE_DETECTED')).toBe(true);
    const unreachable = res.issues.filter((i) => i.code === 'UNREACHABLE_NODE').map((i) => i.nodeId);
    expect(unreachable).toEqual(expect.arrayContaining(['x1', 'x2']));
  });

  it('VAL-09: detects dangling edge source and target', () => {
    const g = makeBaseGraph({
      edges: [
        makeEdge('t1', 'next', 'a1'),
        makeEdge('ghost_src', 'next', 'a1', 'e_ghost_src'),
        makeEdge('a1', 'next', 'ghost_tgt', 'e_ghost_tgt'),
      ],
    });
    const res = validateFlow(g);
    expect(res.valid).toBe(false);
    const missing = res.issues.filter((i) => i.code === 'MISSING_TARGET').map((i) => i.edgeId);
    expect(missing).toEqual(expect.arrayContaining(['e_ghost_src', 'e_ghost_tgt']));
  });

  it('VAL-10: detects missing required branch handles (pass, fail, timeout, else, default, none)', () => {
    const missingFlashcall = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('fc', 'challenge_flashcall_sms', { provider: 'flashcall_zvonok' }),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('q1', 'quarantine_crm'),
      ],
      edges: [
        makeEdge('t1', 'next', 'fc'),
        makeEdge('fc', 'pass', 'a1'),
        makeEdge('fc', 'fail', 'q1'),
      ],
    });
    const r1 = validateFlow(missingFlashcall);
    expect(r1.valid).toBe(false);
    expect(r1.issues.some((i) => i.code === 'MISSING_REQUIRED_HANDLE' && i.message.includes('timeout'))).toBe(true);

    const missingSmart = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('sc', 'challenge_smartcaptcha'),
        makeNode('a1', 'allow_and_gate_pixel'),
      ],
      edges: [makeEdge('t1', 'next', 'sc'), makeEdge('sc', 'pass', 'a1')],
    });
    expect(
      validateFlow(missingSmart).issues.some(
        (i) => i.code === 'MISSING_REQUIRED_HANDLE' && i.message.includes('fail')
      )
    ).toBe(true);

    const missingUtmDefault = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('u1', 'utm_source_branch', { field: 'utm_medium', cases: [{ handle: 'rsya', equals: ['rsya'] }] }),
        makeNode('a1', 'allow_and_gate_pixel'),
      ],
      edges: [makeEdge('t1', 'next', 'u1'), makeEdge('u1', 'rsya', 'a1')],
    });
    expect(
      validateFlow(missingUtmDefault).issues.some(
        (i) => i.code === 'MISSING_REQUIRED_HANDLE' && i.message.includes('default')
      )
    ).toBe(true);

    const missingRiskElse = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('r1', 'risk_score_branch', {
          branches: [{ handle: 'high', minScore: 70 }],
          lowConfidenceTo: 'gray',
          minConfidence: 0.6,
        }),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('q1', 'quarantine_crm'),
      ],
      edges: [makeEdge('t1', 'next', 'r1'), makeEdge('r1', 'high', 'q1')],
    });
    const rRisk = validateFlow(missingRiskElse);
    expect(rRisk.issues.some((i) => i.message.includes('"else"'))).toBe(true);
    expect(rRisk.issues.some((i) => i.message.includes('"gray"'))).toBe(true);

    const missingOvrNone = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('o1', 'device_override_check'),
        makeNode('a1', 'allow_and_gate_pixel'),
      ],
      edges: [
        makeEdge('t1', 'next', 'o1'),
        makeEdge('o1', 'allow', 'a1'),
        makeEdge('o1', 'block', 'a1'),
        makeEdge('o1', 'challenge', 'a1'),
      ],
    });
    expect(
      validateFlow(missingOvrNone).issues.some(
        (i) => i.code === 'MISSING_REQUIRED_HANDLE' && i.message.includes('"none"')
      )
    ).toBe(true);
  });

  it('VAL-11/12: detects non-terminal dead-end nodes; allows terminal nodes without outgoing edges', () => {
    const deadEnd = makeBaseGraph({
      nodes: [makeNode('t1', 'on_form_submit'), makeNode('m1', 'mask_or_swap_dom')],
      edges: [makeEdge('t1', 'next', 'm1')],
    });
    const r = validateFlow(deadEnd);
    expect(r.valid).toBe(false);
    expect(r.issues.some((i) => i.code === 'DEAD_END_NODE' && i.nodeId === 'm1')).toBe(true);

    for (const term of ['allow_and_gate_pixel', 'shadowban', 'quarantine_crm'] as const) {
      expect(
        validateFlow(
          makeBaseGraph({
            nodes: [makeNode('t1', 'on_form_submit'), makeNode('end', term)],
            edges: [makeEdge('t1', 'next', 'end')],
          })
        ).valid
      ).toBe(true);
    }
  });

  it('VAL-13: rejects maxSteps = 0, -1, 26, 9999 and path depth > maxSteps', () => {
    for (const bad of [26, 9999]) {
      const r = validateFlow(makeBaseGraph({ maxSteps: bad }));
      expect(r.valid).toBe(false);
      expect(r.issues.some((i) => i.code === 'MAX_STEPS_EXCEEDED')).toBe(true);
    }

    for (const bad of [0, -1]) {
      const r = validateFlow(makeBaseGraph({ maxSteps: bad }));
      expect(r.valid).toBe(false);
      // Should report INVALID_SCHEMA, NOT a confusing clamped MAX_STEPS_EXCEEDED
      expect(r.issues.some((i) => i.code === 'INVALID_SCHEMA')).toBe(true);
      expect(r.issues.some((i) => i.code === 'MAX_STEPS_EXCEEDED')).toBe(false);
    }

    // Path depth 4 with maxSteps = 3
    const deep = makeBaseGraph({
      maxSteps: 3,
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('m1', 'mask_or_swap_dom'),
        makeNode('w1', 'emit_webhook'),
        makeNode('a1', 'allow_and_gate_pixel'),
      ],
      edges: [
        makeEdge('t1', 'next', 'm1'),
        makeEdge('m1', 'next', 'w1'),
        makeEdge('w1', 'next', 'a1'),
      ],
    });
    const rDeep = validateFlow(deep);
    expect(rDeep.valid).toBe(false);
    expect(rDeep.issues.some((i) => i.code === 'MAX_STEPS_EXCEEDED')).toBe(true);
  });

  it('VAL-14: rejects graphs exceeding MAX_FLOW_NODES (60)', () => {
    const nodes: FlowNode[] = [makeNode('t1', 'on_form_submit')];
    const edges: FlowEdge[] = [];
    for (let i = 1; i <= MAX_FLOW_NODES; i++) {
      nodes.push(makeNode(`m${i}`, 'mask_or_swap_dom'));
      edges.push(makeEdge(i === 1 ? 't1' : `m${i - 1}`, 'next', `m${i}`));
    }
    nodes.push(makeNode('a1', 'allow_and_gate_pixel'));
    edges.push(makeEdge(`m${MAX_FLOW_NODES}`, 'next', 'a1'));
    expect(nodes.length).toBe(62);
    const r = validateFlow(makeBaseGraph({ nodes, edges, maxSteps: MAX_FLOW_STEPS }));
    expect(r.valid).toBe(false);
    expect(r.issues.some((i) => i.code === 'MAX_NODES_EXCEEDED')).toBe(true);
  });

  it('VAL-15: rejects duplicate node IDs, duplicate edge IDs, and duplicate (source, sourceHandle)', () => {
    const dupNode = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('a1', 'shadowban'),
      ],
    });
    expect(validateFlow(dupNode).issues.some((i) => i.message.includes('Duplicate node id'))).toBe(true);

    const dupEdge = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('s1', 'shadowban'),
      ],
      edges: [
        makeEdge('t1', 'next', 'a1', 'same_id'),
        makeEdge('t1', 'next', 's1', 'same_id'),
      ],
    });
    const rDupEdge = validateFlow(dupEdge);
    expect(rDupEdge.issues.some((i) => i.message.includes('Duplicate edge id'))).toBe(true);
    expect(rDupEdge.issues.some((i) => i.message.includes('Duplicate outgoing handle'))).toBe(true);
  });

  it('VAL-16/17: rejects disabled/missing step-up providers and accepts enabled ones', () => {
    const g = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('sc', 'challenge_smartcaptcha', { provider: 'smartcaptcha' }),
        makeNode('fc', 'challenge_flashcall_sms', { provider: 'flashcall_ucaller' }),
        makeNode('tg', 'challenge_telegram_deeplink', { provider: 'telegram_bot' }),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('q1', 'quarantine_crm'),
      ],
      edges: [
        makeEdge('t1', 'next', 'sc'),
        makeEdge('sc', 'pass', 'a1'),
        makeEdge('sc', 'fail', 'fc'),
        makeEdge('fc', 'pass', 'a1'),
        makeEdge('fc', 'fail', 'tg'),
        makeEdge('fc', 'timeout', 'q1'),
        makeEdge('tg', 'pass', 'a1'),
        makeEdge('tg', 'fail', 'q1'),
        makeEdge('tg', 'timeout', 'q1'),
      ],
    });
    const missing = validateFlow(g, { enabledProviders: ['smartcaptcha'] });
    expect(missing.valid).toBe(false);
    const provIssues = missing.issues.filter((i) => i.code === 'MISSING_PROVIDER_CONFIG');
    expect(provIssues).toHaveLength(2);

    const ok = validateFlow(g, {
      enabledProviders: ['smartcaptcha', 'flashcall_ucaller', 'telegram_bot'],
    });
    expect(ok.valid).toBe(true);
  });

  it('VAL-17b [BUG]: challenge_smartcaptcha should reject mismatched provider (telegram_bot)', () => {
    const g = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('sc', 'challenge_smartcaptcha', { provider: 'telegram_bot' }),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('q1', 'quarantine_crm'),
      ],
      edges: [
        makeEdge('t1', 'next', 'sc'),
        makeEdge('sc', 'pass', 'a1'),
        makeEdge('sc', 'fail', 'q1'),
      ],
    });
    const res = validateFlow(g, { enabledProviders: ['telegram_bot'] });
    expect(res.valid).toBe(false);
  });

  it('VAL-EDGE-EXTRA [SPEC-GAP]: terminal shadowban with outgoing edge and unknown handle should be rejected', () => {
    const g = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('s1', 'shadowban'),
        makeNode('a1', 'allow_and_gate_pixel'),
      ],
      edges: [
        makeEdge('t1', 'next', 's1'),
        makeEdge('s1', 'next', 'a1'),
      ],
    });
    expect(validateFlow(g).valid).toBe(false);
  });

  it('VAL-QUIZ-RANGE [BUG]: inverted stepRange [10, 3] on on_quiz_step should be rejected', () => {
    const g = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_quiz_step', { stepRange: [10, 3] }),
        makeNode('a1', 'allow_and_gate_pixel'),
      ],
    });
    expect(validateFlow(g).valid).toBe(false);
  });

  it('VAL-RISK-ALLOW-CHAIN [SECURITY]: allow_and_gate_pixel chaining into shadowban should be rejected', () => {
    const g = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('s1', 'shadowban'),
      ],
      edges: [
        makeEdge('t1', 'next', 'a1'),
        makeEdge('a1', 'next', 's1'),
      ],
    });
    expect(validateFlow(g).valid).toBe(false);
  });
});

describe('Security Attacks — Prototype Pollution & Zero-PII (validator.ts)', () => {
  it('SEC-PROTO-01: blocks __proto__, constructor, prototype inside node config (including nested arrays/objects)', () => {
    const protoObj = JSON.parse('{"__proto__":{"polluted":true}}') as Record<string, unknown>;
    const nestedArray = {
      params: { ok: 1 },
      nested: [JSON.parse('{"a":[{"__proto__":{"pwn":true}}]}')],
    } as Record<string, unknown>;
    const ctorObj = { constructor: { prototype: { polluted: true } } } as Record<string, unknown>;
    const prototypeKeyObj = { a: { prototype: { x: 1 } } } as Record<string, unknown>;
    const nonEnumProto = {};
    Object.defineProperty(nonEnumProto, '__proto__', {
      value: { stealth: true },
      enumerable: false,
      configurable: true,
    });

    for (const maliciousCfg of [protoObj, nestedArray, ctorObj, prototypeKeyObj, nonEnumProto]) {
      const g = makeBaseGraph({
        nodes: [
          makeNode('t1', 'on_form_submit', maliciousCfg),
          makeNode('a1', 'allow_and_gate_pixel'),
        ],
      });
      const res = validateFlow(g);
      expect(res.valid).toBe(false);
      expect(res.issues.some((i) => i.message.includes('[PROTOTYPE_POLLUTION]'))).toBe(true);
      expect(({} as Record<string, unknown>).polluted).toBeUndefined();
      expect(({} as Record<string, unknown>).pwn).toBeUndefined();
    }
  });

  it('SEC-PROTO-02 [SECURITY]: blocks __proto__ own property on root graph, node object, and edge object', () => {
    const edgeWithProto = JSON.parse(
      '{"id":"e1","source":"t1","sourceHandle":"next","target":"a1","__proto__":{"polluted":true}}'
    ) as FlowEdge;
    const gEdge = makeBaseGraph({ edges: [edgeWithProto] });
    const rEdge = validateFlow(gEdge);
    expect(rEdge.valid).toBe(false);
    expect(rEdge.issues.some((i) => i.message.includes('[PROTOTYPE_POLLUTION]'))).toBe(true);

    const nodeWithProto = JSON.parse(
      '{"id":"a1","type":"allow_and_gate_pixel","label":"a1","position":{"x":0,"y":0},"config":{},"__proto__":{"polluted":true}}'
    ) as FlowNode;
    const gNode = makeBaseGraph({
      nodes: [makeNode('t1', 'on_form_submit'), nodeWithProto],
    });
    const rNode = validateFlow(gNode);
    expect(rNode.valid).toBe(false);
    expect(rNode.issues.some((i) => i.message.includes('[PROTOTYPE_POLLUTION]'))).toBe(true);

    const rootWithProto = JSON.parse(
      '{"schemaVersion":"1.0","flowId":"f","version":1,"name":"n","entryNodeId":"t1","maxSteps":20,"nodes":[{"id":"t1","type":"on_form_submit","label":"t1","position":{"x":0,"y":0},"config":{}},{"id":"a1","type":"allow_and_gate_pixel","label":"a1","position":{"x":0,"y":0},"config":{}}],"edges":[{"id":"e1","source":"t1","sourceHandle":"next","target":"a1"}],"__proto__":{"polluted":true}}'
    ) as FlowGraphDocument;
    const rRoot = validateFlow(rootWithProto);
    expect(rRoot.valid).toBe(false);
    expect(rRoot.issues.some((i) => i.message.includes('[PROTOTYPE_POLLUTION]'))).toBe(true);
  });

  it('SEC-PII-01: blocks casing variants (Phone, EMAIL, raw_phone, nested keys) and literal +79... / email', () => {
    const cases: Array<Record<string, unknown>> = [
      { Phone: '123' },
      { EMAIL: 'foo' },
      { raw_phone: 'hash' },
      { params: { Phone: 'x' } },
      { params: { EMAIL: 'x' } },
      { nested: [{ raw_email: 'x' }] },
      { message: 'Call +79991234567' },
      { message: 'Mail user@example.com' },
    ];
    for (const cfg of cases) {
      const g = makeBaseGraph({
        nodes: [
          makeNode('t1', 'on_form_submit'),
          makeNode('s1', 'shadowban', cfg),
        ],
        edges: [makeEdge('t1', 'next', 's1')],
      });
      const r = validateFlow(g);
      expect(r.valid).toBe(false);
      expect(r.issues.some((i) => i.message.includes('[ZERO_PII_VIOLATION]'))).toBe(true);
    }
  });

  it('SEC-PII-02 [SECURITY]: blocks bypass keys (userPhone, clientEmail, raw_ip, ipAddress) and unprefixed RU phone 79991234567 / IPv4', () => {
    const bypassCases: Array<Record<string, unknown>> = [
      { params: { userPhone: 'x' } },
      { params: { clientEmail: 'x' } },
      { params: { raw_ip: '1.2.3.4' } },
      { params: { ipAddress: '203.0.113.77' } },
      { params: { tag: '79991234567' } },
      { params: { server: '203.0.113.77' } },
    ];
    for (const cfg of bypassCases) {
      const g = makeBaseGraph({
        nodes: [
          makeNode('t1', 'on_form_submit'),
          makeNode('m1', 'tag_metrika_param', cfg),
          makeNode('a1', 'allow_and_gate_pixel'),
        ],
        edges: [makeEdge('t1', 'next', 'm1'), makeEdge('m1', 'next', 'a1')],
      });
      const r = validateFlow(g);
      expect(
        r.issues.some((i) => i.message.includes('[ZERO_PII_VIOLATION]')),
        `Expected ZERO_PII_VIOLATION for ${JSON.stringify(cfg)}`
      ).toBe(true);
    }
  });

  it('SEC-PII-03 [SECURITY]: blocks raw PII embedded in node.label and graph.name', () => {
    const g = makeBaseGraph({
      name: 'Client +79991234567 lead@test.invalid',
      nodes: [
        makeNode('t1', 'on_form_submit', {}, { label: 'Call +79991234567' }),
        makeNode('a1', 'allow_and_gate_pixel'),
      ],
    });
    const r = validateFlow(g);
    expect(r.issues.some((i) => i.message.includes('[ZERO_PII_VIOLATION]'))).toBe(true);
  });

  it('SEC-PII-04: allows legitimate hashed/boolean PII-adjacent config keys', () => {
    const g = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit', { requirePhoneHash: true }),
        makeNode('pi', 'payload_integrity_check', {
          requireValidRuPhone: true,
          blockDisposableEmailHash: true,
          rejectMissingFdToken: true,
        }),
        makeNode('v1', 'velocity_gate', { dimension: 'phone_hash', limit: 2, windowSec: 3600 }),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('q1', 'quarantine_crm'),
      ],
      edges: [
        makeEdge('t1', 'next', 'pi'),
        makeEdge('pi', 'valid', 'v1'),
        makeEdge('pi', 'invalid', 'q1'),
        makeEdge('v1', 'ok', 'a1'),
        makeEdge('v1', 'exceeded', 'q1'),
      ],
    });
    expect(validateFlow(g).valid).toBe(true);
  });
});

describe('compiledHash Canonicalization Sensitivity (validator.ts)', () => {
  it('HASH-01: produces identical hash when nodes[], edges[], and config keys are shuffled', () => {
    const g1 = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit', { formIdPattern: '*', requirePhoneHash: true }),
        makeNode('r1', 'risk_score_branch', {
          branches: [
            { handle: 'high', minScore: 70 },
            { handle: 'gray', minScore: 30 },
          ],
          minConfidence: 0.6,
          lowConfidenceTo: 'gray',
        }),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('q1', 'quarantine_crm'),
        makeNode('s1', 'shadowban'),
      ],
      edges: [
        makeEdge('t1', 'next', 'r1', 'e1'),
        makeEdge('r1', 'high', 's1', 'e2'),
        makeEdge('r1', 'gray', 'q1', 'e3'),
        makeEdge('r1', 'else', 'a1', 'e4'),
      ],
    });

    const g2 = makeBaseGraph({
      nodes: [
        makeNode('s1', 'shadowban'),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('r1', 'risk_score_branch', {
          lowConfidenceTo: 'gray',
          minConfidence: 0.6,
          branches: [
            { minScore: 70, handle: 'high' },
            { minScore: 30, handle: 'gray' },
          ],
        }),
        makeNode('q1', 'quarantine_crm'),
        makeNode('t1', 'on_form_submit', { requirePhoneHash: true, formIdPattern: '*' }),
      ],
      edges: [
        makeEdge('r1', 'else', 'a1', 'e4'),
        makeEdge('r1', 'gray', 'q1', 'e3'),
        makeEdge('t1', 'next', 'r1', 'e1'),
        makeEdge('r1', 'high', 's1', 'e2'),
      ],
    });

    expect(computeCompiledHash(g1)).toBe(computeCompiledHash(g2));
  });

  it('HASH-02: produces different hash on semantic mutation (threshold change or edge target change)', () => {
    const g1 = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('r1', 'risk_score_branch', { branches: [{ handle: 'high', minScore: 60 }] }),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('s1', 'shadowban'),
      ],
      edges: [
        makeEdge('t1', 'next', 'r1'),
        makeEdge('r1', 'high', 's1'),
        makeEdge('r1', 'else', 'a1'),
      ],
    });
    const g2 = structuredClone(g1);
    (g2.nodes[1]!.config as { branches: Array<{ minScore: number }> }).branches[0]!.minScore = 65;
    expect(computeCompiledHash(g1)).not.toBe(computeCompiledHash(g2));
  });

  it('HASH-03 [SPEC-GAP]: layout-only position move should not alter semantic compiledHash', () => {
    const g1 = makeBaseGraph();
    const g2 = structuredClone(g1);
    g2.nodes[0]!.position = { x: 100, y: 250 };
    expect(computeCompiledHash(g1)).toBe(computeCompiledHash(g2));
  });

  it('HASH-04 [SPEC-GAP]: shuffling order-independent reason_code_match.codes should preserve compiledHash', () => {
    const g1 = makeBaseGraph({
      nodes: [
        makeNode('t1', 'on_form_submit'),
        makeNode('rc', 'reason_code_match', { match: 'any', codes: ['A', 'B'] }),
        makeNode('a1', 'allow_and_gate_pixel'),
        makeNode('s1', 'shadowban'),
      ],
      edges: [
        makeEdge('t1', 'next', 'rc'),
        makeEdge('rc', 'matched', 's1'),
        makeEdge('rc', 'unmatched', 'a1'),
      ],
    });
    const g2 = structuredClone(g1);
    (g2.nodes[1]!.config as { codes: string[] }).codes = ['B', 'A'];
    expect(computeCompiledHash(g1)).toBe(computeCompiledHash(g2));
  });
});

describe('Malformed AST Fuzzing (validator.ts)', () => {
  it('FUZZ-01: never throws on null, undefined, primitives, arrays, cyclic objects, or deep nesting', () => {
    const cyclic: Record<string, unknown> = { a: 1 };
    cyclic.self = cyclic;

    const badInputs: unknown[] = [
      null,
      undefined,
      [],
      'str',
      123,
      {},
      { nodes: null, edges: null },
      { ...makeBaseGraph(), nodes: [null, 123, makeNode('t1', 'on_form_submit', cyclic)] },
      { ...makeBaseGraph(), edges: [null, { id: {}, source: 1, sourceHandle: [], target: null }] },
    ];

    for (const input of badInputs) {
      expect(() => validateFlow(input as FlowGraphDocument)).not.toThrow();
      const res = validateFlow(input as FlowGraphDocument);
      expect(res.valid).toBe(false);
    }
  });

  it('FUZZ-02 [PERF/BUG]: handles very deeply nested config object (depth 5000) without stack overflow', () => {
    let deep: Record<string, unknown> = { leaf: true };
    for (let i = 0; i < 5000; i++) {
      deep = { child: deep };
    }
    const g = makeBaseGraph({
      nodes: [makeNode('t1', 'on_form_submit', deep), makeNode('a1', 'allow_and_gate_pixel')],
    });
    expect(() => validateFlow(g)).not.toThrow();
  });
});

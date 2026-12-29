import { describe, expect, it } from 'vitest';
import {
  ALL_FLOW_NODE_TYPES,
  FLOW_AUDIT_MARKERS,
  STEPUP_PROVIDERS,
  VERIFIED_AGENT_CATEGORIES,
  VERIFIED_AGENT_METHODS,
  type FlowEdge,
  type FlowEvaluationContext,
  type FlowGraphDocument,
  type FlowNode,
  type FlowNodeType,
} from '@frown-detector/shared-types';
import { verifyPassToken } from '@frown-detector/shared-types/crypto';
import { evaluateFlow, resumeFlow } from '../evaluator.js';
import { TILDA_LEAD_SHIELD_BLUEPRINT } from '../blueprints.js';

const TEST_SECRET = 'super_secret_test_hmac_key_32bytes!';

function makeNode(id: string, type: FlowNodeType, config: Record<string, unknown> = {}): FlowNode {
  return { id, type, label: id, position: { x: 0, y: 0 }, config };
}

function makeEdge(source: string, sourceHandle: string, target: string, id?: string): FlowEdge {
  return { id: id ?? `e_${source}_${sourceHandle}_${target}`, source, sourceHandle, target };
}

function makeCtx(overrides: Partial<FlowEvaluationContext> = {}): FlowEvaluationContext {
  return {
    decisionId: 'fd_dec_01JTEST000000000000000001',
    deviceId: 'fd_did_abcdefghijklmnopqrstuv',
    clusterId: 'fd_cls_0123456789abcdef',
    flowVersionId: 'fv_1',
    avgCpaRub: 2000,
    ...overrides,
    breakdown: {
      riskScore: 10,
      confidence: 0.9,
      reasonCodes: [],
      coverageGaps: [],
      signals: [],
      ...overrides.breakdown,
    },
  };
}

function deepFreeze<T>(obj: T): T {
  if (obj && typeof obj === 'object' && !Object.isFrozen(obj)) {
    Object.freeze(obj);
    for (const key of Object.keys(obj as Record<string, unknown>)) {
      deepFreeze((obj as Record<string, unknown>)[key]);
    }
  }
  return obj;
}

describe('Evaluator — All 27 FlowNodeTypes Coverage (evaluator.ts)', () => {
  it('EVAL-ALL-27: exercises every single FlowNodeType at least once', () => {
    const exercised = new Set<FlowNodeType>();

    // 6 Trigger nodes
    const triggers: FlowNodeType[] = [
      'on_page_load',
      'on_form_submit',
      'on_cta_click',
      'on_quiz_step',
      'on_webhook_inbound',
      'on_api_check',
    ];
    for (const trig of triggers) {
      const g: FlowGraphDocument = {
        schemaVersion: '1.0',
        flowId: `f_${trig}`,
        version: 1,
        name: trig,
        entryNodeId: 't',
        maxSteps: 10,
        nodes: [makeNode('t', trig), makeNode('a', 'allow_and_gate_pixel')],
        edges: [makeEdge('t', 'next', 'a')],
      };
      const res = evaluateFlow(g, makeCtx());
      expect(res.verdict).toBe('allow');
      expect(res.executedNodeIds).toEqual(['t', 'a']);
      exercised.add(trig);
      exercised.add('allow_and_gate_pixel');
    }

    // 7 Condition nodes + 7 Action nodes
    const condGraph: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_conds',
      version: 1,
      name: 'conds',
      entryNodeId: 't',
      maxSteps: 25,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('ovr', 'device_override_check'),
        makeNode('gtg', 'global_threat_check', { minTenantsPhoneBurst: 3, minClusterFraudScore: 70 }),
        makeNode('utm', 'utm_source_branch', { field: 'utm_medium', cases: [{ handle: 'rsya', equals: ['rsya'] }] }),
        makeNode('rsk', 'risk_score_branch', { branches: [{ handle: 'high', minScore: 70 }] }),
        makeNode('rcm', 'reason_code_match', { match: 'any', codes: ['DEC_HONEYPOT_FILLED'] }),
        makeNode('vel', 'velocity_gate', { dimension: 'phone_hash', limit: 2 }),
        makeNode('pi', 'payload_integrity_check', {
          requireValidRuPhone: true,
          blockDisposableEmailHash: true,
          rejectMissingFdToken: true,
        }),
        makeNode('va', 'verified_agent_branch', { enforceStrictRateLimit: true }),
        makeNode('msk', 'mask_or_swap_dom', { selectors: ['.phone', '.phone'], swapContactBlock: true }),
        makeNode('wh', 'emit_webhook'),
        makeNode('tag', 'tag_metrika_param', { params: { fd_verdict: 'ok', n: 1, b: true } }),
        makeNode('tp', 'tarpit', { delayMs: 5000, powBits: 20 }),
        makeNode('sb', 'shadowban', { message: 'fake ok', countSavedRub: true }),
        makeNode('q', 'quarantine_crm', { crmStage: 'manual', countSavedRub: false }),
        makeNode('a', 'allow_and_gate_pixel', { passTokenTtlSec: 120, emitWebhook: false }),
      ],
      edges: [
        makeEdge('t', 'next', 'ovr'),
        makeEdge('ovr', 'allow', 'a'),
        makeEdge('ovr', 'block', 'sb'),
        makeEdge('ovr', 'challenge', 'q'),
        makeEdge('ovr', 'none', 'gtg'),
        makeEdge('gtg', 'flagged', 'q'),
        makeEdge('gtg', 'clean', 'utm'),
        makeEdge('utm', 'rsya', 'rsk'),
        makeEdge('utm', 'default', 'rsk'),
        makeEdge('rsk', 'high', 'tp'),
        makeEdge('rsk', 'else', 'rcm'),
        makeEdge('rcm', 'matched', 'tp'),
        makeEdge('rcm', 'unmatched', 'vel'),
        makeEdge('vel', 'exceeded', 'q'),
        makeEdge('vel', 'ok', 'pi'),
        makeEdge('pi', 'invalid', 'q'),
        makeEdge('pi', 'valid', 'va'),
        makeEdge('va', 'geo_crawler', 'msk'),
        makeEdge('va', 'ad_verifier', 'msk'),
        makeEdge('va', 'user_action_agent', 'msk'),
        makeEdge('va', 'unverified', 'msk'),
        makeEdge('msk', 'next', 'wh'),
        makeEdge('wh', 'next', 'tag'),
        makeEdge('tag', 'next', 'a'),
        makeEdge('tp', 'next', 'sb'),
      ],
    };

    const rAllow = evaluateFlow(
      condGraph,
      makeCtx({
        payloadIntegrity: { validRuPhone: true, disposableEmail: false, missingFdToken: false },
        velocityCounts: { phone_hash: 2 },
        attribution: { utmMedium: 'rsya' },
      })
    );
    expect(rAllow.verdict).toBe('allow');
    expect(rAllow.allowPixel).toBe(true);
    expect(rAllow.emitWebhook).toBe(true);
    expect(rAllow.clientDirectives.maskDomSelectors).toEqual(['.phone']);
    expect(rAllow.clientDirectives.swapContactBlock).toBe(true);
    expect(rAllow.clientDirectives.metrikaVisitParams).toEqual({ fd_verdict: 'ok', n: 1, b: true });

    const rTarpit = evaluateFlow(condGraph, makeCtx({ breakdown: { riskScore: 80, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } }));
    expect(rTarpit.verdict).toBe('shadowban');
    expect(rTarpit.clientDirectives.tarpitDelayMs).toBe(5000);
    expect(rTarpit.clientDirectives.tarpitPowBits).toBe(20);
    expect(rTarpit.clientDirectives.shadowbanMessage).toBe('fake ok');

    const rQuar = evaluateFlow(condGraph, makeCtx({ velocityCounts: { phone_hash: 3 } }));
    expect(rQuar.verdict).toBe('quarantine_crm');
    expect(rQuar.crmStage).toBe('manual');
    expect(rQuar.estSavedRub).toBe(0);

    for (const n of condGraph.nodes) exercised.add(n.type);

    // 6 Step-up nodes
    const stepUps: FlowNodeType[] = [
      'challenge_pow',
      'challenge_smartcaptcha',
      'challenge_micro_ux',
      'challenge_flashcall_sms',
      'challenge_telegram_deeplink',
      'challenge_magic_link',
    ];
    for (const st of stepUps) {
      const g: FlowGraphDocument = {
        schemaVersion: '1.0',
        flowId: `f_${st}`,
        version: 1,
        name: st,
        entryNodeId: 't',
        maxSteps: 10,
        nodes: [
          makeNode('t', 'on_form_submit'),
          makeNode('c', st, { ttlSec: 300 }),
          makeNode('a', 'allow_and_gate_pixel'),
          makeNode('q', 'quarantine_crm'),
        ],
        edges: [
          makeEdge('t', 'next', 'c'),
          makeEdge('c', 'pass', 'a'),
          makeEdge('c', 'fail', 'q'),
          ...(st === 'challenge_flashcall_sms' ||
          st === 'challenge_telegram_deeplink' ||
          st === 'challenge_magic_link'
            ? [makeEdge('c', 'timeout', 'q')]
            : []),
        ],
      };
      const res = evaluateFlow(g, makeCtx(), { pendingToken: 'ptok_123', nowMs: 1_700_000_000_000 });
      expect(res.verdict).toBe('challenge');
      expect(res.allowPixel).toBe(false);
      expect(res.pendingStepUp?.nodeId).toBe('c');
      expect(res.challenge?.pendingToken).toBe('ptok_123');
      exercised.add(st);
    }

    expect(exercised.size).toBe(ALL_FLOW_NODE_TYPES.length);
    for (const t of ALL_FLOW_NODE_TYPES) {
      expect(exercised.has(t), `Missing node type ${t}`).toBe(true);
    }
  });
});

describe('Evaluator — Boundary & Edge Case Attacks', () => {
  const riskGraph: FlowGraphDocument = {
    schemaVersion: '1.0',
    flowId: 'f_risk',
    version: 1,
    name: 'risk',
    entryNodeId: 't',
    maxSteps: 10,
    nodes: [
      makeNode('t', 'on_form_submit'),
      makeNode('r', 'risk_score_branch', {
        // Deliberately unsorted
        branches: [
          { handle: 'gray', minScore: 30 },
          { handle: 'high', minScore: 70 },
        ],
        lowConfidenceTo: 'gray',
        minConfidence: 0.6,
      }),
      makeNode('a', 'allow_and_gate_pixel'),
      makeNode('q', 'quarantine_crm'),
      makeNode('s', 'shadowban'),
    ],
    edges: [
      makeEdge('t', 'next', 'r'),
      makeEdge('r', 'high', 's'),
      makeEdge('r', 'gray', 'q'),
      makeEdge('r', 'else', 'a'),
    ],
  };

  it('EVAL-RISK-01: handles 0, exact thresholds (30, 70), 100, unsorted branches, and low confidence override', () => {
    expect(evaluateFlow(riskGraph, makeCtx({ breakdown: { riskScore: 0, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } })).verdict).toBe('allow');
    expect(evaluateFlow(riskGraph, makeCtx({ breakdown: { riskScore: 29.99, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } })).verdict).toBe('allow');
    expect(evaluateFlow(riskGraph, makeCtx({ breakdown: { riskScore: 30, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } })).verdict).toBe('quarantine_crm');
    expect(evaluateFlow(riskGraph, makeCtx({ breakdown: { riskScore: 70, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } })).verdict).toBe('shadowban');
    expect(evaluateFlow(riskGraph, makeCtx({ breakdown: { riskScore: 100, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } })).verdict).toBe('shadowban');
    // Low confidence overrides score 5 -> gray (quarantine)
    expect(evaluateFlow(riskGraph, makeCtx({ breakdown: { riskScore: 5, confidence: 0.59, reasonCodes: [], coverageGaps: [], signals: [] } })).verdict).toBe('quarantine_crm');
    // Exact minConfidence 0.6 does NOT trigger lowConfidenceTo
    expect(evaluateFlow(riskGraph, makeCtx({ breakdown: { riskScore: 5, confidence: 0.6, reasonCodes: [], coverageGaps: [], signals: [] } })).verdict).toBe('allow');
  });

  it('EVAL-RISK-LOWCONF-MONOTONIC: lowConfidenceTo escalates low scores to gray but never downgrades high scores from shadowban', () => {
    expect(
      evaluateFlow(
        riskGraph,
        makeCtx({ breakdown: { riskScore: 5, confidence: 0.4, reasonCodes: [], coverageGaps: [], signals: [] } })
      ).verdict
    ).toBe('quarantine_crm');
    expect(
      evaluateFlow(
        riskGraph,
        makeCtx({ breakdown: { riskScore: 75, confidence: 0.4, reasonCodes: [], coverageGaps: [], signals: [] } })
      ).verdict
    ).toBe('shadowban');
    expect(
      evaluateFlow(
        riskGraph,
        makeCtx({ breakdown: { riskScore: 100, confidence: 0.4, reasonCodes: [], coverageGaps: [], signals: [] } })
      ).verdict
    ).toBe('shadowban');
  });

  it('EVAL-RISK-NAN [SECURITY/BUG]: riskScore=NaN or confidence=NaN must fail SAFE (not allow pixel)', () => {
    const rNanScore = evaluateFlow(
      riskGraph,
      makeCtx({ breakdown: { riskScore: Number.NaN, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } })
    );
    expect(rNanScore.allowPixel).toBe(false);

    const rNanConf = evaluateFlow(
      riskGraph,
      makeCtx({ breakdown: { riskScore: 5, confidence: Number.NaN, reasonCodes: [], coverageGaps: [], signals: [] } })
    );
    expect(rNanConf.allowPixel).toBe(false);
  });

  it('EVAL-VEL-CGNAT-01: velocity_gate auto-guards mobile_cgnat ip_subnet without hard anomalies', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_vel',
      version: 1,
      name: 'vel',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('v', 'velocity_gate', { dimension: 'ip_subnet', limit: 3 }),
        makeNode('a', 'allow_and_gate_pixel'),
        makeNode('q', 'quarantine_crm'),
      ],
      edges: [
        makeEdge('t', 'next', 'v'),
        makeEdge('v', 'ok', 'a'),
        makeEdge('v', 'exceeded', 'q'),
      ],
    };

    // Clean CGNAT user -> ok
    expect(
      evaluateFlow(
        g,
        makeCtx({
          velocityCounts: { ip_subnet: 50 },
          breakdown: { riskScore: 5, confidence: 0.9, reasonCodes: ['NET_MOBILE_CGNAT_FLAG'], coverageGaps: [], signals: [] },
        })
      ).verdict
    ).toBe('allow');

    // CGNAT user WITH hard anomaly DEC_HONEYPOT_FILLED -> exceeded
    expect(
      evaluateFlow(
        g,
        makeCtx({
          velocityCounts: { ip_subnet: 50 },
          breakdown: {
            riskScore: 85,
            confidence: 0.9,
            reasonCodes: ['NET_MOBILE_CGNAT_FLAG', 'DEC_HONEYPOT_FILLED'],
            coverageGaps: [],
            signals: [],
          },
        })
      ).verdict
    ).toBe('quarantine_crm');
  });

  it('EVAL-VEL-CGNAT-02 [BUG]: soft BRW_WEBRTC_LEAK_OR_EMPTY should NOT disable CGNAT auto-guard', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_vel_webrtc',
      version: 1,
      name: 'vel_webrtc',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('v', 'velocity_gate', { dimension: 'ip_subnet', limit: 3 }),
        makeNode('a', 'allow_and_gate_pixel'),
        makeNode('q', 'quarantine_crm'),
      ],
      edges: [
        makeEdge('t', 'next', 'v'),
        makeEdge('v', 'ok', 'a'),
        makeEdge('v', 'exceeded', 'q'),
      ],
    };
    const res = evaluateFlow(
      g,
      makeCtx({
        velocityCounts: { ip_subnet: 50 },
        breakdown: {
          riskScore: 12,
          confidence: 0.85,
          reasonCodes: ['NET_MOBILE_CGNAT_FLAG', 'BRW_WEBRTC_LEAK_OR_EMPTY'],
          coverageGaps: ['webrtc_disabled'],
          signals: [],
        },
      })
    );
    expect(res.verdict).toBe('allow');
  });

  it('EVAL-VEL-CGNAT-03 [BUG]: SCRIPT_STRIPPED_MISSING should disable CGNAT auto-guard', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_vel_script',
      version: 1,
      name: 'vel_script',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('v', 'velocity_gate', { dimension: 'ip_subnet', limit: 3 }),
        makeNode('a', 'allow_and_gate_pixel'),
        makeNode('q', 'quarantine_crm'),
      ],
      edges: [
        makeEdge('t', 'next', 'v'),
        makeEdge('v', 'ok', 'a'),
        makeEdge('v', 'exceeded', 'q'),
      ],
    };
    const res = evaluateFlow(
      g,
      makeCtx({
        velocityCounts: { ip_subnet: 50 },
        breakdown: {
          riskScore: 65,
          confidence: 0.8,
          reasonCodes: ['NET_MOBILE_CGNAT_FLAG', 'SCRIPT_STRIPPED_MISSING'],
          coverageGaps: [],
          signals: [],
        },
      })
    );
    expect(res.verdict).toBe('quarantine_crm');
  });

  it('EVAL-REASON-01: reason_code_match supports any, all, and empty codes[]', () => {
    const makeRcm = (match: 'any' | 'all', codes: string[]): FlowGraphDocument => ({
      schemaVersion: '1.0',
      flowId: 'f_rcm',
      version: 1,
      name: 'rcm',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('r', 'reason_code_match', { match, codes }),
        makeNode('s', 'shadowban'),
        makeNode('a', 'allow_and_gate_pixel'),
      ],
      edges: [
        makeEdge('t', 'next', 'r'),
        makeEdge('r', 'matched', 's'),
        makeEdge('r', 'unmatched', 'a'),
      ],
    });

    const ctx = makeCtx({ breakdown: { riskScore: 10, confidence: 0.9, reasonCodes: ['A', 'B'], coverageGaps: [], signals: [] } });
    expect(evaluateFlow(makeRcm('any', ['Z', 'A']), ctx).verdict).toBe('shadowban');
    expect(evaluateFlow(makeRcm('all', ['A', 'B']), ctx).verdict).toBe('shadowban');
    expect(evaluateFlow(makeRcm('all', ['A', 'C']), ctx).verdict).toBe('allow');
    expect(evaluateFlow(makeRcm('any', []), ctx).verdict).toBe('allow');
    expect(evaluateFlow(makeRcm('all', []), ctx).verdict).toBe('allow');
  });

  it('EVAL-UTM-01: utm_source_branch handles case, whitespace, and missing fields', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_utm',
      version: 1,
      name: 'utm',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('u', 'utm_source_branch', {
          field: 'utm_medium',
          cases: [{ handle: 'rsya', equals: ['  RSYA ', 'yan'] }],
        }),
        makeNode('s', 'shadowban'),
        makeNode('a', 'allow_and_gate_pixel'),
      ],
      edges: [
        makeEdge('t', 'next', 'u'),
        makeEdge('u', 'rsya', 's'),
        makeEdge('u', 'default', 'a'),
      ],
    };

    expect(evaluateFlow(g, makeCtx({ attribution: { utmMedium: '  rSyA\t' } })).verdict).toBe('shadowban');
    expect(evaluateFlow(g, makeCtx({ attribution: {} })).verdict).toBe('allow');
    expect(evaluateFlow(g, makeCtx({ attribution: undefined })).verdict).toBe('allow');
  });

  it('EVAL-PASSTOKEN-01: passToken verifies cleanly, rejects tamper, expiry, and wrong secret', () => {
    const nowMs = 1_700_000_000_000;
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_pt',
      version: 1,
      name: 'pt',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('a', 'allow_and_gate_pixel', { passTokenTtlSec: 300 }),
      ],
      edges: [makeEdge('t', 'next', 'a')],
    };
    const res = evaluateFlow(g, makeCtx(), { passTokenSecret: TEST_SECRET, projectId: 'proj_1', nowMs });
    expect(res.passToken).toBeDefined();

    const verified = verifyPassToken(TEST_SECRET, res.passToken!, nowMs + 1000);
    expect(verified).not.toBeNull();
    expect(verified?.projectId).toBe('proj_1');
    expect(verified?.allowPixel).toBe(true);

    // Wrong secret
    expect(verifyPassToken('wrong_secret', res.passToken!, nowMs + 1000)).toBeNull();

    // Tampered payload
    const parts = res.passToken!.split('.');
    const tampered = `${parts[0]}.${parts[1]!.slice(0, -1)}${parts[1]!.endsWith('A') ? 'B' : 'A'}.${parts[2]}`;
    expect(verifyPassToken(TEST_SECRET, tampered, nowMs + 1000)).toBeNull();

    // Expired
    expect(verifyPassToken(TEST_SECRET, res.passToken!, nowMs + 301_000)).toBeNull();
  });

  it('EVAL-PASSTOKEN-02 [SECURITY]: allow_and_gate_pixel chaining into shadowban must NOT leak passToken or emitWebhook', () => {
    const nowMs = 1_700_000_000_000;
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_leak',
      version: 1,
      name: 'leak',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('a', 'allow_and_gate_pixel', { passTokenTtlSec: 300, emitWebhook: true }),
        makeNode('s', 'shadowban', { countSavedRub: true }),
      ],
      edges: [makeEdge('t', 'next', 'a'), makeEdge('a', 'next', 's')],
    };
    const res = evaluateFlow(g, makeCtx(), { passTokenSecret: TEST_SECRET, projectId: 'proj_1', nowMs });
    expect(res.verdict).toBe('shadowban');
    expect(res.allowPixel).toBe(false);
    // CRITICAL: Must NOT return a valid signed passToken or emitWebhook=true on a shadowban!
    expect(res.passToken).toBeUndefined();
    expect(res.emitWebhook).toBe(false);
  });

  it('EVAL-PASSTOKEN-TTL [SECURITY]: unvalidated passTokenTtlSec=999999999 should be upper-clamped (<= 3600s)', () => {
    const nowMs = 1_700_000_000_000;
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_ttl',
      version: 1,
      name: 'ttl',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('a', 'allow_and_gate_pixel', { passTokenTtlSec: 999_999_999 }),
      ],
      edges: [makeEdge('t', 'next', 'a')],
    };
    const res = evaluateFlow(g, makeCtx(), { passTokenSecret: TEST_SECRET, projectId: 'proj_1', nowMs });
    const verified = verifyPassToken(TEST_SECRET, res.passToken!, nowMs);
    expect(verified).not.toBeNull();
    expect(verified!.exp - verified!.iat).toBeLessThanOrEqual(3600);
  });

  it('EVAL-TARPIT-01: tarpit chains into shadowban preserving directives without double-counting estSavedRub', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_tp',
      version: 1,
      name: 'tp',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('tp', 'tarpit', { delayMs: 99999, powBits: 99 }),
        makeNode('sb', 'shadowban', { message: 'ok', countSavedRub: true }),
      ],
      edges: [makeEdge('t', 'next', 'tp'), makeEdge('tp', 'next', 'sb')],
    };
    const res = evaluateFlow(g, makeCtx({ avgCpaRub: 1500 }));
    expect(res.verdict).toBe('shadowban');
    expect(res.allowPixel).toBe(false);
    expect(res.clientDirectives.tarpitDelayMs).toBe(30_000);
    expect(res.clientDirectives.tarpitPowBits).toBe(32);
    expect(res.estSavedRub).toBe(1500); // NOT 3000
  });

  it('EVAL-TARPIT-02 [BUG]: tarpit chaining into allow_and_gate_pixel should not leave tarpitDelayMs on allowed user', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_tp_allow',
      version: 1,
      name: 'tp_allow',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('tp', 'tarpit', { delayMs: 8000, powBits: 20 }),
        makeNode('a', 'allow_and_gate_pixel'),
      ],
      edges: [makeEdge('t', 'next', 'tp'), makeEdge('tp', 'next', 'a')],
    };
    const res = evaluateFlow(g, makeCtx());
    expect(res.verdict).toBe('allow');
    expect(res.clientDirectives.tarpitDelayMs).toBeUndefined();
  });

  it('EVAL-EST-SAVED: negative / NaN / Infinity avgCpaRub clamps safely to 0', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_rub',
      version: 1,
      name: 'rub',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [makeNode('t', 'on_form_submit'), makeNode('s', 'shadowban', { countSavedRub: true })],
      edges: [makeEdge('t', 'next', 's')],
    };
    for (const bad of [-500, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(evaluateFlow(g, makeCtx({ avgCpaRub: bad })).estSavedRub).toBe(0);
    }
  });

  it('EVAL-MAXSTEPS-ZERO [BUG]: maxSteps=0 should clamp to 1, not fall back to 25 via || operator', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_ms0',
      version: 1,
      name: 'ms0',
      entryNodeId: 't',
      maxSteps: 0,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('m1', 'mask_or_swap_dom'),
        makeNode('m2', 'emit_webhook'),
        makeNode('a', 'allow_and_gate_pixel'),
      ],
      edges: [
        makeEdge('t', 'next', 'm1'),
        makeEdge('m1', 'next', 'm2'),
        makeEdge('m2', 'next', 'a'),
      ],
    };
    const res = evaluateFlow(g, makeCtx());
    // If maxSteps=0 clamped to 1, step 2 exceeds limit -> quarantine_crm
    expect(res.verdict).toBe('quarantine_crm');
    expect(res.allowPixel).toBe(false);
  });

  it('EVAL-UNKNOWN-HANDLE: unknown runtime handle falls safely to quarantine_crm with allowPixel=false', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_unk',
      version: 1,
      name: 'unk',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('o', 'device_override_check'),
        makeNode('a', 'allow_and_gate_pixel'),
      ],
      edges: [makeEdge('t', 'next', 'o'), makeEdge('o', 'allow', 'a')],
    };
    const res = evaluateFlow(g, makeCtx({ overrideAction: 'bogus_action' as never }));
    expect(res.verdict).toBe('quarantine_crm');
    expect(res.allowPixel).toBe(false);
  });

  it('EVAL-WEBHOOK-SHADOWBAN [BUG]: emit_webhook executed before shadowban should not leave emitWebhook=true', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_wh_sb',
      version: 1,
      name: 'wh_sb',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('w', 'emit_webhook'),
        makeNode('s', 'shadowban'),
      ],
      edges: [makeEdge('t', 'next', 'w'), makeEdge('w', 'next', 's')],
    };
    const res = evaluateFlow(g, makeCtx());
    expect(res.verdict).toBe('shadowban');
    expect(res.emitWebhook).toBe(false);
  });

  it('EVAL-IMMUTABLE: evaluateFlow never mutates frozen graph or ctx', () => {
    const graph = deepFreeze(structuredClone(TILDA_LEAD_SHIELD_BLUEPRINT.graph));
    const ctx = deepFreeze(makeCtx({ attribution: { utmMedium: 'rsya' }, breakdown: { riskScore: 20, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } }));
    const res = evaluateFlow(graph, ctx);
    expect(res.verdict).toBe('allow');
  });

  it('EVAL-PERF: 10,000 evaluations stay well below 0.5 ms p95 per evaluation', () => {
    const graph = TILDA_LEAD_SHIELD_BLUEPRINT.graph;
    const ctx = makeCtx({ attribution: { utmMedium: 'rsya' }, breakdown: { riskScore: 20, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } });
    const samples: number[] = [];
    for (let i = 0; i < 10_000; i++) {
      const start = performance.now();
      evaluateFlow(graph, ctx);
      samples.push(performance.now() - start);
    }
    samples.sort((a, b) => a - b);
    const p95 = samples[Math.floor(samples.length * 0.95)]!;
    expect(p95).toBeLessThan(0.5);
  });

  it('EVAL-RESUME-MISSING: resumeFlow without matching handle falls back to quarantine_crm (no pixel)', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_res',
      version: 1,
      name: 'res',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('sc', 'challenge_smartcaptcha'),
        makeNode('a', 'allow_and_gate_pixel'),
        makeNode('q', 'quarantine_crm'),
      ],
      edges: [
        makeEdge('t', 'next', 'sc'),
        makeEdge('sc', 'pass', 'a'),
        makeEdge('sc', 'fail', 'q'),
      ],
    };
    const res = resumeFlow(
      g,
      {
        pendingToken: 'ptok',
        projectId: 'p1',
        tenantId: 't1',
        flowVersionId: 'fv_1',
        nodeId: 'sc',
        deviceId: 'd1',
        clusterId: 'c1',
        decisionId: 'dec1',
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        executedNodeIds: ['t', 'sc'],
        payloadHashes: {},
      },
      'timeout',
      makeCtx()
    );
    expect(res.verdict).toBe('quarantine_crm');
    expect(res.allowPixel).toBe(false);
    expect(res.crmStage).toBe('quarantine_timeout');
  });
});

describe('Evaluator — Layer 0 Verified Agents, Magic Link & Safety Guards', () => {
  it('EVAL-AGENT-BRANCH: routes verified_agent_branch categories accurately', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_vab',
      version: 1,
      name: 'vab',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('va', 'verified_agent_branch'),
        makeNode('a_geo', 'allow_and_gate_pixel'),
        makeNode('a_ad', 'allow_and_gate_pixel'),
        makeNode('ml', 'challenge_magic_link', { provider: 'magic_link', ttlSec: 600 }),
        makeNode('a_unv', 'allow_and_gate_pixel'),
        makeNode('q', 'quarantine_crm'),
      ],
      edges: [
        makeEdge('t', 'next', 'va'),
        makeEdge('va', 'geo_crawler', 'a_geo'),
        makeEdge('va', 'ad_verifier', 'a_ad'),
        makeEdge('va', 'user_action_agent', 'ml'),
        makeEdge('va', 'unverified', 'a_unv'),
        makeEdge('ml', 'pass', 'a_unv'),
        makeEdge('ml', 'fail', 'q'),
        makeEdge('ml', 'timeout', 'q'),
      ],
    };

    for (const cat of [
      VERIFIED_AGENT_CATEGORIES.GEO_CRAWLER,
      VERIFIED_AGENT_CATEGORIES.SEARCH_CRAWLER,
      VERIFIED_AGENT_CATEGORIES.USER_FETCHER,
    ]) {
      const r = evaluateFlow(
        g,
        makeCtx({
          verifiedAgent: {
            verified: true,
            name: 'Bot',
            category: cat,
            method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
          },
        }),
        { passTokenSecret: TEST_SECRET, projectId: 'p1' }
      );
      expect(r.executedNodeIds).toContain('a_geo');
      expect(r.allowPixel).toBe(false);
      expect(r.passToken).toBeUndefined();
    }

    const ad = evaluateFlow(
      g,
      makeCtx({
        verifiedAgent: {
          verified: true,
          name: 'YandexAdVerifier',
          category: VERIFIED_AGENT_CATEGORIES.AD_VERIFIER,
          method: VERIFIED_AGENT_METHODS.FCRDNS,
        },
      }),
      { passTokenSecret: TEST_SECRET, projectId: 'p1' }
    );
    expect(ad.executedNodeIds).toContain('a_ad');
    expect(ad.allowPixel).toBe(false);
    expect(ad.passToken).toBeUndefined();

    const agent = evaluateFlow(
      g,
      makeCtx({
        verifiedAgent: {
          verified: true,
          name: 'ChatGPT-Agent',
          category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
          method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
        },
      }),
      { pendingToken: 'ptok_ml_1', nowMs: 1_700_000_000_000 }
    );
    expect(agent.verdict).toBe('challenge');
    expect(agent.agentAssisted).toBe(true);
    expect(agent.pendingStepUp?.provider).toBe(STEPUP_PROVIDERS.MAGIC_LINK);
    expect(agent.challenge?.confirmationChannel).toBe(STEPUP_PROVIDERS.MAGIC_LINK);
    expect(agent.challenge?.agentHint).toBeTruthy();

    // Spoofed (verified: false) falls into unverified branch and fires pixel normally
    const spoof = evaluateFlow(
      g,
      makeCtx({
        verifiedAgent: {
          verified: false,
          name: 'FakeAgent',
          category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
          method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
        },
      }),
      { passTokenSecret: TEST_SECRET, projectId: 'p1' }
    );
    expect(spoof.executedNodeIds).toContain('a_unv');
    expect(spoof.allowPixel).toBe(true);
    expect(spoof.passToken).toBeDefined();
    expect(spoof.agentAssisted).toBeUndefined();
  });

  it('EVAL-AGENT-MASK: suppresses mask_or_swap_dom for search_crawler, geo_crawler, and ad_verifier', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_mask_guard',
      version: 1,
      name: 'mask_guard',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('m', 'mask_or_swap_dom', { selectors: ['a[href^="tel:"]'], swapContactBlock: true }),
        makeNode('s', 'shadowban'),
      ],
      edges: [makeEdge('t', 'next', 'm'), makeEdge('m', 'next', 's')],
    };

    for (const cat of [
      VERIFIED_AGENT_CATEGORIES.SEARCH_CRAWLER,
      VERIFIED_AGENT_CATEGORIES.GEO_CRAWLER,
      VERIFIED_AGENT_CATEGORIES.AD_VERIFIER,
    ]) {
      const r = evaluateFlow(
        g,
        makeCtx({
          verifiedAgent: {
            verified: true,
            name: 'Crawler',
            category: cat,
            method: VERIFIED_AGENT_METHODS.CIDR_FEED,
          },
        })
      );
      expect(r.clientDirectives.maskDomSelectors).toBeUndefined();
      expect(r.clientDirectives.swapContactBlock).toBeUndefined();
      expect(r.executedNodeIds).toContain(FLOW_AUDIT_MARKERS.CRAWLER_DOM_MASK_SUPPRESSED);
    }

    // Non-protected verified user_action_agent still executes mask_or_swap_dom normally
    const ua = evaluateFlow(
      g,
      makeCtx({
        verifiedAgent: {
          verified: true,
          name: 'Agent',
          category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
          method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
        },
      })
    );
    expect(ua.clientDirectives.maskDomSelectors).toEqual(['a[href^="tel:"]']);
    expect(ua.clientDirectives.swapContactBlock).toBe(true);
    expect(ua.executedNodeIds).not.toContain(FLOW_AUDIT_MARKERS.CRAWLER_DOM_MASK_SUPPRESSED);
  });

  it('EVAL-AGENT-VELOCITY: supports verified_agent and agent_assisted_session dimensions', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_vel_agent',
      version: 1,
      name: 'vel_agent',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        makeNode('t', 'on_form_submit'),
        makeNode('v1', 'velocity_gate', { dimension: 'verified_agent', limit: 5, windowSec: 3600 }),
        makeNode('v2', 'velocity_gate', { dimension: 'agent_assisted_session', limit: 2, windowSec: 3600 }),
        makeNode('a', 'allow_and_gate_pixel'),
        makeNode('q', 'quarantine_crm'),
      ],
      edges: [
        makeEdge('t', 'next', 'v1'),
        makeEdge('v1', 'exceeded', 'q'),
        makeEdge('v1', 'ok', 'v2'),
        makeEdge('v2', 'exceeded', 'q'),
        makeEdge('v2', 'ok', 'a'),
      ],
    };

    expect(evaluateFlow(g, makeCtx({ velocityCounts: { verified_agent: 5, agent_assisted_session: 2 } })).verdict).toBe('allow');
    expect(evaluateFlow(g, makeCtx({ velocityCounts: { verified_agent: 6, agent_assisted_session: 1 } })).verdict).toBe('quarantine_crm');
    expect(evaluateFlow(g, makeCtx({ velocityCounts: { verified_agent: 1, agent_assisted_session: 3 } })).verdict).toBe('quarantine_crm');
  });

  it('EVAL-AGENT-PIXEL: forces allowPixel=false, suppresses passToken, and sets agentAssisted=true on allow_and_gate_pixel for agentAssisted sessions', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_px_agent',
      version: 1,
      name: 'px_agent',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [makeNode('t', 'on_form_submit'), makeNode('a', 'allow_and_gate_pixel', { passTokenTtlSec: 300, emitWebhook: true })],
      edges: [makeEdge('t', 'next', 'a')],
    };

    const r = evaluateFlow(g, makeCtx({ agentAssisted: true }), {
      passTokenSecret: TEST_SECRET,
      projectId: 'p1',
    });
    expect(r.verdict).toBe('allow');
    expect(r.allowPixel).toBe(false);
    expect(r.passToken).toBeUndefined();
    expect(r.emitWebhook).toBe(true);
    expect(r.agentAssisted).toBe(true);
  });
});

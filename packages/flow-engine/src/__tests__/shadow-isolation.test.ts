import { describe, expect, it } from 'vitest';
import type {
  FlowEvaluationContext,
  FlowGraphDocument,
  FlowNodeType,
} from '@frown-detector/shared-types';
import { compareLiveAndShadow, evaluateShadowFlow } from '../shadow.js';
import { createFlowEngine } from '../engine.js';
import { evaluateFlow } from '../evaluator.js';
import { NEXTJS_B2B_FORM_BLUEPRINT } from '../blueprints.js';

function makeCtx(overrides: Partial<FlowEvaluationContext> = {}): FlowEvaluationContext {
  return {
    decisionId: 'fd_dec_SHADOW0000000000000001',
    deviceId: 'fd_did_abcdefghijklmnopqrstuv',
    clusterId: 'fd_cls_0123456789abcdef',
    flowVersionId: 'fv_shadow',
    avgCpaRub: 3000,
    ...overrides,
    breakdown: {
      riskScore: 15,
      confidence: 0.9,
      reasonCodes: [],
      coverageGaps: [],
      signals: [],
      ...overrides.breakdown,
    },
  };
}

describe('Shadow-Mode Isolation (shadow.ts)', () => {
  it('SHD-01: blocks webhooks, passToken, pendingStepUp, and challenge even with emit_webhook + allow_and_gate_pixel', () => {
    const g: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_shd_allow',
      version: 1,
      name: 'shadow allow',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        { id: 't', type: 'on_form_submit', label: 't', position: { x: 0, y: 0 }, config: {} },
        { id: 'w', type: 'emit_webhook', label: 'w', position: { x: 0, y: 0 }, config: {} },
        {
          id: 'a',
          type: 'allow_and_gate_pixel',
          label: 'a',
          position: { x: 0, y: 0 },
          config: { passTokenTtlSec: 300, emitWebhook: true },
        },
      ],
      edges: [
        { id: 'e1', source: 't', sourceHandle: 'next', target: 'w' },
        { id: 'e2', source: 'w', sourceHandle: 'next', target: 'a' },
      ],
    };

    const res = evaluateShadowFlow(g, makeCtx({ isShadowEval: false }));
    expect(res.isShadowEval).toBe(true);
    expect(res.sideEffectsBlocked).toBe(true);
    expect(res.emitWebhook).toBe(false);
    expect(res.passToken).toBeUndefined();
    expect(res.pendingStepUp).toBeUndefined();
    expect(res.challenge).toBeUndefined();
    expect(res.verdict).toBe('allow');
    expect(res.allowPixel).toBe(true);
  });

  it('SHD-02: records exact would_challenge_* labels for all 6 step-up node types with zero side effects', () => {
    const expected: Array<[FlowNodeType, string]> = [
      ['challenge_flashcall_sms', 'would_challenge_flashcall'],
      ['challenge_smartcaptcha', 'would_challenge_smartcaptcha'],
      ['challenge_telegram_deeplink', 'would_challenge_telegram'],
      ['challenge_pow', 'would_challenge_pow'],
      ['challenge_micro_ux', 'would_challenge_micro_ux'],
      ['challenge_magic_link', 'would_challenge_magic_link'],
    ];

    for (const [nodeType, label] of expected) {
      const g: FlowGraphDocument = {
        schemaVersion: '1.0',
        flowId: `f_${nodeType}`,
        version: 1,
        name: nodeType,
        entryNodeId: 't',
        maxSteps: 10,
        nodes: [
          { id: 't', type: 'on_form_submit', label: 't', position: { x: 0, y: 0 }, config: {} },
          { id: 'c', type: nodeType, label: 'c', position: { x: 0, y: 0 }, config: { ttlSec: 600 } },
          { id: 'a', type: 'allow_and_gate_pixel', label: 'a', position: { x: 0, y: 0 }, config: {} },
          { id: 'q', type: 'quarantine_crm', label: 'q', position: { x: 0, y: 0 }, config: {} },
        ],
        edges: [
          { id: 'e1', source: 't', sourceHandle: 'next', target: 'c' },
          { id: 'e2', source: 'c', sourceHandle: 'pass', target: 'a' },
          { id: 'e3', source: 'c', sourceHandle: 'fail', target: 'q' },
          ...(nodeType === 'challenge_flashcall_sms' ||
          nodeType === 'challenge_telegram_deeplink' ||
          nodeType === 'challenge_magic_link'
            ? [{ id: 'e4', source: 'c', sourceHandle: 'timeout', target: 'q' }]
            : []),
        ],
      };

      const shadow = evaluateShadowFlow(g, makeCtx());
      expect(shadow.isShadowEval).toBe(true);
      expect(shadow.sideEffectsBlocked).toBe(true);
      expect(shadow.verdict).toBe('challenge');
      expect(shadow.allowPixel).toBe(false);
      expect(shadow.emitWebhook).toBe(false);
      expect(shadow.passToken).toBeUndefined();
      expect(shadow.pendingStepUp).toBeUndefined();
      expect(shadow.challenge).toBeUndefined();
      expect(shadow.shadowSimulatedStepUp).toBe(label);
      expect(shadow.executedNodeIds).toEqual(['t', 'c', label]);
    }
  });

  it('SHD-03: direct evaluateFlow with isShadowEval=true still blocks passToken and pendingToken even when options are passed', () => {
    const res = evaluateFlow(
      NEXTJS_B2B_FORM_BLUEPRINT.graph,
      makeCtx({ isShadowEval: true, breakdown: { riskScore: 10, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } }),
      { passTokenSecret: 'live_secret_123456', pendingToken: 'ptok_live', projectId: 'proj_live' }
    );
    expect(res.passToken).toBeUndefined();
    expect(res.emitWebhook).toBe(false);
    expect(res.challenge).toBeUndefined();
    expect(res.pendingStepUp).toBeUndefined();
  });

  it('SHD-04: engine.evaluate auto-routes ctx.isShadowEval=true through shadow evaluator', () => {
    const engine = createFlowEngine({ passTokenSecret: 'live_secret_123456', projectId: 'proj_live' });
    const res = engine.evaluate(
      NEXTJS_B2B_FORM_BLUEPRINT.graph,
      makeCtx({
        isShadowEval: true,
        breakdown: { riskScore: 50, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] },
      }),
      { pendingToken: 'should_be_ignored' }
    );
    expect(res.verdict).toBe('challenge');
    expect(res.emitWebhook).toBe(false);
    expect(res.passToken).toBeUndefined();
    expect(res.pendingStepUp).toBeUndefined();
    expect(res.challenge).toBeUndefined();
    expect(res.shadowSimulatedStepUp).toBe('would_challenge_smartcaptcha');
    expect((res as { sideEffectsBlocked?: boolean }).sideEffectsBlocked).toBe(true);
  });

  it('SHD-05: engine.resume with isShadowEval=true blocks passToken and emitWebhook', () => {
    const engine = createFlowEngine({ passTokenSecret: 'live_secret_123456', projectId: 'proj_live' });
    const res = engine.resume(
      NEXTJS_B2B_FORM_BLUEPRINT.graph,
      {
        pendingToken: 'ptok',
        projectId: 'proj_live',
        tenantId: 't1',
        flowVersionId: 'fv_1',
        nodeId: 'ch_smartcaptcha',
        deviceId: 'd1',
        clusterId: 'c1',
        decisionId: 'dec1',
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        executedNodeIds: ['trig_submit', 'gtg_check', 'score_b2b', 'ch_smartcaptcha'],
        payloadHashes: {},
      },
      'pass',
      makeCtx({ isShadowEval: true })
    );
    expect(res.verdict).toBe('allow');
    expect(res.passToken).toBeUndefined();
    expect(res.emitWebhook).toBe(false);
  });

  it('SHD-06: compareLiveAndShadow accurately computes verdictChanged, pixelGateChanged, estSavedDeltaRub, wouldChallenge', () => {
    const g = NEXTJS_B2B_FORM_BLUEPRINT.graph;
    const live = evaluateFlow(
      g,
      makeCtx({ breakdown: { riskScore: 10, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } }),
      { passTokenSecret: 'secret', projectId: 'p1' }
    );
    const shadow = evaluateShadowFlow(
      g,
      makeCtx({ breakdown: { riskScore: 50, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } })
    );
    const diff = compareLiveAndShadow(live, shadow);
    expect(diff).toEqual({
      verdictChanged: true,
      pixelGateChanged: true,
      estSavedDeltaRub: 0,
      wouldChallenge: true,
      simulatedStepUp: 'would_challenge_smartcaptcha',
    });

    const shadowBlock = evaluateShadowFlow(
      g,
      makeCtx({ avgCpaRub: 4000, breakdown: { riskScore: 90, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } })
    );
    const diffBlock = compareLiveAndShadow(live, shadowBlock);
    expect(diffBlock.estSavedDeltaRub).toBe(4000);
    expect(diffBlock.wouldChallenge).toBe(false);
  });
});

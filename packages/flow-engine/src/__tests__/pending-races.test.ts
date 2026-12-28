import { describe, expect, it } from 'vitest';
import type { FlowEvaluationContext, FlowGraphDocument } from '@frown-detector/shared-types';
import { InMemoryHotStateStore } from '@frown-detector/db/in-memory';
import { createFlowEngine } from '../engine.js';
import {
  DEFAULT_PENDING_TTL_SEC,
  MAX_PENDING_TTL_SEC,
  MIN_PENDING_TTL_SEC,
  createPendingState,
  expirePendingState,
  resumePendingState,
} from '../pending.js';
import { NEXTJS_B2B_FORM_BLUEPRINT } from '../blueprints.js';

const SECRET = 'pending_test_secret_32_bytes_ok!';

function makeCtx(overrides: Partial<FlowEvaluationContext> = {}): FlowEvaluationContext {
  return {
    decisionId: 'fd_dec_PENDING0000000000000001',
    deviceId: 'fd_did_abcdefghijklmnopqrstuv',
    clusterId: 'fd_cls_0123456789abcdef',
    flowVersionId: 'fv_1',
    avgCpaRub: 5000,
    ...overrides,
    breakdown: {
      riskScore: 50,
      confidence: 0.9,
      reasonCodes: [],
      coverageGaps: [],
      signals: [],
      ...overrides.breakdown,
    },
  };
}

describe('Async pendingToken State Machine & Races (pending.ts)', () => {
  it('PND-RACE-01: 10-way concurrent resumePendingState allows strictly 1 resume and rejects 9', async () => {
    const store = new InMemoryHotStateStore();
    const engine = createFlowEngine({ passTokenSecret: SECRET, projectId: 'proj_1' });
    const nowMs = Date.now();

    const state = await createPendingState(store, {
      projectId: 'proj_1',
      tenantId: 'ten_1',
      flowVersionId: 'fv_1',
      nodeId: 'ch_smartcaptcha',
      deviceId: 'fd_did_abcdefghijklmnopqrstuv',
      clusterId: 'fd_cls_0123456789abcdef',
      decisionId: 'fd_dec_PENDING0000000000000001',
      executedNodeIds: ['trig_submit', 'gtg_check', 'score_b2b', 'ch_smartcaptcha'],
      ttlSec: 600,
      nowMs,
    });

    const results = await Promise.all(
      Array.from({ length: 10 }, () =>
        resumePendingState(store, engine, NEXTJS_B2B_FORM_BLUEPRINT.graph, {
          pendingToken: state.pendingToken,
          outcome: 'pass',
          ctx: makeCtx(),
          nowMs: nowMs + 1000,
        })
      )
    );

    const resumed = results.filter((r) => r.status === 'resumed');
    const rejected = results.filter((r) => r.status === 'not_found_or_consumed');
    expect(resumed).toHaveLength(1);
    expect(rejected).toHaveLength(9);
    expect(resumed[0]!.status === 'resumed' && resumed[0]!.evaluation.verdict).toBe('allow');
    expect(resumed[0]!.status === 'resumed' && resumed[0]!.evaluation.allowPixel).toBe(true);
    expect(resumed[0]!.status === 'resumed' && resumed[0]!.evaluation.passToken).toBeDefined();
  });

  it('PND-TTL-01: clamps extreme TTLs (-5s, 0s, 59s, 999999s, NaN, Infinity) to [60s, 900s] with 600s default', async () => {
    const store = new InMemoryHotStateStore();
    const nowMs = 1_700_000_000_000;

    const cases: Array<[number | undefined, number]> = [
      [-5, MIN_PENDING_TTL_SEC],
      [0, MIN_PENDING_TTL_SEC],
      [59, MIN_PENDING_TTL_SEC],
      [60, 60],
      [600, 600],
      [900, 900],
      [999_999, MAX_PENDING_TTL_SEC],
      [Number.NaN, DEFAULT_PENDING_TTL_SEC],
      [Number.POSITIVE_INFINITY, DEFAULT_PENDING_TTL_SEC],
      [undefined, DEFAULT_PENDING_TTL_SEC],
    ];

    for (const [inputTtl, expectedTtl] of cases) {
      const state = await createPendingState(store, {
        projectId: 'p',
        tenantId: 't',
        flowVersionId: 'fv',
        nodeId: 'ch_smartcaptcha',
        deviceId: 'd',
        clusterId: 'c',
        decisionId: 'dec',
        executedNodeIds: [],
        ttlSec: inputTtl,
        nowMs,
      });
      const actualSec = (Date.parse(state.expiresAt) - nowMs) / 1000;
      expect(actualSec, `ttlSec=${String(inputTtl)}`).toBe(expectedTtl);
    }
  });

  it('PND-PII-01: rejects unknown raw PII keys (phone, email, name, ip) in payloadHashes', async () => {
    const store = new InMemoryHotStateStore();
    const badPayloads = [
      { phone: '+79991234567' },
      { email: 'a@b.ru' },
      { name: 'Ivan' },
      { fullName: 'Ivan Ivanov' },
      { ip: '203.0.113.77' },
    ];
    for (const payloadHashes of badPayloads) {
      await expect(
        createPendingState(store, {
          projectId: 'p',
          tenantId: 't',
          flowVersionId: 'fv',
          nodeId: 'ch_smartcaptcha',
          deviceId: 'd',
          clusterId: 'c',
          decisionId: 'dec',
          executedNodeIds: [],
          payloadHashes: payloadHashes as never,
        })
      ).rejects.toThrow('[ZERO_PII_VIOLATION]');
    }
  });

  it('PND-PII-02 [SECURITY]: rejects raw phone/email/IP strings stuffed inside allowed payloadHashes keys', async () => {
    const store = new InMemoryHotStateStore();
    await expect(
      createPendingState(store, {
        projectId: 'p',
        tenantId: 't',
        flowVersionId: 'fv',
        nodeId: 'ch_smartcaptcha',
        deviceId: 'd',
        clusterId: 'c',
        decisionId: 'dec',
        executedNodeIds: [],
        payloadHashes: {
          phoneHash: '+79991234567',
          emailHash: 'victim@example.com',
          ipHmac: '203.0.113.77',
        },
      })
    ).rejects.toThrow();
  });

  it('PND-EXP-01: expirePendingState defaults to quarantine_crm with allowPixel=false (with and without timeout edge)', () => {
    const engine = createFlowEngine({ passTokenSecret: SECRET, projectId: 'proj_1' });
    const baseState = {
      pendingToken: 'ptok',
      projectId: 'proj_1',
      tenantId: 't1',
      flowVersionId: 'fv_1',
      nodeId: 'ch_flashcall',
      deviceId: 'd1',
      clusterId: 'c1',
      decisionId: 'dec1',
      expiresAt: new Date(Date.now() - 1000).toISOString(),
      executedNodeIds: ['trig_submit', 'gtg_check', 'ch_flashcall'],
      payloadHashes: {},
    };

    // With explicit timeout edge
    const r1 = expirePendingState(engine, NEXTJS_B2B_FORM_BLUEPRINT.graph, baseState, makeCtx());
    expect(r1.verdict).toBe('quarantine_crm');
    expect(r1.allowPixel).toBe(false);

    // Without explicit timeout edge (ch_smartcaptcha)
    const r2 = expirePendingState(
      engine,
      NEXTJS_B2B_FORM_BLUEPRINT.graph,
      { ...baseState, nodeId: 'ch_smartcaptcha' },
      makeCtx()
    );
    expect(r2.verdict).toBe('quarantine_crm');
    expect(r2.allowPixel).toBe(false);
    expect(r2.crmStage).toBe('quarantine_timeout');
  });

  it('PND-EXP-02 [SECURITY]: misconfigured timeout -> allow_and_gate_pixel must NOT leak passToken or emitWebhook', () => {
    const engine = createFlowEngine({ passTokenSecret: SECRET, projectId: 'proj_1' });
    const misconfigured: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'f_bad_to',
      version: 1,
      name: 'bad timeout',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [
        { id: 't', type: 'on_form_submit', label: 't', position: { x: 0, y: 0 }, config: {} },
        { id: 'fc', type: 'challenge_flashcall_sms', label: 'fc', position: { x: 0, y: 0 }, config: {} },
        {
          id: 'a',
          type: 'allow_and_gate_pixel',
          label: 'a',
          position: { x: 0, y: 0 },
          config: { passTokenTtlSec: 300, emitWebhook: true },
        },
        { id: 'q', type: 'quarantine_crm', label: 'q', position: { x: 0, y: 0 }, config: {} },
      ],
      edges: [
        { id: 'e1', source: 't', sourceHandle: 'next', target: 'fc' },
        { id: 'e2', source: 'fc', sourceHandle: 'pass', target: 'a' },
        { id: 'e3', source: 'fc', sourceHandle: 'fail', target: 'q' },
        { id: 'e4', source: 'fc', sourceHandle: 'timeout', target: 'a' },
      ],
    };

    const res = expirePendingState(
      engine,
      misconfigured,
      {
        pendingToken: 'ptok',
        projectId: 'proj_1',
        tenantId: 't1',
        flowVersionId: 'fv_1',
        nodeId: 'fc',
        deviceId: 'd1',
        clusterId: 'c1',
        decisionId: 'dec1',
        expiresAt: new Date(Date.now() - 1000).toISOString(),
        executedNodeIds: ['t', 'fc'],
        payloadHashes: {},
      },
      makeCtx()
    );
    expect(res.verdict).toBe('quarantine_crm');
    expect(res.allowPixel).toBe(false);
    expect(res.passToken).toBeUndefined();
    expect(res.emitWebhook).toBe(false);
  });

  it('PND-EXP-03 [BUG]: resumePendingState should reject exact boundary (expiresMs === nowMs) and invalid expiresAt', async () => {
    const store = new InMemoryHotStateStore();
    const engine = createFlowEngine({ passTokenSecret: SECRET, projectId: 'proj_1' });
    const nowMs = Date.now();

    const exactState = {
      pendingToken: 'ptok_exact',
      projectId: 'proj_1',
      tenantId: 't1',
      flowVersionId: 'fv_1',
      nodeId: 'ch_smartcaptcha',
      deviceId: 'd1',
      clusterId: 'c1',
      decisionId: 'dec1',
      expiresAt: new Date(nowMs).toISOString(),
      executedNodeIds: ['trig_submit', 'gtg_check', 'score_b2b', 'ch_smartcaptcha'],
      payloadHashes: {},
    };
    await store.setPending(exactState, 600);
    const rExact = await resumePendingState(store, engine, NEXTJS_B2B_FORM_BLUEPRINT.graph, {
      pendingToken: 'ptok_exact',
      outcome: 'pass',
      ctx: makeCtx({ deviceId: 'd1', clusterId: 'c1', decisionId: 'dec1' }),
      nowMs,
    });
    expect(rExact.status).toBe('expired');

    const invalidDateState = {
      ...exactState,
      pendingToken: 'ptok_invalid_date',
      expiresAt: 'not-a-valid-date',
    };
    await store.setPending(invalidDateState, 600);
    const rInvalid = await resumePendingState(store, engine, NEXTJS_B2B_FORM_BLUEPRINT.graph, {
      pendingToken: 'ptok_invalid_date',
      outcome: 'pass',
      ctx: makeCtx({ deviceId: 'd1', clusterId: 'c1', decisionId: 'dec1' }),
      nowMs,
    });
    expect(rInvalid.status).toBe('expired');
  });

  it('PND-BIND-01 [SECURITY]: resumePendingState should reject mismatched deviceId/decisionId session binding', async () => {
    const store = new InMemoryHotStateStore();
    const engine = createFlowEngine({ passTokenSecret: SECRET, projectId: 'proj_1' });
    const nowMs = Date.now();

    const state = await createPendingState(store, {
      projectId: 'proj_1',
      tenantId: 't1',
      flowVersionId: 'fv_1',
      nodeId: 'ch_smartcaptcha',
      deviceId: 'fd_did_VICTIM',
      clusterId: 'fd_cls_VICTIM',
      decisionId: 'fd_dec_VICTIM',
      executedNodeIds: ['trig_submit', 'gtg_check', 'score_b2b', 'ch_smartcaptcha'],
      ttlSec: 600,
      nowMs,
    });

    const res = await resumePendingState(store, engine, NEXTJS_B2B_FORM_BLUEPRINT.graph, {
      pendingToken: state.pendingToken,
      outcome: 'pass',
      ctx: makeCtx({
        deviceId: 'fd_did_ATTACKER',
        clusterId: 'fd_cls_ATTACKER',
        decisionId: 'fd_dec_ATTACKER',
      }),
      nowMs: nowMs + 1000,
    });
    // Expecting cross-device token fixation to be rejected rather than issuing allow + passToken to attacker
    expect(res.status === 'resumed' && res.evaluation.allowPixel).toBe(false);
  });
});

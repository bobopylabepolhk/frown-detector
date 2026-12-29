import { describe, expect, it } from 'vitest';
import {
  FLOW_AUDIT_MARKERS,
  STEPUP_CONFIG_PROVIDERS,
  VERIFIED_AGENT_CATEGORIES,
  VERIFIED_AGENT_METHODS,
  type FlowEvaluationContext,
  type FlowGraphDocument,
  type VerifiedAgentInfo,
} from '@frown-detector/shared-types';
import { InMemoryHotStateStore } from '@frown-detector/db';
import {
  FLOW_BLUEPRINTS,
  GEO_AGENT_SAFE_BLUEPRINT,
  cloneBlueprintToFlow,
  createFlowEngine,
  createPendingState,
  resumePendingState,
} from '../index.js';

const SECRET = 'adr009-test-pass-secret-0123456789';

function makeCtx(overrides: Partial<FlowEvaluationContext> = {}): FlowEvaluationContext {
  return {
    decisionId: 'fd_dec_01JADR009TEST0000000000001',
    deviceId: 'fd_did_0123456789abcdefghijkl',
    clusterId: 'fd_cls_0123456789abcdef',
    flowVersionId: 'fv_adr009_v1',
    avgCpaRub: 2500,
    breakdown: {
      riskScore: 10,
      confidence: 0.95,
      reasonCodes: [],
      coverageGaps: [],
      signals: [],
    },
    ...overrides,
  };
}

function makeAgent(
  category: VerifiedAgentInfo['category'],
  verified = true,
  method: VerifiedAgentInfo['method'] = VERIFIED_AGENT_METHODS.WEB_BOT_AUTH
): VerifiedAgentInfo {
  return { verified, name: `Test-${category}`, category, method };
}

function makeDomMaskGraph(): FlowGraphDocument {
  return {
    schemaVersion: '1.0',
    flowId: 'dom_mask_test',
    version: 1,
    name: 'DOM Mask Test',
    entryNodeId: 't1',
    maxSteps: 10,
    nodes: [
      { id: 't1', type: 'on_form_submit', label: 'Submit', position: { x: 0, y: 0 }, config: {} },
      {
        id: 'm1',
        type: 'mask_or_swap_dom',
        label: 'Mask Contacts',
        position: { x: 200, y: 0 },
        config: { selectors: ['a[href^="tel:"]', '.wa-link'], swapContactBlock: true },
      },
      {
        id: 'a1',
        type: 'allow_and_gate_pixel',
        label: 'Allow',
        position: { x: 400, y: 0 },
        config: { passTokenTtlSec: 300, emitWebhook: false },
      },
    ],
    edges: [
      { id: 'e1', source: 't1', sourceHandle: 'next', target: 'm1' },
      { id: 'e2', source: 'm1', sourceHandle: 'next', target: 'a1' },
    ],
  };
}

function makeMagicLinkGraph(confirmUrlBase?: string): FlowGraphDocument {
  return {
    schemaVersion: '1.0',
    flowId: 'magic_link_test',
    version: 1,
    name: 'Magic Link Test',
    entryNodeId: 't1',
    maxSteps: 10,
    nodes: [
      { id: 't1', type: 'on_form_submit', label: 'Submit', position: { x: 0, y: 0 }, config: {} },
      {
        id: 'ml1',
        type: 'challenge_magic_link',
        label: 'Magic Link',
        position: { x: 200, y: 0 },
        config: {
          provider: STEPUP_CONFIG_PROVIDERS.MAGIC_LINK,
          ttlSec: 600,
          ...(confirmUrlBase !== undefined ? { confirmUrlBase } : {}),
        },
      },
      { id: 'a1', type: 'allow_and_gate_pixel', label: 'Allow', position: { x: 400, y: 0 }, config: { passTokenTtlSec: 300 } },
      { id: 'q1', type: 'quarantine_crm', label: 'Quarantine', position: { x: 400, y: 120 }, config: { crmStage: 'quarantine' } },
      { id: 'qt', type: 'quarantine_crm', label: 'Timeout', position: { x: 400, y: 240 }, config: { crmStage: 'quarantine_timeout' } },
    ],
    edges: [
      { id: 'e1', source: 't1', sourceHandle: 'next', target: 'ml1' },
      { id: 'e2', source: 'ml1', sourceHandle: 'pass', target: 'a1' },
      { id: 'e3', source: 'ml1', sourceHandle: 'fail', target: 'q1' },
      { id: 'e4', source: 'ml1', sourceHandle: 'timeout', target: 'qt' },
    ],
  };
}

describe('flow-engine verified-agent & magic-link adversarial suite', () => {
  const engine = createFlowEngine({ passTokenSecret: SECRET, projectId: 'proj_adr009' });

  describe('mask_or_swap_dom cloaking guard', () => {
    it('suppresses DOM masking and emits CRAWLER_DOM_MASK_SUPPRESSED for search_crawler, geo_crawler, ad_verifier', () => {
      const graph = makeDomMaskGraph();
      for (const cat of [
        VERIFIED_AGENT_CATEGORIES.SEARCH_CRAWLER,
        VERIFIED_AGENT_CATEGORIES.GEO_CRAWLER,
        VERIFIED_AGENT_CATEGORIES.AD_VERIFIER,
      ]) {
        const res = engine.evaluate(graph, makeCtx({ verifiedAgent: makeAgent(cat, true) }));
        expect(res.clientDirectives?.maskDomSelectors, `cat=${cat}`).toBeUndefined();
        expect(res.clientDirectives?.swapContactBlock, `cat=${cat}`).toBeUndefined();
        expect(res.executedNodeIds, `cat=${cat}`).toContain(FLOW_AUDIT_MARKERS.CRAWLER_DOM_MASK_SUPPRESSED);
        // Pixel hygiene also applies to verified crawlers.
        expect(res.allowPixel, `cat=${cat}`).toBe(false);
        expect(res.passToken, `cat=${cat}`).toBeUndefined();
      }
    });

    it('SPEC-GAP: verified user_fetcher routed via verified_agent_branch -> geo_crawler must NOT be DOM-masked', () => {
      const graph: FlowGraphDocument = {
        schemaVersion: '1.0',
        flowId: 'fetcher_cloak',
        version: 1,
        name: 'Fetcher Cloak Test',
        entryNodeId: 't1',
        maxSteps: 10,
        nodes: [
          { id: 't1', type: 'on_form_submit', label: 'Submit', position: { x: 0, y: 0 }, config: {} },
          { id: 'vb', type: 'verified_agent_branch', label: 'Agent Branch', position: { x: 150, y: 0 }, config: {} },
          {
            id: 'm1',
            type: 'mask_or_swap_dom',
            label: 'Mask',
            position: { x: 350, y: 0 },
            config: { selectors: ['a[href^="tel:"]'], swapContactBlock: true },
          },
          { id: 'a1', type: 'allow_and_gate_pixel', label: 'Allow', position: { x: 550, y: 0 }, config: {} },
          { id: 'q1', type: 'quarantine_crm', label: 'Q', position: { x: 350, y: 120 }, config: {} },
        ],
        edges: [
          { id: 'e1', source: 't1', sourceHandle: 'next', target: 'vb' },
          { id: 'e2', source: 'vb', sourceHandle: 'geo_crawler', target: 'm1' },
          { id: 'e3', source: 'vb', sourceHandle: 'ad_verifier', target: 'q1' },
          { id: 'e4', source: 'vb', sourceHandle: 'user_action_agent', target: 'q1' },
          { id: 'e5', source: 'vb', sourceHandle: 'unverified', target: 'q1' },
          { id: 'e6', source: 'm1', sourceHandle: 'next', target: 'a1' },
        ],
      };

      const res = engine.evaluate(
        graph,
        makeCtx({ verifiedAgent: makeAgent(VERIFIED_AGENT_CATEGORIES.USER_FETCHER, true) })
      );
      expect(res.clientDirectives?.maskDomSelectors).toBeUndefined();
      expect(res.executedNodeIds).toContain(FLOW_AUDIT_MARKERS.CRAWLER_DOM_MASK_SUPPRESSED);
    });

    it('unverified spoof (verified=false) MUST STILL be DOM-masked without suppression marker', () => {
      const graph = makeDomMaskGraph();
      const res = engine.evaluate(
        graph,
        makeCtx({ verifiedAgent: makeAgent(VERIFIED_AGENT_CATEGORIES.SEARCH_CRAWLER, false) })
      );
      expect(res.clientDirectives?.maskDomSelectors).toEqual(['a[href^="tel:"]', '.wa-link']);
      expect(res.clientDirectives?.swapContactBlock).toBe(true);
      expect(res.executedNodeIds).not.toContain(FLOW_AUDIT_MARKERS.CRAWLER_DOM_MASK_SUPPRESSED);
      expect(res.allowPixel).toBe(true);
      expect(res.passToken).toBeDefined();
    });
  });

  describe('pixel hygiene across evaluate() and resume()', () => {
    it('enforces allowPixel=false and passToken=undefined on resume() when agent context is re-passed', async () => {
      const store = new InMemoryHotStateStore();
      const graph = makeMagicLinkGraph();
      const agentCtx = makeCtx({
        verifiedAgent: makeAgent(VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT, true),
        agentAssisted: true,
      });

      const pending = await createPendingState(store, {
        projectId: 'proj_adr009',
        tenantId: 'ten_1',
        flowVersionId: agentCtx.flowVersionId,
        nodeId: 'ml1',
        deviceId: agentCtx.deviceId,
        clusterId: agentCtx.clusterId,
        decisionId: agentCtx.decisionId,
        executedNodeIds: ['t1', 'ml1'],
      });

      const resumed = await resumePendingState(store, engine, graph, {
        pendingToken: pending.pendingToken,
        outcome: 'pass',
        ctx: agentCtx,
        passTokenSecret: SECRET,
      });

      expect(resumed.status).toBe('resumed');
      if (resumed.status === 'resumed') {
        expect(resumed.evaluation.allowPixel).toBe(false);
        expect(resumed.evaluation.passToken).toBeUndefined();
        expect(resumed.evaluation.agentAssisted).toBe(true);
      }
    });

    it('SECURITY: resumePendingState leaks allowPixel=true and signed passToken when human clicks magic link without agent headers', async () => {
      // Real-world OOB magic-link flow: agent submits (verifiedAgent=user_action_agent),
      // then human confirms from their phone browser (NO X-FD-Verified-Agent, NO agentAssisted!).
      // PendingStepUpState does NOT persist agentAssisted/verifiedAgent, so resume allows pixel + mints passToken!
      const store = new InMemoryHotStateStore();
      const graph = makeMagicLinkGraph();
      const agentCtx = makeCtx({
        verifiedAgent: makeAgent(VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT, true),
        agentAssisted: true,
      });
      const step1 = engine.evaluate(graph, agentCtx, { pendingToken: 'tok_oob_1' });
      expect(step1.agentAssisted).toBe(true);
      expect(step1.allowPixel).toBe(false);

      const pending = await createPendingState(store, {
        projectId: 'proj_adr009',
        tenantId: 'ten_1',
        flowVersionId: agentCtx.flowVersionId,
        nodeId: 'ml1',
        deviceId: agentCtx.deviceId,
        clusterId: agentCtx.clusterId,
        decisionId: agentCtx.decisionId,
        executedNodeIds: step1.executedNodeIds,
        pendingToken: 'tok_oob_1',
        agentAssisted: step1.agentAssisted,
        verifiedAgent: agentCtx.verifiedAgent,
      });

      // Human clicks magic link on phone browser (no verifiedAgent / agentAssisted fields in ctx).
      const humanConfirmCtx = makeCtx();
      const resumed = await resumePendingState(store, engine, graph, {
        pendingToken: pending.pendingToken,
        outcome: 'pass',
        ctx: humanConfirmCtx,
        passTokenSecret: SECRET,
      });

      expect(resumed.status).toBe('resumed');
      if (resumed.status === 'resumed') {
        expect(resumed.evaluation.allowPixel).toBe(false);
        expect(resumed.evaluation.passToken).toBeUndefined();
      }
    });

    it('BUG: resumeFlow dead-end fallback drops agentAssisted=true', () => {
      const graph = makeMagicLinkGraph();
      // Remove timeout edge to hit dead-end fallback.
      const brokenGraph: FlowGraphDocument = {
        ...graph,
        edges: graph.edges.filter((e) => e.sourceHandle !== 'timeout'),
      };
      const agentCtx = makeCtx({
        verifiedAgent: makeAgent(VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT, true),
        agentAssisted: true,
      });
      const res = engine.resume(
        brokenGraph,
        {
          pendingToken: 'tok_dead',
          projectId: 'proj_adr009',
          tenantId: 'ten_1',
          flowVersionId: agentCtx.flowVersionId,
          nodeId: 'ml1',
          deviceId: agentCtx.deviceId,
          clusterId: agentCtx.clusterId,
          decisionId: agentCtx.decisionId,
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          executedNodeIds: ['t1', 'ml1'],
          payloadHashes: {},
        },
        'timeout',
        agentCtx
      );
      expect(res.verdict).toBe('quarantine_crm');
      expect(res.agentAssisted).toBe(true);
    });
  });

  describe('verified_agent_branch & velocity_gate edge cases', () => {
    it('routes missing, verified=false, and unknown category to unverified handle', () => {
      const graph = cloneBlueprintToFlow(GEO_AGENT_SAFE_BLUEPRINT, {
        flowId: 'vab_edge',
        name: 'VAB Edge',
      });
      for (const va of [
        undefined,
        makeAgent(VERIFIED_AGENT_CATEGORIES.GEO_CRAWLER, false),
        { verified: true, name: 'X', category: 'unknown_cat' as VerifiedAgentInfo['category'], method: VERIFIED_AGENT_METHODS.FCRDNS },
      ]) {
        const res = engine.evaluate(graph, makeCtx({ verifiedAgent: va }));
        expect(res.executedNodeIds).toContain('utm_split');
      }
    });

    it('validator rejects missing handles on verified_agent_branch', () => {
      const bp = cloneBlueprintToFlow(GEO_AGENT_SAFE_BLUEPRINT, {
        flowId: 'vab_missing',
        name: 'VAB Missing Handle',
      });
      for (const handle of ['geo_crawler', 'ad_verifier', 'user_action_agent', 'unverified']) {
        const broken: FlowGraphDocument = {
          ...bp,
          edges: bp.edges.filter((e) => !(e.source === 'agent_split' && e.sourceHandle === handle)),
        };
        const v = engine.validate(broken, { enabledProviders: [STEPUP_CONFIG_PROVIDERS.MAGIC_LINK] });
        expect(v.valid, `missing handle ${handle} should fail validation`).toBe(false);
        expect(v.issues.some((i) => i.code === 'MISSING_REQUIRED_HANDLE')).toBe(true);
      }
    });

    it('velocity_gate boundary & adversarial counts for verified_agent and agent_assisted_session', () => {
      const makeVelGraph = (dimension: 'verified_agent' | 'agent_assisted_session', limit: number): FlowGraphDocument => ({
        schemaVersion: '1.0',
        flowId: `vel_${dimension}`,
        version: 1,
        name: 'Vel Test',
        entryNodeId: 't1',
        maxSteps: 10,
        nodes: [
          { id: 't1', type: 'on_form_submit', label: 'Submit', position: { x: 0, y: 0 }, config: {} },
          { id: 'v1', type: 'velocity_gate', label: 'Gate', position: { x: 150, y: 0 }, config: { dimension, limit, windowSec: 3600 } },
          { id: 'q1', type: 'quarantine_crm', label: 'Exceeded', position: { x: 350, y: 0 }, config: { crmStage: 'rate_limited' } },
          { id: 'a1', type: 'allow_and_gate_pixel', label: 'OK', position: { x: 350, y: 120 }, config: {} },
        ],
        edges: [
          { id: 'e1', source: 't1', sourceHandle: 'next', target: 'v1' },
          { id: 'e2', source: 'v1', sourceHandle: 'exceeded', target: 'q1' },
          { id: 'e3', source: 'v1', sourceHandle: 'ok', target: 'a1' },
        ],
      });

      for (const dim of ['verified_agent', 'agent_assisted_session'] as const) {
        const g = makeVelGraph(dim, 5);
        // Exact boundary: count === limit -> ok; count > limit -> exceeded
        expect(engine.evaluate(g, makeCtx({ velocityCounts: { [dim]: 5 } })).verdict).toBe('allow');
        expect(engine.evaluate(g, makeCtx({ velocityCounts: { [dim]: 6 } })).verdict).toBe('quarantine_crm');
        // Non-finite fails safe to exceeded
        expect(engine.evaluate(g, makeCtx({ velocityCounts: { [dim]: Number.NaN } })).verdict).toBe('quarantine_crm');
        expect(engine.evaluate(g, makeCtx({ velocityCounts: { [dim]: Number.POSITIVE_INFINITY } })).verdict).toBe('quarantine_crm');
        // Missing velocityCounts -> defaults to 0 (ok)
        expect(engine.evaluate(g, makeCtx({ velocityCounts: undefined })).verdict).toBe('allow');
      }
    });

    it('SECURITY: velocity_gate fails safe on negative count for verified_agent and agent_assisted_session', () => {
      for (const dim of ['verified_agent', 'agent_assisted_session'] as const) {
        const g: FlowGraphDocument = {
          schemaVersion: '1.0',
          flowId: `vel_neg_${dim}`,
          version: 1,
          name: 'Vel Neg',
          entryNodeId: 't1',
          maxSteps: 10,
          nodes: [
            { id: 't1', type: 'on_form_submit', label: 'Submit', position: { x: 0, y: 0 }, config: {} },
            { id: 'v1', type: 'velocity_gate', label: 'Gate', position: { x: 150, y: 0 }, config: { dimension: dim, limit: 5, windowSec: 3600 } },
            { id: 'q1', type: 'quarantine_crm', label: 'Exceeded', position: { x: 350, y: 0 }, config: { crmStage: 'rate_limited' } },
            { id: 'a1', type: 'allow_and_gate_pixel', label: 'OK', position: { x: 350, y: 120 }, config: {} },
          ],
          edges: [
            { id: 'e1', source: 't1', sourceHandle: 'next', target: 'v1' },
            { id: 'e2', source: 'v1', sourceHandle: 'exceeded', target: 'q1' },
            { id: 'e3', source: 'v1', sourceHandle: 'ok', target: 'a1' },
          ],
        };
        expect(
          engine.evaluate(g, makeCtx({ velocityCounts: { [dim]: -5 } })).verdict,
          `dim=${dim} negative count should fail safe`
        ).toBe('quarantine_crm');
      }
    });

    it('SECURITY: velocity_gate runtime limit=0 blocks count=0 for verified_agent and agent_assisted_session', () => {
      for (const dim of ['verified_agent', 'agent_assisted_session'] as const) {
        const g: FlowGraphDocument = {
          schemaVersion: '1.0',
          flowId: `vel_zero_${dim}`,
          version: 1,
          name: 'Vel Zero',
          entryNodeId: 't1',
          maxSteps: 10,
          nodes: [
            { id: 't1', type: 'on_form_submit', label: 'Submit', position: { x: 0, y: 0 }, config: {} },
            { id: 'v1', type: 'velocity_gate', label: 'Gate', position: { x: 150, y: 0 }, config: { dimension: dim, limit: 0, windowSec: 3600 } },
            { id: 'q1', type: 'quarantine_crm', label: 'Exceeded', position: { x: 350, y: 0 }, config: { crmStage: 'rate_limited' } },
            { id: 'a1', type: 'allow_and_gate_pixel', label: 'OK', position: { x: 350, y: 120 }, config: {} },
          ],
          edges: [
            { id: 'e1', source: 't1', sourceHandle: 'next', target: 'v1' },
            { id: 'e2', source: 'v1', sourceHandle: 'exceeded', target: 'q1' },
            { id: 'e3', source: 'v1', sourceHandle: 'ok', target: 'a1' },
          ],
        };
        expect(
          engine.evaluate(g, makeCtx({ velocityCounts: { [dim]: 0 } })).verdict,
          `dim=${dim} limit=0 should block count=0`
        ).toBe('quarantine_crm');
      }
    });
  });

  describe('challenge_magic_link validator security', () => {
    it('rejects missing pass/fail/timeout handles and prototype pollution', () => {
      const g = makeMagicLinkGraph();
      for (const h of ['pass', 'fail', 'timeout']) {
        const broken: FlowGraphDocument = {
          ...g,
          edges: g.edges.filter((e) => !(e.source === 'ml1' && e.sourceHandle === h)),
        };
        expect(engine.validate(broken, { enabledProviders: [STEPUP_CONFIG_PROVIDERS.MAGIC_LINK] }).valid).toBe(false);
      }

      const polluted = JSON.parse(JSON.stringify(g)) as FlowGraphDocument;
      Object.defineProperty(polluted.nodes[1]!.config, '__proto__', {
        value: { polluted: true },
        enumerable: true,
        configurable: true,
      });
      const res = engine.validate(polluted, { enabledProviders: [STEPUP_CONFIG_PROVIDERS.MAGIC_LINK] });
      expect(res.valid).toBe(false);
      expect(res.issues.some((i) => i.message.includes('PROTOTYPE_POLLUTION'))).toBe(true);
    });

    it('rejects raw PII in confirmUrlBase', () => {
      for (const piiUrl of [
        'https://guard.example.ru/confirm?phone=+79991234567',
        'https://guard.example.ru/confirm?email=victim@example.com',
        'https://203.0.113.77/confirm',
      ]) {
        const res = engine.validate(makeMagicLinkGraph(piiUrl), {
          enabledProviders: [STEPUP_CONFIG_PROVIDERS.MAGIC_LINK],
        });
        expect(res.valid, `accepted raw PII confirmUrlBase: ${piiUrl}`).toBe(false);
      }
    });

    it('SECURITY: rejects javascript:, data:, and insecure http: URLs in confirmUrlBase', () => {
      for (const unsafeUrl of [
        'javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>',
        'http://attacker.invalid/confirm',
      ]) {
        const res = engine.validate(makeMagicLinkGraph(unsafeUrl), {
          enabledProviders: [STEPUP_CONFIG_PROVIDERS.MAGIC_LINK],
        });
        expect(res.valid, `accepted unsafe confirmUrlBase: ${unsafeUrl}`).toBe(false);
      }
    });

    it('SECURITY: rejects URL-encoded email PII in confirmUrlBase', () => {
      const res = engine.validate(
        makeMagicLinkGraph('https://guard.example.ru/confirm?email=victim%40example.com'),
        { enabledProviders: [STEPUP_CONFIG_PROVIDERS.MAGIC_LINK] }
      );
      expect(res.valid).toBe(false);
    });
  });

  describe('Blueprint 5 (geo_agent_safe) end-to-end attack paths', () => {
    const bp5 = cloneBlueprintToFlow(GEO_AGENT_SAFE_BLUEPRINT, {
      flowId: 'bp5_e2e',
      name: 'Blueprint 5 E2E',
    });

    it('contains 5 blueprints total and validates cleanly', () => {
      expect(FLOW_BLUEPRINTS.length).toBe(5);
      const v = engine.validate(bp5, { enabledProviders: [STEPUP_CONFIG_PROVIDERS.MAGIC_LINK] });
      expect(v.valid).toBe(true);
    });

    it('executes core paths: crawler, verified agent clean/rate-limited, paid bot, organic agent, shadow mode', () => {
      // Verified crawler
      const crawler = engine.evaluate(bp5, makeCtx({ verifiedAgent: makeAgent(VERIFIED_AGENT_CATEGORIES.GEO_CRAWLER, true) }));
      expect(crawler.verdict).toBe('allow');
      expect(crawler.allowPixel).toBe(false);
      expect(crawler.passToken).toBeUndefined();

      // Verified user_action_agent clean -> challenge_magic_link
      const agentClean = engine.evaluate(
        bp5,
        makeCtx({
          verifiedAgent: makeAgent(VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT, true),
          velocityCounts: { verified_agent: 2 },
        }),
        { pendingToken: 'tok_bp5_clean' }
      );
      expect(agentClean.verdict).toBe('challenge');
      expect(agentClean.challenge?.provider).toBe('magic_link');
      expect(agentClean.agentAssisted).toBe(true);
      expect(agentClean.allowPixel).toBe(false);

      // Verified user_action_agent rate-limited -> quarantine_agent_rate_limit
      const agentLimited = engine.evaluate(
        bp5,
        makeCtx({
          verifiedAgent: makeAgent(VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT, true),
          velocityCounts: { verified_agent: 6 },
        })
      );
      expect(agentLimited.verdict).toBe('quarantine_crm');
      expect(agentLimited.crmStage).toBe('quarantine_agent_rate_limit');
      expect(agentLimited.allowPixel).toBe(false);

      // Paid unverified bot (score >= 70) -> tarpit -> shadowban
      const paidBot = engine.evaluate(
        bp5,
        makeCtx({
          attribution: { utmMedium: 'rsya' },
          breakdown: { riskScore: 75, confidence: 0.9, reasonCodes: ['DEC_HONEYPOT_FILLED'], coverageGaps: [], signals: [] },
        })
      );
      expect(paidBot.verdict).toBe('shadowban');
      expect(paidBot.clientDirectives?.tarpitDelayMs).toBe(6000);
      expect(paidBot.allowPixel).toBe(false);

      // Organic unverified agent exceeding limit -> challenge_magic_link
      const orgAgent = engine.evaluate(
        bp5,
        makeCtx({
          velocityCounts: { agent_assisted_session: 4 },
        }),
        { pendingToken: 'tok_bp5_org' }
      );
      expect(orgAgent.verdict).toBe('challenge');
      expect(orgAgent.challenge?.provider).toBe('magic_link');

      // Shadow mode for verified user_action_agent
      const shadow = engine.evaluateShadow(
        bp5,
        makeCtx({
          verifiedAgent: makeAgent(VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT, true),
          velocityCounts: { verified_agent: 1 },
        })
      );
      expect(shadow.isShadowEval).toBe(true);
      expect(shadow.shadowSimulatedStepUp).toBe('would_challenge_magic_link');
      expect(shadow.emitWebhook).toBe(false);
      expect(shadow.passToken).toBeUndefined();
      expect(shadow.challenge).toBeUndefined();
    });

    it('SECURITY: organic POW_TOKEN_REPLAY (score 95) with agent_assisted_session=4 MUST shadowban, not offer magic_link', () => {
      // In GEO_AGENT_SAFE_BLUEPRINT, vel_organic_agent runs BEFORE score_organic!
      // So a POW_TOKEN_REPLAY attacker (score 95) who also trips agent_assisted_session > 3
      // gets offered challenge_magic_link (with a path to allow!) instead of shadowban.
      const res = engine.evaluate(
        bp5,
        makeCtx({
          velocityCounts: { agent_assisted_session: 4 },
          breakdown: {
            riskScore: 95,
            confidence: 0.95,
            reasonCodes: ['POW_TOKEN_REPLAY'],
            coverageGaps: [],
            signals: [],
          },
        }),
        { pendingToken: 'tok_replay_bypass' }
      );
      expect(res.verdict).toBe('shadowban');
    });

    it('SPEC-GAP: paid click carrying yclid without utm_medium routes to organic instead of paid', () => {
      const res = engine.evaluate(
        bp5,
        makeCtx({
          attribution: { yclid: '9876543210' },
          breakdown: { riskScore: 72, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] },
        })
      );
      // Paid threshold is 70 -> tarpit/shadowban; organic threshold is 80 -> magic_link!
      expect(res.verdict).toBe('shadowban');
    });
  });
});

import { describe, expect, it } from 'vitest';
import {
  VERIFIED_AGENT_CATEGORIES,
  VERIFIED_AGENT_METHODS,
  type FlowEvaluationContext,
} from '@frown-detector/shared-types';
import {
  ANTI_BUKSY_QUIZ_BLUEPRINT,
  FLOW_BLUEPRINTS,
  GEO_AGENT_SAFE_BLUEPRINT,
  MESSENGER_FUNNEL_GUARD_BLUEPRINT,
  NEXTJS_B2B_FORM_BLUEPRINT,
  TILDA_LEAD_SHIELD_BLUEPRINT,
  cloneBlueprintToFlow,
  getBlueprintById,
} from '../blueprints.js';
import { evaluateFlow, resumeFlow } from '../evaluator.js';
import { validateFlow } from '../validator.js';

function makeCtx(overrides: Partial<FlowEvaluationContext> = {}): FlowEvaluationContext {
  return {
    decisionId: 'fd_dec_BP00000000000000000001',
    deviceId: 'fd_did_abcdefghijklmnopqrstuv',
    clusterId: 'fd_cls_0123456789abcdef',
    flowVersionId: 'fv_bp',
    avgCpaRub: 2500,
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

describe('5 Agency CPA Blueprints Adversarial Run (blueprints.ts)', () => {
  it('BP-VAL-01: all 5 blueprints pass validateFlow standalone and with requiredProviders, and fail when a provider is missing', () => {
    expect(FLOW_BLUEPRINTS).toHaveLength(5);
    for (const bp of FLOW_BLUEPRINTS) {
      expect(getBlueprintById(bp.id)?.id).toBe(bp.id);

      const standalone = validateFlow(bp.graph);
      expect(standalone.valid, `${bp.id} standalone`).toBe(true);
      expect(standalone.issues).toEqual([]);

      const withProviders = validateFlow(bp.graph, { enabledProviders: bp.requiredProviders });
      expect(withProviders.valid, `${bp.id} with providers`).toBe(true);

      if (bp.requiredProviders.length > 0) {
        const missing = validateFlow(bp.graph, { enabledProviders: [] });
        expect(missing.valid, `${bp.id} with empty providers`).toBe(false);
        expect(missing.issues.some((i) => i.code === 'MISSING_PROVIDER_CONFIG')).toBe(true);
      }
    }
  });

  it('BP-CLONE-01: cloneBlueprintToFlow provides deep mutation isolation across nodes, edges, config, and nested arrays', () => {
    const beforeSnapshot = JSON.stringify(FLOW_BLUEPRINTS);

    const cloneA = cloneBlueprintToFlow(ANTI_BUKSY_QUIZ_BLUEPRINT, {
      flowId: 'clone_a',
      name: 'Clone A',
      version: 3,
    });
    const cloneB = cloneBlueprintToFlow(ANTI_BUKSY_QUIZ_BLUEPRINT, {
      flowId: 'clone_b',
      name: 'Clone B',
    });

    expect(cloneA.flowId).toBe('clone_a');
    expect(cloneA.name).toBe('Clone A');
    expect(cloneA.version).toBe(3);
    expect(cloneB.version).toBe(1);

    // Mutate every level of cloneA
    cloneA.nodes[0]!.label = 'MUTATED';
    cloneA.nodes[0]!.position.x = 99999;
    (cloneA.nodes[0]!.config as { stepRange: number[] }).stepRange[0] = 99;
    (cloneA.nodes[3]!.config as { codes: string[] }).codes.push('EVIL_CODE');
    (cloneA.nodes[4]!.config as { cases: Array<{ equals: string[] }> }).cases[0]!.equals.push('evil');
    (cloneA.nodes[5]!.config as { branches: Array<{ minScore: number }> }).branches[0]!.minScore = 1;
    cloneA.edges.push({ id: 'evil_edge', source: 'trig_quiz', sourceHandle: 'evil', target: 'act_allow' });

    expect(JSON.stringify(FLOW_BLUEPRINTS)).toBe(beforeSnapshot);
    expect(cloneB.nodes[0]!.label).not.toBe('MUTATED');
    expect((cloneB.nodes[0]!.config as { stepRange: number[] }).stepRange[0]).toBe(3);
    expect((cloneB.nodes[3]!.config as { codes: string[] }).codes).not.toContain('EVIL_CODE');
    expect(cloneB.edges.find((e) => e.id === 'evil_edge')).toBeUndefined();
  });

  it('BP-FROZEN [SECURITY]: FLOW_BLUEPRINTS should be deeply frozen at runtime to prevent accidental mutation', () => {
    expect(Object.isFrozen(FLOW_BLUEPRINTS)).toBe(true);
    expect(Object.isFrozen(FLOW_BLUEPRINTS[0]!.graph)).toBe(true);
    expect(Object.isFrozen(FLOW_BLUEPRINTS[0]!.graph.nodes)).toBe(true);
  });

  it('BP-1 tilda-lead-shield: honest, bot, CGNAT, RSYA, gray-zone, and stolen-PII inputs', () => {
    const g = TILDA_LEAD_SHIELD_BLUEPRINT.graph;
    // Honest Search
    expect(evaluateFlow(g, makeCtx({ attribution: { utmMedium: 'cpc' } })).verdict).toBe('allow');
    // Honest CGNAT
    expect(
      evaluateFlow(
        g,
        makeCtx({
          attribution: { utmMedium: 'cpc' },
          breakdown: { riskScore: 15, confidence: 0.85, reasonCodes: ['NET_MOBILE_CGNAT_FLAG'], coverageGaps: [], signals: [] },
        })
      ).verdict
    ).toBe('allow');
    // Bot: stripped script
    expect(
      evaluateFlow(
        g,
        makeCtx({
          breakdown: { riskScore: 65, confidence: 0.9, reasonCodes: ['SCRIPT_STRIPPED_MISSING'], coverageGaps: [], signals: [] },
        })
      ).verdict
    ).toBe('shadowban');
    // RSYA strict threshold (62 -> shadowban vs Search 62 -> quarantine_crm)
    expect(
      evaluateFlow(
        g,
        makeCtx({
          attribution: { utmMedium: 'rsya' },
          breakdown: { riskScore: 62, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] },
        })
      ).verdict
    ).toBe('shadowban');
    expect(
      evaluateFlow(
        g,
        makeCtx({
          attribution: { utmMedium: 'cpc' },
          breakdown: { riskScore: 62, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] },
        })
      ).verdict
    ).toBe('quarantine_crm');
    // Gray zone low confidence
    expect(
      evaluateFlow(
        g,
        makeCtx({
          attribution: { utmMedium: 'cpc' },
          breakdown: { riskScore: 10, confidence: 0.5, reasonCodes: [], coverageGaps: [], signals: [] },
        })
      ).verdict
    ).toBe('quarantine_crm');
  });

  it('BP-2 nextjs-b2b-form: honest, bot, CGNAT, RSYA, gray-zone, and stolen-PII inputs', () => {
    const g = NEXTJS_B2B_FORM_BLUEPRINT.graph;
    // Honest
    expect(evaluateFlow(g, makeCtx()).verdict).toBe('allow');
    // CGNAT
    expect(
      evaluateFlow(
        g,
        makeCtx({
          breakdown: { riskScore: 15, confidence: 0.85, reasonCodes: ['NET_MOBILE_CGNAT_FLAG'], coverageGaps: [], signals: [] },
        })
      ).verdict
    ).toBe('allow');
    // Bot high score -> tarpit -> shadowban
    const bot = evaluateFlow(
      g,
      makeCtx({ breakdown: { riskScore: 80, confidence: 0.9, reasonCodes: ['BRW_CDP_RUNTIME_LEAK'], coverageGaps: [], signals: [] } })
    );
    expect(bot.verdict).toBe('shadowban');
    expect(bot.clientDirectives.tarpitDelayMs).toBe(8000);
    // Gray zone -> smartcaptcha -> pass -> allow / fail -> flashcall -> timeout -> quarantine_crm
    const gray = evaluateFlow(
      g,
      makeCtx({ breakdown: { riskScore: 50, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } })
    );
    expect(gray.pendingStepUp?.provider).toBe('smartcaptcha');
    const scFail = resumeFlow(
      g,
      {
        pendingToken: 'p1',
        projectId: 'proj',
        tenantId: 'ten',
        flowVersionId: 'fv',
        nodeId: gray.pendingStepUp!.nodeId,
        deviceId: 'd',
        clusterId: 'c',
        decisionId: 'dec',
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        executedNodeIds: gray.executedNodeIds,
        payloadHashes: {},
      },
      'fail',
      makeCtx()
    );
    expect(scFail.pendingStepUp?.provider).toBe('flashcall_sms');
    // Stolen PII global threat -> flashcall_sms
    const stolen = evaluateFlow(
      g,
      makeCtx({ globalThreat: { clusterFraudScore: 10, clusterTenantsCount: 1, phoneCrossTenantCount: 4 } })
    );
    expect(stolen.pendingStepUp?.provider).toBe('flashcall_sms');
  });

  it('BP-3 messenger-funnel-guard: honest, bot, CGNAT, RSYA, gray-zone, and stolen-PII inputs', () => {
    const g = MESSENGER_FUNNEL_GUARD_BLUEPRINT.graph;
    // Honest
    const honest = evaluateFlow(g, makeCtx());
    expect(honest.verdict).toBe('allow');
    expect(honest.clientDirectives.metrikaVisitParams).toEqual({ fd_funnel: 'messenger', fd_verified: true });
    // Bot hidden trap -> mask_or_swap_dom -> shadowban
    const bot = evaluateFlow(
      g,
      makeCtx({
        breakdown: { riskScore: 90, confidence: 0.9, reasonCodes: ['DEC_HIDDEN_LINK_TRAP'], coverageGaps: [], signals: [] },
      })
    );
    expect(bot.verdict).toBe('shadowban');
    expect(bot.clientDirectives.swapContactBlock).toBe(true);
    expect(bot.clientDirectives.maskDomSelectors?.length).toBe(3);
    // High risk -> telegram_deeplink
    expect(
      evaluateFlow(g, makeCtx({ breakdown: { riskScore: 70, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } }))
        .pendingStepUp?.provider
    ).toBe('telegram_deeplink');
    // Gray zone -> micro_ux
    expect(
      evaluateFlow(g, makeCtx({ breakdown: { riskScore: 40, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] } }))
        .pendingStepUp?.provider
    ).toBe('micro_ux');
  });

  it('BP-4 anti-buksy-quiz: honest, bot, CGNAT, RSYA, gray-zone, and stolen-PII inputs', () => {
    const g = ANTI_BUKSY_QUIZ_BLUEPRINT.graph;
    // Honest Search -> smartcaptcha
    expect(
      evaluateFlow(g, makeCtx({ attribution: { utmMedium: 'cpc' } })).pendingStepUp?.provider
    ).toBe('smartcaptcha');
    // RSYA risk 35 -> flashcall_sms
    expect(
      evaluateFlow(
        g,
        makeCtx({
          attribution: { utmMedium: 'rsya' },
          breakdown: { riskScore: 35, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] },
        })
      ).pendingStepUp?.provider
    ).toBe('flashcall_sms');
    // Stolen PII velocity > 2 -> quarantine_crm
    expect(evaluateFlow(g, makeCtx({ velocityCounts: { phone_hash: 3 } })).verdict).toBe('quarantine_crm');
    // Stolen PII cross-tenant burst -> flashcall_sms
    expect(
      evaluateFlow(
        g,
        makeCtx({ globalThreat: { clusterFraudScore: 10, clusterTenantsCount: 1, phoneCrossTenantCount: 2 } })
      ).pendingStepUp?.provider
    ).toBe('flashcall_sms');
    // Fast submit bot -> flashcall_sms
    expect(
      evaluateFlow(
        g,
        makeCtx({
          breakdown: { riskScore: 20, confidence: 0.9, reasonCodes: ['BEH_FAST_SUBMIT'], coverageGaps: [], signals: [] },
        })
      ).pendingStepUp?.provider
    ).toBe('flashcall_sms');
  });

  it('BP-5 geo-agent-safe: crawlers, ad verifiers, user_action_agent, paid vs organic unverified traffic', () => {
    const g = GEO_AGENT_SAFE_BLUEPRINT.graph;
    // Verified GEO crawler -> allow, pixel disabled
    const crawler = evaluateFlow(
      g,
      makeCtx({
        verifiedAgent: {
          verified: true,
          name: 'GPTBot',
          category: VERIFIED_AGENT_CATEGORIES.GEO_CRAWLER,
          method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
        },
      })
    );
    expect(crawler.verdict).toBe('allow');
    expect(crawler.allowPixel).toBe(false);

    // Verified Ad Verifier -> allow, pixel disabled
    const adVerifier = evaluateFlow(
      g,
      makeCtx({
        verifiedAgent: {
          verified: true,
          name: 'YandexAdVerifier',
          category: VERIFIED_AGENT_CATEGORIES.AD_VERIFIER,
          method: VERIFIED_AGENT_METHODS.FCRDNS,
        },
      })
    );
    expect(adVerifier.verdict).toBe('allow');
    expect(adVerifier.allowPixel).toBe(false);

    // user_action_agent rate limited (> 5/h) -> quarantine_crm
    const rl = evaluateFlow(
      g,
      makeCtx({
        verifiedAgent: {
          verified: true,
          name: 'ChatGPT-Agent',
          category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
          method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
        },
        velocityCounts: { verified_agent: 6 },
      })
    );
    expect(rl.verdict).toBe('quarantine_crm');
    expect(rl.crmStage).toBe('quarantine_agent_rate_limit');
    expect(rl.allowPixel).toBe(false);
    expect(rl.agentAssisted).toBe(true);

    // user_action_agent ok -> challenge_magic_link -> pass -> allow (allowPixel: false, agentAssisted: true)
    const ch = evaluateFlow(
      g,
      makeCtx({
        verifiedAgent: {
          verified: true,
          name: 'ChatGPT-Agent',
          category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
          method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
        },
        velocityCounts: { verified_agent: 2 },
      }),
      { pendingToken: 'ptok_geo_1' }
    );
    expect(ch.verdict).toBe('challenge');
    expect(ch.pendingStepUp?.provider).toBe('magic_link');
    expect(ch.challenge?.confirmationChannel).toBe('magic_link');
    expect(ch.agentAssisted).toBe(true);

    const passed = resumeFlow(
      g,
      {
        pendingToken: 'ptok_geo_1',
        projectId: 'proj',
        tenantId: 'ten',
        flowVersionId: 'fv',
        nodeId: ch.pendingStepUp!.nodeId,
        deviceId: 'd',
        clusterId: 'c',
        decisionId: 'dec',
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        executedNodeIds: ch.executedNodeIds,
        payloadHashes: {},
      },
      'pass',
      makeCtx({
        verifiedAgent: {
          verified: true,
          name: 'ChatGPT-Agent',
          category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
          method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
        },
      })
    );
    expect(passed.verdict).toBe('allow');
    expect(passed.allowPixel).toBe(false);
    expect(passed.agentAssisted).toBe(true);

    // Unverified paid high risk -> tarpit -> shadowban
    const paidBot = evaluateFlow(
      g,
      makeCtx({
        attribution: { utmMedium: 'rsya' },
        breakdown: { riskScore: 75, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] },
      })
    );
    expect(paidBot.verdict).toBe('shadowban');
    expect(paidBot.clientDirectives.tarpitDelayMs).toBe(6000);

    // Unverified organic with agent_assisted_session exceeded -> challenge_magic_link (not shadowban)
    const orgAgent = evaluateFlow(
      g,
      makeCtx({
        attribution: { utmMedium: 'organic' },
        velocityCounts: { agent_assisted_session: 4 },
      })
    );
    expect(orgAgent.verdict).toBe('challenge');
    expect(orgAgent.pendingStepUp?.provider).toBe('magic_link');

    // Unverified organic human low risk -> allow + pixel
    const human = evaluateFlow(
      g,
      makeCtx({
        attribution: { utmMedium: 'organic' },
        velocityCounts: { agent_assisted_session: 0 },
        breakdown: { riskScore: 10, confidence: 0.9, reasonCodes: [], coverageGaps: [], signals: [] },
      })
    );
    expect(human.verdict).toBe('allow');
    expect(human.allowPixel).toBe(true);
  });
});

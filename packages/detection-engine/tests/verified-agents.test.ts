import { describe, expect, it } from 'vitest';
import {
  ASN_TYPES,
  DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP,
  VERIFIED_AGENT_CATEGORIES,
  VERIFIED_AGENT_METHODS,
} from '@frown-detector/shared-types';
import { createDetectionEngine } from '../src/index.js';

describe('Layer 0 Verified Agent Safeguards', () => {
  const engine = createDetectionEngine();

  it('skips NET_ASN_DATACENTER penalty when verifiedAgent.verified === true', () => {
    const res = engine.evaluate({
      triggerType: 'page_load',
      verifiedAgent: {
        verified: true,
        name: 'GPTBot',
        category: VERIFIED_AGENT_CATEGORIES.GEO_CRAWLER,
        method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
      },
      edge: {
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        asnType: ASN_TYPES.DATACENTER,
        asn: 14061,
      },
    });

    const sig = res.signals.find((s) => s.signalId === 'NET_ASN_DATACENTER');
    expect(sig?.triggered).toBe(false);
    expect(sig?.scoreDelta).toBe(0);
    expect(sig?.evidence).toEqual({
      asnType: ASN_TYPES.DATACENTER,
      asn: 14061,
      verifiedAgent: true,
      skippedForVerifiedAgent: true,
    });
    expect(res.reasonCodes).not.toContain('NET_ASN_DATACENTER');
  });

  it('still penalizes NET_ASN_DATACENTER when verifiedAgent.verified === false', () => {
    const res = engine.evaluate({
      triggerType: 'page_load',
      verifiedAgent: {
        verified: false,
        name: 'FakeGPTBot',
        category: VERIFIED_AGENT_CATEGORIES.GEO_CRAWLER,
        method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
      },
      edge: {
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        asnType: ASN_TYPES.DATACENTER,
        asn: 24940,
      },
    });

    const sig = res.signals.find((s) => s.signalId === 'NET_ASN_DATACENTER');
    expect(sig?.triggered).toBe(true);
    expect(sig?.scoreDelta).toBe(25);
  });

  it('keeps DEC_HONEYPOT_FILLED & DEC_HIDDEN_LINK_TRAP triggered for audit while suppressing hardFloor and capping scoreDelta for verified user_action_agent', () => {
    const res = engine.evaluate({
      triggerType: 'form_submit',
      verifiedAgent: {
        verified: true,
        name: 'ChatGPT-Agent',
        category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
        method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
      },
      edge: {
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        asnType: ASN_TYPES.DATACENTER,
      },
      deception: {
        honeypotFilled: true,
        hiddenLinkTrapClicked: true,
      },
    });

    const hp = res.signals.find((s) => s.signalId === 'DEC_HONEYPOT_FILLED');
    expect(hp?.triggered).toBe(true);
    expect(hp?.hardFloor).toBeUndefined();
    expect(hp?.scoreDelta).toBe(DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP);
    expect(hp?.evidence?.suppressedHardFloorForVerifiedAgent).toBe(true);

    const hl = res.signals.find((s) => s.signalId === 'DEC_HIDDEN_LINK_TRAP');
    expect(hl?.triggered).toBe(true);
    expect(hl?.hardFloor).toBeUndefined();
    expect(hl?.scoreDelta).toBe(DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP);
    expect(hl?.evidence?.suppressedHardFloorForVerifiedAgent).toBe(true);

    // Forensic audit preserved in reasonCodes, combined score capped at 2 * 25 = 50 (< 85 hard floor)
    expect(res.reasonCodes).toContain('DEC_HONEYPOT_FILLED');
    expect(res.reasonCodes).toContain('DEC_HIDDEN_LINK_TRAP');
    expect(res.riskScore).toBe(DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP * 2);
  });

  it('respects lower custom weightOverrides when capping verified user_action_agent honeypot penalty', () => {
    const customEngine = createDetectionEngine({
      weightOverrides: {
        DEC_HONEYPOT_FILLED: 10,
        DEC_HIDDEN_LINK_TRAP: 100,
      },
    });

    const res = customEngine.evaluate({
      triggerType: 'form_submit',
      verifiedAgent: {
        verified: true,
        name: 'Claude-Agent',
        category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
        method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
      },
      deception: {
        honeypotFilled: true,
        hiddenLinkTrapClicked: true,
      },
    });

    expect(res.signals.find((s) => s.signalId === 'DEC_HONEYPOT_FILLED')?.scoreDelta).toBe(10);
    expect(res.signals.find((s) => s.signalId === 'DEC_HIDDEN_LINK_TRAP')?.scoreDelta).toBe(
      DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP
    );
    expect(res.riskScore).toBe(10 + DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP);
  });

  it('keeps hardFloor active for unverified user_action_agent or verified geo_crawler hitting honeypot/hidden link', () => {
    const unverified = engine.evaluate({
      triggerType: 'form_submit',
      verifiedAgent: {
        verified: false,
        name: 'SpoofedAgent',
        category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
        method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
      },
      deception: { honeypotFilled: true },
    });
    expect(unverified.signals.find((s) => s.signalId === 'DEC_HONEYPOT_FILLED')?.hardFloor).toBe(85);
    expect(unverified.riskScore).toBeGreaterThanOrEqual(85);

    const crawler = engine.evaluate({
      triggerType: 'form_submit',
      verifiedAgent: {
        verified: true,
        name: 'GPTBot',
        category: VERIFIED_AGENT_CATEGORIES.GEO_CRAWLER,
        method: VERIFIED_AGENT_METHODS.CIDR_FEED,
      },
      deception: { hiddenLinkTrapClicked: true },
    });
    expect(crawler.signals.find((s) => s.signalId === 'DEC_HIDDEN_LINK_TRAP')?.hardFloor).toBe(90);
    expect(crawler.riskScore).toBeGreaterThanOrEqual(90);
  });
});

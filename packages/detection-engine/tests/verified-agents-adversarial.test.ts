import { describe, expect, it } from 'vitest';
import {
  ASN_TYPES,
  DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP,
  VERIFIED_AGENT_CATEGORIES,
  VERIFIED_AGENT_METHODS,
} from '@frown-detector/shared-types';
import { createDetectionEngine } from '../src/index.js';

describe('detection-engine verified-agent adversarial suite', () => {
  const engine = createDetectionEngine();

  it('suppresses NET_ASN_DATACENTER for ALL 5 verified agent categories', () => {
    for (const category of Object.values(VERIFIED_AGENT_CATEGORIES)) {
      const res = engine.evaluate({
        triggerType: 'page_load',
        verifiedAgent: {
          verified: true,
          name: `Bot-${category}`,
          category,
          method: VERIFIED_AGENT_METHODS.CIDR_FEED,
        },
        edge: {
          ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
          asnType: ASN_TYPES.DATACENTER,
          asn: 14061,
        },
      });
      const sig = res.signals.find((s) => s.signalId === 'NET_ASN_DATACENTER');
      expect(sig?.triggered, `category=${category}`).toBe(false);
      expect(sig?.scoreDelta, `category=${category}`).toBe(0);
      expect(sig?.evidence?.skippedForVerifiedAgent).toBe(true);
    }
  });

  it('still penalizes NET_ASN_DATACENTER when verified=false across all 5 categories', () => {
    for (const category of Object.values(VERIFIED_AGENT_CATEGORIES)) {
      const res = engine.evaluate({
        triggerType: 'page_load',
        verifiedAgent: {
          verified: false,
          name: `Spoof-${category}`,
          category,
          method: VERIFIED_AGENT_METHODS.FCRDNS,
        },
        edge: {
          ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
          asnType: ASN_TYPES.DATACENTER,
        },
      });
      const sig = res.signals.find((s) => s.signalId === 'NET_ASN_DATACENTER');
      expect(sig?.triggered, `category=${category}`).toBe(true);
      expect(sig?.scoreDelta, `category=${category}`).toBe(25);
    }
  });

  it('keeps hard floors on POW_TOKEN_REPLAY (95) and double-confirmed BRW_CDP_RUNTIME_LEAK (70) even for verified user_action_agent', () => {
    const replay = engine.evaluate({
      triggerType: 'form_submit',
      verifiedAgent: {
        verified: true,
        name: 'Operator',
        category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
        method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
      },
      pow: { required: true, valid: false, replayed: true },
    });
    expect(replay.signals.find((s) => s.signalId === 'POW_TOKEN_REPLAY')?.hardFloor).toBe(95);
    expect(replay.riskScore).toBeGreaterThanOrEqual(95);

    const cdp = engine.evaluate({
      triggerType: 'form_submit',
      verifiedAgent: {
        verified: true,
        name: 'Operator',
        category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
        method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
      },
      browser: { cdpRuntimeLeak: true, cdpLeakConfirmCount: 2 },
    });
    expect(cdp.signals.find((s) => s.signalId === 'BRW_CDP_RUNTIME_LEAK')?.hardFloor).toBe(70);
    expect(cdp.riskScore).toBeGreaterThanOrEqual(70);
  });

  it('keeps honeypot hardFloor active for search_crawler, geo_crawler, user_fetcher, and ad_verifier', () => {
    const nonActionCategories = [
      VERIFIED_AGENT_CATEGORIES.SEARCH_CRAWLER,
      VERIFIED_AGENT_CATEGORIES.GEO_CRAWLER,
      VERIFIED_AGENT_CATEGORIES.USER_FETCHER,
      VERIFIED_AGENT_CATEGORIES.AD_VERIFIER,
    ];
    for (const category of nonActionCategories) {
      const res = engine.evaluate({
        triggerType: 'form_submit',
        verifiedAgent: {
          verified: true,
          name: `Bot-${category}`,
          category,
          method: VERIFIED_AGENT_METHODS.FCRDNS,
        },
        deception: { honeypotFilled: true, hiddenLinkTrapClicked: true },
      });
      expect(res.signals.find((s) => s.signalId === 'DEC_HONEYPOT_FILLED')?.hardFloor).toBe(85);
      expect(res.signals.find((s) => s.signalId === 'DEC_HIDDEN_LINK_TRAP')?.hardFloor).toBe(90);
      expect(res.riskScore).toBeGreaterThanOrEqual(90);
    }
  });

  it('SPEC-GAP: verified user_action_agent hitting BOTH honeypot & hidden link stacks 25+25=50 instead of single cap 25', () => {
    const res = engine.evaluate({
      triggerType: 'form_submit',
      verifiedAgent: {
        verified: true,
        name: 'Operator',
        category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
        method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
      },
      deception: { honeypotFilled: true, hiddenLinkTrapClicked: true },
    });
    const hp = res.signals.find((s) => s.signalId === 'DEC_HONEYPOT_FILLED');
    const hl = res.signals.find((s) => s.signalId === 'DEC_HIDDEN_LINK_TRAP');
    expect(hp?.triggered).toBe(true);
    expect(hl?.triggered).toBe(true);
    expect(hp?.hardFloor).toBeUndefined();
    expect(hl?.hardFloor).toBeUndefined();
    // Both signals individually capped at 25; combined additive score is 50 (above gray-zone threshold 40/45).
    expect(hp?.scoreDelta).toBe(DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP);
    expect(hl?.scoreDelta).toBe(DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP);
    expect(res.riskScore).toBe(50);
  });

  it('verified=false with category=user_action_agent MUST NOT suppress honeypot or hidden-link hard floors', () => {
    const res = engine.evaluate({
      triggerType: 'form_submit',
      verifiedAgent: {
        verified: false,
        name: 'FakeAgent',
        category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
        method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
      },
      deception: { honeypotFilled: true, hiddenLinkTrapClicked: true },
    });
    expect(res.signals.find((s) => s.signalId === 'DEC_HONEYPOT_FILLED')?.hardFloor).toBe(85);
    expect(res.signals.find((s) => s.signalId === 'DEC_HIDDEN_LINK_TRAP')?.hardFloor).toBe(90);
    expect(res.riskScore).toBeGreaterThanOrEqual(90);
  });
});

import { describe, expect, it } from 'vitest';
import {
  AGENT_CHANNELS,
  ALL_FLOW_NODE_TYPES,
  API_ERROR_CODES,
  API_REASON_DESCRIPTIONS,
  BlueprintCategorySchema,
  CONDITION_NODE_TYPES,
  ChallengeMagicLinkConfigSchema,
  DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP,
  EDGE_HEADER_NAMES,
  FLOW_AUDIT_MARKERS,
  FLOW_NODE_CONFIG_SCHEMAS,
  FROWN_HEADERS,
  FrownDecisionSchema,
  OutboundWebhookPayloadSchema,
  STEPUP_CONFIG_PROVIDERS,
  STEPUP_NODE_TYPE_MAP,
  STEPUP_NODE_TYPES,
  STEPUP_PROVIDERS,
  SignalInputSchema,
  StepUpChallengeSpecSchema,
  StepUpConfigProviderSchema,
  StepUpProviderSchema,
  VERIFIED_AGENT_CATEGORIES,
  VERIFIED_AGENT_METHODS,
  VelocityGateConfigSchema,
  VerifiedAgentBranchConfigSchema,
  VerifiedAgentInfoSchema,
  buildCanonicalEdgeSigningString,
} from '../index.js';

describe('shared-types verified-agent & magic-link contracts', () => {
  it('exports documented verified agent constants and headers', () => {
    expect(VERIFIED_AGENT_CATEGORIES).toEqual({
      SEARCH_CRAWLER: 'search_crawler',
      GEO_CRAWLER: 'geo_crawler',
      USER_FETCHER: 'user_fetcher',
      USER_ACTION_AGENT: 'user_action_agent',
      AD_VERIFIER: 'ad_verifier',
    });

    expect(VERIFIED_AGENT_METHODS).toEqual({
      WEB_BOT_AUTH: 'web_bot_auth',
      FCRDNS: 'fcrdns',
      CIDR_FEED: 'cidr_feed',
    });

    expect(AGENT_CHANNELS).toEqual({
      BROWSER: 'browser',
      WEBMCP: 'webmcp',
      MCP: 'mcp',
    });

    expect(FROWN_HEADERS.SIGNATURE).toBe('signature');
    expect(FROWN_HEADERS.SIGNATURE_INPUT).toBe('signature-input');
    expect(FROWN_HEADERS.SIGNATURE_AGENT).toBe('signature-agent');
    expect(FROWN_HEADERS.ORIG_AUTHORITY).toBe('x-fd-orig-authority');
    expect(FROWN_HEADERS.ORIG_METHOD).toBe('x-fd-orig-method');
    expect(FROWN_HEADERS.ORIG_PATH).toBe('x-fd-orig-path');

    expect(STEPUP_PROVIDERS.MAGIC_LINK).toBe('magic_link');
    expect(STEPUP_CONFIG_PROVIDERS.MAGIC_LINK).toBe('magic_link');
    expect(STEPUP_NODE_TYPE_MAP.MAGIC_LINK).toBe('challenge_magic_link');
    expect(FLOW_AUDIT_MARKERS.CRAWLER_DOM_MASK_SUPPRESSED).toBe('crawler_dom_mask_suppressed');
    expect(API_ERROR_CODES.INVALID_MAGIC_LINK_TOKEN).toBe('INVALID_MAGIC_LINK_TOKEN');
    expect(API_ERROR_CODES.AGENT_RATE_LIMITED).toBe('AGENT_RATE_LIMITED');
    expect(API_ERROR_CODES.INVALID_WEB_BOT_AUTH).toBe('INVALID_WEB_BOT_AUTH');
    expect(API_REASON_DESCRIPTIONS.MAGIC_LINK_EXPIRED_OR_CONSUMED).toBe(
      'magic_link_expired_or_consumed',
    );
    expect(API_REASON_DESCRIPTIONS.WEB_BOT_AUTH_INVALID).toBe('web_bot_auth_invalid');
    expect(DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP).toBe(25);
  });

  it('builds canonical edge signing string with exact 17 alphabetically sorted keys', () => {
    const canonical = buildCanonicalEdgeSigningString({
      ts: '1766789012345',
      ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
      ja4h: 'po20nn09ruru_a1b2c3d4e5f6_000000000000',
      h2: '1:65536|15663105|0|m,a,s,p',
      ja4t: '64240_2-4-8-1-3_1460_7',
      tcpTtl: 128,
      tcpRttUs: 14200,
      tlsRttUs: 28000,
      ipHmac: 'ip_hmac',
      ipSubnetHmac: 'sub_hmac',
      asn: 25159,
      asnType: 'datacenter',
      geoCc: 'RU',
      geoRegion: 'MOW',
      verifiedAgent: 'OpenAI-Operator',
      verifiedAgentCategory: 'user_action_agent',
      verifiedAgentMethod: 'web_bot_auth',
    });

    const lines = canonical.split('\n');
    const keys = lines.map((line) => line.split(':', 1)[0]);

    expect(keys).toEqual([
      'x-fd-asn',
      'x-fd-asn-type',
      'x-fd-edge-ts',
      'x-fd-geo-cc',
      'x-fd-geo-region',
      'x-fd-h2',
      'x-fd-ip-hmac',
      'x-fd-ip-subnet-hmac',
      'x-fd-ja4',
      'x-fd-ja4h',
      'x-fd-ja4t',
      'x-fd-tcp-rtt-us',
      'x-fd-tcp-ttl',
      'x-fd-tls-rtt-us',
      'x-fd-verified-agent',
      'x-fd-verified-agent-category',
      'x-fd-verified-agent-method',
    ]);
    expect(keys).toHaveLength(17);
    expect([...keys].sort()).toEqual(keys);
    expect(EDGE_HEADER_NAMES.verifiedAgent).toBe('x-fd-verified-agent');
    expect(EDGE_HEADER_NAMES.verifiedAgentCategory).toBe('x-fd-verified-agent-category');
    expect(EDGE_HEADER_NAMES.verifiedAgentMethod).toBe('x-fd-verified-agent-method');
    expect(lines.slice(-3)).toEqual([
      'x-fd-verified-agent:OpenAI-Operator',
      'x-fd-verified-agent-category:user_action_agent',
      'x-fd-verified-agent-method:web_bot_auth',
    ]);
  });

  it('expands flow DSL to 27 node types and validates verified-agent & magic-link schemas', () => {
    expect(ALL_FLOW_NODE_TYPES).toHaveLength(27);
    expect(CONDITION_NODE_TYPES).toContain('verified_agent_branch');
    expect(STEPUP_NODE_TYPES).toContain('challenge_magic_link');
    expect(Object.keys(FLOW_NODE_CONFIG_SCHEMAS)).toHaveLength(27);

    expect(VerifiedAgentBranchConfigSchema.parse({ enforceStrictRateLimit: true })).toEqual({
      enforceStrictRateLimit: true,
    });
    expect(ChallengeMagicLinkConfigSchema.parse({})).toEqual({
      provider: 'magic_link',
      ttlSec: 600,
    });
    expect(
      VelocityGateConfigSchema.parse({
        dimension: 'verified_agent',
        limit: 5,
        windowSec: 60,
      }).dimension,
    ).toBe('verified_agent');
    expect(
      VelocityGateConfigSchema.parse({
        dimension: 'agent_assisted_session',
        limit: 3,
        windowSec: 300,
      }).dimension,
    ).toBe('agent_assisted_session');
  });

  it('validates extended signal, challenge, decision, blueprint, and webhook schemas', () => {
    expect(StepUpProviderSchema.parse('magic_link')).toBe('magic_link');
    expect(StepUpConfigProviderSchema.parse('magic_link')).toBe('magic_link');
    expect(BlueprintCategorySchema.parse('geo_agent_safe')).toBe('geo_agent_safe');

    const agent = VerifiedAgentInfoSchema.parse({
      verified: true,
      name: 'ChatGPT-User',
      category: 'user_action_agent',
      method: 'web_bot_auth',
    });

    const signal = SignalInputSchema.parse({
      triggerType: 'form_submit',
      verifiedAgent: agent,
      agentChannel: 'webmcp',
    });
    expect(signal.verifiedAgent?.category).toBe('user_action_agent');
    expect(signal.agentChannel).toBe('webmcp');

    const challenge = StepUpChallengeSpecSchema.parse({
      pendingToken: 'tok_123',
      provider: 'magic_link',
      expiresAt: '2026-12-28T18:00:00Z',
      uiPayload: {},
      agentHint: 'Human confirmation required via out-of-band link',
      confirmationChannel: 'magic_link',
      confirmationUrl: 'https://fd.example.ru/confirm/tok_123',
    });
    expect(challenge.confirmationChannel).toBe('magic_link');

    const decision = FrownDecisionSchema.parse({
      decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
      deviceId: 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
      clusterId: 'fd_cls_9f4e2a7c1b8d3056',
      verdict: 'challenge',
      riskScore: 42,
      confidence: 0.9,
      reasonCodes: [],
      coverageGaps: [],
      allowPixel: false,
      challenge,
      verifiedAgent: agent,
      agentAssisted: true,
    });
    expect(decision.agentAssisted).toBe(true);

    const webhook = OutboundWebhookPayloadSchema.parse({
      event: 'lead.evaluated',
      frown: {
        decision_id: decision.decisionId,
        device_id: decision.deviceId,
        cluster_id: decision.clusterId,
        verdict: 'allow',
        crm_stage: 'new',
        risk_score: 18,
        confidence: 0.95,
        reason_codes: [],
        coverage_gaps: [],
        allow_pixel: false,
        flow_version: 1,
        admin_inspect_url: 'https://admin.example.ru/forensics/1',
        agent_assisted: true,
        verified_agent_name: 'ChatGPT-User',
        verified_agent_category: 'user_action_agent',
      },
      lead: {
        fields: {},
      },
    });
    expect(webhook.frown.verified_agent_category).toBe('user_action_agent');
  });
});

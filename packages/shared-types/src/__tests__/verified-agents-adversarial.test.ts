import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ALL_FLOW_NODE_TYPES,
  ChallengeMagicLinkConfigSchema,
  FLOW_NODE_CONFIG_SCHEMAS,
  VerifiedAgentCategorySchema,
  VerifiedAgentInfoSchema,
  VerifiedAgentMethodSchema,
  buildCanonicalEdgeSigningString,
} from '../index.js';

const here = dirname(fileURLToPath(import.meta.url));
const srcDir = join(here, '..');

describe('shared-types verified-agent & magic-link adversarial suite', () => {
  it('root barrel and browser-safe modules never import node:* or ./crypto', () => {
    const files = [
      'index.ts',
      'constants.ts',
      'signals.ts',
      'flow-dsl.ts',
      'records.ts',
      'contracts.ts',
      'normalize.ts',
    ];
    for (const file of files) {
      const content = readFileSync(join(srcDir, file), 'utf8');
      expect(content, `${file} imports node:*`).not.toMatch(/from\s+['"]node:/);
      expect(content, `${file} imports ./crypto`).not.toMatch(/from\s+['"]\.\/crypto/);
    }
  });

  it('has exactly 27 Flow node types and matching config schemas', () => {
    expect(ALL_FLOW_NODE_TYPES.length).toBe(27);
    expect(new Set(ALL_FLOW_NODE_TYPES).size).toBe(27);
    expect(Object.keys(FLOW_NODE_CONFIG_SCHEMAS).length).toBe(27);
  });

  it('rejects invalid VerifiedAgentCategory and VerifiedAgentMethod values', () => {
    expect(VerifiedAgentCategorySchema.safeParse('super_bot').success).toBe(false);
    expect(VerifiedAgentCategorySchema.safeParse('__proto__').success).toBe(false);
    expect(VerifiedAgentMethodSchema.safeParse('user_agent_header').success).toBe(false);
    expect(VerifiedAgentMethodSchema.safeParse('constructor').success).toBe(false);
  });

  it('SECURITY: VerifiedAgentInfoSchema should reject unknown/extra keys (strict)', () => {
    const parsed = VerifiedAgentInfoSchema.safeParse({
      verified: true,
      name: 'GPTBot',
      category: 'geo_crawler',
      method: 'web_bot_auth',
      evilExtra: 'injected',
    });
    expect(parsed.success).toBe(false);
  });

  it('SECURITY: VerifiedAgentInfoSchema should reject empty name when verified=true', () => {
    const parsed = VerifiedAgentInfoSchema.safeParse({
      verified: true,
      name: '   ',
      category: 'geo_crawler',
      method: 'web_bot_auth',
    });
    expect(parsed.success).toBe(false);
  });

  it('SECURITY: ChallengeMagicLinkConfigSchema rejects unsafe confirmUrlBase schemes (javascript:, data:, http:)', () => {
    for (const badUrl of [
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'vbscript:msgbox(1)',
      'http://insecure.example/confirm',
      'not-a-url',
    ]) {
      const parsed = ChallengeMagicLinkConfigSchema.safeParse({
        provider: 'magic_link',
        ttlSec: 600,
        confirmUrlBase: badUrl,
      });
      expect(parsed.success, `accepted unsafe confirmUrlBase: ${badUrl}`).toBe(false);
    }
  });

  it('buildCanonicalEdgeSigningString produces exact 17 lines and neutralizes CR/LF header injection', () => {
    const out = buildCanonicalEdgeSigningString({
      ts: '1766789000000',
      verifiedAgent: 'GoodBot\r\nx-fd-asn-type:residential',
      verifiedAgentCategory: 'user_action_agent\n',
      verifiedAgentMethod: '\r\nweb_bot_auth\r\n',
    });
    const lines = out.split('\n');
    expect(lines.length).toBe(17);
    expect(lines[14]).toBe('x-fd-verified-agent:GoodBotx-fd-asn-type:residential');
    expect(lines[15]).toBe('x-fd-verified-agent-category:user_action_agent');
    expect(lines[16]).toBe('x-fd-verified-agent-method:web_bot_auth');
  });

  it('BUG: buildCanonicalEdgeSigningString trims U+0085 (NEL) to match Go unicode.IsSpace', () => {
    const out = buildCanonicalEdgeSigningString({
      ts: '1766789000000',
      verifiedAgent: '\u0085EvilBot\u0085',
    });
    const line = out.split('\n')[14];
    expect(line).toBe('x-fd-verified-agent:EvilBot');
  });
});

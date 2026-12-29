import type { EdgeIngressSigningInput } from './signals.js';

export const BASE62_ALPHABET =
  '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

/**
 * Normalizes a Russian phone number into canonical E.164 `+7XXXXXXXXXX`.
 * Accepts `+7...`, `7...`, `8...` (11 digits) or `9...` (10-digit mobile).
 * Returns `null` if invalid.
 */
export function normalizeRuPhone(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  const digits = raw.replace(/\D+/g, '');
  if (digits.length === 11 && (digits.startsWith('7') || digits.startsWith('8'))) {
    const subscriber = digits.slice(1);
    return `+7${subscriber}`;
  }
  if (digits.length === 10 && digits.startsWith('9')) {
    return `+7${digits}`;
  }
  return null;
}

/**
 * Normalizes an email address (trimmed, lowercased) or returns `null` if malformed.
 */
export function normalizeEmail(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  const atIdx = trimmed.indexOf('@');
  if (atIdx <= 0 || atIdx === trimmed.length - 1 || trimmed.includes(' ')) {
    return null;
  }
  const domain = trimmed.slice(atIdx + 1);
  if (!domain.includes('.') || domain.startsWith('.') || domain.endsWith('.')) {
    return null;
  }
  return trimmed;
}

const CANONICAL_LINE_BREAK_RE = /[\r\n\u0085\u2028\u2029]+/g;
const CANONICAL_EDGE_TRIM_RE = /^[\s\u0085\u2028\u2029\ufeff]+|[\s\u0085\u2028\u2029\ufeff]+$/g;

/**
 * Shared canonical signing string for Go `services/tls-ingress` <-> Core API.
 * Matches byte-for-byte with svc-ingress:
 * - Lowercase sorted `key:value` lines joined by `\n` (no trailing `\n`).
 * - Values stripped of CR/LF/NEL/LS/PS (`\r`, `\n`, `\u0085`, `\u2028`, `\u2029`)
 *   and trimmed of leading/trailing Unicode whitespace + U+FEFF (BOM).
 * - Strictly excludes `x-fd-transient-ip` and `x-fd-edge-sig`.
 */
export function buildCanonicalEdgeSigningString(input: EdgeIngressSigningInput): string {
  const s = (v: string | number | undefined): string =>
    v === undefined || v === null
      ? ''
      : String(v).replace(CANONICAL_LINE_BREAK_RE, '').replace(CANONICAL_EDGE_TRIM_RE, '');
  return [
    `x-fd-asn:${s(input.asn)}`,
    `x-fd-asn-type:${s(input.asnType)}`,
    `x-fd-edge-ts:${s(input.ts)}`,
    `x-fd-geo-cc:${s(input.geoCc)}`,
    `x-fd-geo-region:${s(input.geoRegion)}`,
    `x-fd-h2:${s(input.h2)}`,
    `x-fd-ip-hmac:${s(input.ipHmac)}`,
    `x-fd-ip-subnet-hmac:${s(input.ipSubnetHmac)}`,
    `x-fd-ja4:${s(input.ja4)}`,
    `x-fd-ja4h:${s(input.ja4h)}`,
    `x-fd-ja4t:${s(input.ja4t)}`,
    `x-fd-tcp-rtt-us:${s(input.tcpRttUs)}`,
    `x-fd-tcp-ttl:${s(input.tcpTtl)}`,
    `x-fd-tls-rtt-us:${s(input.tlsRttUs)}`,
    `x-fd-verified-agent:${s(input.verifiedAgent)}`,
    `x-fd-verified-agent-category:${s(input.verifiedAgentCategory)}`,
    `x-fd-verified-agent-method:${s(input.verifiedAgentMethod)}`,
  ].join('\n');
}

export function isValidDeviceId(value: string): boolean {
  return /^fd_did_[0-9A-Za-z]{22}$/.test(value);
}

export function isValidClusterId(value: string): boolean {
  return /^fd_cls_[0-9a-f]{16}$/.test(value);
}

export function isValidDecisionId(value: string): boolean {
  return /^fd_dec_[0-9A-HJKMNP-TV-Z]{26}$/.test(value);
}

export function isValidApiKeyFormat(value: string): boolean {
  return /^fd_(pub|sec)_(live|test)_[0-9A-Za-z]{32,64}$/.test(value);
}

export function parseApiKeyPrefix(value: string): {
  keyType: 'publishable' | 'secret';
  env: 'live' | 'test';
  prefix: string;
} | null {
  const m = /^(fd_(pub|sec)_(live|test)_([0-9A-Za-z]{4}))/.exec(value);
  if (!m) return null;
  return {
    keyType: m[2] === 'pub' ? 'publishable' : 'secret',
    env: m[3] === 'live' ? 'live' : 'test',
    prefix: m[1],
  };
}

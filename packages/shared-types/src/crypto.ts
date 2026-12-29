import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import type {
  ApiKeyEnv,
  ApiKeyType,
  EdgeIngressSigningInput,
  PassTokenPayload,
  SessionTokenPayload,
  ZeroPiiHashes,
} from './signals.js';
import {
  BASE62_ALPHABET,
  buildCanonicalEdgeSigningString,
  normalizeEmail,
  normalizeRuPhone,
} from './normalize.js';

const CROCKFORD_BASE32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

// ---------------------------------------------------------------------------
// Hashing & HMAC Primitives (Node-only subpath: @frown-detector/shared-types/crypto)
// ---------------------------------------------------------------------------

export function sha256Hex(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

export function hmacSha256Hex(secret: string, data: string): string {
  return createHmac('sha256', secret).update(data, 'utf8').digest('hex');
}

export function hmacSha256Base64Url(secret: string, data: string): string {
  return createHmac('sha256', secret).update(data, 'utf8').digest('base64url');
}

export function constantTimeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export function verifyHmacSignature(
  secret: string,
  data: string,
  providedSig: string,
  encoding: 'hex' | 'base64url' = 'hex'
): boolean {
  if (!secret || !providedSig) return false;
  const expected =
    encoding === 'base64url' ? hmacSha256Base64Url(secret, data) : hmacSha256Hex(secret, data);
  return constantTimeEqualStrings(expected, providedSig);
}

// ---------------------------------------------------------------------------
// Edge Ingress Header Signing & Verification (Go tls-ingress contract)
// ---------------------------------------------------------------------------

export function signEdgeHeaders(
  secret: string,
  input: EdgeIngressSigningInput
): { ts: string; sig: string; canonical: string } {
  const canonical = buildCanonicalEdgeSigningString(input);
  const sig = hmacSha256Hex(secret, canonical);
  return { ts: input.ts, sig, canonical };
}

export function verifyEdgeHeaders(
  secret: string,
  headers: EdgeIngressSigningInput & { sig: string },
  maxSkewMs = 5_000,
  nowMs = Date.now()
): { valid: boolean; reason?: string } {
  if (!headers.ts || !headers.sig) {
    return { valid: false, reason: 'missing_ts_or_sig' };
  }
  const tsNum = Number(headers.ts);
  if (!Number.isFinite(tsNum) || Math.abs(nowMs - tsNum) > maxSkewMs) {
    return { valid: false, reason: 'timestamp_skew_exceeded' };
  }
  const canonical = buildCanonicalEdgeSigningString(headers);
  const ok = verifyHmacSignature(secret, canonical, headers.sig.toLowerCase(), 'hex');
  return ok ? { valid: true } : { valid: false, reason: 'invalid_signature' };
}

// ---------------------------------------------------------------------------
// Outbound Webhook Signing & Verification (Spec 05 §4.2)
// ---------------------------------------------------------------------------

export function signWebhookPayload(
  secret: string,
  timestampSec: number,
  rawBody: string
): string {
  const sig = hmacSha256Hex(secret, `${timestampSec}.${rawBody}`);
  return `sha256=${sig}`;
}

export function verifyWebhookSignature(
  secret: string,
  timestampSec: number,
  rawBody: string,
  signatureHeader: string,
  maxSkewSec = 300,
  nowSec = Math.floor(Date.now() / 1000)
): boolean {
  if (!secret || !signatureHeader || !Number.isFinite(timestampSec)) return false;
  if (Math.abs(nowSec - timestampSec) > maxSkewSec) return false;
  const expected = signWebhookPayload(secret, timestampSec, rawBody);
  return constantTimeEqualStrings(expected, signatureHeader);
}

// ---------------------------------------------------------------------------
// Random & Time-Sortable Identifiers
// ---------------------------------------------------------------------------

/**
 * Generates a cryptographically strong Base62 string using rejection sampling.
 */
export function generateBase62(length = 22): string {
  const maxByte = 248; // 62 * 4 — avoids modulo bias
  let result = '';
  while (result.length < length) {
    const buf = randomBytes(Math.max(length - result.length, 16));
    for (let i = 0; i < buf.length && result.length < length; i++) {
      const b = buf[i];
      if (b !== undefined && b < maxByte) {
        result += BASE62_ALPHABET[b % 62];
      }
    }
  }
  return result;
}

/**
 * Generates a 26-character Crockford Base32 ULID (10-char ms timestamp + 16-char random).
 */
export function generateUlid(nowMs = Date.now()): string {
  let time = Math.max(0, Math.floor(nowMs));
  let timeChars = '';
  for (let i = 0; i < 10; i++) {
    timeChars = CROCKFORD_BASE32[time % 32] + timeChars;
    time = Math.floor(time / 32);
  }
  const rand = randomBytes(10);
  // Encode 80 random bits -> 16 Crockford Base32 characters
  let randChars = '';
  let bitBuffer = 0;
  let bitsInBuffer = 0;
  for (let i = 0; i < rand.length; i++) {
    bitBuffer = (bitBuffer << 8) | (rand[i] ?? 0);
    bitsInBuffer += 8;
    while (bitsInBuffer >= 5) {
      bitsInBuffer -= 5;
      randChars += CROCKFORD_BASE32[(bitBuffer >>> bitsInBuffer) & 0x1f];
    }
  }
  return timeChars + randChars.slice(0, 16);
}

/** Generates persistent visitor ID `fd_did_<22 base62 chars>` (>130 bits entropy). */
export function generateDeviceId(): string {
  return `fd_did_${generateBase62(22)}`;
}

/** Generates time-sortable event ID `fd_dec_<26-char ULID>`. */
export function generateDecisionId(nowMs = Date.now()): string {
  return `fd_dec_${generateUlid(nowMs)}`;
}

/** Generates URL-safe pending step-up token. */
export function generatePendingToken(): string {
  return generateBase62(28);
}

/** Generates a scoped API key (`fd_pub_live_*`, `fd_sec_test_*`, etc.) and its SHA-256 hash. */
export function generateApiKey(
  keyType: ApiKeyType,
  env: ApiKeyEnv
): { plaintext: string; prefix: string; hash: string } {
  const typeSeg = keyType === 'publishable' ? 'pub' : 'sec';
  const randLen = keyType === 'publishable' ? 32 : 48;
  const body = generateBase62(randLen);
  const plaintext = `fd_${typeSeg}_${env}_${body}`;
  const prefix = `fd_${typeSeg}_${env}_${body.slice(0, 4)}`;
  const hash = sha256Hex(plaintext);
  return { plaintext, prefix, hash };
}

// ---------------------------------------------------------------------------
// Zero-PII Transient Hashing (Strict Zero-PII Pass-Through / 152-FZ)
// ---------------------------------------------------------------------------

export function hashZeroPii(params: {
  phone?: string;
  email?: string;
  ip?: string;
  ipSubnet?: string;
  rawClusterId?: string;
  utmCampaign?: string;
  placement?: string;
  tenantPepper: string;
  dailySalt?: string;
  globalPepper?: string;
}): ZeroPiiHashes {
  const out: ZeroPiiHashes = {};

  if (params.phone) {
    const norm = normalizeRuPhone(params.phone) ?? params.phone.replace(/\D+/g, '');
    if (norm) {
      const ph = hmacSha256Hex(params.tenantPepper, `phone:${norm}`);
      out.phoneHash = ph;
      out.phoneHmacShort = ph.slice(0, 16);
      if (params.globalPepper) {
        out.globalPhoneHmac = hmacSha256Hex(params.globalPepper, `phone:${norm}`);
      }
    }
  }

  if (params.email) {
    const norm = normalizeEmail(params.email);
    if (norm) {
      out.emailHash = hmacSha256Hex(params.tenantPepper, `email:${norm}`);
    }
  }

  if (params.ip && params.dailySalt) {
    out.ipHmac = hmacSha256Base64Url(params.dailySalt, params.ip.trim());
  }

  if (params.ipSubnet) {
    out.ipSubnetHmac = hmacSha256Base64Url(params.tenantPepper, params.ipSubnet.trim());
  }

  if (params.rawClusterId && params.globalPepper) {
    out.globalClusterHmac = hmacSha256Hex(params.globalPepper, `cls:${params.rawClusterId}`);
  }

  if (params.utmCampaign) {
    out.utmCampaignHash = hmacSha256Hex(
      params.tenantPepper,
      `camp:${params.utmCampaign.trim().toLowerCase()}`
    ).slice(0, 16);
  }

  if (params.placement) {
    out.placementHash = hmacSha256Hex(
      params.tenantPepper,
      `plc:${params.placement.trim().toLowerCase()}`
    ).slice(0, 16);
  }

  return out;
}

// ---------------------------------------------------------------------------
// Signed Compact PassToken & SessionToken (HMAC-SHA256)
// ---------------------------------------------------------------------------

function signCompactToken<T extends { exp: number }>(secret: string, prefix: string, payload: T): string {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = hmacSha256Base64Url(secret, `${prefix}.${body}`);
  return `${prefix}.${body}.${sig}`;
}

function verifyCompactToken<T extends { exp: number }>(
  secret: string,
  prefix: string,
  token: string,
  nowMs = Date.now()
): T | null {
  if (!secret || !token) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== prefix) return null;
  const [, body, sig] = parts;
  if (!body || !sig) return null;
  if (!verifyHmacSignature(secret, `${prefix}.${body}`, sig, 'base64url')) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as T;
    if (typeof parsed.exp !== 'number' || parsed.exp * 1000 < nowMs) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function signPassToken(secret: string, payload: PassTokenPayload): string {
  return signCompactToken(secret, 'fdpt1', payload);
}

export function verifyPassToken(
  secret: string,
  token: string,
  nowMs = Date.now()
): PassTokenPayload | null {
  const parsed = verifyCompactToken<PassTokenPayload>(secret, 'fdpt1', token, nowMs);
  if (!parsed || parsed.allowPixel !== true) return null;
  return parsed;
}

export function signSessionToken(secret: string, payload: SessionTokenPayload): string {
  return signCompactToken(secret, 'fdst1', payload);
}

export function verifySessionToken(
  secret: string,
  token: string,
  nowMs = Date.now()
): SessionTokenPayload | null {
  return verifyCompactToken<SessionTokenPayload>(secret, 'fdst1', token, nowMs);
}

// Re-export browser-safe helper for convenience
export { buildCanonicalEdgeSigningString };

import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';
import {
  FROWN_HEADERS,
  VERIFIED_AGENT_METHODS,
  type HotStateStore,
  type VerifiedAgentInfo,
} from '@frown-detector/shared-types';
import { sha256Hex } from '@frown-detector/shared-types/crypto';
import type { WebBotAuthDirectoryDoc, WebBotAuthJwk } from './config.js';
import {
  WEB_BOT_AUTH_DIRECTORY_PATH,
  WEB_BOT_AUTH_ED25519_SIG_BYTES,
  WEB_BOT_AUTH_JWKS_CACHE_TTL_MS,
  WEB_BOT_AUTH_JWKS_MAX_BYTES,
  WEB_BOT_AUTH_JWKS_REFRESH_COOLDOWN_MS,
  WEB_BOT_AUTH_JWKS_TIMEOUT_MS,
  WEB_BOT_AUTH_MANDATORY_COMPONENT,
  WEB_BOT_AUTH_MAX_SKEW_SEC,
  WEB_BOT_AUTH_MAX_VALIDITY_SEC,
  WEB_BOT_AUTH_NONCE_REPLAY_PREFIX,
  WEB_BOT_AUTH_REASONS,
  WEB_BOT_AUTH_REQUIRED_ALG,
  WEB_BOT_AUTH_REQUIRED_TAG,
  type WebBotAuthOriginEntry,
} from './constants.js';
import type { FetchLike } from './adapters/stepup.js';
import { isPublicHttpsOrigin } from './helpers.js';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface ParsedSignatureInput {
  label: string;
  components: string[];
  rawParams: string;
  created: number;
  expires: number;
  keyId: string;
  alg: string;
  tag: string;
  nonce?: string;
}

export interface WebBotAuthVerifyHeaders {
  [key: string]: string | string[] | undefined;
}

export interface WebBotAuthVerifyResult {
  verified: boolean;
  agent?: VerifiedAgentInfo;
  origin?: string;
  keyId?: string;
  reason?: string;
}

export interface WebBotAuthVerifyOptions {
  /** Optional project origin allowlist (supports `https://*.example.ru`) enforced against `@authority`. */
  allowedOrigins?: readonly string[];
}

export interface WebBotAuthVerifierOptions {
  enabled?: boolean;
  allowlist: Readonly<Record<string, WebBotAuthOriginEntry>>;
  staticJwks?: Readonly<Record<string, WebBotAuthDirectoryDoc>>;
  allowLiveJwksFetch?: boolean;
  fetchImpl?: FetchLike;
  maxSkewSec?: number;
  maxValiditySec?: number;
  jwksTimeoutMs?: number;
  jwksMaxBytes?: number;
  jwksCacheTtlMs?: number;
  now?: () => number;
}

interface JwksCacheEntry {
  doc: WebBotAuthDirectoryDoc;
  expiresAtMs: number;
}

// ---------------------------------------------------------------------------
// RFC 8941 Structured Fields Parsing Helpers
// ---------------------------------------------------------------------------

const SF_KEY_RE = /^[a-z*][a-z0-9_.*-]*$/;

function hasHeaderPresent(headers: WebBotAuthVerifyHeaders, lowerName: string): boolean {
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== lowerName) continue;
    if (typeof v === 'string' && v.trim().length > 0) return true;
    if (Array.isArray(v) && v.length > 0) return true;
  }
  return false;
}

function getStrictSingleHeader(
  headers: WebBotAuthVerifyHeaders,
  lowerName: string
): { value?: string; duplicate: boolean } {
  let found: string | undefined;
  let count = 0;
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== lowerName) continue;
    if (typeof v === 'string') {
      count += 1;
      if (count > 1) return { duplicate: true };
      const trimmed = v.trim();
      found = trimmed.length > 0 ? trimmed : undefined;
    } else if (Array.isArray(v)) {
      if (v.length > 1 || count > 0) return { duplicate: true };
      if (v.length === 1 && typeof v[0] === 'string') {
        count += 1;
        const trimmed = v[0].trim();
        found = trimmed.length > 0 ? trimmed : undefined;
      }
    }
  }
  return { value: found, duplicate: false };
}

function getSingleHeader(headers: WebBotAuthVerifyHeaders, lowerName: string): string | undefined {
  const res = getStrictSingleHeader(headers, lowerName);
  return res.duplicate ? undefined : res.value;
}

function readQuotedString(input: string, start: number): { value: string; next: number } | null {
  if (input[start] !== '"') return null;
  let out = '';
  let i = start + 1;
  while (i < input.length) {
    const ch = input[i];
    if (ch === '\\') {
      const esc = input[i + 1];
      if (esc !== '"' && esc !== '\\') return null;
      out += esc;
      i += 2;
      continue;
    }
    if (ch === '"') {
      return { value: out, next: i + 1 };
    }
    const code = input.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) return null;
    out += ch;
    i += 1;
  }
  return null;
}

function skipWhitespace(input: string, start: number): number {
  let i = start;
  while (i < input.length && (input[i] === ' ' || input[i] === '\t')) i += 1;
  return i;
}

function splitDictMembers(raw: string): string[] {
  const members: string[] = [];
  let inQuotes = false;
  let escaped = false;
  let parenDepth = 0;
  let start = 0;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inQuotes) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === '(') {
      parenDepth += 1;
    } else if (ch === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
    } else if (ch === ',' && parenDepth === 0) {
      const part = raw.slice(start, i).trim();
      if (part) members.push(part);
      start = i + 1;
    }
  }
  const tail = raw.slice(start).trim();
  if (tail) members.push(tail);
  return members;
}

/**
 * Parses an RFC 9421 `Signature-Input` dictionary header.
 * Extracts the first well-formed member (or the member matching `preferredLabel`).
 */
export function parseSignatureInputHeader(
  raw: string,
  preferredLabel?: string
): ParsedSignatureInput | null {
  if (!raw || raw.length > 4096) return null;
  const members = splitDictMembers(raw);
  if (members.length === 0) return null;

  let firstParsed: ParsedSignatureInput | null = null;

  for (const member of members) {
    const eqIdx = member.indexOf('=');
    if (eqIdx <= 0) return null;
    const label = member.slice(0, eqIdx).trim();
    if (!SF_KEY_RE.test(label)) return null;

    const rawParams = member.slice(eqIdx + 1).trim();
    if (!rawParams.startsWith('(')) return null;

    // Parse covered component inner list: ("@authority" "signature-agent" ...)
    const components: string[] = [];
    let i = 1;
    let closed = false;
    while (i < rawParams.length) {
      i = skipWhitespace(rawParams, i);
      if (rawParams[i] === ')') {
        i += 1;
        closed = true;
        break;
      }
      const q = readQuotedString(rawParams, i);
      if (!q) return null;
      components.push(q.value);
      i = q.next;
      // Component parameters (not allowed for our strict subset unless simple)
      if (i < rawParams.length && rawParams[i] !== ')' && rawParams[i] !== ' ' && rawParams[i] !== '\t') {
        return null;
      }
    }
    if (!closed) return null;

    // Parse semicolon-delimited RFC 8941 parameters
    const params: Record<string, string | number | boolean> = {};
    while (i < rawParams.length) {
      i = skipWhitespace(rawParams, i);
      if (i >= rawParams.length) break;
      if (rawParams[i] !== ';') return null;
      i += 1;
      i = skipWhitespace(rawParams, i);
      const keyStart = i;
      while (i < rawParams.length && rawParams[i] !== '=' && rawParams[i] !== ';') i += 1;
      const pKey = rawParams.slice(keyStart, i).trim();
      if (!SF_KEY_RE.test(pKey)) return null;
      if (pKey in params) return null; // Reject duplicate parameters

      i = skipWhitespace(rawParams, i);
      if (i >= rawParams.length || rawParams[i] === ';') {
        params[pKey] = true;
        continue;
      }
      if (rawParams[i] !== '=') return null;
      i += 1;
      i = skipWhitespace(rawParams, i);

      if (rawParams[i] === '"') {
        const q = readQuotedString(rawParams, i);
        if (!q) return null;
        params[pKey] = q.value;
        i = q.next;
      } else {
        const valStart = i;
        while (i < rawParams.length && rawParams[i] !== ';') i += 1;
        const token = rawParams.slice(valStart, i).trim();
        if (/^-?\d+$/.test(token)) {
          const num = Number.parseInt(token, 10);
          if (!Number.isSafeInteger(num)) return null;
          params[pKey] = num;
        } else if (/^[A-Za-z*][A-Za-z0-9_.*:/-]*$/.test(token)) {
          params[pKey] = token;
        } else {
          return null;
        }
      }
    }

    const created = params.created;
    const expires = params.expires;
    const keyId = params.keyid;
    const alg = params.alg;
    const tag = params.tag;
    const nonce = params.nonce;

    if (typeof created !== 'number' || typeof expires !== 'number') {
      return null;
    }
    if (typeof keyId !== 'string' || typeof alg !== 'string' || typeof tag !== 'string') {
      return null;
    }
    if (nonce !== undefined && typeof nonce !== 'string') {
      return null;
    }

    const parsed: ParsedSignatureInput = {
      label,
      components,
      rawParams,
      created,
      expires,
      keyId,
      alg: alg.toLowerCase(),
      tag: tag.toLowerCase(),
      ...(nonce !== undefined ? { nonce } : {}),
    };

    if (preferredLabel && label === preferredLabel) {
      return parsed;
    }
    if (!firstParsed) {
      firstParsed = parsed;
    }
  }

  return firstParsed;
}

/**
 * Parses an RFC 9421 `Signature` byte-sequence dictionary header (`label=:base64:`).
 */
export function parseSignatureHeader(raw: string, label: string): Buffer | null {
  if (!raw || raw.length > 4096 || !SF_KEY_RE.test(label)) return null;
  const members = splitDictMembers(raw);
  for (const member of members) {
    const eqIdx = member.indexOf('=');
    if (eqIdx <= 0) return null;
    const memberLabel = member.slice(0, eqIdx).trim();
    if (memberLabel !== label) continue;
    const rhs = member.slice(eqIdx + 1).trim();
    if (!rhs.startsWith(':') || !rhs.endsWith(':') || rhs.length < 2) return null;
    const b64 = rhs.slice(1, -1);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) return null;
    const buf = Buffer.from(b64, 'base64');
    // Strict canonical base64 check
    if (buf.toString('base64') !== b64) return null;
    return buf;
  }
  return null;
}

/**
 * Parses `Signature-Agent` per RFC 8941, supporting BOTH:
 * 1. Deployed quoted-string syntax: `"https://chatgpt.com"`
 * 2. Draft labeled-dictionary syntax: `sig="https://chatgpt.com"` (or matching label)
 */
export function parseSignatureAgentOrigin(raw: string, preferredLabel?: string): string | null {
  if (!raw || raw.length > 1024) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  let candidate: string | null = null;

  if (trimmed.startsWith('"')) {
    const q = readQuotedString(trimmed, 0);
    if (!q || skipWhitespace(trimmed, q.next) !== trimmed.length) return null;
    candidate = q.value;
  } else {
    const members = splitDictMembers(trimmed);
    if (members.length === 0) return null;
    let first: string | null = null;
    let sigEntry: string | null = null;
    let matchedPreferred = false;
    for (const member of members) {
      const eqIdx = member.indexOf('=');
      if (eqIdx <= 0) return null;
      const key = member.slice(0, eqIdx).trim();
      if (!SF_KEY_RE.test(key)) return null;
      const rhs = member.slice(eqIdx + 1).trim();
      const q = readQuotedString(rhs, 0);
      if (!q || skipWhitespace(rhs, q.next) !== rhs.length) return null;
      if (preferredLabel && key === preferredLabel) {
        candidate = q.value;
        matchedPreferred = true;
        break;
      }
      if (key === 'sig' && !sigEntry) sigEntry = q.value;
      if (!first) first = q.value;
    }
    if (preferredLabel && !matchedPreferred && !sigEntry) return null;
    if (!candidate) candidate = sigEntry ?? first;
  }

  if (!candidate) return null;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }

  // Must be a bare HTTPS origin with no path, query, fragment, or userinfo
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) return null;
  if (parsed.pathname !== '/' || parsed.search !== '' || parsed.hash !== '') return null;
  return parsed.origin;
}

/**
 * Computes RFC 7638 SHA-256 JWK thumbprint (base64url) for an OKP/Ed25519 JWK.
 */
export function computeEd25519JwkThumbprint(jwk: WebBotAuthJwk): string | null {
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string' || !jwk.x) {
    return null;
  }
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  return createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

function importEd25519PublicKey(jwk: WebBotAuthJwk): KeyObject | null {
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string' || !jwk.x) {
    return null;
  }
  try {
    return createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
      format: 'jwk',
    });
  } catch {
    return null;
  }
}

/**
 * Checks whether an RFC 9421 `@authority` value matches one of the project's
 * allowed origin patterns (supporting exact origins and `https://*.domain` wildcards).
 */
export function isAuthorityAllowedForOrigins(
  rawAuthority: string,
  allowedOrigins: readonly string[]
): boolean {
  const trimmed = rawAuthority.trim().toLowerCase();
  if (!trimmed) return false;
  let authHost: string;
  let authPort: string;
  try {
    const parsed = new URL(`https://${trimmed}`);
    if (
      parsed.pathname !== '/' ||
      parsed.search !== '' ||
      parsed.hash !== '' ||
      parsed.username ||
      parsed.password
    ) {
      return false;
    }
    authHost = parsed.hostname.toLowerCase().replace(/\.+$/, '');
    authPort = parsed.port;
  } catch {
    return false;
  }
  if (!authHost) return false;

  for (const pattern of allowedOrigins) {
    const p = pattern.trim();
    if (!p) continue;
    const wildcardMatch = /^https?:\/\/\*\.([^/:?#]+)(?::(\d+))?\/?$/i.exec(p);
    if (wildcardMatch) {
      const baseHost = wildcardMatch[1]!.toLowerCase().replace(/\.+$/, '');
      const basePort = wildcardMatch[2] ?? '';
      const portMatches = !basePort || basePort === authPort;
      if (portMatches && (authHost === baseHost || authHost.endsWith(`.${baseHost}`))) {
        return true;
      }
      continue;
    }
    try {
      const u = new URL(p);
      const patHost = u.hostname.toLowerCase().replace(/\.+$/, '');
      const patPort = u.port;
      if (patHost === authHost && patPort === authPort) {
        return true;
      }
    } catch {
      // Ignore malformed origin patterns
    }
  }
  return false;
}

function findMatchingEd25519Key(doc: WebBotAuthDirectoryDoc, keyId: string): KeyObject | null {
  for (const jwk of doc.keys) {
    if (jwk.kid === keyId) {
      const key = importEd25519PublicKey(jwk);
      if (key) return key;
      continue;
    }
    const thumbprint = computeEd25519JwkThumbprint(jwk);
    if (thumbprint && thumbprint === keyId) {
      const key = importEd25519PublicKey(jwk);
      if (key) return key;
    }
  }
  return null;
}

function sanitizeHeaderValue(value: string): string {
  return value.replace(/[\r\n]+/g, '').trim();
}

/**
 * Reconstructs the canonical RFC 9421 §2.5 signature base string.
 */
export function buildRfc9421SignatureBase(
  parsed: ParsedSignatureInput,
  headers: WebBotAuthVerifyHeaders
): { base: string } | { error: string } {
  const seen = new Set<string>();
  const lines: string[] = [];

  for (const comp of parsed.components) {
    // RFC 9421 §2.1 requires strictly lowercase component identifiers
    if (comp !== comp.toLowerCase()) {
      return { error: WEB_BOT_AUTH_REASONS.INVALID_COVERED_COMPONENT };
    }
    if (comp === '@signature-params') {
      return { error: WEB_BOT_AUTH_REASONS.INVALID_COVERED_COMPONENT };
    }
    if (seen.has(comp)) {
      return { error: WEB_BOT_AUTH_REASONS.INVALID_COVERED_COMPONENT };
    }
    seen.add(comp);

    let headerRes: { value?: string; duplicate: boolean };
    if (comp === '@authority') {
      headerRes = getStrictSingleHeader(headers, FROWN_HEADERS.ORIG_AUTHORITY);
    } else if (comp === '@method') {
      const m = getStrictSingleHeader(headers, FROWN_HEADERS.ORIG_METHOD);
      headerRes = { value: m.value ? m.value.toUpperCase() : undefined, duplicate: m.duplicate };
    } else if (comp === '@path') {
      headerRes = getStrictSingleHeader(headers, FROWN_HEADERS.ORIG_PATH);
    } else {
      headerRes = getStrictSingleHeader(headers, comp);
    }

    if (headerRes.duplicate || !headerRes.value) {
      return { error: WEB_BOT_AUTH_REASONS.MISSING_COVERED_VALUE };
    }

    lines.push(`"${comp}": ${sanitizeHeaderValue(headerRes.value)}`);
  }

  lines.push(`"@signature-params": ${parsed.rawParams}`);
  return { base: lines.join('\n') };
}

async function readResponseWithByteLimit(response: Response, maxBytes: number): Promise<string | null> {
  const contentLength = response.headers.get('content-length');
  if (contentLength) {
    const parsedLen = Number.parseInt(contentLength, 10);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) return null;
  }

  if (!response.body) {
    const text = await response.text();
    return Buffer.byteLength(text, 'utf8') <= maxBytes ? text : null;
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

// ---------------------------------------------------------------------------
// Verifier Class (Pure node:crypto + SSRF-hardened Allowlisted JWKS)
// ---------------------------------------------------------------------------

export class WebBotAuthVerifier {
  private readonly enabled: boolean;
  private readonly allowlist: Readonly<Record<string, WebBotAuthOriginEntry>>;
  private readonly staticJwks: Readonly<Record<string, WebBotAuthDirectoryDoc>>;
  private readonly allowLiveJwksFetch: boolean;
  private readonly fetchImpl: FetchLike;
  private readonly maxSkewSec: number;
  private readonly maxValiditySec: number;
  private readonly jwksTimeoutMs: number;
  private readonly jwksMaxBytes: number;
  private readonly jwksCacheTtlMs: number;
  private readonly nowFn: () => number;
  private readonly cache = new Map<string, JwksCacheEntry>();
  private readonly lastForceRefreshMs = new Map<string, number>();

  constructor(options: WebBotAuthVerifierOptions) {
    this.enabled = options.enabled !== false;
    this.allowlist = options.allowlist;
    this.staticJwks = options.staticJwks ?? {};
    this.allowLiveJwksFetch = options.allowLiveJwksFetch === true;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.maxSkewSec = options.maxSkewSec ?? WEB_BOT_AUTH_MAX_SKEW_SEC;
    this.maxValiditySec = options.maxValiditySec ?? WEB_BOT_AUTH_MAX_VALIDITY_SEC;
    this.jwksTimeoutMs = options.jwksTimeoutMs ?? WEB_BOT_AUTH_JWKS_TIMEOUT_MS;
    this.jwksMaxBytes = options.jwksMaxBytes ?? WEB_BOT_AUTH_JWKS_MAX_BYTES;
    this.jwksCacheTtlMs = options.jwksCacheTtlMs ?? WEB_BOT_AUTH_JWKS_CACHE_TTL_MS;
    this.nowFn = options.now ?? Date.now;
  }

  /** Returns true if the request carries any RFC 9421 Web Bot Auth signature headers. */
  static hasSignatureHeaders(headers: WebBotAuthVerifyHeaders): boolean {
    return Boolean(
      hasHeaderPresent(headers, FROWN_HEADERS.SIGNATURE_INPUT) ||
        hasHeaderPresent(headers, FROWN_HEADERS.SIGNATURE) ||
        hasHeaderPresent(headers, FROWN_HEADERS.SIGNATURE_AGENT)
    );
  }

  private async resolveJwks(
    origin: string,
    forceRefresh = false
  ): Promise<WebBotAuthDirectoryDoc | null> {
    // 1. Static operator-managed JWKS snapshot (deterministic tests & pinned keys)
    const staticDoc = this.staticJwks[origin];
    if (staticDoc && Array.isArray(staticDoc.keys) && staticDoc.keys.length > 0) {
      return staticDoc;
    }

    // 2. Cached directory response (skipped on rate-limited force-refresh for key rotation)
    const nowMs = this.nowFn();
    if (forceRefresh) {
      const last = this.lastForceRefreshMs.get(origin);
      if (last !== undefined && nowMs - last < WEB_BOT_AUTH_JWKS_REFRESH_COOLDOWN_MS) {
        return null;
      }
      this.lastForceRefreshMs.set(origin, nowMs);
    } else {
      const cached = this.cache.get(origin);
      if (cached && cached.expiresAtMs > nowMs) {
        return cached.doc;
      }
    }

    // 3. Optional live HTTPS directory fetch (STRICTLY allowlisted public HTTPS origins only)
    if (!this.allowLiveJwksFetch) return null;
    if (!(origin in this.allowlist)) return null;
    if (!isPublicHttpsOrigin(origin)) return null;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.jwksTimeoutMs);
    try {
      const url = `${origin}${WEB_BOT_AUTH_DIRECTORY_PATH}`;
      const res = await this.fetchImpl(url, {
        method: 'GET',
        headers: { Accept: 'application/http-message-signatures-directory+json, application/json' },
        redirect: 'error',
        signal: controller.signal,
      });
      if (!res.ok) return null;
      const bodyText = await readResponseWithByteLimit(res, this.jwksMaxBytes);
      if (!bodyText) return null;
      const parsed = JSON.parse(bodyText) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
      const keys = (parsed as Record<string, unknown>).keys;
      if (!Array.isArray(keys)) return null;
      const doc: WebBotAuthDirectoryDoc = {
        keys: keys.filter(
          (k): k is WebBotAuthJwk =>
            Boolean(k && typeof k === 'object' && !Array.isArray(k) && typeof (k as WebBotAuthJwk).kty === 'string')
        ),
      };
      this.cache.set(origin, { doc, expiresAtMs: nowMs + this.jwksCacheTtlMs });
      return doc;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  async verifyRequest(
    headers: WebBotAuthVerifyHeaders,
    hotState: HotStateStore,
    options?: WebBotAuthVerifyOptions
  ): Promise<WebBotAuthVerifyResult> {
    if (!this.enabled) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.DISABLED };
    }

    const sigInputHdr = getStrictSingleHeader(headers, FROWN_HEADERS.SIGNATURE_INPUT);
    const sigHdr = getStrictSingleHeader(headers, FROWN_HEADERS.SIGNATURE);
    const agentHdr = getStrictSingleHeader(headers, FROWN_HEADERS.SIGNATURE_AGENT);

    if (sigInputHdr.duplicate) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.MALFORMED_SIGNATURE_INPUT };
    }
    if (sigHdr.duplicate) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.MALFORMED_SIGNATURE };
    }
    if (agentHdr.duplicate) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.MALFORMED_SIGNATURE_AGENT };
    }

    const rawSigInput = sigInputHdr.value;
    const rawSig = sigHdr.value;
    const rawAgent = agentHdr.value;

    if (!rawSigInput || !rawSig || !rawAgent) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.MISSING_HEADERS };
    }

    const parsedInput = parseSignatureInputHeader(rawSigInput);
    if (!parsedInput) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.MALFORMED_SIGNATURE_INPUT };
    }

    const sigBytes = parseSignatureHeader(rawSig, parsedInput.label);
    if (!sigBytes) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.MALFORMED_SIGNATURE };
    }
    if (sigBytes.length !== WEB_BOT_AUTH_ED25519_SIG_BYTES) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.MALFORMED_SIGNATURE };
    }

    if (parsedInput.tag !== WEB_BOT_AUTH_REQUIRED_TAG) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.INVALID_TAG };
    }
    if (parsedInput.alg !== WEB_BOT_AUTH_REQUIRED_ALG) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.UNSUPPORTED_ALG };
    }
    if (!parsedInput.keyId) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.MISSING_KEYID };
    }
    if (!parsedInput.components.some((c) => c.toLowerCase() === WEB_BOT_AUTH_MANDATORY_COMPONENT)) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.MISSING_AUTHORITY_COMPONENT };
    }

    const nowSec = Math.floor(this.nowFn() / 1000);
    if (parsedInput.expires <= parsedInput.created) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.INVALID_TIMESTAMPS };
    }
    if (parsedInput.created > nowSec + this.maxSkewSec) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.TIMESTAMP_IN_FUTURE };
    }
    if (nowSec >= parsedInput.expires) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.SIGNATURE_EXPIRED };
    }
    if (parsedInput.expires - parsedInput.created > this.maxValiditySec) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.VALIDITY_WINDOW_TOO_LONG };
    }

    if (parsedInput.nonce !== undefined && parsedInput.nonce.length === 0) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.EMPTY_NONCE };
    }

    const origin = parseSignatureAgentOrigin(rawAgent, parsedInput.label);
    if (!origin) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.MALFORMED_SIGNATURE_AGENT };
    }
    if (!isPublicHttpsOrigin(origin)) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.UNSAFE_ORIGIN };
    }

    const allowEntry = this.allowlist[origin];
    if (!allowEntry) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.ORIGIN_NOT_ALLOWLISTED };
    }

    if (options?.allowedOrigins && options.allowedOrigins.length > 0) {
      const authHdr = getStrictSingleHeader(headers, FROWN_HEADERS.ORIG_AUTHORITY);
      if (
        authHdr.duplicate ||
        !authHdr.value ||
        !isAuthorityAllowedForOrigins(authHdr.value, options.allowedOrigins)
      ) {
        return { verified: false, reason: WEB_BOT_AUTH_REASONS.AUTHORITY_MISMATCH };
      }
    }

    const baseResult = buildRfc9421SignatureBase(parsedInput, headers);
    if ('error' in baseResult) {
      return { verified: false, reason: baseResult.error };
    }

    let jwksDoc = await this.resolveJwks(origin);
    if (!jwksDoc) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.JWKS_UNAVAILABLE };
    }

    let publicKey = findMatchingEd25519Key(jwksDoc, parsedInput.keyId);
    if (!publicKey && this.allowLiveJwksFetch && !this.staticJwks[origin]) {
      const refreshedDoc = await this.resolveJwks(origin, true);
      if (refreshedDoc) {
        jwksDoc = refreshedDoc;
        publicKey = findMatchingEd25519Key(jwksDoc, parsedInput.keyId);
      }
    }
    if (!publicKey) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.KEY_NOT_FOUND };
    }

    let sigValid = false;
    try {
      sigValid = verify(null, Buffer.from(baseResult.base, 'utf8'), publicKey, sigBytes);
    } catch {
      sigValid = false;
    }
    if (!sigValid) {
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.INVALID_SIGNATURE };
    }

    // Atomic replay check AFTER cryptographic verification so unauthenticated
    // callers cannot pollute the replay cache with forged signatures.
    // When `nonce` is omitted, deduplicate by signature digest so an identical
    // signed request cannot be replayed indefinitely within its validity window.
    const replayMaterial = parsedInput.nonce
      ? `${origin}:${parsedInput.keyId}:${parsedInput.nonce}`
      : `${origin}:${parsedInput.keyId}:sig:${sha256Hex(sigBytes.toString('base64'))}`;
    const replayKey = `${WEB_BOT_AUTH_NONCE_REPLAY_PREFIX}${sha256Hex(replayMaterial)}`;
    const ttlSec = Math.max(
      60,
      Math.min(3_600, parsedInput.expires - nowSec + this.maxSkewSec)
    );
    try {
      const isFresh = await hotState.claimTokenReplay(replayKey, ttlSec);
      if (!isFresh) {
        return { verified: false, reason: WEB_BOT_AUTH_REASONS.NONCE_REPLAY };
      }
    } catch {
      // Hot-state outage: do not crash request, fail closed on replay-protected request
      return { verified: false, reason: WEB_BOT_AUTH_REASONS.NONCE_REPLAY };
    }

    return {
      verified: true,
      origin,
      keyId: parsedInput.keyId,
      agent: {
        verified: true,
        name: allowEntry.name,
        category: allowEntry.category,
        method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
      },
    };
  }
}

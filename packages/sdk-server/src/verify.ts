import {
  FROWN_HEADERS,
  FrownDecisionSchema,
  FrownVerdictSchema,
  parseApiKeyPrefix,
  type CoverageGap,
  type FrownDecision,
} from '@frown-detector/shared-types';
import { generateDecisionId, hmacSha256Hex } from '@frown-detector/shared-types/crypto';
import { hashTransientPii } from './pii.js';
import type {
  AgentChallengeResponseBody,
  FrownRequestLike,
  HeaderMapLike,
  VerifyRequestOptions,
} from './types.js';

const DEFAULT_ENDPOINT = 'https://api.frown-detector.ru';
const DEFAULT_TIMEOUT_MS = 2500;

function getHeader(headers: HeaderMapLike | null | undefined, name: string): string | undefined {
  if (!headers || typeof headers !== 'object') return undefined;
  const lower = name.toLowerCase();
  if (typeof Headers !== 'undefined' && headers instanceof Headers) {
    return headers.get(lower) ?? undefined;
  }
  if (typeof (headers as Headers).get === 'function') {
    return (headers as Headers).get(lower) ?? undefined;
  }
  const obj = headers as Record<string, string | string[] | undefined>;
  for (const [k, v] of Object.entries(obj)) {
    if (k.toLowerCase() === lower) {
      if (Array.isArray(v)) return v[0];
      return typeof v === 'string' ? v : undefined;
    }
  }
  return undefined;
}

function buildDegradedDecision(
  options: VerifyRequestOptions,
  deviceIdHeader: string | undefined,
  reason: 'SDK_TIMEOUT' | 'SDK_NETWORK_ERROR' | 'SDK_UPSTREAM_ERROR' | 'SDK_MALFORMED_RESPONSE' | 'SDK_MISSING_SECRET'
): FrownDecision {
  const failMode = options.failMode ?? 'fail_open';
  const isClosed = failMode === 'fail_closed';
  const verdict = isClosed ? (options.failClosedVerdict ?? 'quarantine_crm') : 'allow';
  const coverageGaps: CoverageGap[] =
    reason === 'SDK_MISSING_SECRET' ? ['script_blocked'] : ['redis_down'];

  return {
    decisionId: generateDecisionId(),
    deviceId: deviceIdHeader && deviceIdHeader.startsWith('fd_did_') ? deviceIdHeader : 'fd_did_degraded00000000000000',
    clusterId: 'fd_cls_0000000000000000',
    verdict,
    riskScore: isClosed ? 60 : 0,
    confidence: 0,
    reasonCodes: [isClosed ? 'SDK_FAIL_CLOSED' : 'SDK_FAIL_OPEN', reason],
    coverageGaps,
    allowPixel: !isClosed,
    degraded: true,
  };
}

const CTRL_CHAR_RE = /[\u0000-\u001f\u007f]/;

function sanitizeOrigHeaderValue(value: string | undefined): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  if (trimmed.length === 0 || CTRL_CHAR_RE.test(trimmed)) return undefined;
  return trimmed;
}

function extractOriginalRequestMeta(
  request: Request | FrownRequestLike,
  headersObj: HeaderMapLike
): { authority?: string; method?: string; path?: string } {
  const rawUrl = typeof request.url === 'string' && request.url.trim().length > 0 ? request.url : undefined;
  const hostHeader = sanitizeOrigHeaderValue(getHeader(headersObj, 'host'));
  let authority: string | undefined = hostHeader;
  let path: string | undefined;

  if (rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      authority = sanitizeOrigHeaderValue(parsed.host) ?? hostHeader;
      path = sanitizeOrigHeaderValue(`${parsed.pathname}${parsed.search}`);
    } catch {
      if (rawUrl.startsWith('/')) {
        path = sanitizeOrigHeaderValue(rawUrl);
      }
    }
  }

  const rawMethod =
    typeof request.method === 'string' && request.method.trim().length > 0
      ? sanitizeOrigHeaderValue(request.method.trim().toUpperCase())
      : undefined;

  return {
    authority,
    method: rawMethod,
    path,
  };
}

/**
 * Formats an HTTP 202 challenge payload with explicit non-deceptive status for
 * AI agents (`human_confirmation_required`) and interactive callers (`challenge_required`).
 */
export function formatAgentChallengeResponse(
  decision: FrownDecision
): AgentChallengeResponseBody {
  return {
    ok: false,
    status: decision.agentAssisted ? 'human_confirmation_required' : 'challenge_required',
    decisionId: decision.decisionId,
    agentAssisted: Boolean(decision.agentAssisted),
    verifiedAgent: decision.verifiedAgent,
    allowPixel: false,
    challenge: decision.challenge,
  };
}

/**
 * Verifies an incoming HTTP request against the Frown Detector Core API (`/v1/verify`).
 *
 * - Reads `FROWN_DETECTOR_SECRET_KEY` from `process.env` when `options.secretKey` is omitted.
 * - Accepts Web `Request` / `Headers` or plain Node header dictionaries.
 * - Forwards RFC 9421 Web Bot Auth headers and original authority/method/path (never raw IP!).
 * - Hashes transient PII (`phone`, `email`) via HMAC-SHA256 in memory — never logs raw PII.
 * - Sends `X-FD-Test-Verdict` / `X-FD-Test-Score` when `testOptions` is supplied (server
 *   enforces rejection on `fd_sec_live_*` keys).
 * - Returns a safe degraded `FrownDecision` on timeout, 5xx, network error, or malformed JSON.
 */
export async function verifyRequest(
  request: Request | FrownRequestLike,
  options: VerifyRequestOptions
): Promise<FrownDecision> {
  if (!request || typeof request !== 'object' || !request.headers || typeof request.headers !== 'object') {
    return buildDegradedDecision(options, undefined, 'SDK_NETWORK_ERROR');
  }
  const headersObj = request.headers;
  const fdDid = getHeader(headersObj, FROWN_HEADERS.DEVICE_ID);
  const fdToken = getHeader(headersObj, FROWN_HEADERS.TOKEN);
  const fdEventCtx = getHeader(headersObj, FROWN_HEADERS.EVENT_CTX);
  const userAgent = getHeader(headersObj, FROWN_HEADERS.USER_AGENT);
  const secChUa = getHeader(headersObj, 'sec-ch-ua');
  const secChUaPlatform = getHeader(headersObj, 'sec-ch-ua-platform');
  const acceptLanguage = getHeader(headersObj, 'accept-language');
  const signature = getHeader(headersObj, FROWN_HEADERS.SIGNATURE);
  const signatureInput = getHeader(headersObj, FROWN_HEADERS.SIGNATURE_INPUT);
  const signatureAgent = getHeader(headersObj, FROWN_HEADERS.SIGNATURE_AGENT);
  const origMeta = extractOriginalRequestMeta(request, headersObj);

  const secretKey = options.secretKey ?? process.env.FROWN_DETECTOR_SECRET_KEY;
  if (!secretKey || secretKey.trim().length === 0) {
    return buildDegradedDecision(options, fdDid, 'SDK_MISSING_SECRET');
  }

  const endpoint = (
    options.endpoint ??
    process.env.FROWN_DETECTOR_ENDPOINT ??
    DEFAULT_ENDPOINT
  ).replace(/\/+$/, '');
  const timeoutMs =
    typeof options.timeoutMs === 'number' && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_TIMEOUT_MS;
  const fetchFn = options.fetchImpl ?? globalThis.fetch;

  if (typeof fetchFn !== 'function') {
    return buildDegradedDecision(options, fdDid, 'SDK_NETWORK_ERROR');
  }

  // Transiently hash PII in memory using a domain-separated key when piiHashKey is omitted;
  // raw phone/email are NEVER serialized to logs or sent raw.
  const effectivePiiKey = options.piiHashKey ?? hmacSha256Hex(secretKey, 'fd-pii-hash-v1');
  const transientPiiHashes = hashTransientPii(options.transientPii, effectivePiiKey);

  const outboundHeaders: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    Authorization: `Bearer ${secretKey}`,
  };
  if (fdToken) outboundHeaders['X-FD-Token'] = fdToken;
  if (fdDid) outboundHeaders['X-FD-DID'] = fdDid;
  if (fdEventCtx) outboundHeaders['X-FD-Event-Ctx'] = fdEventCtx;
  if (userAgent) outboundHeaders['User-Agent'] = userAgent;
  if (secChUa) outboundHeaders['Sec-CH-UA'] = secChUa;
  if (secChUaPlatform) outboundHeaders['Sec-CH-UA-Platform'] = secChUaPlatform;
  if (acceptLanguage) outboundHeaders['Accept-Language'] = acceptLanguage;
  // Forward RFC 9421 Web Bot Auth headers and original request metadata only (never raw client IP).
  if (signatureInput) outboundHeaders[FROWN_HEADERS.SIGNATURE_INPUT] = signatureInput;
  if (signature) outboundHeaders[FROWN_HEADERS.SIGNATURE] = signature;
  if (signatureAgent) outboundHeaders[FROWN_HEADERS.SIGNATURE_AGENT] = signatureAgent;
  if (origMeta.authority) outboundHeaders[FROWN_HEADERS.ORIG_AUTHORITY] = origMeta.authority;
  if (origMeta.method) outboundHeaders[FROWN_HEADERS.ORIG_METHOD] = origMeta.method;
  if (origMeta.path) outboundHeaders[FROWN_HEADERS.ORIG_PATH] = origMeta.path;

  // Forward deterministic test override headers; Core API strictly rejects/ignores them
  // on fd_sec_live_* keys and emits TEST_OVERRIDE_REJECTED_ON_LIVE.
  const keyInfo = parseApiKeyPrefix(secretKey);
  if (options.testOptions?.forceVerdict) {
    const parsedVerdict = FrownVerdictSchema.safeParse(options.testOptions.forceVerdict);
    if (parsedVerdict.success) {
      outboundHeaders['X-FD-Test-Verdict'] = parsedVerdict.data;
    }
  }
  if (
    typeof options.testOptions?.forceScore === 'number' &&
    Number.isFinite(options.testOptions.forceScore)
  ) {
    const clampedScore = Math.max(0, Math.min(100, Math.round(options.testOptions.forceScore)));
    outboundHeaders['X-FD-Test-Score'] = String(clampedScore);
  }

  const honeypotFilled =
    typeof options.honeypotValue === 'string' && options.honeypotValue.trim().length > 0;

  let body: string;
  try {
    body = JSON.stringify({
      triggerType: options.triggerType,
      token: fdToken,
      deviceId: fdDid,
      eventCtx: fdEventCtx,
      transientPiiHashes,
      context: options.context,
      honeypotFilled,
      keyEnvHint: keyInfo?.env,
    });
  } catch {
    return buildDegradedDecision(options, fdDid, 'SDK_NETWORK_ERROR');
  }

  const controller = new AbortController();
  let timeoutRejectTimer: ReturnType<typeof setTimeout> | undefined;
  const abortTimer = setTimeout(() => controller.abort(), timeoutMs);
  const timeoutPromise = new Promise<never>((_, reject) => {
    timeoutRejectTimer = setTimeout(() => {
      const err = new Error('The operation was aborted due to timeout');
      err.name = 'AbortError';
      reject(err);
    }, timeoutMs);
  });

  try {
    const res = await Promise.race([
      fetchFn(`${endpoint}/v1/verify`, {
        method: 'POST',
        headers: outboundHeaders,
        body,
        signal: controller.signal,
      }),
      timeoutPromise,
    ]);

    if (!res.ok) {
      return buildDegradedDecision(options, fdDid, 'SDK_UPSTREAM_ERROR');
    }

    const contentType = res.headers?.get?.('content-type')?.toLowerCase() ?? '';
    if (!contentType.includes('application/json') && !contentType.includes('+json')) {
      return buildDegradedDecision(options, fdDid, 'SDK_MALFORMED_RESPONSE');
    }

    let rawJson: unknown;
    try {
      rawJson = await res.json();
    } catch {
      return buildDegradedDecision(options, fdDid, 'SDK_MALFORMED_RESPONSE');
    }

    const parsed = FrownDecisionSchema.safeParse(rawJson);
    if (!parsed.success) {
      return buildDegradedDecision(options, fdDid, 'SDK_MALFORMED_RESPONSE');
    }
    return parsed.data;
  } catch (err) {
    const isAbort =
      err instanceof Error && (err.name === 'AbortError' || err.message.includes('abort'));
    return buildDegradedDecision(
      options,
      fdDid,
      isAbort ? 'SDK_TIMEOUT' : 'SDK_NETWORK_ERROR'
    );
  } finally {
    clearTimeout(abortTimer);
    if (timeoutRejectTimer) clearTimeout(timeoutRejectTimer);
  }
}

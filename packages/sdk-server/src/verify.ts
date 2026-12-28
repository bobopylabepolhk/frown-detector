import {
  FrownDecisionSchema,
  FrownVerdictSchema,
  parseApiKeyPrefix,
  type CoverageGap,
  type FrownDecision,
} from '@frown-detector/shared-types';
import { generateDecisionId, hmacSha256Hex } from '@frown-detector/shared-types/crypto';
import { hashTransientPii } from './pii.js';
import type {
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

/**
 * Verifies an incoming HTTP request against the Frown Detector Core API (`/v1/verify`).
 *
 * - Reads `FROWN_DETECTOR_SECRET_KEY` from `process.env` when `options.secretKey` is omitted.
 * - Accepts Web `Request` / `Headers` or plain Node header dictionaries.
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
  const fdDid = getHeader(headersObj, 'x-fd-did');
  const fdToken = getHeader(headersObj, 'x-fd-token');
  const fdEventCtx = getHeader(headersObj, 'x-fd-event-ctx');
  const userAgent = getHeader(headersObj, 'user-agent');
  const secChUa = getHeader(headersObj, 'sec-ch-ua');
  const secChUaPlatform = getHeader(headersObj, 'sec-ch-ua-platform');
  const acceptLanguage = getHeader(headersObj, 'accept-language');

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

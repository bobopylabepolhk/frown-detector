/**
 * Service-local constants for `@frown-detector/collector-api`.
 * Cross-package domain codes, headers, verdicts, and API error codes live in
 * `@frown-detector/shared-types/constants`.
 */

/** Maximum accepted length (characters) of a single base64url `X-FD-Event-Ctx` payload. */
export const MAX_EVENT_CTX_LEN = 4096;

/** Strict unpadded RFC 4648 base64url character set pattern. */
export const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

/** Maximum recursion depth when checking parsed JSON objects for prototype-pollution keys. */
export const MAX_PROTO_CHECK_DEPTH = 8;

/** Object property keys forbidden inside untrusted client JSON payloads. */
export const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** TTL (seconds) for issued `/v1/collect` session snapshots and signed session tokens. */
export const SESSION_TTL_SEC = 1_800;

/** TTL (seconds) for single-use token replay detection markers in hot state. */
export const TOKEN_REPLAY_TTL_SEC = 600;

/** TTL (seconds) for signed `passToken`s authorizing conversion pixel firing. */
export const PASS_TOKEN_TTL_SEC = 300;

/** Default fallback PoW difficulty (leading zero bits) when a step-up node omits `bits`. */
export const DEFAULT_STEPUP_POW_BITS = 18;

/** Maximum allowed `elapsedMs` value in `X-FD-Event-Ctx` (24 hours). */
export const MAX_EVENT_CTX_ELAPSED_MS = 86_400_000;

/**
 * Fallback risk scores used on `/v1/challenge/resume` when evaluating the resumed branch.
 */
export const STEPUP_RESUME_SCORES = {
  /** Verified human passed step-up verification. */
  PASSED: 0,
  /** Step-up verification failed or timed out. */
  FAILED: 75,
} as const;

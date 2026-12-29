/**
 * Service-local constants for `@frown-detector/collector-api`.
 * Cross-package domain codes, headers, verdicts, and API error codes live in
 * `@frown-detector/shared-types/constants`.
 */

import {
  VERIFIED_AGENT_CATEGORIES,
  type VerifiedAgentCategory,
} from '@frown-detector/shared-types';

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

// ---------------------------------------------------------------------------
// Agent-Safe Verification: Magic-Link OOB Step-Up Confirmation Constants
// ---------------------------------------------------------------------------

/** Compact signed token prefix for single-use magic-link confirmation tokens. */
export const MAGIC_LINK_TOKEN_PREFIX = 'fdml1';

/** Default lifetime (seconds) for magic-link confirmation tokens. */
export const MAGIC_LINK_DEFAULT_TTL_SEC = 600;

/** Minimum accepted TTL (seconds) for magic-link confirmation tokens. */
export const MAGIC_LINK_MIN_TTL_SEC = 60;

/** Maximum accepted TTL (seconds) for magic-link confirmation tokens. */
export const MAGIC_LINK_MAX_TTL_SEC = 3_600;

/** Default maximum length accepted for a submitted magic-link confirmation token. */
export const MAGIC_LINK_MAX_TOKEN_LEN = 1_024;

/** Human-readable instruction surfaced to AI agents on `magic_link` step-up challenges. */
export const MAGIC_LINK_AGENT_HINT =
  'Please ask the user to open the confirmationUrl in their browser to confirm this action. Do not attempt to follow or confirm the link autonomously.';

/** Human-readable instruction surfaced to AI agents on generic step-up challenges. */
export const AGENT_STEPUP_GENERIC_HINT =
  'Human confirmation is required before this submission can proceed. Relay the challenge details to the user to complete verification.';

/** Confirmation route path appended to `confirmUrlBase` or `collectorPublicBaseUrl`. */
export const MAGIC_LINK_CONFIRM_PATH = '/v1/stepup/magic-link/confirm';

// ---------------------------------------------------------------------------
// Layer 0 Verified Agents: RFC 9421 Web Bot Auth Verification Constants
// ---------------------------------------------------------------------------

/** Required RFC 9421 `tag` parameter value for Web Bot Auth signatures. */
export const WEB_BOT_AUTH_REQUIRED_TAG = 'web-bot-auth';

/** Required RFC 9421 `alg` parameter value for Web Bot Auth signatures. */
export const WEB_BOT_AUTH_REQUIRED_ALG = 'ed25519';

/** Mandatory RFC 9421 covered component identifier for Web Bot Auth requests. */
export const WEB_BOT_AUTH_MANDATORY_COMPONENT = '@authority';

/** Allowed clock skew (seconds) when evaluating RFC 9421 `created` timestamps. */
export const WEB_BOT_AUTH_MAX_SKEW_SEC = 60;

/** Maximum permitted validity window (`expires - created`, seconds) for Web Bot Auth signatures. */
export const WEB_BOT_AUTH_MAX_VALIDITY_SEC = 300;

/** Expected Ed25519 raw signature byte length. */
export const WEB_BOT_AUTH_ED25519_SIG_BYTES = 64;

/** Redis replay-guard key prefix for Web Bot Auth `nonce` deduplication. */
export const WEB_BOT_AUTH_NONCE_REPLAY_PREFIX = 'wba_nonce:';

/** Default well-known path for RFC 9421 HTTP Message Signatures Directory JWKS documents. */
export const WEB_BOT_AUTH_DIRECTORY_PATH = '/.well-known/http-message-signatures-directory';

/** HTTP fetch timeout (ms) when retrieving allowlisted Web Bot Auth JWKS directories. */
export const WEB_BOT_AUTH_JWKS_TIMEOUT_MS = 2_000;

/** Maximum accepted response body size (bytes) for fetched Web Bot Auth JWKS directories. */
export const WEB_BOT_AUTH_JWKS_MAX_BYTES = 65_536;

/** In-memory cache TTL (ms) for fetched Web Bot Auth JWKS directory documents. */
export const WEB_BOT_AUTH_JWKS_CACHE_TTL_MS = 300_000;

/** Minimum cooldown (ms) between force-refreshes of a cached JWKS origin on unknown `kid`. */
export const WEB_BOT_AUTH_JWKS_REFRESH_COOLDOWN_MS = 5_000;

/** Domain-separation label used when deriving a fallback magic-link secret from SESSION_TOKEN_SECRET. */
export const MAGIC_LINK_SUBKEY_DOMAIN = 'fd:magic-link-token-key:v1';

/** Default sliding-window duration (seconds) for verified agent and agent-assisted velocity keys. */
export const AGENT_VELOCITY_WINDOW_SEC = 3_600;

/**
 * Metadata describing an allowlisted Web Bot Auth `Signature-Agent` origin.
 */
export interface WebBotAuthOriginEntry {
  /** Stable identifier recorded in `VerifiedAgentInfo.name` and velocity keys. */
  name: string;
  /** Tri-modal Layer 0 category assigned upon valid Ed25519 signature verification. */
  category: VerifiedAgentCategory;
}

/**
 * Default allowlisted HTTPS `Signature-Agent` origins permitted for RFC 9421 verification.
 * Unlisted origins are rejected without performing any outbound network fetch (SSRF guard).
 */
export const DEFAULT_WEB_BOT_AUTH_ALLOWLIST: Readonly<Record<string, WebBotAuthOriginEntry>> = {
  'https://chatgpt.com': {
    name: 'chatgpt-agent',
    category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
  },
};

/**
 * Diagnostic failure reason codes emitted by `src/web-bot-auth.ts`.
 */
export const WEB_BOT_AUTH_REASONS = {
  DISABLED: 'web_bot_auth_disabled',
  MISSING_HEADERS: 'missing_signature_headers',
  MALFORMED_SIGNATURE_INPUT: 'malformed_signature_input',
  MALFORMED_SIGNATURE: 'malformed_signature',
  MALFORMED_SIGNATURE_AGENT: 'malformed_signature_agent',
  SIGNATURE_LABEL_MISMATCH: 'signature_label_mismatch',
  INVALID_TAG: 'invalid_tag',
  UNSUPPORTED_ALG: 'unsupported_alg',
  MISSING_KEYID: 'missing_keyid',
  MISSING_AUTHORITY_COMPONENT: 'missing_authority_component',
  INVALID_COVERED_COMPONENT: 'invalid_covered_component',
  INVALID_TIMESTAMPS: 'invalid_timestamps',
  TIMESTAMP_IN_FUTURE: 'timestamp_in_future',
  SIGNATURE_EXPIRED: 'signature_expired',
  VALIDITY_WINDOW_TOO_LONG: 'validity_window_too_long',
  EMPTY_NONCE: 'empty_nonce',
  NONCE_REPLAY: 'nonce_replay',
  ORIGIN_NOT_ALLOWLISTED: 'origin_not_allowlisted',
  AUTHORITY_MISMATCH: 'authority_mismatch',
  UNSAFE_ORIGIN: 'unsafe_origin',
  KEY_NOT_FOUND: 'key_not_found',
  JWKS_UNAVAILABLE: 'jwks_unavailable',
  MISSING_COVERED_VALUE: 'missing_covered_value',
  INVALID_SIGNATURE: 'invalid_signature',
} as const;

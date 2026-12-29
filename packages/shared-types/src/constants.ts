// Browser-safe domain, protocol, and API contract constants — MUST NOT import node:* built-ins.

/**
 * Coverage gaps indicating missing or unavailable telemetry during an evaluation.
 * Unknown telemetry must never be silently treated as safe.
 */
export const COVERAGE_GAPS = {
  /** Dedicated Blob Worker could not be created (e.g., strict CSP `worker-src 'none'`). */
  WORKER_UNAVAILABLE: 'worker_unavailable',
  /** iOS Safari gates `DeviceMotionEvent` behind `requestPermission()`; absence is expected. */
  IOS_MOTION_GATED: 'ios_motion_gated',
  /** WebRTC ICE/STUN probe was disabled or yielded no candidates. */
  WEBRTC_DISABLED: 'webrtc_disabled',
  /** Client-side script/token was missing or stripped on a protected submission. */
  SCRIPT_BLOCKED: 'script_blocked',
  /** Request arrived without Go TLS Ingress JA4 metadata. */
  INGRESS_JA4_MISSING: 'ingress_ja4_missing',
  /** Hot-state Redis/Valkey store was unreachable during evaluation. */
  REDIS_DOWN: 'redis_down',
  /** Client Proof-of-Work solver exceeded its time budget. */
  POW_TIMED_OUT: 'pow_timed_out',
} as const;

/**
 * Project failure-mode policies when client tokens or dependencies are unavailable.
 */
export const FAIL_MODES = {
  /** Allow submissions with reduced confidence and `script_blocked` gap when token is missing. */
  FAIL_OPEN: 'fail_open',
  /** Penalize missing tokens (`SCRIPT_STRIPPED_MISSING`) and block pixel firing by default. */
  FAIL_CLOSED: 'fail_closed',
} as const;

/**
 * Final decision verdicts returned by the Flow Engine and `POST /v1/verify`.
 */
export const FROWN_VERDICTS = {
  /** Session passed verification; conversion pixels may fire with signed `passToken`. */
  ALLOW: 'allow',
  /** Gray-zone or high-CPA request requires async step-up verification before decision. */
  CHALLENGE: 'challenge',
  /** Forward lead to client CRM quarantine stage tagged with `fd_did_*`/`fd_dec_*`; no pixel. */
  QUARANTINE_CRM: 'quarantine_crm',
  /** Return fake HTTP 200 success with zero oracle, zero CRM write, and no pixel. */
  SHADOWBAN: 'shadowban',
  /** Delay / burn attacker compute resources before applying shadowban. */
  TARPIT: 'tarpit',
} as const;

/**
 * Trigger context identifying which funnel action initiated evaluation.
 */
export const TRIGGER_TYPES = {
  /** Initial visitor page-load challenge/collect handshake. */
  PAGE_LOAD: 'page_load',
  /** Lead or signup form submission. */
  FORM_SUBMIT: 'form_submit',
  /** High-intent CTA click (`tel:`, `wa.me`, `t.me`). */
  CTA_CLICK: 'cta_click',
  /** Interactive quiz progression or final step. */
  QUIZ_STEP: 'quiz_step',
  /** Server-to-server inbound webhook from Tilda/Marquiz/Bitrix/custom forms. */
  WEBHOOK_INBOUND: 'webhook_inbound',
  /** Custom protected API endpoint check. */
  API_CHECK: 'api_check',
} as const;

/**
 * Network ASN classifications assigned by the RU Go TLS Ingress MMDB lookup.
 */
export const ASN_TYPES = {
  /** Cloud, VPS, or hosting provider network. */
  DATACENTER: 'datacenter',
  /** Consumer broadband ISP. */
  RESIDENTIAL: 'residential',
  /** Shared carrier-grade NAT mobile carrier (MTS, MegaFon, Beeline, Tele2). Protected from IP-only bans. */
  MOBILE_CGNAT: 'mobile_cgnat',
  /** Enterprise / office network. */
  CORPORATE: 'corporate',
  /** University / academic network. */
  EDUCATION: 'education',
  /** Unclassified or missing ASN metadata. */
  UNKNOWN: 'unknown',
} as const;

/**
 * Lowercase HTTP request header names used across Frown Detector browser/server contracts.
 */
export const FROWN_HEADERS = {
  /** Signed session token issued by `/v1/collect`. */
  TOKEN: 'x-fd-token',
  /** Persistent Frown Detector device identifier (`fd_did_*`). */
  DEVICE_ID: 'x-fd-did',
  /** Base64url-encoded additive event context (`elapsedMs`, honeypot, trap, attribution). */
  EVENT_CTX: 'x-fd-event-ctx',
  /** Standard HTTP User-Agent header. */
  USER_AGENT: 'user-agent',
  /** RFC 9421 Web Bot Auth cryptographic signature header. */
  SIGNATURE: 'signature',
  /** RFC 9421 Web Bot Auth signature parameters/input header. */
  SIGNATURE_INPUT: 'signature-input',
  /** RFC 9421 Web Bot Auth agent directory identity header. */
  SIGNATURE_AGENT: 'signature-agent',
  /** Forwarded original request authority (`Host` / `:authority`) for RFC 9421 verification. */
  ORIG_AUTHORITY: 'x-fd-orig-authority',
  /** Forwarded original HTTP method for RFC 9421 verification. */
  ORIG_METHOD: 'x-fd-orig-method',
  /** Forwarded original request path for RFC 9421 verification. */
  ORIG_PATH: 'x-fd-orig-path',
} as const;

/**
 * Tri-modal Layer 0 verified bot/agent categories (search/GEO crawlers, ad verifiers, and user-action agents).
 */
export const VERIFIED_AGENT_CATEGORIES = {
  /** Traditional search engine indexer (e.g., YandexBot, Googlebot). */
  SEARCH_CRAWLER: 'search_crawler',
  /** AI / GEO citation and retrieval crawler (e.g., GPTBot, PerplexityBot, YandexAI). */
  GEO_CRAWLER: 'geo_crawler',
  /** On-demand user-initiated URL fetcher (e.g., ChatGPT-User, Claude-User). */
  USER_FETCHER: 'user_fetcher',
  /** Autonomous or delegated agent acting on a real user's behalf (WebMCP / MCP / browser agent). */
  USER_ACTION_AGENT: 'user_action_agent',
  /** Ad-network landing-page moderation / quality verifier (e.g., Yandex Direct verifier). */
  AD_VERIFIER: 'ad_verifier',
} as const;

/**
 * Verification method used to cryptographically or authoritatively confirm Layer 0 agent identity.
 */
export const VERIFIED_AGENT_METHODS = {
  /** RFC 9421 HTTP Message Signatures (Ed25519 Web Bot Auth). */
  WEB_BOT_AUTH: 'web_bot_auth',
  /** Forward-Confirmed Reverse DNS verification at RU Go TLS Ingress. */
  FCRDNS: 'fcrdns',
  /** Official published provider CIDR IP feed match at RU Go TLS Ingress. */
  CIDR_FEED: 'cidr_feed',
} as const;

/**
 * Request origination channel for human vs. agent-assisted submissions (Browser, WebMCP, MCP).
 */
export const AGENT_CHANNELS = {
  /** Standard interactive browser session. */
  BROWSER: 'browser',
  /** Browser-native WebMCP tool invocation. */
  WEBMCP: 'webmcp',
  /** Server-side Streamable HTTP Model Context Protocol (MCP) invocation. */
  MCP: 'mcp',
} as const;

/**
 * Audit markers recorded in Flow Engine directives or telemetry for verified-agent & crawler safety guards.
 */
export const FLOW_AUDIT_MARKERS = {
  /** Emitted when `mask_or_swap_dom` is hard no-oped for `search_crawler` | `geo_crawler` | `ad_verifier`. */
  CRAWLER_DOM_MASK_SUPPRESSED: 'crawler_dom_mask_suppressed',
} as const;

/**
 * Maximum capped additive risk score applied **per signal** when `DEC_HONEYPOT_FILLED` or
 * `DEC_HIDDEN_LINK_TRAP` fires for a cryptographically verified `user_action_agent`
 * (hard floor suppressed; forensics preserved). Triggering both yields `2 * 25 = 50`
 * (gray-zone step-up band, strictly below the 85/90 hard floors).
 */
export const DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP = 25 as const;

/**
 * Key signal and reason-code identifiers referenced directly by API routes and guards.
 */
export const SIGNAL_IDS = {
  /** Single-use PoW nonce or session token was replayed more than once. */
  POW_TOKEN_REPLAY: 'POW_TOKEN_REPLAY',
  /** Submitted PoW or session token failed verification or was invalid. */
  POW_INVALID_OR_MISSING: 'POW_INVALID_OR_MISSING',
  /** Protected endpoint received no token under `fail_closed` policy. */
  SCRIPT_STRIPPED_MISSING: 'SCRIPT_STRIPPED_MISSING',
  /** Autofill-safe hidden honeypot input was populated. */
  DEC_HONEYPOT_FILLED: 'DEC_HONEYPOT_FILLED',
  /** Hidden trap link/anchor was clicked. */
  DEC_HIDDEN_LINK_TRAP: 'DEC_HIDDEN_LINK_TRAP',
} as const;

/**
 * Reason codes emitted exclusively when resuming or expiring async step-up challenges.
 */
export const STEPUP_REASON_CODES = {
  /** Pending step-up token exceeded its Redis TTL before completion. */
  TIMEOUT: 'STEPUP_TIMEOUT',
  /** Step-up provider rejected the submitted proof/OTP/captcha response. */
  VERIFICATION_FAILED: 'STEPUP_VERIFICATION_FAILED',
} as const;

/**
 * Supported interactive step-up challenge provider types.
 */
export const STEPUP_PROVIDERS = {
  POW: 'pow',
  SMARTCAPTCHA: 'smartcaptcha',
  MICRO_UX: 'micro_ux',
  FLASHCALL_SMS: 'flashcall_sms',
  TELEGRAM_DEEPLINK: 'telegram_deeplink',
  /** Out-of-band human confirmation magic-link for agent-assisted sessions. */
  MAGIC_LINK: 'magic_link',
} as const;

/**
 * Configured tenant credential provider identifiers for step-up integrations.
 */
export const STEPUP_CONFIG_PROVIDERS = {
  SMARTCAPTCHA: 'smartcaptcha',
  FLASHCALL_ZVONOK: 'flashcall_zvonok',
  FLASHCALL_UCALLER: 'flashcall_ucaller',
  SMS_RU: 'sms_ru',
  TELEGRAM_BOT: 'telegram_bot',
  /** Out-of-band human confirmation magic-link configuration for agent-assisted sessions. */
  MAGIC_LINK: 'magic_link',
} as const;

/**
 * Named Flow Builder node-type identifiers for async step-up challenge stages.
 * (Named `STEPUP_NODE_TYPE_MAP` to avoid colliding with the `STEPUP_NODE_TYPES` tuple in `flow-dsl.ts`.)
 */
export const STEPUP_NODE_TYPE_MAP = {
  SMARTCAPTCHA: 'challenge_smartcaptcha',
  FLASHCALL_SMS: 'challenge_flashcall_sms',
  MICRO_UX: 'challenge_micro_ux',
  POW: 'challenge_pow',
  TELEGRAM_DEEPLINK: 'challenge_telegram_deeplink',
  /** Out-of-band human confirmation magic-link challenge node for agent-assisted sessions. */
  MAGIC_LINK: 'challenge_magic_link',
} as const;

/**
 * Standardized API error codes returned in `{ error: ... }` JSON payloads.
 * Import these constants instead of duplicating raw error strings across route handlers.
 */
export const API_ERROR_CODES = {
  /** HTTP 400 — Request body failed Zod schema validation. */
  INVALID_PAYLOAD: 'INVALID_PAYLOAD',
  /** HTTP 409 — Challenge nonce was missing, expired, or already consumed (replay attempt). */
  NONCE_REPLAY_OR_INVALID: 'NONCE_REPLAY_OR_INVALID',
  /** HTTP 409 — Pending step-up token does not exist, expired, or was already atomically consumed. */
  PENDING_NOT_FOUND_OR_CONSUMED: 'PENDING_NOT_FOUND_OR_CONSUMED',
  /** HTTP 403 — Caller lacks tenant/project ownership or required RBAC permission. */
  FORBIDDEN: 'FORBIDDEN',
  /** HTTP 404 — Tenant slug/ID not found or not active. */
  TENANT_NOT_FOUND: 'TENANT_NOT_FOUND',
  /** HTTP 404 — Tenant has no enabled Telegram bot step-up configuration. */
  TELEGRAM_NOT_CONFIGURED: 'TELEGRAM_NOT_CONFIGURED',
  /** HTTP 401 — Inbound webhook secret did not match the configured secret. */
  INVALID_WEBHOOK_SECRET: 'INVALID_WEBHOOK_SECRET',
  /** HTTP 404 — Referenced project ID does not exist. */
  PROJECT_NOT_FOUND: 'PROJECT_NOT_FOUND',
  /** HTTP 400/409 — Magic-link OOB confirmation token was missing, expired, invalid, or already consumed. */
  INVALID_MAGIC_LINK_TOKEN: 'INVALID_MAGIC_LINK_TOKEN',
  /** HTTP 429 — Verified agent or agent-assisted session exceeded its stricter velocity limit. */
  AGENT_RATE_LIMITED: 'AGENT_RATE_LIMITED',
  /** HTTP 401 — RFC 9421 Web Bot Auth signature header verification failed. */
  INVALID_WEB_BOT_AUTH: 'INVALID_WEB_BOT_AUTH',
} as const;

/**
 * Standardized diagnostic reason strings returned in non-error JSON fields (e.g. `{ reason }`).
 */
export const API_REASON_DESCRIPTIONS = {
  /** Pending step-up token was missing, expired, or already consumed before callback arrived. */
  NOT_FOUND_OR_CONSUMED: 'not_found_or_consumed',
  /** PoW submission did not match the JA4 or User-Agent hash bound to the issued nonce. */
  BINDING_MISMATCH: 'binding_mismatch',
  /** Pending step-up challenge resumed cleanly. */
  RESUMED: 'resumed',
  /** RFC 9421 Web Bot Auth signature verification did not pass. */
  WEB_BOT_AUTH_INVALID: 'web_bot_auth_invalid',
  /** Magic-link confirmation token was missing, expired, or already consumed. */
  MAGIC_LINK_EXPIRED_OR_CONSUMED: 'magic_link_expired_or_consumed',
} as const;

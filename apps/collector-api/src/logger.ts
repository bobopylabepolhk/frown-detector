import type { FastifyBaseLogger, FastifyLoggerOptions, FastifyRequest } from 'fastify';

// ---------------------------------------------------------------------------
// Zero-PII Logging & Redaction (Strict Zero-PII Pass-Through / 152-FZ)
//
// Strictly guarantees request bodies, authorization headers, cookies,
// X-FD-Transient-IP, phone numbers, emails, names, and raw form payloads
// are NEVER emitted into application logs or audit events.
// ---------------------------------------------------------------------------

const FORBIDDEN_LOG_KEYS = new Set([
  'body',
  'rawbody',
  'payload',
  'rawpayload',
  'fields',
  'authorization',
  'cookie',
  'set-cookie',
  'x-fd-key',
  'x-fd-secret',
  'x-fd-token',
  'x-fd-transient-ip',
  'transientip',
  'transientpii',
  'phone',
  'phonenumber',
  'phone_number',
  'mobile',
  'tel',
  'email',
  'name',
  'fullname',
  'full_name',
  'firstname',
  'first_name',
  'lastname',
  'last_name',
  'fio',
  'password',
  'passwordhash',
  'password_hash',
  'secret',
  'signingsecret',
  'signing_secret',
  'token',
  'passtoken',
  'pass_token',
  'sessiontoken',
  'session_token',
  'smarttoken',
  'smart_token',
  'pendingtoken',
  'pending_token',
  'code',
  'otp',
  'ip',
  'remoteaddress',
  'remote_address',
]);

const EMAIL_SCRUB_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
// Matches +7/7/8 prefixed RU mobile and landline numbers (11 digits total)
const RU_PHONE_SCRUB_RE =
  /(?:\+7|(?<![A-Za-z0-9_])[78])[\s()-]*\d{3}[\s()-]*\d{3}[\s()-]*\d{2}[\s()-]*\d{2}(?!\d)/g;
// Matches unprefixed 10-digit RU mobile/landline numbers (e.g., 9015550199, (495) 555-01-99)
const RU_PHONE_10_SCRUB_RE =
  /(?<![A-Za-z0-9_])\(?[3489]\d{2}\)?[\s()-]*\d{3}[\s()-]*\d{2}[\s()-]*\d{2}(?!\d)/g;
// Matches general international E.164 phone numbers (+CC...)
const E164_PHONE_SCRUB_RE = /\+[1-9]\d{7,14}\b/g;
// Matches IPv4 addresses (e.g., 203.0.113.77)
const IPV4_SCRUB_RE =
  /(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)/g;
const API_KEY_SCRUB_RE = /fd_(?:pub|sec)_(?:live|test)_[0-9A-Za-z]{8,64}/g;
// Matches inbound / telegram webhook secret path segments in freeform text
const WEBHOOK_SECRET_PATH_RE =
  /(\/v1\/(?:inbound|webhooks\/telegram)\/[^/\s"']+\/)[^/\s?"']+/g;
// Matches key=value or key: value PII assignments in freeform strings
const PII_KV_SCRUB_RE =
  /\b(name|full_?name|first_?name|last_?name|fio|client|customer|lead)\s*([:=])\s*("[^"]*"|'[^']*'|[^\s,;]+)/gi;

const SAFE_HEADER_ALLOWLIST = new Set([
  'host',
  'user-agent',
  'origin',
  'content-type',
  'content-length',
  'x-request-id',
  'x-fd-edge-ts',
  'x-fd-asn',
  'x-fd-asn-type',
  'x-fd-geo-cc',
  'x-fd-geo-region',
]);

export function scrubPiiText(input: string): string {
  return input
    .replace(WEBHOOK_SECRET_PATH_RE, '$1[REDACTED]')
    .replace(EMAIL_SCRUB_RE, '[REDACTED_EMAIL]')
    .replace(RU_PHONE_SCRUB_RE, '[REDACTED_PHONE]')
    .replace(RU_PHONE_10_SCRUB_RE, '[REDACTED_PHONE]')
    .replace(E164_PHONE_SCRUB_RE, '[REDACTED_PHONE]')
    .replace(IPV4_SCRUB_RE, '[REDACTED_IP]')
    .replace(API_KEY_SCRUB_RE, '[REDACTED_API_KEY]')
    .replace(PII_KV_SCRUB_RE, '$1$2[REDACTED]');
}

export function sanitizeForLog(value: unknown, depth = 0): unknown {
  if (depth > 5) return '[MAX_DEPTH]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return scrubPiiText(value);
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) {
    return value.slice(0, 50).map((item) => sanitizeForLog(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_LOG_KEYS.has(k.toLowerCase())) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeForLog(v, depth + 1);
      }
    }
    return out;
  }
  return '[UNSERIALIZABLE]';
}

function sanitizeHeaders(headers: Record<string, unknown> | undefined): Record<string, string> {
  const safe: Record<string, string> = {};
  if (!headers) return safe;
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (!SAFE_HEADER_ALLOWLIST.has(lower)) continue;
    if (typeof v === 'string') {
      safe[lower] = scrubPiiText(v);
    } else if (Array.isArray(v) && typeof v[0] === 'string') {
      safe[lower] = scrubPiiText(v[0]);
    }
  }
  return safe;
}

function stripUrlQuerySecrets(rawUrl: string): string {
  // Never log webhook secret path segments or query strings containing tokens/PII
  const qIdx = rawUrl.indexOf('?');
  const pathOnly = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
  return pathOnly
    .replace(/^(\/v1\/inbound\/[^/]+)\/[^/]+/, '$1/[REDACTED]')
    .replace(/^(\/v1\/webhooks\/telegram\/[^/]+)\/[^/]+/, '$1/[REDACTED]');
}

export function createZeroPiiLoggerOptions(
  level: string
): FastifyLoggerOptions & { redact: { paths: string[]; censor: string } } {
  return {
    level,
    redact: {
      paths: [
        'req.headers.authorization',
        'req.headers.cookie',
        'req.headers["x-fd-key"]',
        'req.headers["x-fd-secret"]',
        'req.headers["x-fd-transient-ip"]',
        'req.body',
        'body',
        'phone',
        'email',
        'name',
        'password',
        '*.authorization',
        '*.cookie',
        '*.phone',
        '*.email',
        '*.transientIp',
        '*.password',
        '*.passwordHash',
      ],
      censor: '[REDACTED]',
    },
    serializers: {
      req(req: FastifyRequest) {
        return {
          method: req.method,
          url: stripUrlQuerySecrets(req.url ?? ''),
          headers: sanitizeHeaders(req.headers as Record<string, unknown>),
        };
      },
      res(res: { statusCode: number }) {
        return {
          statusCode: res.statusCode,
        };
      },
      err(err: Error & { code?: string; statusCode?: number }) {
        return {
          type: err.name || 'Error',
          code: err.code,
          statusCode: err.statusCode,
          // Never log raw error messages: unhandled exceptions may carry freeform names/PII or JSON snippets
          message: '[REDACTED]',
          stack: '',
        };
      },
    },
  };
}

function sanitizeLogRecord(
  obj: Record<string, unknown>,
  serializers: {
    req: (req: FastifyRequest) => unknown;
    res: (res: { statusCode: number }) => unknown;
    err: (err: Error & { code?: string; statusCode?: number }) => unknown;
  }
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    const lower = k.toLowerCase();
    if (lower === 'req' && v && typeof v === 'object') {
      out[k] = serializers.req(v as FastifyRequest);
    } else if (lower === 'res' && v && typeof v === 'object') {
      out[k] = serializers.res(v as { statusCode: number });
    } else if (lower === 'err' && v && typeof v === 'object') {
      out[k] = serializers.err(v as Error & { code?: string; statusCode?: number });
    } else if (FORBIDDEN_LOG_KEYS.has(lower)) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = sanitizeForLog(v);
    }
  }
  return out;
}

/**
 * Wraps any custom FastifyBaseLogger so Zero-PII serialization, header
 * allowlisting, URL secret stripping, and message scrubbing are ALWAYS enforced
 * even when callers inject a custom loggerInstance into createApp().
 */
export function wrapZeroPiiLogger(
  inner: FastifyBaseLogger,
  level = 'info'
): FastifyBaseLogger {
  const opts = createZeroPiiLoggerOptions(level);
  const serializers = opts.serializers as {
    req: (req: FastifyRequest) => unknown;
    res: (res: { statusCode: number }) => unknown;
    err: (err: Error & { code?: string; statusCode?: number }) => unknown;
  };

  const sanitizeArgs = (args: unknown[]): unknown[] =>
    args.map((arg) => {
      if (typeof arg === 'string') return scrubPiiText(arg);
      if (arg && typeof arg === 'object' && !Array.isArray(arg)) {
        return sanitizeLogRecord(arg as Record<string, unknown>, serializers);
      }
      return sanitizeForLog(arg);
    });

  const wrapLevel =
    (fn: ((...args: unknown[]) => void) | undefined) =>
    (...args: unknown[]) => {
      if (typeof fn === 'function') {
        fn.apply(inner, sanitizeArgs(args));
      }
    };

  const wrapped = {
    get level(): string {
      return inner.level;
    },
    set level(value: string) {
      inner.level = value;
    },
    fatal: wrapLevel(inner.fatal as (...args: unknown[]) => void),
    error: wrapLevel(inner.error as (...args: unknown[]) => void),
    warn: wrapLevel(inner.warn as (...args: unknown[]) => void),
    info: wrapLevel(inner.info as (...args: unknown[]) => void),
    debug: wrapLevel(inner.debug as (...args: unknown[]) => void),
    trace: wrapLevel(inner.trace as (...args: unknown[]) => void),
    silent: wrapLevel(inner.silent as (...args: unknown[]) => void),
    child(bindings: Record<string, unknown>, options?: unknown): FastifyBaseLogger {
      const safeBindings = sanitizeLogRecord(bindings, serializers);
      const childInner = (
        inner.child as (b: Record<string, unknown>, o?: unknown) => FastifyBaseLogger
      )(safeBindings, options);
      return wrapZeroPiiLogger(childInner, inner.level ?? level);
    },
  };

  return wrapped as unknown as FastifyBaseLogger;
}

// ---------------------------------------------------------------------------
// Structured Zero-PII Audit Events
// ---------------------------------------------------------------------------

export type AuditEventType =
  | 'TEST_OVERRIDE_REJECTED_ON_LIVE'
  | 'EDGE_AUTH_REJECTED'
  | 'API_KEY_REJECTED'
  | 'ORIGIN_NOT_ALLOWED'
  | 'WEBHOOK_DISPATCH_FAILED'
  | 'ADMIN_AUTH_FAILED'
  | 'ADMIN_RBAC_DENIED'
  | 'FLOW_PUBLISHED'
  | 'FLOW_SHADOW_SET'
  | 'FLOW_ROLLBACK'
  | 'API_KEY_CREATED'
  | 'API_KEY_REVOKED'
  | 'DEVICE_LABEL_RECORDED'
  | 'GLOBAL_THREAT_TOGGLED';

export interface AuditEvent {
  event: AuditEventType;
  ts: string;
  tenantId?: string;
  projectId?: string;
  actorUserId?: string;
  decisionId?: string;
  meta?: Record<string, unknown>;
}

export type AuditSink = (event: AuditEvent) => void;

export interface AuditLogger {
  emit(
    event: AuditEventType,
    fields?: Omit<AuditEvent, 'event' | 'ts'>
  ): void;
}

export function createAuditLogger(
  logger: FastifyBaseLogger,
  sink?: AuditSink
): AuditLogger {
  return {
    emit(event, fields) {
      const record: AuditEvent = {
        event,
        ts: new Date().toISOString(),
        ...(fields?.tenantId ? { tenantId: fields.tenantId } : {}),
        ...(fields?.projectId ? { projectId: fields.projectId } : {}),
        ...(fields?.actorUserId ? { actorUserId: fields.actorUserId } : {}),
        ...(fields?.decisionId ? { decisionId: fields.decisionId } : {}),
        ...(fields?.meta ? { meta: sanitizeForLog(fields.meta) as Record<string, unknown> } : {}),
      };
      logger.warn({ audit: record }, `audit:${event}`);
      if (sink) {
        try {
          sink(record);
        } catch {
          // Audit sinks must never break request handling
        }
      }
    },
  };
}

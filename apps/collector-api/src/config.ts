export interface CollectorConfig {
  nodeEnv: string;
  host: string;
  port: number;
  logLevel: string;
  /** Shared HMAC-SHA256 secret matching Go services/tls-ingress. */
  internalEdgeHmacKey: string;
  /** Secret for signing short-lived fd_sess session tokens. */
  sessionTokenSecret: string;
  /** Secret for signing fdpt1 pixel-gate passTokens. */
  passTokenSecret: string;
  /** Secret for signing admin console HMAC session tokens. */
  adminJwtSecret: string;
  /** Platform-wide pepper exclusively for opt-in Global Threat Graph hashes. */
  globalPepper: string;
  /** Daily-rotated salt for ephemeral IP HMACs. */
  dailyIpSalt: string;
  /** Max allowed clock skew between Go ingress X-FD-Edge-Ts and Core API (ms). */
  edgeMaxSkewMs: number;
  /**
   * Explicit development-only bypass for unsigned edge requests.
   * Ignored in production (`nodeEnv === 'production'`).
   */
  devAllowUnsignedEdge: boolean;
  /** Base URL for admin forensics deep links inside outbound CRM payloads. */
  adminBaseUrl: string;
  /** Default backoff schedule (ms) for zero-PII synchronous CRM webhook retries. */
  outboundRetryDelaysMs: number[];
  /** Timeout per outbound CRM webhook HTTP attempt (ms). */
  outboundWebhookTimeoutMs: number;
  /** Admin session token lifetime in seconds. */
  adminSessionTtlSec: number;
  /** Optional external store connection strings for server.ts. */
  databaseUrl?: string;
  redisUrl?: string;
  clickhouseUrl?: string;
  clickhouseDb?: string;
  clickhouseUser?: string;
  clickhousePassword?: string;
  /** Allow InMemory stores when DB env vars are absent in non-production runs. */
  allowInMemoryFallback: boolean;
  /** Tenant HMAC peppers keyed by tenantHmacPepperRef (KMS/Vault map). */
  tenantPeppers: Record<string, string>;
  /** Fallback default pepper for tenants whose ref isn't explicitly mapped in env. */
  defaultTenantPepper: string;
  /** Webhook secrets keyed by signingSecretRef (Vault map). */
  webhookSecrets: Record<string, string>;
  /** Step-up credentials keyed by credentialsRef (Vault map). */
  stepUpCredentials: Record<string, string>;
}

export const DEFAULT_EDGE_MAX_SKEW_MS = 5_000;
export const DEFAULT_OUTBOUND_RETRY_DELAYS_MS: readonly number[] = [200, 800, 2_000];
export const DEFAULT_OUTBOUND_TIMEOUT_MS = 3_000;
export const DEFAULT_ADMIN_SESSION_TTL_SEC = 12 * 3_600; // 12h

function parseBool(value: string | undefined, fallback = false): boolean {
  if (value === undefined) return fallback;
  const norm = value.trim().toLowerCase();
  if (norm === 'true' || norm === '1' || norm === 'yes') return true;
  if (norm === 'false' || norm === '0' || norm === 'no') return false;
  return fallback;
}

function parseIntOr(value: string | undefined, fallback: number): number {
  if (value === undefined || value.trim() === '') return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function parseJsonMap(value: string | undefined): Record<string, string> {
  if (!value) return {};
  try {
    const parsed = JSON.parse(value) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof v === 'string') out[k] = v;
    }
    return out;
  } catch {
    return {};
  }
}

function parseRetryDelays(value: string | undefined): number[] {
  if (!value) return [...DEFAULT_OUTBOUND_RETRY_DELAYS_MS];
  const parts = value
    .split(',')
    .map((p) => Number.parseInt(p.trim(), 10))
    .filter((n) => Number.isFinite(n) && n >= 0);
  return parts.length > 0 ? parts.slice(0, 5) : [...DEFAULT_OUTBOUND_RETRY_DELAYS_MS];
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): CollectorConfig {
  const nodeEnv = env.NODE_ENV ?? 'development';
  const isProd = nodeEnv.trim().toLowerCase() === 'production';

  const requireSecret = (name: string, devFallback: string): string => {
    const val = env[name]?.trim();
    if (val) return val;
    if (isProd) {
      throw new Error(`Missing required production environment variable: ${name}`);
    }
    return devFallback;
  };

  return {
    nodeEnv,
    host: env.HOST ?? '0.0.0.0',
    port: parseIntOr(env.PORT, 4000),
    logLevel: env.LOG_LEVEL ?? (isProd ? 'info' : 'debug'),
    internalEdgeHmacKey: requireSecret(
      'INTERNAL_EDGE_HMAC_KEY',
      'dev-internal-edge-hmac-key-change-me'
    ),
    sessionTokenSecret: requireSecret(
      'SESSION_TOKEN_SECRET',
      'dev-session-token-secret-change-me'
    ),
    passTokenSecret: requireSecret(
      'PASS_TOKEN_SECRET',
      'dev-pass-token-secret-change-me'
    ),
    adminJwtSecret: requireSecret(
      'ADMIN_JWT_SECRET',
      'dev-admin-jwt-secret-change-me'
    ),
    globalPepper: requireSecret(
      'GLOBAL_PEPPER',
      'dev-global-threat-pepper-change-me'
    ),
    dailyIpSalt: requireSecret(
      'DAILY_IP_SALT',
      'dev-daily-ip-salt-change-me'
    ),
    edgeMaxSkewMs: Math.max(500, parseIntOr(env.EDGE_MAX_SKEW_MS, DEFAULT_EDGE_MAX_SKEW_MS)),
    devAllowUnsignedEdge: isProd ? false : parseBool(env.DEV_ALLOW_UNSIGNED_EDGE, false),
    adminBaseUrl: (env.ADMIN_BASE_URL ?? 'https://admin.frown-detector.ru').replace(/\/+$/, ''),
    outboundRetryDelaysMs: parseRetryDelays(env.OUTBOUND_RETRY_DELAYS_MS),
    outboundWebhookTimeoutMs: Math.max(
      250,
      parseIntOr(env.OUTBOUND_WEBHOOK_TIMEOUT_MS, DEFAULT_OUTBOUND_TIMEOUT_MS)
    ),
    adminSessionTtlSec: Math.max(
      300,
      parseIntOr(env.ADMIN_SESSION_TTL_SEC, DEFAULT_ADMIN_SESSION_TTL_SEC)
    ),
    databaseUrl: env.DATABASE_URL?.trim() || undefined,
    redisUrl: env.REDIS_URL?.trim() || undefined,
    clickhouseUrl: env.CLICKHOUSE_URL?.trim() || undefined,
    clickhouseDb: env.CLICKHOUSE_DB?.trim() || 'frown_detector',
    clickhouseUser: env.CLICKHOUSE_USER?.trim() || undefined,
    clickhousePassword: env.CLICKHOUSE_PASSWORD?.trim() || undefined,
    allowInMemoryFallback: isProd ? false : parseBool(env.ALLOW_IN_MEMORY_FALLBACK, true),
    tenantPeppers: parseJsonMap(env.TENANT_PEPPERS_JSON),
    defaultTenantPepper: requireSecret(
      'DEFAULT_TENANT_PEPPER',
      'dev-default-tenant-pepper-change-me'
    ),
    webhookSecrets: parseJsonMap(env.WEBHOOK_SECRETS_JSON),
    stepUpCredentials: parseJsonMap(env.STEPUP_CREDENTIALS_JSON),
  };
}

export function resolveTenantPepper(config: CollectorConfig, ref: string): string {
  return config.tenantPeppers[ref] ?? config.defaultTenantPepper;
}

export function resolveWebhookSecret(config: CollectorConfig, ref: string): string | undefined {
  if (config.webhookSecrets[ref]) return config.webhookSecrets[ref];
  // Allow literal env-prefixed secrets in dev/test (e.g., "env:MY_SECRET")
  if (ref.startsWith('env:')) {
    const envName = ref.slice(4);
    const val = process.env[envName];
    if (val) return val;
  }
  return undefined;
}

export function resolveStepUpCredential(config: CollectorConfig, ref: string): string | undefined {
  if (config.stepUpCredentials[ref]) return config.stepUpCredentials[ref];
  if (ref.startsWith('env:')) {
    const envName = ref.slice(4);
    const val = process.env[envName];
    if (val) return val;
  }
  return undefined;
}

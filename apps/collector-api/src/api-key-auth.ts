import type { FastifyReply, FastifyRequest } from 'fastify';
import {
  FrownVerdictSchema,
  isValidApiKeyFormat,
  parseApiKeyPrefix,
  type ApiKeyRecord,
  type ApiKeyType,
  type ControlPlaneStore,
  type FrownVerdict,
  type ProjectRecord,
  type TenantRecord,
} from '@frown-detector/shared-types';
import { sha256Hex } from '@frown-detector/shared-types/crypto';
import type { AuditLogger } from './logger.js';

export interface AuthenticatedApiContext {
  apiKey: ApiKeyRecord;
  project: ProjectRecord;
  tenant: TenantRecord;
}

const apiAuthStore = new WeakMap<FastifyRequest, AuthenticatedApiContext>();

export function getApiAuth(request: FastifyRequest): AuthenticatedApiContext | undefined {
  return apiAuthStore.get(request);
}

function readHeader(request: FastifyRequest, name: string): string | undefined {
  const val = request.headers[name];
  if (typeof val === 'string') {
    const t = val.trim();
    return t.length > 0 ? t : undefined;
  }
  if (Array.isArray(val) && typeof val[0] === 'string') {
    const t = val[0].trim();
    return t.length > 0 ? t : undefined;
  }
  return undefined;
}

function extractRawApiKey(request: FastifyRequest): string | undefined {
  const auth = readHeader(request, 'authorization');
  if (auth && auth.toLowerCase().startsWith('bearer ')) {
    const token = auth.slice(7).trim();
    if (token) return token;
  }
  const direct = readHeader(request, 'x-fd-key');
  if (direct) return direct;
  const pubHeader = readHeader(request, 'x-fd-public-key');
  if (pubHeader) return pubHeader;
  return undefined;
}

function extractRequestOrigin(request: FastifyRequest): string | null {
  const origin = readHeader(request, 'origin');
  if (!origin) return null;
  try {
    return new URL(origin).origin.toLowerCase();
  } catch {
    return origin.toLowerCase();
  }
}

function wildcardHostPortMatches(target: URL, rawSuffix: string): boolean {
  const colonIdx = rawSuffix.indexOf(':');
  const expectedHost = colonIdx >= 0 ? rawSuffix.slice(0, colonIdx) : rawSuffix;
  const expectedPort = colonIdx >= 0 ? rawSuffix.slice(colonIdx + 1) : '';
  if (target.port !== expectedPort) return false;
  return target.hostname === expectedHost || target.hostname.endsWith(`.${expectedHost}`);
}

export function isOriginAllowed(allowedOrigins: string[], origin: string | null, allowEmpty: boolean): boolean {
  if (allowedOrigins.length === 0) return allowEmpty;
  if (!origin) return allowEmpty;

  const normOrigin = origin.toLowerCase();
  let parsedOrigin: URL | null = null;
  try {
    parsedOrigin = new URL(normOrigin);
  } catch {
    parsedOrigin = null;
  }

  for (const entry of allowedOrigins) {
    const pattern = entry.trim().toLowerCase().replace(/\/+$/, '');
    if (!pattern) continue;
    if (pattern === '*') return true;
    if (pattern === normOrigin) return true;
    // Support wildcard subdomains such as https://*.example.ru or *.example.ru (strictly enforcing port)
    if (pattern.startsWith('https://*.') && parsedOrigin?.protocol === 'https:') {
      const suffix = pattern.slice('https://*.'.length);
      if (wildcardHostPortMatches(parsedOrigin, suffix)) {
        return true;
      }
    } else if (pattern.startsWith('http://*.') && parsedOrigin?.protocol === 'http:') {
      const suffix = pattern.slice('http://*.'.length);
      if (wildcardHostPortMatches(parsedOrigin, suffix)) {
        return true;
      }
    } else if (pattern.startsWith('*.') && parsedOrigin) {
      const suffix = pattern.slice(2);
      if (wildcardHostPortMatches(parsedOrigin, suffix)) {
        return true;
      }
    }
  }
  return false;
}

export function createApiKeyAuthPreHandler(
  controlPlane: ControlPlaneStore,
  audit: AuditLogger,
  options: {
    allowedTypes: ApiKeyType[];
    enforceOriginForPublishable?: boolean;
  }
) {
  const allowedSet = new Set<ApiKeyType>(options.allowedTypes);
  const enforceOrigin = options.enforceOriginForPublishable ?? true;

  return async function apiKeyPreHandler(
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<void> {
    const rawKey = extractRawApiKey(request);
    if (!rawKey || !isValidApiKeyFormat(rawKey)) {
      audit.emit('API_KEY_REJECTED', { meta: { reason: 'missing_or_malformed_key' } });
      await reply.code(401).send({ error: 'INVALID_API_KEY' });
      return;
    }

    const parsedPrefix = parseApiKeyPrefix(rawKey);
    if (!parsedPrefix || !allowedSet.has(parsedPrefix.keyType)) {
      audit.emit('API_KEY_REJECTED', {
        meta: {
          reason: 'key_type_not_allowed',
          keyPrefix: parsedPrefix?.prefix ?? 'unknown',
        },
      });
      await reply.code(403).send({ error: 'API_KEY_TYPE_NOT_ALLOWED' });
      return;
    }

    const keyHash = sha256Hex(rawKey);
    const apiKey = await controlPlane.getApiKeyByHash(keyHash);
    if (!apiKey || apiKey.revokedAt !== null || !allowedSet.has(apiKey.keyType)) {
      audit.emit('API_KEY_REJECTED', {
        meta: {
          reason: !apiKey ? 'key_not_found' : apiKey.revokedAt ? 'key_revoked' : 'key_type_mismatch',
          keyPrefix: parsedPrefix.prefix,
        },
      });
      await reply.code(401).send({ error: 'INVALID_OR_REVOKED_API_KEY' });
      return;
    }

    const project = await controlPlane.getProject(apiKey.projectId);
    if (!project) {
      await reply.code(401).send({ error: 'PROJECT_NOT_FOUND' });
      return;
    }

    const tenant = await controlPlane.getTenant(project.tenantId);
    if (!tenant || tenant.status !== 'active') {
      await reply.code(403).send({ error: 'TENANT_INACTIVE' });
      return;
    }

    if (enforceOrigin && apiKey.keyType === 'publishable') {
      const origin = extractRequestOrigin(request);
      const allowEmpty = apiKey.env === 'test';
      if (!isOriginAllowed(project.allowedOrigins, origin, allowEmpty)) {
        audit.emit('ORIGIN_NOT_ALLOWED', {
          tenantId: tenant.id,
          projectId: project.id,
          meta: {
            keyPrefix: apiKey.keyPrefix,
            origin: origin ?? 'none',
          },
        });
        await reply.code(403).send({ error: 'ORIGIN_NOT_ALLOWED' });
        return;
      }
    }

    // Non-blocking lastUsed update
    void controlPlane.touchApiKeyLastUsed(apiKey.id, new Date().toISOString()).catch(() => {});

    apiAuthStore.set(request, { apiKey, project, tenant });
  };
}

// ---------------------------------------------------------------------------
// STRICT Deterministic Test Override Enforcement (Spec 05 §1)
//
// If X-FD-Test-Verdict / X-FD-Test-Score (or body testOptions) is sent with
// a LIVE key (env === 'live'), the override MUST be ignored and audited as
// TEST_OVERRIDE_REJECTED_ON_LIVE. Only env === 'test' keys honor overrides.
// ---------------------------------------------------------------------------

export interface ResolvedTestOverrides {
  verdict?: FrownVerdict;
  score?: number;
  applied: boolean;
  rejectedOnLive: boolean;
}

export function resolveTestOverrides(
  request: FastifyRequest,
  ctx: AuthenticatedApiContext,
  audit: AuditLogger,
  bodyTestOptions?: { forceVerdict?: string; forceScore?: number }
): ResolvedTestOverrides {
  const headerVerdict = readHeader(request, 'x-fd-test-verdict');
  const headerScore = readHeader(request, 'x-fd-test-score');
  const bodyVerdict =
    typeof bodyTestOptions?.forceVerdict === 'string' && bodyTestOptions.forceVerdict.trim().length > 0
      ? bodyTestOptions.forceVerdict.trim()
      : undefined;
  const bodyScore =
    typeof bodyTestOptions?.forceScore === 'number' && Number.isFinite(bodyTestOptions.forceScore)
      ? bodyTestOptions.forceScore
      : undefined;

  const hasOverrideAttempt = Boolean(
    headerVerdict !== undefined ||
      headerScore !== undefined ||
      bodyVerdict !== undefined ||
      bodyScore !== undefined
  );

  if (!hasOverrideAttempt) {
    return { applied: false, rejectedOnLive: false };
  }

  if (ctx.apiKey.env !== 'test') {
    audit.emit('TEST_OVERRIDE_REJECTED_ON_LIVE', {
      tenantId: ctx.tenant.id,
      projectId: ctx.project.id,
      meta: {
        keyId: ctx.apiKey.id,
        keyPrefix: ctx.apiKey.keyPrefix,
        keyEnv: ctx.apiKey.env,
        attemptedVerdictHeader: Boolean(headerVerdict),
        attemptedScoreHeader: Boolean(headerScore),
        attemptedBodyOverride: Boolean(bodyVerdict !== undefined || bodyScore !== undefined),
      },
    });
    return { applied: false, rejectedOnLive: true };
  }

  const rawVerdict = headerVerdict ?? bodyVerdict;
  let verdict: FrownVerdict | undefined;
  if (rawVerdict) {
    const parsed = FrownVerdictSchema.safeParse(rawVerdict);
    if (parsed.success) verdict = parsed.data;
  }

  let score: number | undefined;
  if (headerScore !== undefined) {
    const parsed = Number(headerScore);
    if (Number.isFinite(parsed)) {
      score = Math.max(0, Math.min(100, Math.round(parsed)));
    }
  } else if (bodyScore !== undefined) {
    score = Math.max(0, Math.min(100, Math.round(bodyScore)));
  }

  return {
    verdict,
    score,
    applied: verdict !== undefined || score !== undefined,
    rejectedOnLive: false,
  };
}

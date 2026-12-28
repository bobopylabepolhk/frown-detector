import type { FastifyReply, FastifyRequest } from 'fastify';
import {
  AsnTypeSchema,
  EDGE_HEADER_NAMES,
  type AsnType,
  type EdgeIngressHeaders,
  type EdgeIngressSigningInput,
} from '@frown-detector/shared-types';
import { verifyEdgeHeaders } from '@frown-detector/shared-types/crypto';
import type { CollectorConfig } from './config.js';
import type { AuditLogger } from './logger.js';

/**
 * WeakMap stores RAM-only transient client IP outside the FastifyRequest
 * enumerable object graph so serializers/JSON.stringify can NEVER leak it.
 */
const transientIpStore = new WeakMap<FastifyRequest, string | undefined>();
const edgeMetaStore = new WeakMap<FastifyRequest, Partial<EdgeIngressHeaders>>();
const edgeVerifiedStore = new WeakMap<FastifyRequest, boolean>();

function readHeader(request: FastifyRequest, name: string): string | undefined {
  const val = request.headers[name];
  if (typeof val === 'string') {
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  if (Array.isArray(val) && typeof val[0] === 'string') {
    const trimmed = val[0].trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  return undefined;
}

function parseOptionalInt(raw: string | undefined, min = 0, max = Number.MAX_SAFE_INTEGER): number | undefined {
  if (raw === undefined) return undefined;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n < min || n > max) return undefined;
  return n;
}

function parseAsnType(raw: string | undefined): AsnType {
  if (!raw) return 'unknown';
  const parsed = AsnTypeSchema.safeParse(raw.toLowerCase());
  return parsed.success ? parsed.data : 'unknown';
}

export function extractEdgeRawSigningInput(request: FastifyRequest): EdgeIngressSigningInput & { sig: string } {
  return {
    ts: readHeader(request, EDGE_HEADER_NAMES.ts) ?? '',
    sig: readHeader(request, EDGE_HEADER_NAMES.sig) ?? '',
    ja4: readHeader(request, EDGE_HEADER_NAMES.ja4),
    ja4h: readHeader(request, EDGE_HEADER_NAMES.ja4h),
    h2: readHeader(request, EDGE_HEADER_NAMES.h2),
    ja4t: readHeader(request, EDGE_HEADER_NAMES.ja4t),
    tcpTtl: readHeader(request, EDGE_HEADER_NAMES.tcpTtl),
    tcpRttUs: readHeader(request, EDGE_HEADER_NAMES.tcpRttUs),
    tlsRttUs: readHeader(request, EDGE_HEADER_NAMES.tlsRttUs),
    ipHmac: readHeader(request, EDGE_HEADER_NAMES.ipHmac),
    ipSubnetHmac: readHeader(request, EDGE_HEADER_NAMES.ipSubnetHmac),
    asn: readHeader(request, EDGE_HEADER_NAMES.asn),
    asnType: readHeader(request, EDGE_HEADER_NAMES.asnType),
    geoCc: readHeader(request, EDGE_HEADER_NAMES.geoCc),
    geoRegion: readHeader(request, EDGE_HEADER_NAMES.geoRegion),
  };
}

export function parseEdgeMetadata(raw: EdgeIngressSigningInput): Partial<EdgeIngressHeaders> {
  const geoCc = raw.geoCc && raw.geoCc.length === 2 ? raw.geoCc.toUpperCase() : undefined;
  return {
    ts: raw.ts || undefined,
    ja4: raw.ja4,
    ja4h: raw.ja4h,
    h2: raw.h2,
    ja4t: raw.ja4t,
    tcpTtl: parseOptionalInt(raw.tcpTtl !== undefined ? String(raw.tcpTtl) : undefined, 0, 255),
    tcpRttUs: parseOptionalInt(raw.tcpRttUs !== undefined ? String(raw.tcpRttUs) : undefined, 0),
    tlsRttUs: parseOptionalInt(raw.tlsRttUs !== undefined ? String(raw.tlsRttUs) : undefined, 0),
    ipHmac: raw.ipHmac,
    ipSubnetHmac: raw.ipSubnetHmac,
    asn: parseOptionalInt(raw.asn !== undefined ? String(raw.asn) : undefined, 0),
    asnType: parseAsnType(raw.asnType),
    geoCc,
    geoRegion: raw.geoRegion,
  };
}

/**
 * Safely returns parsed non-PII edge metadata (never contains transientIp).
 */
export function getEdgeMetadata(request: FastifyRequest): Partial<EdgeIngressHeaders> {
  return edgeMetaStore.get(request) ?? {};
}

export function isEdgeVerified(request: FastifyRequest): boolean {
  return edgeVerifiedStore.get(request) === true;
}

/**
 * Returns RAM-only transient IP (for SmartCaptcha /validate only).
 * Header is stripped from request.headers during preHandler so nothing logs it.
 */
export function getTransientIp(request: FastifyRequest): string | undefined {
  return transientIpStore.get(request);
}

/**
 * Creates Fastify preHandler verifying HMAC-signed `X-FD-Edge-*` headers
 * forwarded by Go `services/tls-ingress`.
 *
 * - Rejects forged signatures and timestamp skew > `config.edgeMaxSkewMs` (5s default).
 * - Strips `X-FD-Transient-IP` from `request.headers` immediately into a WeakMap.
 * - Optional dev bypass ONLY when `config.devAllowUnsignedEdge === true` in non-production
 *   AND no signature header was explicitly supplied (forged signatures are still rejected).
 */
export function createEdgeAuthPreHandler(
  config: CollectorConfig,
  audit: AuditLogger,
  nowFn: () => number = Date.now
) {
  return async function verifyEdgePreHandler(
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<void> {
    // Capture transient IP strictly in WeakMap RAM and immediately remove header
    const transientIp = readHeader(request, EDGE_HEADER_NAMES.transientIp);
    delete request.headers[EDGE_HEADER_NAMES.transientIp];
    if (transientIp) {
      transientIpStore.set(request, transientIp);
    }

    const raw = extractEdgeRawSigningInput(request);
    const hasAnySigOrTs = Boolean(raw.sig || raw.ts);

    if (
      !hasAnySigOrTs &&
      config.devAllowUnsignedEdge &&
      config.nodeEnv.trim().toLowerCase() !== 'production'
    ) {
      edgeMetaStore.set(request, parseEdgeMetadata(raw));
      edgeVerifiedStore.set(request, false);
      return;
    }

    const result = verifyEdgeHeaders(
      config.internalEdgeHmacKey,
      raw,
      config.edgeMaxSkewMs,
      nowFn()
    );

    if (!result.valid) {
      audit.emit('EDGE_AUTH_REJECTED', {
        meta: {
          reason: result.reason ?? 'invalid_signature',
          path: request.routeOptions?.url ?? request.url.split('?')[0],
        },
      });
      await reply.code(401).send({
        error: 'INVALID_EDGE_SIGNATURE',
        reason: result.reason ?? 'invalid_signature',
      });
      return;
    }

    edgeMetaStore.set(request, parseEdgeMetadata(raw));
    edgeVerifiedStore.set(request, true);
  };
}

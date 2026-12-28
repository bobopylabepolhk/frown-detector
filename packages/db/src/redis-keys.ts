/**
 * Canonical Redis / Valkey keyspace & TTL constants.
 * Aligned with .ctx/02-architecture-and-stack.md §5.2
 */

export const REDIS_DEFAULT_TTLS = {
  nonceSec: 120,
  sessionSec: 1_800, // 30 min
  pendingSec: 900, // 15 min
  velocitySec: 86_400, // 24 h
  clusterDeviceMapSec: 604_800, // 7 days
  globalClusterSec: 604_800, // 7 days
  globalPhoneHllSec: 172_800, // 48 h
  overrideCacheSec: 300, // 5 min
  replayGuardSec: 600, // 10 min
} as const;

export const redisKeys = {
  /** Single-use PoW challenge binding & replay prevention (Hash, TTL 120s). */
  nonce: (projectId: string, nonce: string): string => `fd:nonce:${projectId}:${nonce}`,

  /** Cached Verify-on-Page-Load session snapshot (Hash, TTL 30m). */
  session: (sessionId: string): string => `fd:sess:${sessionId}`,

  /** Async step-up state machine payload (JSON, zero raw PII, TTL 10-15m). */
  pending: (pendingToken: string): string => `fd:pending:${pendingToken}`,

  /** Sliding-window velocity counter (Sorted Set, TTL 1-24h). */
  velocity: (tenantId: string, dim: string, hash: string): string =>
    `fd:vel:${tenantId}:${dim}:${hash}`,

  /** Stitches cookieless returning visitors to prior fd_did_* (String, TTL 7d). */
  clusterDeviceMap: (clusterId: string): string => `fd:did:map:${clusterId}`,

  /** Opt-in anonymized Global Threat Graph cluster cache (Hash, TTL 7d). */
  globalCluster: (globalClusterHmac: string): string => `fd:gtg:cls:${globalClusterHmac}`,

  /** Cross-tenant stolen-PII burst detector (HyperLogLog, TTL 48h). */
  globalPhoneHll: (globalPhoneHmac: string): string => `fd:gtg:ph:${globalPhoneHmac}`,

  /** Hot read-through cache for PostgreSQL device_overrides (String, TTL 5m). */
  override: (tenantId: string, target: string): string => `fd:ovr:${tenantId}:${target}`,

  /** Guarantees every submitted _fd_token is consumed at most once (String, TTL 10m). */
  replay: (tokenHash: string): string => `fd:replay:${tokenHash}`,
} as const;

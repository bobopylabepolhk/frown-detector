import { Redis } from 'ioredis';
import type {
  GlobalClusterReputation,
  HotStateStore,
  NonceRecord,
  OverrideAction,
  PendingStepUpState,
  SessionSnapshot,
} from '@frown-detector/shared-types';
import { REDIS_DEFAULT_TTLS, redisKeys } from './redis-keys.js';

const CONSUME_NONCE_LUA = `
local used = redis.call('HGET', KEYS[1], 'used')
if used == false or used == '1' then
  return nil
end
redis.call('HSET', KEYS[1], 'used', '1')
return redis.call('HGETALL', KEYS[1])
`;

function parseHashArray(arr: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i + 1 < arr.length; i += 2) {
    const k = arr[i];
    const v = arr[i + 1];
    if (k !== undefined && v !== undefined) out[k] = v;
  }
  return out;
}

function parseStringArraySafe(raw: string | undefined): string[] | undefined {
  if (raw === undefined || raw === '') return undefined;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is string => typeof item === 'string');
  } catch {
    return [];
  }
}

function parseOptionalFiniteNumber(raw: string | undefined): number | undefined {
  if (raw === undefined || raw === '') return undefined;
  const n = Number(raw);
  return Number.isFinite(n) ? n : undefined;
}

function sanitizeClampedNumber(
  raw: unknown,
  min: number,
  max: number,
  fallback: number
): number {
  const n = typeof raw === 'number' ? raw : raw === undefined || raw === '' ? Number.NaN : Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

function sanitizeNonNegativeFinite(raw: unknown, fallback: number): number {
  const n = typeof raw === 'number' ? raw : raw === undefined || raw === '' ? Number.NaN : Number(raw);
  if (!Number.isFinite(n) || n < 0) return fallback;
  return n;
}

export class RedisHotStateStore implements HotStateStore {
  private readonly client: Redis;

  constructor(urlOrClient: string | Redis) {
    this.client = typeof urlOrClient === 'string' ? new Redis(urlOrClient) : urlOrClient;
  }

  async close(): Promise<void> {
    await this.client.quit();
  }

  async setNonce(
    projectId: string,
    nonce: string,
    value: Omit<NonceRecord, 'used'>,
    ttlSec: number = REDIS_DEFAULT_TTLS.nonceSec
  ): Promise<void> {
    const key = redisKeys.nonce(projectId, nonce);
    await this.client
      .multi()
      .hset(key, {
        ja4: value.ja4,
        uaHash: value.uaHash,
        diff: String(value.diff),
        used: '0',
      })
      .expire(key, ttlSec)
      .exec();
  }

  async getNonce(projectId: string, nonce: string): Promise<NonceRecord | null> {
    const h = await this.client.hgetall(redisKeys.nonce(projectId, nonce));
    if (!h || Object.keys(h).length === 0) return null;
    return {
      ja4: h.ja4 ?? '',
      uaHash: h.uaHash ?? '',
      diff: Number(h.diff ?? 0),
      used: h.used === '1',
    };
  }

  async consumeNonce(projectId: string, nonce: string): Promise<NonceRecord | null> {
    const res = (await this.client.eval(CONSUME_NONCE_LUA, 1, redisKeys.nonce(projectId, nonce))) as
      | string[]
      | null;
    if (!res || res.length === 0) return null;
    const h = parseHashArray(res);
    return {
      ja4: h.ja4 ?? '',
      uaHash: h.uaHash ?? '',
      diff: Number(h.diff ?? 0),
      used: true,
    };
  }

  async setSession(
    sessionId: string,
    snapshot: SessionSnapshot,
    ttlSec: number = REDIS_DEFAULT_TTLS.sessionSec
  ): Promise<void> {
    const key = redisKeys.session(sessionId);
    const fields: Record<string, string> = {
      did: snapshot.did,
      cls: snapshot.cls,
      score: String(sanitizeClampedNumber(snapshot.score, 0, 100, 0)),
      gaps: JSON.stringify(snapshot.gaps),
      geoRegion: snapshot.geoRegion,
      asnType: snapshot.asnType,
      updatedAtMs: String(sanitizeNonNegativeFinite(snapshot.updatedAtMs, 0)),
    };
    if (snapshot.reasonCodes !== undefined) {
      fields.reasonCodes = JSON.stringify(snapshot.reasonCodes);
    }
    if (snapshot.confidence !== undefined && Number.isFinite(snapshot.confidence)) {
      fields.confidence = String(sanitizeClampedNumber(snapshot.confidence, 0, 1, 1));
    }
    if (snapshot.ja4Family !== undefined) {
      fields.ja4Family = snapshot.ja4Family;
    }
    if (snapshot.tcpRttUs !== undefined && Number.isFinite(snapshot.tcpRttUs)) {
      fields.tcpRttUs = String(Math.max(0, snapshot.tcpRttUs));
    }
    if (snapshot.tlsRttUs !== undefined && Number.isFinite(snapshot.tlsRttUs)) {
      fields.tlsRttUs = String(Math.max(0, snapshot.tlsRttUs));
    }
    if (snapshot.asn !== undefined && Number.isFinite(snapshot.asn)) {
      fields.asn = String(Math.max(0, Math.trunc(snapshot.asn)));
    }
    if (snapshot.geoCc !== undefined) {
      fields.geoCc = snapshot.geoCc;
    }
    await this.client
      .multi()
      .hset(key, fields)
      .expire(key, ttlSec)
      .exec();
  }

  async getSession(sessionId: string): Promise<SessionSnapshot | null> {
    const h = await this.client.hgetall(redisKeys.session(sessionId));
    if (!h || Object.keys(h).length === 0) return null;
    const reasonCodes = parseStringArraySafe(h.reasonCodes);
    const rawConfidence = parseOptionalFiniteNumber(h.confidence);
    const confidence =
      rawConfidence !== undefined ? sanitizeClampedNumber(rawConfidence, 0, 1, 1) : undefined;
    const rawTcpRttUs = parseOptionalFiniteNumber(h.tcpRttUs);
    const tcpRttUs = rawTcpRttUs !== undefined ? Math.max(0, rawTcpRttUs) : undefined;
    const rawTlsRttUs = parseOptionalFiniteNumber(h.tlsRttUs);
    const tlsRttUs = rawTlsRttUs !== undefined ? Math.max(0, rawTlsRttUs) : undefined;
    const rawAsn = parseOptionalFiniteNumber(h.asn);
    const asn = rawAsn !== undefined ? Math.max(0, Math.trunc(rawAsn)) : undefined;
    return {
      did: h.did ?? '',
      cls: h.cls ?? '',
      score: sanitizeClampedNumber(h.score, 0, 100, 0),
      gaps: parseStringArraySafe(h.gaps) ?? [],
      geoRegion: h.geoRegion ?? '',
      asnType: h.asnType ?? 'unknown',
      updatedAtMs: sanitizeNonNegativeFinite(h.updatedAtMs, 0),
      ...(reasonCodes !== undefined ? { reasonCodes } : {}),
      ...(confidence !== undefined ? { confidence } : {}),
      ...(h.ja4Family !== undefined ? { ja4Family: h.ja4Family } : {}),
      ...(tcpRttUs !== undefined ? { tcpRttUs } : {}),
      ...(tlsRttUs !== undefined ? { tlsRttUs } : {}),
      ...(asn !== undefined ? { asn } : {}),
      ...(h.geoCc !== undefined ? { geoCc: h.geoCc } : {}),
    };
  }

  async setPending(
    state: PendingStepUpState,
    ttlSec: number = REDIS_DEFAULT_TTLS.pendingSec
  ): Promise<void> {
    await this.client.set(redisKeys.pending(state.pendingToken), JSON.stringify(state), 'EX', ttlSec);
  }

  async getPending(pendingToken: string): Promise<PendingStepUpState | null> {
    const raw = await this.client.get(redisKeys.pending(pendingToken));
    return raw ? (JSON.parse(raw) as PendingStepUpState) : null;
  }

  async consumePending(pendingToken: string): Promise<PendingStepUpState | null> {
    const raw = await this.client.getdel(redisKeys.pending(pendingToken));
    return raw ? (JSON.parse(raw) as PendingStepUpState) : null;
  }

  async recordVelocityEvent(
    tenantId: string,
    dim: string,
    hash: string,
    timestampMs: number,
    windowSec: number,
    memberId?: string
  ): Promise<number> {
    const key = redisKeys.velocity(tenantId, dim, hash);
    const cutoff = timestampMs - windowSec * 1000;
    const member = memberId ?? `${timestampMs}-${Math.random().toString(36).slice(2, 10)}`;
    const res = await this.client
      .multi()
      .zremrangebyscore(key, '-inf', cutoff)
      .zadd(key, timestampMs, member)
      .zcard(key)
      .expire(key, Math.max(windowSec, 60))
      .exec();
    return Number(res?.[2]?.[1] ?? 0);
  }

  async getVelocityCount(
    tenantId: string,
    dim: string,
    hash: string,
    windowSec: number,
    nowMs = Date.now()
  ): Promise<number> {
    const key = redisKeys.velocity(tenantId, dim, hash);
    const cutoff = nowMs - windowSec * 1000;
    await this.client.zremrangebyscore(key, '-inf', cutoff);
    return this.client.zcard(key);
  }

  async setClusterDeviceMap(
    clusterId: string,
    deviceId: string,
    ttlSec: number = REDIS_DEFAULT_TTLS.clusterDeviceMapSec
  ): Promise<void> {
    await this.client.set(redisKeys.clusterDeviceMap(clusterId), deviceId, 'EX', ttlSec);
  }

  async getClusterDeviceMap(clusterId: string): Promise<string | null> {
    return this.client.get(redisKeys.clusterDeviceMap(clusterId));
  }

  async getGlobalClusterReputation(
    globalClusterHmac: string
  ): Promise<GlobalClusterReputation | null> {
    const h = await this.client.hgetall(redisKeys.globalCluster(globalClusterHmac));
    if (!h || Object.keys(h).length === 0) return null;
    return {
      tenantsCount: Number(h.tenantsCount ?? 0),
      fraudScore: Number(h.fraudScore ?? 0),
      lastSeen: Number(h.lastSeen ?? 0),
    };
  }

  async updateGlobalClusterReputation(
    globalClusterHmac: string,
    fraudDelta: number,
    tenantId: string,
    ttlSec: number = REDIS_DEFAULT_TTLS.globalClusterSec
  ): Promise<GlobalClusterReputation> {
    const key = redisKeys.globalCluster(globalClusterHmac);
    const tenantSetKey = `${key}:tenants`;
    const nowMs = Date.now();
    await this.client.sadd(tenantSetKey, tenantId);
    await this.client.expire(tenantSetKey, ttlSec);
    const tenantsCount = await this.client.scard(tenantSetKey);
    const cur = Number((await this.client.hget(key, 'fraudScore')) ?? 0);
    const fraudScore = Math.max(0, Math.min(100, cur + fraudDelta));
    await this.client
      .multi()
      .hset(key, {
        tenantsCount: String(tenantsCount),
        fraudScore: String(fraudScore),
        lastSeen: String(nowMs),
      })
      .expire(key, ttlSec)
      .exec();
    return { tenantsCount, fraudScore, lastSeen: nowMs };
  }

  async recordGlobalPhoneTenant(
    globalPhoneHmac: string,
    tenantId: string,
    ttlSec: number = REDIS_DEFAULT_TTLS.globalPhoneHllSec
  ): Promise<number> {
    const key = redisKeys.globalPhoneHll(globalPhoneHmac);
    await this.client.pfadd(key, tenantId);
    await this.client.expire(key, ttlSec);
    return this.client.pfcount(key);
  }

  async getGlobalPhoneTenantCount(globalPhoneHmac: string): Promise<number> {
    return this.client.pfcount(redisKeys.globalPhoneHll(globalPhoneHmac));
  }

  async setCachedOverride(
    tenantId: string,
    target: string,
    action: OverrideAction,
    ttlSec: number = REDIS_DEFAULT_TTLS.overrideCacheSec
  ): Promise<void> {
    await this.client.set(redisKeys.override(tenantId, target), action, 'EX', ttlSec);
  }

  async getCachedOverride(tenantId: string, target: string): Promise<OverrideAction | null> {
    const val = await this.client.get(redisKeys.override(tenantId, target));
    if (val === 'allow' || val === 'block' || val === 'challenge') return val;
    return null;
  }

  async deleteCachedOverride(tenantId: string, target: string): Promise<void> {
    await this.client.del(redisKeys.override(tenantId, target));
  }

  async claimTokenReplay(
    tokenHash: string,
    ttlSec: number = REDIS_DEFAULT_TTLS.replayGuardSec
  ): Promise<boolean> {
    const res = await this.client.set(redisKeys.replay(tokenHash), '1', 'EX', ttlSec, 'NX');
    return res === 'OK';
  }
}

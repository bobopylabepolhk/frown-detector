import { describe, expect, it } from 'vitest';
import type { Redis } from 'ioredis';
import { RedisHotStateStore } from './redis-client.js';
import { redisKeys } from './redis-keys.js';

function createFakeRedis() {
  const hashes = new Map<string, Record<string, string>>();
  const ttls = new Map<string, number>();

  const client = {
    async hgetall(key: string): Promise<Record<string, string>> {
      return { ...(hashes.get(key) ?? {}) };
    },
    multi() {
      const ops: Array<() => void> = [];
      const chain = {
        hset(key: string, fields: Record<string, string>) {
          ops.push(() => {
            hashes.set(key, { ...(hashes.get(key) ?? {}), ...fields });
          });
          return chain;
        },
        expire(key: string, sec: number) {
          ops.push(() => {
            ttls.set(key, sec);
          });
          return chain;
        },
        async exec() {
          for (const op of ops) op();
          return ops.map(() => [null, 'OK']);
        },
      };
      return chain;
    },
    async quit() {
      return 'OK';
    },
  };

  return {
    client: client as unknown as Redis,
    hashes,
    ttls,
  };
}

describe('RedisHotStateStore session serialization & corruption guards', () => {
  it('round-trips full SessionSnapshot including reasonCodes, confidence, ja4Family, tcpRttUs, tlsRttUs', async () => {
    const fake = createFakeRedis();
    const store = new RedisHotStateStore(fake.client);

    await store.setSession(
      'fds_test_roundtrip',
      {
        did: 'fd_did_AAAAAAAAAAAAAAAAAAAAAA',
        cls: 'fd_cls_0123456789abcdef',
        score: 72,
        gaps: ['worker_unavailable'],
        geoRegion: 'RU-MOW',
        asnType: 'datacenter',
        updatedAtMs: 1700000000000,
        reasonCodes: ['BRW_CDP_RUNTIME_LEAK', 'NET_ASN_DATACENTER'],
        confidence: 0.85,
        ja4Family: 't13d0303h1',
        tcpRttUs: 8500,
        tlsRttUs: 19500,
      },
      1800
    );

    expect(fake.ttls.get(redisKeys.session('fds_test_roundtrip'))).toBe(1800);
    const out = await store.getSession('fds_test_roundtrip');
    expect(out).toEqual({
      did: 'fd_did_AAAAAAAAAAAAAAAAAAAAAA',
      cls: 'fd_cls_0123456789abcdef',
      score: 72,
      gaps: ['worker_unavailable'],
      geoRegion: 'RU-MOW',
      asnType: 'datacenter',
      updatedAtMs: 1700000000000,
      reasonCodes: ['BRW_CDP_RUNTIME_LEAK', 'NET_ASN_DATACENTER'],
      confidence: 0.85,
      ja4Family: 't13d0303h1',
      tcpRttUs: 8500,
      tlsRttUs: 19500,
    });
  });

  it('safely recovers from corrupted JSON in reasonCodes and gaps and non-string array entries', async () => {
    const fake = createFakeRedis();
    const store = new RedisHotStateStore(fake.client);
    const key = redisKeys.session('fds_corrupt_json');

    fake.hashes.set(key, {
      did: 'fd_did_AAAAAAAAAAAAAAAAAAAAAA',
      cls: 'fd_cls_0123456789abcdef',
      score: '45',
      gaps: '{not valid json',
      geoRegion: 'RU-SPE',
      asnType: 'residential',
      updatedAtMs: '1700000000000',
      reasonCodes: '{"not":"an array"}',
      confidence: 'NaN',
      tcpRttUs: 'Infinity',
      tlsRttUs: 'bad',
    });

    const out = await store.getSession('fds_corrupt_json');
    expect(out).not.toBeNull();
    expect(out!.gaps).toEqual([]);
    expect(out!.reasonCodes).toEqual([]);
    expect(out!.confidence).toBeUndefined();
    expect(out!.tcpRttUs).toBeUndefined();
    expect(out!.tlsRttUs).toBeUndefined();
  });

  it('filters out non-string items from reasonCodes and gaps arrays', async () => {
    const fake = createFakeRedis();
    const store = new RedisHotStateStore(fake.client);
    const key = redisKeys.session('fds_mixed_types');

    fake.hashes.set(key, {
      did: 'fd_did_AAAAAAAAAAAAAAAAAAAAAA',
      cls: 'fd_cls_0123456789abcdef',
      score: '50',
      gaps: JSON.stringify(['worker_unavailable', 42, null, { bad: true }]),
      geoRegion: 'RU-MOW',
      asnType: 'residential',
      updatedAtMs: '1700000000000',
      reasonCodes: JSON.stringify(['BRW_WEBDRIVER_ARTIFACTS', 123, false]),
    });

    const out = await store.getSession('fds_mixed_types');
    expect(out!.gaps).toEqual(['worker_unavailable']);
    expect(out!.reasonCodes).toEqual(['BRW_WEBDRIVER_ARTIFACTS']);
  });

  it('[BUG] corrupted Redis score / updatedAtMs ("corrupt", "Infinity", "-50") should be sanitized to finite clamped values', async () => {
    const fake = createFakeRedis();
    const store = new RedisHotStateStore(fake.client);
    const key = redisKeys.session('fds_corrupt_score');

    fake.hashes.set(key, {
      did: 'fd_did_AAAAAAAAAAAAAAAAAAAAAA',
      cls: 'fd_cls_0123456789abcdef',
      score: 'corrupt',
      gaps: '[]',
      geoRegion: 'RU-MOW',
      asnType: 'residential',
      updatedAtMs: 'not-a-timestamp',
    });

    const out = await store.getSession('fds_corrupt_score');
    expect(Number.isFinite(out!.score)).toBe(true);
    expect(out!.score).toBeGreaterThanOrEqual(0);
    expect(out!.score).toBeLessThanOrEqual(100);
    expect(Number.isFinite(out!.updatedAtMs)).toBe(true);
  });

  it('[BUG] setSession must not serialize NaN or negative/out-of-range score verbatim', async () => {
    const fake = createFakeRedis();
    const store = new RedisHotStateStore(fake.client);

    await store.setSession('fds_nan_score', {
      did: 'fd_did_AAAAAAAAAAAAAAAAAAAAAA',
      cls: 'fd_cls_0123456789abcdef',
      score: Number.NaN,
      gaps: [],
      geoRegion: 'RU-MOW',
      asnType: 'residential',
      updatedAtMs: 1700000000000,
    });

    const out = await store.getSession('fds_nan_score');
    expect(Number.isFinite(out!.score)).toBe(true);
  });
});

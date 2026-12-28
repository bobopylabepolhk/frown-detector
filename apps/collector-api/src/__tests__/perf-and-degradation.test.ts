import { performance } from 'node:perf_hooks';
import { afterEach, describe, expect, it } from 'vitest';
import { InMemoryTelemetryStore } from '@frown-detector/db';
import {
  buildSignedEdgeHeaders,
  createTestFixture,
  TEST_EDGE_KEY,
  type TestFixture,
} from './test-helpers.js';

function percentile(values: number[], p: number): number {
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx] ?? 0;
}

describe('Performance SLO & Fault Degradation Benchmarks', () => {
  let fx: TestFixture;

  afterEach(async () => {
    await fx?.app?.close();
  });

  it('PERF-01: 100 /v1/verify requests achieve p95 < 25ms', async () => {
    fx = await createTestFixture({ useTildaBlueprint: true });
    const edge = buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs());

    // Warmup 10 requests
    for (let i = 0; i < 10; i++) {
      await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: { ...edge, authorization: `Bearer ${fx.keysA1.secLive}` },
        payload: {
          triggerType: 'form_submit',
          context: { utmSource: 'yandex', utmMedium: 'rsya' },
        },
      });
    }

    const durations: number[] = [];
    for (let i = 0; i < 100; i++) {
      const start = performance.now();
      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: { ...edge, authorization: `Bearer ${fx.keysA1.secLive}` },
        payload: {
          triggerType: 'form_submit',
          transientPii: { phone: `+7999000${String(i).padStart(4, '0')}` },
          context: { utmSource: 'yandex', utmMedium: 'rsya' },
        },
      });
      durations.push(performance.now() - start);
      expect(res.statusCode).toBe(200);
    }

    const p50 = percentile(durations, 50);
    const p95 = percentile(durations, 95);
    const p99 = percentile(durations, 99);
    const max = Math.max(...durations);
    console.info(
      `[PERF-01] /v1/verify (n=100) p50=${p50.toFixed(2)}ms p95=${p95.toFixed(2)}ms p99=${p99.toFixed(2)}ms max=${max.toFixed(2)}ms`
    );
    expect(p95).toBeLessThan(25);
  });

  it('DEG-01: throwing TelemetryStore never breaks /v1/verify request path', async () => {
    const brokenTelemetry = new InMemoryTelemetryStore();
    brokenTelemetry.insertDecision = async () => {
      throw new Error('ClickHouse unavailable');
    };
    brokenTelemetry.insertSignalEvents = async () => {
      throw new Error('ClickHouse unavailable');
    };

    fx = await createTestFixture({ telemetryOverride: brokenTelemetry });
    const res = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit' },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().decisionId).toMatch(/^fd_dec_/);
  });
});

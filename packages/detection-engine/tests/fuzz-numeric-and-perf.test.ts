import { describe, expect, it } from 'vitest';
import type { SignalInput } from '@frown-detector/shared-types';
import {
  computeClusterId,
  createDetectionEngine,
  hammingDistanceHex64,
  verifyPow,
  solvePow,
} from '../src/index.js';

const CHROME_WIN_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';

describe('Numeric, Boundary & Fuzz Attacks', () => {
  const engine = createDetectionEngine();

  it('survives NaN, Infinity, -Infinity, negatives, and extreme numbers without throwing or NaN outputs', () => {
    const badNums = [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      -999_999,
      Number.MAX_SAFE_INTEGER,
    ];

    for (const bad of badNums) {
      const fuzzed = createDetectionEngine({
        weightOverrides: {
          NET_GEO_TZ_MISMATCH: bad,
          BRW_CANVAS_AUDIO_NOISE: bad,
        },
        hardFloorOverrides: {
          BRW_CDP_RUNTIME_LEAK: bad,
        },
        coverageGapPenalties: {
          worker_unavailable: bad,
        },
        thresholds: {
          rttProxyRatioDefault: bad,
          geoJumpMinDistanceKm: bad,
          fastSubmitMs: bad,
        },
      });

      const res = fuzzed.evaluate({
        userAgent: CHROME_WIN_UA,
        triggerType: 'form_submit',
        edge: {
          ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
          tcpTtl: bad,
          tcpRttUs: bad,
          tlsRttUs: bad,
          asn: bad,
          geoCc: 'RU',
          geoRegion: 'RU-MOW',
        },
        browser: {
          timezone: 'America/New_York',
          canvasNoiseDetected: true,
          workerUnavailable: true,
          cdpRuntimeLeak: true,
          cdpLeakConfirmCount: 2,
          protoLieCount: bad,
        },
        behavior: {
          elapsedMs: bad,
          focusEvents: bad,
          scrollEvents: bad,
          scrollDeltaVariance: bad,
          scrollPauseVariance: bad,
          pointerSamples: [
            { x: bad, y: 0, t: 0 },
            { x: 100, y: bad, t: 10 },
            { x: 200, y: 200, t: bad },
            { x: 300, y: 300, t: 30 },
          ],
          touchRadiusZeroRatio: bad,
          deviceMotionVariance: bad,
        },
        session: {
          previousGeoRegion: 'RU-NVS',
          previousGeoAtMs: bad,
          currentAtMs: 1_000_000,
          geoDistanceKm: bad,
        },
        velocity: {
          deviceCount1h: bad,
          clusterCount1h: bad,
          phoneCount24h: bad,
          subnetCount1h: bad,
        },
        globalThreat: {
          optIn: true,
          clusterFraudScore: bad,
          phoneCrossTenantCount: bad,
        },
      });

      expect(res.riskScore).toBeGreaterThanOrEqual(0);
      expect(res.riskScore).toBeLessThanOrEqual(100);
      expect(Number.isInteger(res.riskScore)).toBe(true);
      expect(res.confidence).toBeGreaterThanOrEqual(0);
      expect(res.confidence).toBeLessThanOrEqual(1);
      expect(Number.isNaN(res.confidence)).toBe(false);
    }
  });

  it('BUG: negative weight override zeroes out signal instead of rejecting and keeping default', () => {
    const custom = createDetectionEngine({
      weightOverrides: { NET_GEO_TZ_MISMATCH: -10 },
    });
    const res = custom.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', geoCc: 'RU', geoRegion: 'RU-MOW' },
      browser: { timezone: 'America/New_York' },
    });
    // TESTING_PLAN.md §2.6: "Negative, NaN, Infinity, and extreme (1e12) overrides are safely rejected/clamped."
    expect(res.riskScore).toBe(12);
  });

  it('BUG: huge velocity count (Infinity) leaks Infinity into evidence JSON', () => {
    const res = engine.evaluate({
      triggerType: 'form_submit',
      velocity: { deviceCount1h: Number.POSITIVE_INFINITY },
      globalThreat: { optIn: true, phoneCrossTenantCount: Number.POSITIVE_INFINITY },
    });
    const devSig = res.signals.find((s) => s.signalId === 'VEL_DEVICE_BURST');
    const gtgSig = res.signals.find((s) => s.signalId === 'GTG_PHONE_CROSS_TENANT');
    expect(Number.isFinite(devSig?.evidence?.count1h as number)).toBe(true);
    expect(Number.isFinite(gtgSig?.evidence?.tenantsCount as number)).toBe(true);
  });

  it('SECURITY: velocity threshold=0 triggers burst even when count is 0', () => {
    const res = engine.evaluate({
      triggerType: 'form_submit',
      velocity: {
        deviceCount1h: 0,
        deviceBurstThreshold: 0,
        phoneCount24h: 0,
        phoneDuplicateThreshold: 0,
      },
    });
    expect(res.signals.find((s) => s.signalId === 'VEL_DEVICE_BURST')?.triggered).toBe(false);
    expect(res.signals.find((s) => s.signalId === 'VEL_PHONE_DUPLICATE')?.triggered).toBe(false);
  });

  it('BUG: negative scrollDeltaVariance triggers BEH_SCROLL_ANOMALY', () => {
    const res = engine.evaluate({
      triggerType: 'form_submit',
      behavior: { scrollEvents: 5, scrollDeltaVariance: -5, scrollPauseVariance: -1 },
    });
    expect(res.signals.find((s) => s.signalId === 'BEH_SCROLL_ANOMALY')?.triggered).toBe(false);
  });

  it('BUG: negative behavior.elapsedMs produces negative evidence.elapsedMs', () => {
    const res = engine.evaluate({
      triggerType: 'form_submit',
      behavior: { elapsedMs: -500 },
    });
    const sig = res.signals.find((s) => s.signalId === 'BEH_FAST_SUBMIT');
    if (sig?.triggered) {
      expect((sig.evidence?.elapsedMs as number) >= 0).toBe(true);
    }
  });

  it('zero TCP RTT does not throw/NaN, and flags extreme unmeasured-RTT false-positive', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: {
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        tcpRttUs: 0,
        tlsRttUs: 50_000, // 50ms TLS with 0/unmeasured TCP RTT
      },
    });
    const sig = res.signals.find((s) => s.signalId === 'NET_RTT_PROXY_DELTA');
    expect(Number.isFinite(sig?.evidence?.rttRatio as number ?? 0)).toBe(true);
    // Unmeasured tcpRttUs === 0 shouldn't fabricate a 50,000x ratio!
    expect(sig?.triggered).toBe(false);
  });

  it('negative RTTs never trigger NET_RTT_PROXY_DELTA', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: {
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        tcpRttUs: -100,
        tlsRttUs: 100_000,
      },
    });
    expect(res.signals.find((s) => s.signalId === 'NET_RTT_PROXY_DELTA')?.triggered).toBe(false);
  });

  it('handles empty and null-coerced inputs cleanly', () => {
    const empty = engine.evaluate({ triggerType: 'form_submit' });
    expect(empty.riskScore).toBe(0);
    expect(empty.coverageGaps).toContain('ingress_ja4_missing');
    expect(empty.confidence).toBe(0.75);

    const nullRes = engine.evaluate(null as unknown as SignalInput);
    expect(nullRes.riskScore).toBe(0);
    expect(nullRes.signals).toHaveLength(35);
  });

  it('checks NET_MID_SESSION_GEO_JUMP boundaries: 499 vs 500 vs 501 km, 9.9 vs 10.0 vs 10.1 min, and long-arc RU jump', () => {
    const evalJump = (km: number, elapsedMs: number) =>
      engine.evaluate({
        triggerType: 'form_submit',
        edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
        session: {
          previousGeoAtMs: 0,
          currentAtMs: elapsedMs,
          geoDistanceKm: km,
        },
      }).signals.find((s) => s.signalId === 'NET_MID_SESSION_GEO_JUMP')?.triggered;

    // 499 km in 9.9 min -> false
    expect(evalJump(499, 9.9 * 60_000)).toBe(false);
    // 501 km in 9.9 min -> true
    expect(evalJump(501, 9.9 * 60_000)).toBe(true);
    // 501 km in 10.1 min -> false
    expect(evalJump(501, 10.1 * 60_000)).toBe(false);
    // 501 km in 10.0 min exact -> false (< 10 min)
    expect(evalJump(501, 10.0 * 60_000)).toBe(false);

    // Vladivostok -> Kaliningrad long arc (~7300 km) in 2 min -> true
    const crossRu = engine.evaluate({
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', geoRegion: 'RU-KGD' },
      session: {
        previousGeoRegion: 'RU-VLA',
        previousGeoAtMs: 0,
        currentAtMs: 120_000,
      },
    }).signals.find((s) => s.signalId === 'NET_MID_SESSION_GEO_JUMP');
    expect(crossRu?.triggered).toBe(true);
    expect(crossRu?.evidence?.distanceKm as number).toBeGreaterThan(7000);

    // Spec/mission boundary check: exact 500 km in 9.9 min (code uses >, prompt mentions >=)
    expect(evalJump(500, 9.9 * 60_000)).toBe(true);
  });

  it('SPEC-GAP: NET_MID_SESSION_GEO_JUMP silently ignores foreign region jumps (RU-MOW -> DE-BE) without geoDistanceKm', () => {
    const res = engine.evaluate({
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', geoCc: 'DE', geoRegion: 'DE-BE' },
      session: {
        previousGeoRegion: 'RU-MOW',
        previousGeoAtMs: 0,
        currentAtMs: 30_000,
      },
    });
    expect(res.signals.find((s) => s.signalId === 'NET_MID_SESSION_GEO_JUMP')?.triggered).toBe(true);
  });
});

describe('Performance Benchmarks', () => {
  const engine = createDetectionEngine();

  const realisticPayload: SignalInput = {
    userAgent: CHROME_WIN_UA,
    triggerType: 'form_submit',
    edge: {
      ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
      ja4h: 'po20cn120000_000000000000',
      h2: 'm,a,s,p',
      tcpTtl: 118,
      tcpRttUs: 15_000,
      tlsRttUs: 25_000,
      asn: 12389,
      asnType: 'residential',
      geoCc: 'RU',
      geoRegion: 'RU-MOW',
    },
    browser: {
      timezone: 'Europe/Moscow',
      webglRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3080)',
      clientHintsPlatform: 'Windows',
      secChUaPlatform: '"Windows"',
      wasmMathEngine: 'v8',
    },
    behavior: {
      elapsedMs: 8500,
      focusEvents: 4,
      scrollEvents: 6,
      scrollDeltaVariance: 420,
      scrollPauseVariance: 180,
      keystrokeCount: 18,
      keystrokeDwellVariance: 18,
      keystrokeFlightVariance: 45,
      pointerSamples: Array.from({ length: 48 }, (_, i) => ({
        x: i * 12 + Math.sin(i * 0.4) * 18,
        y: i * 5 + Math.cos(i * 0.3) * 14,
        t: i * (16 + (i % 7) * 3),
        type: 'mouse' as const,
      })),
    },
    pow: { required: true, valid: true, difficultyBits: 14 },
    session: {
      previousGeoRegion: 'RU-MOW',
      previousGeoAtMs: 0,
      currentAtMs: 8500,
    },
    velocity: {
      deviceCount1h: 1,
      clusterCount1h: 1,
      phoneCount24h: 1,
      subnetCount1h: 2,
    },
    globalThreat: { optIn: true, clusterFraudScore: 0, phoneCrossTenantCount: 1 },
  };

  it('evaluates 1,000 full 5-layer payloads with p95 < 5 ms', () => {
    // Warm up
    for (let i = 0; i < 200; i++) {
      engine.evaluate(realisticPayload);
    }
    const samples: number[] = [];
    for (let i = 0; i < 1000; i++) {
      const t0 = performance.now();
      engine.evaluate(realisticPayload);
      samples.push(performance.now() - t0);
    }
    samples.sort((a, b) => a - b);
    const p50 = samples[Math.floor(samples.length * 0.5)]!;
    const p95 = samples[Math.floor(samples.length * 0.95)]!;
    const p99 = samples[Math.floor(samples.length * 0.99)]!;
    console.log(
      `[PERF] evaluate(1000): p50=${p50.toFixed(4)}ms p95=${p95.toFixed(4)}ms p99=${p99.toFixed(4)}ms`
    );
    expect(p95).toBeLessThan(5);
  });

  it('benchmarks computeClusterId + hammingDistanceHex64 (1,000 calls, p95 < 0.5 ms)', () => {
    const features = {
      webglExtDigest: 'ext_a1b2c3d4',
      gpuFamily: 'NVIDIA RTX 3080',
      cpuMemBucket: 'c8_m8',
      screenRatioDepth: '1920x1080_dpr1_24',
      audioHwCaps: 'sr48000_ch2',
      fontBitvec64: '0123456789abcdef',
      ja4Family: 't13d1516h2',
      engineMathSig: 'v8',
    };
    const other = computeClusterId(features, 'pepper');
    const samples: number[] = [];
    for (let i = 0; i < 1000; i++) {
      const t0 = performance.now();
      const id = computeClusterId(features, 'pepper');
      hammingDistanceHex64(id, other);
      samples.push(performance.now() - t0);
    }
    samples.sort((a, b) => a - b);
    const p50 = samples[Math.floor(samples.length * 0.5)]!;
    const p95 = samples[Math.floor(samples.length * 0.95)]!;
    console.log(`[PERF] clusterId+hamming(1000): p50=${p50.toFixed(4)}ms p95=${p95.toFixed(4)}ms`);
    expect(p95).toBeLessThan(0.5);
  });

  it('benchmarks verifyPow (1,000 calls, p95 < 0.5 ms)', () => {
    const params = {
      projectId: 'p1',
      nonce: 'n1',
      ja4Hash: 'j1',
      uaHash: 'u1',
      exp: 2_000_000_000,
      difficultyBits: 8,
    };
    const solved = solvePow(params)!;
    const samples: number[] = [];
    for (let i = 0; i < 1000; i++) {
      const t0 = performance.now();
      verifyPow({ ...params, solution: solved.solution, nowSec: 1_999_999_000 });
      samples.push(performance.now() - t0);
    }
    samples.sort((a, b) => a - b);
    const p50 = samples[Math.floor(samples.length * 0.5)]!;
    const p95 = samples[Math.floor(samples.length * 0.95)]!;
    console.log(`[PERF] verifyPow(1000): p50=${p50.toFixed(4)}ms p95=${p95.toFixed(4)}ms`);
    expect(p95).toBeLessThan(0.5);
  });
});

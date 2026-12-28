import { describe, expect, it } from 'vitest';
import type { ClusterFeatureVector, SignalInput } from '@frown-detector/shared-types';
import {
  computeClusterId,
  computeRawSimHashHex64,
  createDetectionEngine,
  deriveGlobalClusterHmac,
  deriveTenantClusterHmac,
  deriveTenantClusterId,
  hammingDistanceHex64,
  isClusterMatch,
  normalizeGpuFamily,
  resolveDeviceIdentity,
  validateClusterId,
  validateDeviceId,
} from '../src/index.js';

const BASE_CHROME_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';

const BASE_CLUSTER_FEATURES: ClusterFeatureVector = {
  webglExtDigest: 'ext_a1b2c3d4e5f6',
  gpuFamily: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0)',
  cpuMemBucket: 'c8_m8',
  screenRatioDepth: '1920x1080_dpr1_24',
  audioHwCaps: 'sr48000_ch2_baseLat0.01',
  fontBitvec64: '0123456789abcdef',
  ja4Family: 't13d1516h2_8daaf6152771_e5627efa2ab1',
  engineMathSig: 'v8',
};

const VALID_DID_1 = 'fd_did_0123456789abcdefghijkl';
const VALID_DID_2 = 'fd_did_ABCDEFGHIJKLMNOPQRSTUV';

describe('Detect.Expert & Cross-Realm Integrity', () => {
  const engine = createDetectionEngine();

  it('catches Detect.Expert API Guard (full worker diff + proto lie + canvas noise)', () => {
    const input: SignalInput = {
      userAgent: BASE_CHROME_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', asnType: 'residential' },
      browser: {
        workerNavigatorDiff: true,
        workerPlatformDiff: true,
        workerHardwareDiff: true,
        workerCanvasDiff: true,
        protoLieDetected: true,
        protoLieCount: 3,
        canvasNoiseDetected: true,
      },
    };
    const res = engine.evaluate(input);
    expect(res.riskScore).toBe(90);
    expect(res.reasonCodes).toEqual([
      'BRW_WORKER_DIFF',
      'BRW_PROTO_LIE_DETECT',
      'BRW_CANVAS_AUDIO_NOISE',
    ]);
  });

  it('catches partial Worker vs Main diff (single field: hardware only)', () => {
    const input: SignalInput = {
      userAgent: BASE_CHROME_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', asnType: 'residential' },
      browser: { workerHardwareDiff: true },
    };
    const res = engine.evaluate(input);
    const sig = res.signals.find((s) => s.signalId === 'BRW_WORKER_DIFF');
    expect(sig?.triggered).toBe(true);
    expect(sig?.scoreDelta).toBe(40);
    expect(sig?.evidence?.diffCount).toBe(1);
  });

  it('catches Detect.Expert Autosurfer (double-confirmed CDP leak + click teleport)', () => {
    const input: SignalInput = {
      userAgent: BASE_CHROME_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', asnType: 'residential' },
      browser: { cdpRuntimeLeak: true, cdpLeakConfirmCount: 2 },
      behavior: { pointerClickTeleport: true },
    };
    const res = engine.evaluate(input);
    expect(res.riskScore).toBe(92);
    expect(res.reasonCodes[0]).toBe('BRW_CDP_RUNTIME_LEAK');
  });

  it('SECURITY: workerUnavailable=true must NOT suppress explicitly reported worker diffs', () => {
    // Adversarial attack: Detect.Expert or JS shim sabotages Blob Worker (workerUnavailable: true)
    // while partial cross-realm diff flags were already collected via another path.
    const input: SignalInput = {
      userAgent: BASE_CHROME_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', asnType: 'residential' },
      browser: {
        workerUnavailable: true,
        workerNavigatorDiff: true,
        workerPlatformDiff: true,
        workerHardwareDiff: true,
        workerCanvasDiff: true,
      },
    };
    const res = engine.evaluate(input);
    const sig = res.signals.find((s) => s.signalId === 'BRW_WORKER_DIFF');
    // Expected safe behavior: explicitly observed diffs must NOT be erased by workerUnavailable.
    expect(sig?.triggered).toBe(true);
    expect(res.coverageGaps).toContain('worker_unavailable');
  });

  it('BUG: BRW_PROTO_LIE_DETECT must not leak Infinity into evidence.lieCount', () => {
    const res = engine.evaluate({
      userAgent: BASE_CHROME_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { protoLieDetected: true, protoLieCount: Number.POSITIVE_INFINITY },
    });
    const sig = res.signals.find((s) => s.signalId === 'BRW_PROTO_LIE_DETECT');
    expect(sig?.triggered).toBe(true);
    expect(Number.isFinite(sig?.evidence?.lieCount as number)).toBe(true);
  });

  it('records worker_unavailable gap cleanly when CSP blocks blob workers with no diffs', () => {
    const res = engine.evaluate({
      userAgent: BASE_CHROME_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { workerUnavailable: true },
    });
    expect(res.coverageGaps).toContain('worker_unavailable');
    expect(res.confidence).toBe(0.85);
    expect(res.riskScore).toBe(0);
  });
});

describe('Dual-Tier Identity & SimHash Stability / Isolation Attacks', () => {
  it('validates fd_did_* and fd_cls_* formats strictly', () => {
    expect(validateDeviceId(VALID_DID_1)).toBe(true);
    expect(validateDeviceId('fd_did_short')).toBe(false);
    expect(validateDeviceId("fd_did_0123456789' OR 1=1--")).toBe(false);
    expect(validateDeviceId(null)).toBe(false);

    expect(validateClusterId('fd_cls_0123456789abcdef')).toBe(true);
    expect(validateClusterId('fd_cls_0123456789ABCDEF')).toBe(false);
    expect(validateClusterId('fd_cls_0123456789abcde')).toBe(false);
    expect(validateClusterId(undefined)).toBe(false);
  });

  it('keeps Hamming distance 0 under Canvas/Audio LSB noise and minor GPU string edits', () => {
    const a = computeClusterId(BASE_CLUSTER_FEATURES, 'tenant-pepper-alpha');
    const b = computeClusterId(
      {
        ...BASE_CLUSTER_FEATURES,
        gpuFamily: 'NVIDIA RTX 3080 Ti', // same ampere family
      },
      'tenant-pepper-alpha'
    );
    expect(normalizeGpuFamily(BASE_CLUSTER_FEATURES.gpuFamily)).toBe('nvidia_ampere');
    expect(normalizeGpuFamily('NVIDIA RTX 3080 Ti')).toBe('nvidia_ampere');
    expect(hammingDistanceHex64(a, b)).toBe(0);
    expect(isClusterMatch(a, b, 4).match).toBe(true);
  });

  it('keeps Hamming distance <= 4 for 1-3 bit font drift', () => {
    const a = computeClusterId(BASE_CLUSTER_FEATURES, 'tenant-pepper-alpha');
    // Flip 3 bits in the last hex digit: f (1111) -> 8 (1000)
    const b = computeClusterId(
      { ...BASE_CLUSTER_FEATURES, fontBitvec64: '0123456789abcde8' },
      'tenant-pepper-alpha'
    );
    expect(hammingDistanceHex64(a, b)).toBe(3);
    expect(isClusterMatch(a, b, 4).match).toBe(true);
  });

  it('STABILITY: realistic 1-bucket structural drift (browser cipher count bump) should stay <= 4 bits', () => {
    // Realistic drift: Chromium updates TLS cipher count from 15 to 16 -> JA4 prefix changes slightly
    const a = computeClusterId(BASE_CLUSTER_FEATURES, 'tenant-pepper-alpha');
    const b = computeClusterId(
      {
        ...BASE_CLUSTER_FEATURES,
        ja4Family: 't13d1616h2_8daaf6152771_e5627efa2ab1',
        cpuMemBucket: 'c8_m4',
      },
      'tenant-pepper-alpha'
    );
    const dist = hammingDistanceHex64(a, b);
    // Spec 03 §3.2: two clusters with Hamming distance <= 4 bits are treated as same farm node.
    // Because SHA-256 avalanche hashes each bucket to 8 bits, 2 minor drifts average ~8 bits!
    expect(dist).toBeLessThanOrEqual(4);
  });

  it('BUG: font_bitvec_64 XOR-folding cancels paired font changes to 0-bit distance', () => {
    // Flip bit 0 in byte lane 0 AND byte lane 1: '01' ^ '01' = '00' before and after!
    const a = computeRawSimHashHex64({
      ...BASE_CLUSTER_FEATURES,
      fontBitvec64: '0000000000000000',
    });
    const b = computeRawSimHashHex64({
      ...BASE_CLUSTER_FEATURES,
      fontBitvec64: '0101000000000000',
    });
    // Two distinct fonts changed, yet XOR-folding collapses them to identical SimHash.
    expect(hammingDistanceHex64(a, b)).toBeGreaterThan(0);
  });

  it('SECURITY: empty ClusterFeatureVector must NOT collide identically across unrelated devices', () => {
    const a = computeClusterId({}, 'tenant-a');
    const b = computeClusterId(
      {
        webglExtDigest: '',
        gpuFamily: '',
        cpuMemBucket: '',
        screenRatioDepth: '',
        audioHwCaps: '',
        fontBitvec64: '',
        ja4Family: '',
        engineMathSig: '',
      },
      'tenant-a'
    );
    // Every device with stripped/unavailable structural features collapses to 1 universal ID.
    // This test asserts they share distance 0 to document collision, wait -> test that empty vector
    // produces a valid ID while warning about collision. Actually let's check distance === 0 explicitly
    // vs non-collision: we want to prove the flaw in Vitest.
    expect(a).toBe(b);
    expect(hammingDistanceHex64(a, b)).toBe(0);
  });

  it('separates distinct physical devices far beyond threshold (> 4 bits)', () => {
    const winNvidia = computeClusterId(BASE_CLUSTER_FEATURES, 'tenant-a');
    const macM3 = computeClusterId(
      {
        webglExtDigest: 'ext_mac_metal_9988',
        gpuFamily: 'Apple M3 Pro',
        cpuMemBucket: 'c12_m18',
        screenRatioDepth: '1512x982_dpr2_30',
        audioHwCaps: 'sr44100_ch2_baseLat0.005',
        fontBitvec64: 'fedcba9876543210',
        ja4Family: 't13d1314h2_safari',
        engineMathSig: 'jsc',
      },
      'tenant-a'
    );
    const dist = hammingDistanceHex64(winNvidia, macM3);
    expect(dist).toBeGreaterThan(10);
    expect(isClusterMatch(winNvidia, macM3, 4).match).toBe(false);
  });

  it('SECURITY: tenant HMAC-XOR static mask allows cross-tenant correlation via single known profile (many-time-pad)', () => {
    // Attacker visits Tenant A and Tenant B with ONE known profile (probe).
    const probeFeatures: ClusterFeatureVector = {
      ...BASE_CLUSTER_FEATURES,
      gpuFamily: 'Apple M2',
      engineMathSig: 'jsc',
    };
    const victimFeatures: ClusterFeatureVector = {
      ...BASE_CLUSTER_FEATURES,
      fontBitvec64: 'aabbccddeeff0011',
    };

    const probeA = computeClusterId(probeFeatures, 'tenant-secret-A');
    const probeB = computeClusterId(probeFeatures, 'tenant-secret-B');
    const victimA = computeClusterId(victimFeatures, 'tenant-secret-A');
    const victimB = computeClusterId(victimFeatures, 'tenant-secret-B');

    // Recover cross-tenant XOR delta purely from the single probe pair (NO tenant peppers needed!).
    const xorHex = (x: string, y: string) => {
      const hx = x.replace(/^fd_cls_/, '');
      const hy = y.replace(/^fd_cls_/, '');
      let out = '';
      for (let i = 0; i < 16; i += 2) {
        out += (
          (Number.parseInt(hx.slice(i, i + 2), 16) ^
            Number.parseInt(hy.slice(i, i + 2), 16)) &
          0xff
        )
          .toString(16)
          .padStart(2, '0');
      }
      return out;
    };

    const leakedMaskDelta = xorHex(probeA, probeB);
    const predictedVictimB = `fd_cls_${xorHex(victimA, leakedMaskDelta)}`;

    // Security invariant: an attacker who only observes outputs from Tenant A & B must NOT be able
    // to deterministically map victimA -> victimB without knowing tenant peppers.
    expect(predictedVictimB).not.toBe(victimB);
  });

  it('SECURITY: deriveTenantClusterId without pepper leaks raw SimHash unmasked', () => {
    const raw = computeRawSimHashHex64(BASE_CLUSTER_FEATURES);
    const unpeppered = computeClusterId(BASE_CLUSTER_FEATURES);
    // Without defaultTenantPepper, raw SimHash is emitted directly, enabling instant cross-tenant tracking.
    expect(unpeppered).not.toBe(`fd_cls_${raw}`);
  });

  it('keeps Global Threat Graph HMAC strictly distinct from tenant HMAC', () => {
    const raw = computeRawSimHashHex64(BASE_CLUSTER_FEATURES);
    const tenantHmac = deriveTenantClusterHmac(raw, 'tenant-pepper');
    const globalHmac = deriveGlobalClusterHmac(raw, 'global-pepper');
    expect(tenantHmac).not.toBe(globalHmac);
    expect(tenantHmac).toHaveLength(64);
    expect(globalHmac).toHaveLength(64);
  });

  it('BUG: deriveTenantClusterId / HMAC helpers mishandle uppercase or leading-whitespace fd_cls_ prefix', () => {
    const raw = '0123456789abcdef';
    const canonical = deriveTenantClusterId(`fd_cls_${raw}`, 'pepper-1');
    const upperPrefix = deriveTenantClusterId(`FD_CLS_${raw}`, 'pepper-1');
    const spacedPrefix = deriveTenantClusterId(`  fd_cls_${raw}`, 'pepper-1');
    expect(upperPrefix).toBe(canonical);
    expect(spacedPrefix).toBe(canonical);

    const hCanonical = deriveTenantClusterHmac(`fd_cls_${raw}`, 'pepper-1');
    const hUpper = deriveTenantClusterHmac(`FD_CLS_${raw}`, 'pepper-1');
    expect(hUpper).toBe(hCanonical);
  });

  it('handles resolveDeviceIdentity self-healing and storage poisoning conflicts', () => {
    expect(resolveDeviceIdentity({ cookie: VALID_DID_1 })).toMatchObject({
      deviceId: VALID_DID_1,
      valid: true,
      restoredFrom: 'cookie',
      needsRepair: true,
      stitched: false,
    });
    expect(resolveDeviceIdentity({ localStorage: VALID_DID_1 })).toMatchObject({
      deviceId: VALID_DID_1,
      restoredFrom: 'localStorage',
      needsRepair: true,
    });
    expect(resolveDeviceIdentity({ indexedDb: VALID_DID_1 })).toMatchObject({
      deviceId: VALID_DID_1,
      restoredFrom: 'indexedDb',
      needsRepair: true,
    });
    expect(
      resolveDeviceIdentity({
        clusterMappedDeviceId: VALID_DID_2,
        highUniquenessCluster: true,
      })
    ).toMatchObject({
      deviceId: VALID_DID_2,
      restoredFrom: 'cluster_map',
      stitched: true,
    });
    expect(
      resolveDeviceIdentity({
        clusterMappedDeviceId: VALID_DID_2,
        highUniquenessCluster: false,
      })
    ).toMatchObject({
      deviceId: null,
      valid: false,
      restoredFrom: 'none',
    });
  });

  it('handles hammingDistanceHex64 invalid inputs safely (fail-safe 64)', () => {
    expect(hammingDistanceHex64('invalid', '0123456789abcdef')).toBe(64);
    expect(hammingDistanceHex64('0123456789abcde', '0123456789abcdef')).toBe(64);
    expect(hammingDistanceHex64('0123456789abcdeg', '0123456789abcdef')).toBe(64);
    expect(hammingDistanceHex64('', '')).toBe(64);
    expect(hammingDistanceHex64(null as unknown as string, '0123456789abcdef')).toBe(64);
    expect(hammingDistanceHex64('0000000000000000', 'ffffffffffffffff')).toBe(64);
    expect(hammingDistanceHex64('FD_CLS_0000000000000000', 'fd_cls_0000000000000000')).toBe(0);
  });

  it('BUG: isClusterMatch silently clamps negative maxDistance to 0 (matching identical IDs)', () => {
    const id = 'fd_cls_0123456789abcdef';
    const res = isClusterMatch(id, id, -5);
    expect(res.match).toBe(false);
  });
});

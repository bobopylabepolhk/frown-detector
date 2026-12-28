import { describe, expect, it } from 'vitest';
import type { SignalInput } from '@frown-detector/shared-types';
import { createDetectionEngine } from '../src/index.js';

const CHROME_WIN_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
const IOS_SAFARI_UA =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1';
const ANDROID_CHROME_UA =
  'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Mobile Safari/537.36';

describe('RU Mobile CGNAT False-Positive Storm & Corroborated Re-Enable', () => {
  const engine = createDetectionEngine();

  it('50 honest users sharing 1 mobile_cgnat IPv4 subnet get 0 hard blocks and suppressed VEL_SUBNET_CORRELATED', () => {
    let hardBlocks = 0;
    let maxScore = 0;

    for (let i = 0; i < 50; i++) {
      const res = engine.evaluate({
        userAgent: i % 2 === 0 ? ANDROID_CHROME_UA : IOS_SAFARI_UA,
        triggerType: 'form_submit',
        edge: {
          ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
          asnType: 'mobile_cgnat',
          asn: 8359, // MTS
          tcpTtl: 55,
          tcpRttUs: 18_000 + (i % 10) * 1000,
          tlsRttUs: 95_000 + (i % 10) * 5000, // ~5.2x jitter (< 7.5x CGNAT threshold)
          geoCc: 'RU',
          geoRegion: 'RU-MOW',
        },
        browser: {
          timezone: 'Europe/Moscow',
          isTouchOnly: true,
          iosMotionPermissionGated: i % 2 === 1,
        },
        behavior: {
          elapsedMs: 4500 + i * 100,
          focusEvents: 3,
          autofillDetected: i % 3 === 0,
          touchRadiusZeroRatio: 0.1,
          deviceMotionVariance: i % 2 === 1 ? 0 : 0.45,
        },
        velocity: {
          subnetCount1h: 50,
          deviceCount1h: 1,
          clusterCount1h: 1,
          phoneCount24h: 1,
        },
      });

      if (res.riskScore >= 75) hardBlocks++;
      if (res.riskScore > maxScore) maxScore = res.riskScore;
      const cgnatFlag = res.signals.find((s) => s.signalId === 'NET_MOBILE_CGNAT_FLAG');
      const subnetSig = res.signals.find((s) => s.signalId === 'VEL_SUBNET_CORRELATED');
      expect(cgnatFlag?.triggered).toBe(true);
      expect(cgnatFlag?.scoreDelta).toBe(0);
      expect(subnetSig?.triggered).toBe(false);
      expect(subnetSig?.evidence?.suppressedOnCgnat).toBe(true);
    }

    expect(hardBlocks).toBe(0);
    expect(maxScore).toBe(0);
  });

  it('re-enables VEL_SUBNET_CORRELATED on mobile_cgnat when corroborated by cluster or behavioral anomaly', () => {
    const res = engine.evaluate({
      userAgent: ANDROID_CHROME_UA,
      triggerType: 'form_submit',
      edge: {
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        asnType: 'mobile_cgnat',
      },
      browser: { workerHardwareDiff: true },
      velocity: { subnetCount1h: 50 },
    });
    const subnetSig = res.signals.find((s) => s.signalId === 'VEL_SUBNET_CORRELATED');
    expect(subnetSig?.triggered).toBe(true);
    expect(subnetSig?.scoreDelta).toBe(20);
    expect(subnetSig?.evidence?.suppressedOnCgnat).toBe(false);
    expect(res.riskScore).toBe(60);
  });

  it('SPEC-GAP: CGNAT suppression stays active even when corroborated by VEL_DEVICE_BURST + POW_INVALID_OR_MISSING', () => {
    const res = engine.evaluate({
      userAgent: ANDROID_CHROME_UA,
      triggerType: 'form_submit',
      edge: {
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        asnType: 'mobile_cgnat',
      },
      pow: { required: true, valid: false },
      velocity: { subnetCount1h: 50, deviceCount1h: 20 },
    });
    const subnetSig = res.signals.find((s) => s.signalId === 'VEL_SUBNET_CORRELATED');
    // Clearly botty subnet burst with invalid PoW + device burst should lift CGNAT suppression.
    expect(subnetSig?.triggered).toBe(true);
  });

  it('triggers NET_RTT_PROXY_DELTA on mobile_cgnat only when ratio >= 7.5x and delta >= 30ms', () => {
    const res = engine.evaluate({
      userAgent: ANDROID_CHROME_UA,
      triggerType: 'form_submit',
      edge: {
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        asnType: 'mobile_cgnat',
        tcpRttUs: 10_000,
        tlsRttUs: 80_000, // 8x, 70ms delta
      },
    });
    expect(res.signals.find((s) => s.signalId === 'NET_RTT_PROXY_DELTA')?.triggered).toBe(true);
  });
});

describe('Honest Edge Cases & Single-Signal Safeguards', () => {
  const engine = createDetectionEngine();

  it('iOS Safari ios_motion_gated emits weight 0 gap and 0.0 confidence penalty', () => {
    const res = engine.evaluate({
      userAgent: IOS_SAFARI_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', asnType: 'residential' },
      browser: { isTouchOnly: true, iosMotionPermissionGated: true },
      behavior: { deviceMotionVariance: 0, elapsedMs: 4000, focusEvents: 2 },
    });
    expect(res.coverageGaps).toContain('ios_motion_gated');
    expect(res.confidence).toBe(1.0);
    expect(res.signals.find((s) => s.signalId === 'BEH_MOBILE_TOUCH_MOTION')?.triggered).toBe(false);
    expect(res.signals.find((s) => s.signalId === 'BEH_POINTER_KINEMATICS')?.triggered).toBe(false);
    expect(res.riskScore).toBe(0);
  });

  it('SECURITY: iosMotionPermissionGated=true must NOT suppress touchRadiusZeroRatio=1.0 emulator signal', () => {
    // DeviceMotionEvent.requestPermission only gates motion sensors, NOT Touch.radiusX/Y!
    const res = engine.evaluate({
      userAgent: IOS_SAFARI_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { isTouchOnly: true, iosMotionPermissionGated: true },
      behavior: { touchRadiusZeroRatio: 1.0, deviceMotionVariance: 0 },
    });
    expect(res.signals.find((s) => s.signalId === 'BEH_MOBILE_TOUCH_MOTION')?.triggered).toBe(true);
  });

  it('allows legitimate Chrome/Yandex autofill fast-submit, but catches honeypot', () => {
    const honest = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      behavior: {
        autofillDetected: true,
        elapsedMs: 1200,
        focusEvents: 1,
        pasteFieldCount: 4,
        totalFilledFields: 4,
      },
      deception: { honeypotFilled: false },
    });
    expect(honest.riskScore).toBe(0);

    const hpBot = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      behavior: { autofillDetected: true, elapsedMs: 1200 },
      deception: { honeypotFilled: true },
    });
    expect(hpBot.riskScore).toBeGreaterThanOrEqual(85);
  });

  it('disables BEH_POINTER_KINEMATICS on touch-only mobile', () => {
    const res = engine.evaluate({
      userAgent: ANDROID_CHROME_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { isTouchOnly: true },
      behavior: {
        pointerClickTeleport: true,
        pointerSamples: [
          { x: 0, y: 0, t: 0, type: 'touch' },
          { x: 100, y: 100, t: 100, type: 'touch' },
          { x: 200, y: 200, t: 200, type: 'touch' },
          { x: 300, y: 300, t: 300, type: 'touch' },
        ],
      },
    });
    expect(res.signals.find((s) => s.signalId === 'BEH_POINTER_KINEMATICS')?.triggered).toBe(false);
  });

  it('SECURITY: desktop Windows bot claiming type="touch" bypasses BEH_POINTER_KINEMATICS', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { isTouchOnly: false },
      behavior: {
        pointerSamples: [
          { x: 0, y: 0, t: 0, type: 'touch' },
          { x: 100, y: 100, t: 100, type: 'touch' },
          { x: 200, y: 200, t: 200, type: 'touch' },
          { x: 300, y: 300, t: 300, type: 'touch' },
        ],
      },
    });
    expect(res.signals.find((s) => s.signalId === 'BEH_POINTER_KINEMATICS')?.triggered).toBe(true);
  });

  it('SECURITY: 2-field stolen-PII form bulk paste (Name + Phone) bypasses BEH_KEYSTROKE_VELOCITY', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      behavior: {
        autofillDetected: false,
        pasteFieldCount: 2,
        totalFilledFields: 2,
        keystrokeCount: 0,
      },
    });
    expect(res.signals.find((s) => s.signalId === 'BEH_KEYSTROKE_VELOCITY')?.triggered).toBe(true);
  });

  it('BUG: BEH_SCROLL_ANOMALY ignores scrollDeltaVariance=0.01 when scrollPauseVariance omitted', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      behavior: {
        scrollEvents: 5,
        scrollDeltaVariance: 0.005,
      },
    });
    expect(res.signals.find((s) => s.signalId === 'BEH_SCROLL_ANOMALY')?.triggered).toBe(true);
  });

  it('single noisy signals NEVER cross step-up (40) or shadowban (75) thresholds alone', () => {
    const cases: Array<[string, SignalInput, number]> = [
      [
        'VPN TZ mismatch',
        {
          userAgent: CHROME_WIN_UA,
          triggerType: 'form_submit',
          edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', geoCc: 'RU', geoRegion: 'RU-MOW' },
          browser: { timezone: 'Europe/Berlin' },
        },
        12,
      ],
      [
        'Datacenter ASN alone',
        {
          userAgent: CHROME_WIN_UA,
          triggerType: 'form_submit',
          edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', asnType: 'datacenter', asn: 24940 },
        },
        25,
      ],
      [
        'Canvas noise alone',
        {
          userAgent: CHROME_WIN_UA,
          triggerType: 'form_submit',
          edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
          browser: { canvasNoiseDetected: true },
        },
        18,
      ],
      [
        'Audio noise alone',
        {
          userAgent: CHROME_WIN_UA,
          triggerType: 'form_submit',
          edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
          browser: { audioNoiseDetected: true },
        },
        18,
      ],
      [
        'Empty WebRTC ICE alone',
        {
          userAgent: CHROME_WIN_UA,
          triggerType: 'form_submit',
          edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
          browser: { webrtcEmptyCandidates: true },
        },
        12,
      ],
      [
        'TCP TTL OS mismatch alone',
        {
          userAgent: CHROME_WIN_UA,
          triggerType: 'form_submit',
          edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', tcpTtl: 52 },
        },
        18,
      ],
      [
        'RTT proxy delta alone',
        {
          userAgent: CHROME_WIN_UA,
          triggerType: 'form_submit',
          edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', tcpRttUs: 5000, tlsRttUs: 140000 },
        },
        22,
      ],
      [
        'Client hints mismatch alone',
        {
          userAgent: CHROME_WIN_UA,
          triggerType: 'form_submit',
          edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
          browser: { clientHintsPlatform: 'Linux' },
        },
        24,
      ],
    ];

    for (const [name, input, expected] of cases) {
      const res = engine.evaluate(input);
      expect(res.riskScore, name).toBe(expected);
      expect(res.riskScore, `${name} < 40`).toBeLessThan(40);
      expect(res.riskScore, `${name} < 75`).toBeLessThan(75);
    }
  });

  it('BUG: NET_GEO_TZ_MISMATCH misses RU-MOS (Moscow Oblast) claiming Asia/Kamchatka', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', geoCc: 'RU', geoRegion: 'RU-MOS' },
      browser: { timezone: 'Asia/Kamchatka' },
    });
    expect(res.signals.find((s) => s.signalId === 'NET_GEO_TZ_MISMATCH')?.triggered).toBe(true);
  });
});

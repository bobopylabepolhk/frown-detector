import { describe, expect, it } from 'vitest';
import type { SignalInput } from '@frown-detector/shared-types';
import { createDetectionEngine } from '../src/index.js';

const CHROME_WIN_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
const CHROME_LINUX_UA =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
const FIREFOX_WIN_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0';
const SAFARI_MAC_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15';

describe('Camoufox & Stealth Antidetect Attacks', () => {
  const engine = createDetectionEngine();

  it('detects Camoufox (SpiderMonkey math engine claiming Chromium UA)', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', asnType: 'residential' },
      browser: {
        clientHintsPlatform: 'Windows',
        wasmMathEngine: 'spidermonkey',
      },
    });
    const sig = res.signals.find((s) => s.signalId === 'BRW_WASM_MATH_ENGINE');
    expect(sig?.triggered).toBe(true);
    expect(sig?.scoreDelta).toBe(32);
    expect(sig?.evidence?.mismatch).toBe('spidermonkey_vs_chromium');
  });

  it('does NOT flag legitimate Firefox with SpiderMonkey or Safari with JSC', () => {
    const ff = engine.evaluate({
      userAgent: FIREFOX_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1715h2_5b57614c22b0_5c2c66f702b0', asnType: 'residential' },
      browser: { wasmMathEngine: 'spidermonkey' },
    });
    expect(ff.riskScore).toBe(0);

    const sf = engine.evaluate({
      userAgent: SAFARI_MAC_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d2014h2_a09f3c656075_14788d8d241b', asnType: 'residential' },
      browser: { wasmMathEngine: 'jsc' },
    });
    expect(sf.riskScore).toBe(0);
  });

  it('SECURITY GAP: Camoufox spoofing Chromium UA reaches only 32 (below step-up threshold 40)', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', asnType: 'residential' },
      browser: { wasmMathEngine: 'spidermonkey' },
    });
    // Hard engine-family contradiction (Gecko claiming Chromium) should at least trigger step-up (>= 40).
    expect(res.riskScore).toBeGreaterThanOrEqual(40);
  });

  it('handles CDP Runtime.enable single-confirm vs double-confirm edge cases', () => {
    // Single unverified hit must NOT trigger hard floor 70
    const single = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { cdpRuntimeLeak: true, cdpLeakConfirmCount: 1 },
    });
    expect(single.signals.find((s) => s.signalId === 'BRW_CDP_RUNTIME_LEAK')?.triggered).toBe(false);
    expect(single.riskScore).toBe(0);

    // Double confirmed triggers hard floor 70
    const double = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { cdpRuntimeLeak: true, cdpLeakConfirmCount: 2 },
    });
    expect(double.riskScore).toBeGreaterThanOrEqual(70);

    // Zero or negative confirm count must NOT trigger
    const zero = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { cdpRuntimeLeak: true, cdpLeakConfirmCount: 0 },
    });
    expect(zero.riskScore).toBe(0);

    // cdpRuntimeLeak: false with high confirm count must NOT trigger
    const falseFlag = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { cdpRuntimeLeak: false, cdpLeakConfirmCount: 5 },
    });
    expect(falseFlag.riskScore).toBe(0);
  });

  it('SPEC-GAP: cdpRuntimeLeak=true with omitted cdpLeakConfirmCount assumes double-confirm (hard floor 70)', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { cdpRuntimeLeak: true },
    });
    // Spec 03 requires "when verified twice" — omitted count bypasses double-confirm safeguard.
    expect(res.signals.find((s) => s.signalId === 'BRW_CDP_RUNTIME_LEAK')?.triggered).toBe(false);
  });

  it('evasion profile: rebrowser-patches hiding Runtime.enable on Linux SwiftShader scores below shadowban', () => {
    // Reproduces Suite C rebrowser-patches/nodriver hiding Runtime.enable with Linux UA downgrade
    const input: SignalInput = {
      userAgent: CHROME_LINUX_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1', asnType: 'residential', tcpTtl: 64 },
      browser: {
        cdpRuntimeLeak: false, // suppressed by rebrowser-patches
        webdriver: false,
        webglRenderer: 'Google SwiftShader', // capped to +12 because UA claims Linux!
        clientHintsPlatform: 'Linux',
      },
      behavior: {
        elapsedMs: 3500,
        focusEvents: 2,
        pointerSamples: [
          { x: 0, y: 0, t: 0 },
          { x: 100, y: 100, t: 100 },
          { x: 200, y: 200, t: 200 },
          { x: 300, y: 300, t: 300 },
        ],
      },
    };
    const res = engine.evaluate(input);
    // Only Linux SwiftShader (12) + Straight Line (22) = 34 (< 40 step-up, < 75 shadowban!)
    expect(res.riskScore).toBeGreaterThanOrEqual(40);
  });

  it('SECURITY: HeadlessChrome in secChUa / clientHintsBrands is NOT detected', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: {
        clientHintsPlatform: 'Windows',
        clientHintsBrands: ['HeadlessChrome', 'Chromium'],
        secChUa: '"HeadlessChrome";v="134", "Chromium";v="134"',
      },
    });
    expect(res.riskScore).toBeGreaterThan(0);
  });

  it('SECURITY: Microsoft Basic Render Driver (Windows software WebGL) is NOT detected', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { webglRenderer: 'ANGLE (Microsoft, Microsoft Basic Render Driver Direct3D11)' },
    });
    expect(res.signals.find((s) => s.signalId === 'BRW_WEBGL_SWIFTSHADER')?.triggered).toBe(true);
  });

  it('SECURITY: browser.platform mismatch against UA / Client Hints is completely ignored', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: {
        platform: 'Linux x86_64', // obvious mismatch vs Windows UA
        clientHintsPlatform: 'Windows',
      },
    });
    expect(res.signals.find((s) => s.signalId === 'BRW_CLIENT_HINTS_MISMATCH')?.triggered).toBe(true);
  });

  it('BUG: automationGlobals containing empty string falsely triggers BRW_WEBDRIVER_ARTIFACTS', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      browser: { automationGlobals: [''] },
    });
    expect(res.signals.find((s) => s.signalId === 'BRW_WEBDRIVER_ARTIFACTS')?.triggered).toBe(false);
  });

  it('BUG: JA4 t12d1500h2 (TLS 1.2 + h2 ALPN + 00 extensions) falsely triggers legacy TLS HTTP/1.1 mismatch', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't12d1500h2_8daaf6152771_e5627efa2ab1' },
    });
    expect(res.signals.find((s) => s.signalId === 'NET_JA4_UA_MISMATCH')?.triggered).toBe(false);
  });

  it('BUG: JA4H containing substring "go" (e.g., "google_chrome") falsely triggers NET_H2_JA4H_MISMATCH', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: {
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        ja4h: 'po20google_chrome_tag',
      },
    });
    expect(res.signals.find((s) => s.signalId === 'NET_H2_JA4H_MISMATCH')?.triggered).toBe(false);
  });

  it('SECURITY: NET_JA4_UA_MISMATCH misses 0-cipher JA4 prefix (t13d0000h2)', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: { ja4: 't13d0000h2_000000000000_000000000000' },
    });
    expect(res.signals.find((s) => s.signalId === 'NET_JA4_UA_MISMATCH')?.triggered).toBe(true);
  });

  it('SECURITY: NET_H2_JA4H_MISMATCH misses Chromium sending Firefox pseudo-header order m,p,a,s', () => {
    const res = engine.evaluate({
      userAgent: CHROME_WIN_UA,
      triggerType: 'form_submit',
      edge: {
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        h2: 'm,p,a,s',
      },
    });
    expect(res.signals.find((s) => s.signalId === 'NET_H2_JA4H_MISMATCH')?.triggered).toBe(true);
  });
});

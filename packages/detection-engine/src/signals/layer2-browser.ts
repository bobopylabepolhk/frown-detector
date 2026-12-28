import type {
  CoverageGap,
  SignalEvaluation,
  SignalInput,
} from '@frown-detector/shared-types';
import type { LayerEvaluationContext, LayerEvaluationResult } from '../types.js';
import {
  addGapOnce,
  clampNonNegativeInt,
  isFiniteNumber,
  parseBrowserFamily,
  parseOsFamily,
} from '../utils.js';

const SOFTWARE_RENDERER_RE =
  /(swiftshader|llvmpipe|mesa\s+offscreen|software\s+rasterizer|softpipe|microsoft\s+basic\s+render\s+driver)/i;

function normalizePlatformFamily(platform?: string): string {
  if (!platform) return 'unknown';
  const p = platform.replace(/"/g, '').trim().toLowerCase();
  if (p.includes('win')) return 'windows';
  if (p.includes('mac') || p.includes('darwin')) return 'macos';
  if (p.includes('android')) return 'android';
  if (p.includes('ios') || p.includes('iphone') || p.includes('ipad')) return 'ios';
  if (p.includes('linux') || p.includes('cros')) return 'linux';
  return 'unknown';
}

function detectClientHintsMismatch(
  userAgent: string | undefined,
  browser: NonNullable<SignalInput['browser']>
): string | null {
  const osFamily = parseOsFamily(userAgent);
  const uaFamily = parseBrowserFamily(userAgent);

  const navPlatform = normalizePlatformFamily(browser.platform);
  const chPlatform = normalizePlatformFamily(browser.clientHintsPlatform);
  const secPlatform = normalizePlatformFamily(browser.secChUaPlatform);

  const navMatchesOs = (plat: string, os: string) =>
    plat === os || (plat === 'linux' && os === 'android');

  // Chromium UA reduction freezes Windows version string ("Windows 10"), NOT the OS family.
  if (chPlatform !== 'unknown' && osFamily !== 'unknown' && chPlatform !== osFamily) {
    return 'client_hints_platform_ua_mismatch';
  }
  if (secPlatform !== 'unknown' && osFamily !== 'unknown' && secPlatform !== osFamily) {
    return 'sec_ch_ua_platform_mismatch';
  }
  if (chPlatform !== 'unknown' && secPlatform !== 'unknown' && chPlatform !== secPlatform) {
    return 'client_hints_vs_sec_ch_platform_mismatch';
  }
  if (navPlatform !== 'unknown' && osFamily !== 'unknown' && !navMatchesOs(navPlatform, osFamily)) {
    return 'navigator_platform_ua_mismatch';
  }
  if (
    navPlatform !== 'unknown' &&
    chPlatform !== 'unknown' &&
    !navMatchesOs(navPlatform, chPlatform)
  ) {
    return 'navigator_platform_ch_mismatch';
  }
  if (
    navPlatform !== 'unknown' &&
    secPlatform !== 'unknown' &&
    !navMatchesOs(navPlatform, secPlatform)
  ) {
    return 'navigator_platform_sec_ch_mismatch';
  }

  // Brand checks against UA family
  const brands = (browser.clientHintsBrands ?? []).map((b) => b.toLowerCase()).join(' ');
  const secUa = (browser.secChUa ?? '').toLowerCase();
  const combined = `${brands} ${secUa}`.trim();
  if (combined && combined.includes('headlesschrome')) {
    return 'headless_chrome_sec_ch_brand';
  }
  if (combined && uaFamily === 'firefox' && (combined.includes('chromium') || combined.includes('google chrome'))) {
    return 'firefox_ua_chromium_sec_ch_brands';
  }
  if (combined && uaFamily === 'safari' && (combined.includes('chromium') || combined.includes('google chrome'))) {
    return 'safari_ua_chromium_sec_ch_brands';
  }

  // Architecture mismatch (e.g. arm64 mobile reporting x86 on desktop? keep conservative)
  const arch = (browser.clientHintsArchitecture ?? '').toLowerCase();
  if (arch && osFamily === 'ios' && (arch === 'x86' || arch === 'x86_64')) {
    return 'ios_x86_arch_mismatch';
  }

  return null;
}

/**
 * Layer 2 — Browser, Cross-Realm & Anti-Detect Integrity.
 * Defends against Detect.Expert API Guard/Autosurfer, JS shims, Camoufox, and headless CDP.
 */
export function evaluateLayer2Browser(
  input: SignalInput,
  ctx: LayerEvaluationContext
): LayerEvaluationResult {
  const signals: SignalEvaluation[] = [];
  const coverageGaps: CoverageGap[] = [];
  const browser = input.browser;
  const uaFamily = parseBrowserFamily(input.userAgent);
  const osFamily = parseOsFamily(input.userAgent);

  // 1. BRW_WORKER_DIFF (Dedicated Blob Worker / OffscreenCanvas vs Main Thread)
  if (browser?.workerUnavailable) {
    addGapOnce(coverageGaps, 'worker_unavailable');
  }
  const workerDiffReasons: string[] = [];
  if (browser) {
    if (browser.workerNavigatorDiff) workerDiffReasons.push('navigator');
    if (browser.workerPlatformDiff) workerDiffReasons.push('platform');
    if (browser.workerHardwareDiff) workerDiffReasons.push('hardware');
    if (browser.workerCanvasDiff) workerDiffReasons.push('offscreen_canvas');
  }
  const workerDiffTriggered = workerDiffReasons.length > 0;
  signals.push({
    signalId: 'BRW_WORKER_DIFF',
    layer: 2,
    triggered: workerDiffTriggered,
    scoreDelta: workerDiffTriggered ? ctx.weights.BRW_WORKER_DIFF : 0,
    evidence: workerDiffTriggered
      ? { diffs: workerDiffReasons.join(','), diffCount: workerDiffReasons.length }
      : undefined,
  });

  // 2. BRW_CDP_RUNTIME_LEAK (Hard floor 70 when verified twice; Detect.Expert Autosurfer / CDP)
  const cdpRaw = browser?.cdpRuntimeLeak === true;
  const cdpConfirmCount = browser?.cdpLeakConfirmCount;
  // Require explicit double-verification (>= 2 confirmations) per Spec 03 §1 Layer 2.
  const cdpVerified =
    cdpRaw && isFiniteNumber(cdpConfirmCount) && cdpConfirmCount >= 2;
  signals.push({
    signalId: 'BRW_CDP_RUNTIME_LEAK',
    layer: 2,
    triggered: cdpVerified,
    scoreDelta: cdpVerified ? ctx.weights.BRW_CDP_RUNTIME_LEAK : 0,
    hardFloor: cdpVerified ? ctx.hardFloors.BRW_CDP_RUNTIME_LEAK : undefined,
    evidence: cdpRaw
      ? {
          verified: cdpVerified,
          confirmCount: isFiniteNumber(cdpConfirmCount) ? cdpConfirmCount : 0,
        }
      : undefined,
  });

  // 3. BRW_WEBDRIVER_ARTIFACTS
  const nonEmptyGlobals = (browser?.automationGlobals ?? []).filter(
    (g) => typeof g === 'string' && g.trim().length > 0
  );
  const hasAutomationGlobals = nonEmptyGlobals.length > 0;
  const webdriverTriggered =
    browser?.webdriver === true ||
    browser?.cdcArtifacts === true ||
    hasAutomationGlobals;
  signals.push({
    signalId: 'BRW_WEBDRIVER_ARTIFACTS',
    layer: 2,
    triggered: webdriverTriggered,
    scoreDelta: webdriverTriggered ? ctx.weights.BRW_WEBDRIVER_ARTIFACTS : 0,
    evidence: webdriverTriggered
      ? {
          webdriver: browser?.webdriver === true,
          cdc: browser?.cdcArtifacts === true,
          globalsCount: nonEmptyGlobals.length,
        }
      : undefined,
  });

  // 4. BRW_WEBGL_SWIFTSHADER (cap soft weight if OS legitimately claims Linux)
  const renderer = browser?.webglRenderer ?? '';
  const isSoftwareRenderer = SOFTWARE_RENDERER_RE.test(renderer);
  const legitimateLinux = osFamily === 'linux';
  const webglDelta = isSoftwareRenderer
    ? legitimateLinux
      ? Math.min(ctx.weights.BRW_WEBGL_SWIFTSHADER, ctx.thresholds.linuxSoftwareWebglSoftWeight)
      : ctx.weights.BRW_WEBGL_SWIFTSHADER
    : 0;
  signals.push({
    signalId: 'BRW_WEBGL_SWIFTSHADER',
    layer: 2,
    triggered: isSoftwareRenderer,
    scoreDelta: webglDelta,
    evidence: isSoftwareRenderer
      ? { softwareRenderer: true, osFamily, cappedForLinux: legitimateLinux }
      : undefined,
  });

  // 5. BRW_PROTO_LIE_DETECT (iframe realm vs Main Function.prototype.toString / descriptors)
  const rawLieCount = browser?.protoLieCount;
  const protoLieCount =
    isFiniteNumber(rawLieCount) && rawLieCount > 0 ? Math.round(rawLieCount) : 0;
  const protoLieTriggered = browser?.protoLieDetected === true || protoLieCount > 0;
  signals.push({
    signalId: 'BRW_PROTO_LIE_DETECT',
    layer: 2,
    triggered: protoLieTriggered,
    scoreDelta: protoLieTriggered ? ctx.weights.BRW_PROTO_LIE_DETECT : 0,
    evidence: protoLieTriggered
      ? { lieCount: protoLieCount > 0 ? protoLieCount : 1 }
      : undefined,
  });

  // 6. BRW_CANVAS_AUDIO_NOISE (soft weight 18, never hard-ban alone)
  const noiseDetected =
    browser?.canvasNoiseDetected === true || browser?.audioNoiseDetected === true;
  signals.push({
    signalId: 'BRW_CANVAS_AUDIO_NOISE',
    layer: 2,
    triggered: noiseDetected,
    scoreDelta: noiseDetected ? ctx.weights.BRW_CANVAS_AUDIO_NOISE : 0,
    evidence: noiseDetected
      ? {
          canvasNoise: browser?.canvasNoiseDetected === true,
          audioNoise: browser?.audioNoiseDetected === true,
        }
      : undefined,
  });

  // 7. BRW_CLIENT_HINTS_MISMATCH
  const chMismatchReason = browser
    ? detectClientHintsMismatch(input.userAgent, browser)
    : null;
  signals.push({
    signalId: 'BRW_CLIENT_HINTS_MISMATCH',
    layer: 2,
    triggered: chMismatchReason !== null,
    scoreDelta: chMismatchReason !== null ? ctx.weights.BRW_CLIENT_HINTS_MISMATCH : 0,
    evidence: chMismatchReason !== null ? { reason: chMismatchReason } : undefined,
  });

  // 8. BRW_WEBRTC_LEAK_OR_EMPTY (IP mismatch +35 vs empty ICE +12 / webrtc_disabled gap)
  if (browser?.webrtcDisabled) {
    addGapOnce(coverageGaps, 'webrtc_disabled');
  }
  let webrtcTriggered = false;
  let webrtcDelta = 0;
  let webrtcMode: 'ip_mismatch' | 'empty_candidates' | undefined;
  if (browser?.webrtcIpMismatch === true) {
    webrtcTriggered = true;
    webrtcDelta = clampNonNegativeInt(ctx.thresholds.webrtcIpMismatchWeight);
    webrtcMode = 'ip_mismatch';
  } else if (browser?.webrtcEmptyCandidates === true && !browser?.webrtcDisabled) {
    webrtcTriggered = true;
    webrtcDelta = ctx.weights.BRW_WEBRTC_LEAK_OR_EMPTY;
    webrtcMode = 'empty_candidates';
  }
  signals.push({
    signalId: 'BRW_WEBRTC_LEAK_OR_EMPTY',
    layer: 2,
    triggered: webrtcTriggered,
    scoreDelta: webrtcDelta,
    evidence: webrtcMode ? { mode: webrtcMode } : undefined,
  });

  // 9. BRW_WASM_MATH_ENGINE (Camoufox Gecko vs Chromium UA mismatch, V8/JSC cross-family)
  const engine = browser?.wasmMathEngine;
  let engineMismatch: string | null = null;
  if (engine && engine !== 'unknown') {
    if (engine === 'spidermonkey' && (uaFamily === 'chromium' || uaFamily === 'safari')) {
      engineMismatch = `spidermonkey_vs_${uaFamily}`;
    } else if (engine === 'v8' && (uaFamily === 'firefox' || uaFamily === 'safari')) {
      engineMismatch = `v8_vs_${uaFamily}`;
    } else if (engine === 'jsc' && (uaFamily === 'chromium' || uaFamily === 'firefox')) {
      engineMismatch = `jsc_vs_${uaFamily}`;
    }
  }
  signals.push({
    signalId: 'BRW_WASM_MATH_ENGINE',
    layer: 2,
    triggered: engineMismatch !== null,
    scoreDelta: engineMismatch !== null ? ctx.weights.BRW_WASM_MATH_ENGINE : 0,
    hardFloor:
      engineMismatch !== null
        ? (ctx.hardFloors.BRW_WASM_MATH_ENGINE ?? 40)
        : undefined,
    evidence:
      engineMismatch !== null && engine !== undefined
        ? { mismatch: engineMismatch, engine, uaFamily }
        : undefined,
  });

  return { signals, coverageGaps };
}

import type { MainProbeResult, WorkerProbeResult } from './types.js';
import { sha256Hex } from './sha256.js';

const KNOWN_AUTOMATION_GLOBALS = [
  '_phantom',
  'callPhantom',
  '__nightmare',
  'domAutomation',
  'domAutomationController',
  '_Selenium_IDE_Recorder',
  '__webdriver_evaluate',
  '__selenium_evaluate',
  '__fxdriver_evaluate',
  '__driver_evaluate',
  '_WEBDRIVER_ELEM_CACHE',
];

function computeMathSig(): string {
  return [Math.sin(1e-5), Math.tan(1.23), Math.pow(Math.PI, 1.5), Math.exp(0.7)]
    .map((n) => n.toString(16).slice(0, 12))
    .join('|');
}

function detectEngineFamily(): MainProbeResult['wasmMathEngine'] {
  try {
    const err = new Error();
    const stack = err.stack ?? '';
    if (stack.includes('at ') && !stack.includes('@')) return 'v8';
    if (stack.includes('@')) {
      const ua = typeof navigator !== 'undefined' ? navigator.userAgent : '';
      if (/Firefox|Gecko/i.test(ua)) return 'spidermonkey';
      if (/Safari/i.test(ua) && !/Chrome|Chromium/i.test(ua)) return 'jsc';
    }
  } catch {
    // ignore
  }
  return 'unknown';
}

function detectCdcArtifacts(): boolean {
  try {
    const win = globalThis as Record<string, unknown>;
    for (const key of Object.getOwnPropertyNames(win)) {
      if (key.startsWith('cdc_') || key.startsWith('$cdc_')) return true;
    }
    if (typeof document !== 'undefined') {
      const docObj = document as unknown as Record<string, unknown>;
      for (const key of Object.getOwnPropertyNames(docObj)) {
        if (key.startsWith('$cdc_') || key.startsWith('cdc_')) return true;
      }
    }
  } catch {
    // ignore
  }
  return false;
}

function detectCdpRuntimeLeak(): { leaked: boolean; count: number } {
  let count = 0;
  try {
    const ua = typeof navigator !== 'undefined' ? navigator.userAgent || '' : '';
    if (/jsdom/i.test(ua) || detectEngineFamily() !== 'v8') {
      return { leaked: false, count: 0 };
    }
    if (typeof console === 'undefined' || typeof console.debug !== 'function') {
      return { leaked: false, count: 0 };
    }
    for (let i = 0; i < 2; i++) {
      let hit = false;
      const err = new Error();
      Object.defineProperty(err, 'stack', {
        get() {
          hit = true;
          return '';
        },
        configurable: true,
      });
      // eslint-disable-next-line no-console
      console.debug(err);
      if (hit) count++;
    }
  } catch {
    // ignore
  }
  return { leaked: count >= 2, count };
}

function probeWebgl(): { renderer?: string; vendor?: string; extDigest?: string } {
  try {
    if (typeof document === 'undefined') return {};
    const canvas = document.createElement('canvas');
    const gl = (canvas.getContext('webgl') ||
      canvas.getContext('experimental-webgl')) as WebGLRenderingContext | null;
    if (!gl) return {};
    const dbg = gl.getExtension('WEBGL_debug_renderer_info');
    const renderer = dbg ? String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || '') : undefined;
    const vendor = dbg ? String(gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) || '') : undefined;
    const exts = gl.getSupportedExtensions();
    const extDigest =
      Array.isArray(exts) && exts.length > 0 ? sha256Hex(exts.slice().sort().join(',')).slice(0, 16) : undefined;
    return { renderer, vendor, extDigest };
  } catch {
    return {};
  }
}

function detectProtoLies(): { detected: boolean; count: number } {
  let count = 0;
  try {
    if (typeof document === 'undefined' || !document.body) return { detected: false, count: 0 };
    const iframe = document.createElement('iframe');
    iframe.setAttribute('aria-hidden', 'true');
    iframe.style.display = 'none';
    document.body.appendChild(iframe);
    try {
      const iwin = iframe.contentWindow as unknown as {
        Function?: { prototype?: { toString?: () => string } };
        Navigator?: { prototype?: Record<string, unknown> };
      } | null;
      if (iwin && iwin.Function?.prototype?.toString) {
        const cleanToStr = iwin.Function.prototype.toString;
        const mainStr = cleanToStr.call(Function.prototype.toString);
        if (!mainStr.includes('[native code]')) count++;

        const navProps = ['userAgent', 'platform', 'hardwareConcurrency', 'webdriver'] as const;
        for (const prop of navProps) {
          const d = Object.getOwnPropertyDescriptor(Navigator.prototype, prop);
          if (d?.get) {
            const s = cleanToStr.call(d.get);
            if (!s.includes('[native code]')) count++;
          }
        }
      }
    } finally {
      iframe.parentNode?.removeChild(iframe);
    }
  } catch {
    // Sandboxed frames or jsdom limitations
  }
  return { detected: count > 0, count };
}

function detectCanvasNoise(): boolean {
  try {
    if (typeof document === 'undefined') return false;
    const draw = (): string => {
      const c = document.createElement('canvas');
      c.width = 64;
      c.height = 24;
      const ctx = c.getContext('2d');
      if (!ctx) return '';
      ctx.fillStyle = '#123456';
      ctx.fillRect(0, 0, 64, 24);
      ctx.fillStyle = '#fedcba';
      ctx.font = '12px sans-serif';
      ctx.fillText('fd-chk', 4, 16);
      return c.toDataURL();
    };
    const a = draw();
    const b = draw();
    return Boolean(a && b && a !== b);
  } catch {
    return false;
  }
}

function probeAudioCaps(): { sampleRate?: number; channels?: number; baseLatency?: number } {
  try {
    const AudioCtx =
      (globalThis as unknown as { AudioContext?: typeof AudioContext; webkitAudioContext?: typeof AudioContext })
        .AudioContext ??
      (globalThis as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtx) return {};
    const ctx = new AudioCtx();
    const res = {
      sampleRate: ctx.sampleRate,
      channels: ctx.destination?.maxChannelCount,
      baseLatency: (ctx as unknown as { baseLatency?: number }).baseLatency,
    };
    ctx.close?.().catch?.(() => {});
    return res;
  } catch {
    return {};
  }
}

export async function collectMainProbes(): Promise<MainProbeResult> {
  const nav = typeof navigator !== 'undefined' ? navigator : ({} as Navigator);
  const scr = typeof screen !== 'undefined' ? screen : ({ width: 0, height: 0, colorDepth: 0 } as Screen);

  const automationGlobals: string[] = [];
  const win = globalThis as Record<string, unknown>;
  for (const g of KNOWN_AUTOMATION_GLOBALS) {
    if (g in win) automationGlobals.push(g);
  }

  let timezone = '';
  try {
    timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
  } catch {
    // ignore
  }

  const webgl = probeWebgl();
  const cdp = detectCdpRuntimeLeak();
  const protoLies = detectProtoLies();
  const audio = probeAudioCaps();

  let clientHintsPlatform: string | undefined;
  let clientHintsArchitecture: string | undefined;
  let clientHintsBrands: string[] | undefined;
  try {
    const uaData = (
      nav as unknown as {
        userAgentData?: {
          platform?: string;
          brands?: Array<{ brand: string; version: string }>;
          getHighEntropyValues?: (hints: string[]) => Promise<{ architecture?: string; platform?: string }>;
        };
      }
    ).userAgentData;
    if (uaData) {
      clientHintsPlatform = uaData.platform;
      if (Array.isArray(uaData.brands)) {
        clientHintsBrands = uaData.brands.map((b) => `${b.brand}/${b.version}`);
      }
      if (typeof uaData.getHighEntropyValues === 'function') {
        const hi = await uaData.getHighEntropyValues(['architecture', 'platform']).catch(() => null);
        if (hi?.architecture) clientHintsArchitecture = hi.architecture;
        if (hi?.platform) clientHintsPlatform = hi.platform;
      }
    }
  } catch {
    // ignore
  }

  return {
    userAgent: nav.userAgent || '',
    platform: nav.platform || '',
    language: nav.language || '',
    timezone,
    hardwareConcurrency: nav.hardwareConcurrency,
    deviceMemory: (nav as unknown as { deviceMemory?: number }).deviceMemory,
    screenWidth: scr.width || 0,
    screenHeight: scr.height || 0,
    devicePixelRatio: typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1,
    colorDepth: scr.colorDepth || 0,
    webdriver: Boolean(nav.webdriver),
    cdcArtifacts: detectCdcArtifacts(),
    automationGlobals,
    cdpRuntimeLeak: cdp.leaked,
    cdpLeakConfirmCount: cdp.count,
    webglRenderer: webgl.renderer,
    webglVendor: webgl.vendor,
    webglExtDigest: webgl.extDigest,
    protoLieDetected: protoLies.detected,
    protoLieCount: protoLies.count,
    canvasNoiseDetected: detectCanvasNoise(),
    audioSampleRate: audio.sampleRate,
    audioChannels: audio.channels,
    audioBaseLatency: audio.baseLatency,
    clientHintsPlatform,
    clientHintsArchitecture,
    clientHintsBrands,
    wasmMathEngine: detectEngineFamily(),
    mathSig: computeMathSig(),
  };
}

export interface CrossRealmDiff {
  workerNavigatorDiff: boolean;
  workerPlatformDiff: boolean;
  workerHardwareDiff: boolean;
  workerCanvasDiff: boolean;
}

export function diffMainAndWorker(main: MainProbeResult, worker: WorkerProbeResult): CrossRealmDiff {
  if (worker.workerUnavailable) {
    return {
      workerNavigatorDiff: false,
      workerPlatformDiff: false,
      workerHardwareDiff: false,
      workerCanvasDiff: false,
    };
  }

  const workerNavigatorDiff = Boolean(
    worker.userAgent && main.userAgent && worker.userAgent !== main.userAgent
  );
  const workerPlatformDiff = Boolean(
    worker.platform && main.platform && worker.platform !== main.platform
  );
  const workerHardwareDiff = Boolean(
    (typeof worker.hardwareConcurrency === 'number' &&
      typeof main.hardwareConcurrency === 'number' &&
      worker.hardwareConcurrency !== main.hardwareConcurrency) ||
      (typeof worker.deviceMemory === 'number' &&
        typeof main.deviceMemory === 'number' &&
        worker.deviceMemory !== main.deviceMemory)
  );
  const workerCanvasDiff = Boolean(
    worker.webglRenderer &&
      main.webglRenderer &&
      worker.webglRenderer.toLowerCase() !== main.webglRenderer.toLowerCase()
  );

  return {
    workerNavigatorDiff,
    workerPlatformDiff,
    workerHardwareDiff,
    workerCanvasDiff,
  };
}

import type { CoverageGap, SignalId } from '@frown-detector/shared-types';
import {
  DEFAULT_SIGNAL_WEIGHTS,
  SIGNAL_HARD_FLOORS,
} from '@frown-detector/shared-types';
import type {
  SignalHardFloorOverrides,
  SignalWeightOverrides,
} from './types.js';

export type BrowserFamily =
  | 'chromium'
  | 'firefox'
  | 'safari'
  | 'non_browser'
  | 'unknown';

export type OsFamily =
  | 'windows'
  | 'macos'
  | 'linux'
  | 'android'
  | 'ios'
  | 'unknown';

export function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

export function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  if (value < min) return min;
  if (value > max) return max;
  return value;
}

export function clampScore(value: number): number {
  return Math.round(clamp(value, 0, 100));
}

export function clampNonNegativeInt(value: number, fallback = 0): number {
  if (!Number.isFinite(value)) return Math.max(0, Math.round(fallback));
  if (value < 0) return 0;
  return Math.min(Math.round(value), Number.MAX_SAFE_INTEGER);
}

export function resolveWeights(
  overrides?: SignalWeightOverrides
): Record<SignalId, number> {
  const merged = { ...DEFAULT_SIGNAL_WEIGHTS } as Record<SignalId, number>;
  if (!overrides) return merged;
  for (const [key, raw] of Object.entries(overrides)) {
    const id = key as SignalId;
    if (
      Object.prototype.hasOwnProperty.call(DEFAULT_SIGNAL_WEIGHTS, id) &&
      isFiniteNumber(raw) &&
      raw >= 0
    ) {
      merged[id] = clampNonNegativeInt(Math.min(raw, 1000));
    }
  }
  return merged;
}

export function resolveHardFloors(
  overrides?: SignalHardFloorOverrides
): Partial<Record<SignalId, number>> {
  const merged: Partial<Record<SignalId, number>> = { ...SIGNAL_HARD_FLOORS };
  if (!overrides) return merged;
  for (const [key, raw] of Object.entries(overrides)) {
    const id = key as SignalId;
    if (Object.prototype.hasOwnProperty.call(DEFAULT_SIGNAL_WEIGHTS, id) && isFiniteNumber(raw)) {
      const clamped = clampScore(raw);
      const mandatoryFloor = SIGNAL_HARD_FLOORS[id];
      merged[id] = mandatoryFloor !== undefined ? Math.max(mandatoryFloor, clamped) : clamped;
    }
  }
  return merged;
}

export function addGapOnce(gaps: CoverageGap[], gap: CoverageGap): void {
  if (!gaps.includes(gap)) {
    gaps.push(gap);
  }
}

export function parseBrowserFamily(userAgent?: string): BrowserFamily {
  if (!userAgent) return 'unknown';
  const ua = userAgent.toLowerCase();
  if (
    /\b(curl|python-requests|python-urllib|httpx|aiohttp|go-http-client|wget|okhttp|node-fetch|undici|axios|libwww-perl|scrapy|java\/)\b/.test(
      ua
    )
  ) {
    return 'non_browser';
  }
  if (ua.includes('firefox/') || ua.includes('fxios/') || ua.includes('gecko/20100101')) {
    return 'firefox';
  }
  if (
    ua.includes('chrome/') ||
    ua.includes('chromium/') ||
    ua.includes('crios/') ||
    ua.includes('edg/') ||
    ua.includes('yabrowser/') ||
    ua.includes('opr/')
  ) {
    return 'chromium';
  }
  if (ua.includes('safari/') && !ua.includes('chrome/') && !ua.includes('chromium/')) {
    return 'safari';
  }
  return 'unknown';
}

export function parseOsFamily(userAgent?: string): OsFamily {
  if (!userAgent) return 'unknown';
  const ua = userAgent.toLowerCase();
  if (ua.includes('iphone') || ua.includes('ipad') || ua.includes('ipod')) return 'ios';
  if (ua.includes('android')) return 'android';
  if (ua.includes('windows nt') || ua.includes('win64') || ua.includes('wow64')) return 'windows';
  if (ua.includes('mac os x') || ua.includes('macintosh')) return 'macos';
  if (ua.includes('linux') || ua.includes('x11')) return 'linux';
  return 'unknown';
}

export function isMobileUserAgent(userAgent?: string): boolean {
  const os = parseOsFamily(userAgent);
  return os === 'android' || os === 'ios';
}

export function normalizeJa4Family(ja4?: string): string {
  if (!ja4) return 'unknown';
  const lower = ja4.trim().toLowerCase();
  if (!lower) return 'unknown';
  // JA4 format: t13d1516h2_8daaf6152771_e5627efa2ab1
  // Return protocol/ALPN prefix bucket (stable across minor cipher reorderings)
  const prefix = lower.split('_')[0] ?? lower;
  return prefix.slice(0, 16);
}

import type { FrownVerdict, HourlyRoiBucket } from '@frown-detector/shared-types';

// ---------------------------------------------------------------------------
// Safe ROI & Saved-Budget Calculations (handles 0, NaN, negative, huge inputs)
// ---------------------------------------------------------------------------

const MAX_SAFE_RUB = 1_000_000_000_000; // 1T ₽ sanity cap to avoid floating-point overflow

export function sanitizeFiniteNumber(value: unknown, fallback = 0): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return fallback;
  }
  return value;
}

export function sanitizeNonNegative(value: unknown): number {
  const num = sanitizeFiniteNumber(value, 0);
  if (num <= 0) return 0;
  return Math.min(num, Number.MAX_SAFE_INTEGER);
}

export function clampPercent(value: number): number {
  const num = sanitizeFiniteNumber(value, 0);
  if (num <= 0) return 0;
  if (num >= 100) return 100;
  return Math.round(num * 10) / 10;
}

export function safePercent(part: number, total: number): number {
  const p = sanitizeNonNegative(part);
  const t = sanitizeNonNegative(total);
  if (t === 0) return 0;
  return clampPercent((p / t) * 100);
}

/**
 * Calculates estimated saved budget = blocked * avgCpaRub.
 * Safely returns 0 for avgCpaRub <= 0, blocked <= 0, NaN, or Infinity.
 */
export function calculateSavedBudgetRub(blockedCount: number, avgCpaRub: number): number {
  const blocked = sanitizeNonNegative(blockedCount);
  const cpa = sanitizeNonNegative(avgCpaRub);
  if (blocked === 0 || cpa === 0) return 0;
  const raw = blocked * cpa;
  if (!Number.isFinite(raw) || raw > Number.MAX_SAFE_INTEGER) return MAX_SAFE_RUB;
  return Math.round(raw);
}

export interface ChannelBreakdown {
  channel: 'rsya' | 'search' | 'other';
  label: string;
  total: number;
  clean: number;
  blocked: number;
  quarantined: number;
  challenge: number;
  fraudRatePct: number;
  savedRub: number;
}

export interface RoiSummary {
  totalEvents: number;
  cleanCount: number;
  shadowbannedCount: number;
  tarpitCount: number;
  challengeCount: number;
  quarantinedCount: number;
  blockedCount: number;
  pixelsAllowed: number;
  pixelsBlocked: number;
  fraudRatePct: number;
  pixelProtectionRatePct: number;
  estimatedSavedRub: number;
  recordedSavedRub: number;
  effectiveAvgCpaRub: number;
  byChannel: ChannelBreakdown[];
}

function classifyChannel(utmMedium: string): 'rsya' | 'search' | 'other' {
  const norm = (utmMedium ?? '').trim().toLowerCase();
  if (!norm) return 'other';
  if (norm === 'rsya' || norm === 'yan' || norm === 'display') {
    return 'rsya';
  }
  if (norm === 'cpc' || norm === 'search' || norm === 'poisk') {
    return 'search';
  }
  return 'other';
}

function isBlockedVerdict(verdict: FrownVerdict): boolean {
  return verdict === 'shadowban' || verdict === 'tarpit';
}

export function computeRoiSummary(
  buckets: ReadonlyArray<HourlyRoiBucket>,
  avgCpaRub: number
): RoiSummary {
  const safeCpa = sanitizeNonNegative(avgCpaRub);

  let cleanCount = 0;
  let shadowbannedCount = 0;
  let tarpitCount = 0;
  let challengeCount = 0;
  let quarantinedCount = 0;
  let pixelsAllowed = 0;
  let pixelsBlocked = 0;
  let recordedSavedRub = 0;

  const channelMap = new Map<
    'rsya' | 'search' | 'other',
    { total: number; clean: number; blocked: number; quarantined: number; challenge: number }
  >([
    ['rsya', { total: 0, clean: 0, blocked: 0, quarantined: 0, challenge: 0 }],
    ['search', { total: 0, clean: 0, blocked: 0, quarantined: 0, challenge: 0 }],
    ['other', { total: 0, clean: 0, blocked: 0, quarantined: 0, challenge: 0 }],
  ]);

  for (const bucket of buckets) {
    const events = sanitizeNonNegative(bucket.events);
    const saved = sanitizeNonNegative(bucket.savedRub);
    pixelsAllowed += sanitizeNonNegative(bucket.pixelsAllowed);
    pixelsBlocked += sanitizeNonNegative(bucket.pixelsBlocked);
    recordedSavedRub += saved;

    const ch = channelMap.get(classifyChannel(bucket.utmMedium))!;

    switch (bucket.verdict) {
      case 'allow':
        cleanCount += events;
        ch.total += events;
        ch.clean += events;
        break;
      case 'shadowban':
        shadowbannedCount += events;
        ch.total += events;
        ch.blocked += events;
        break;
      case 'tarpit':
        tarpitCount += events;
        ch.total += events;
        ch.blocked += events;
        break;
      case 'challenge':
        challengeCount += events;
        ch.total += events;
        ch.challenge += events;
        break;
      case 'quarantine_crm':
        quarantinedCount += events;
        ch.total += events;
        ch.quarantined += events;
        break;
    }
  }

  const blockedCount = shadowbannedCount + tarpitCount;
  const totalEvents =
    cleanCount + shadowbannedCount + tarpitCount + challengeCount + quarantinedCount;
  const totalPixels = pixelsAllowed + pixelsBlocked;

  const estimatedSavedRub = calculateSavedBudgetRub(blockedCount, safeCpa);

  const channelLabels: Record<'rsya' | 'search' | 'other', string> = {
    rsya: 'RSYA (Yandex Network)',
    search: 'Search (CPC)',
    other: 'Direct / Other',
  };

  const channelKeys = ['rsya', 'search', 'other'] as const;
  const allocatedSaved = new Map<'rsya' | 'search' | 'other', number>();
  const rawTotal = blockedCount * safeCpa;
  if (blockedCount === 0 || safeCpa === 0) {
    for (const key of channelKeys) allocatedSaved.set(key, 0);
  } else if (!Number.isFinite(rawTotal) || rawTotal > Number.MAX_SAFE_INTEGER) {
    // Overflow fallback: allocate proportionally up to MAX_SAFE_RUB
    let used = 0;
    const shares = channelKeys.map((key) => {
      const blocked = channelMap.get(key)!.blocked;
      const exact = (blocked / blockedCount) * estimatedSavedRub;
      const floored = Math.floor(exact);
      used += floored;
      return { key, floored, frac: exact - floored };
    });
    let remainder = estimatedSavedRub - used;
    shares.sort((a, b) => b.frac - a.frac);
    for (const s of shares) {
      const extra = remainder > 0 ? 1 : 0;
      allocatedSaved.set(s.key, s.floored + extra);
      remainder -= extra;
    }
  } else {
    let used = 0;
    const shares = channelKeys.map((key) => {
      const exact = channelMap.get(key)!.blocked * safeCpa;
      const floored = Math.floor(exact);
      used += floored;
      return { key, floored, frac: exact - floored };
    });
    let remainder = estimatedSavedRub - used;
    shares.sort((a, b) => b.frac - a.frac);
    for (const s of shares) {
      const extra = remainder > 0 ? 1 : 0;
      allocatedSaved.set(s.key, s.floored + extra);
      remainder -= extra;
    }
  }

  const byChannel: ChannelBreakdown[] = channelKeys.map((key) => {
    const stats = channelMap.get(key)!;
    return {
      channel: key,
      label: channelLabels[key],
      total: stats.total,
      clean: stats.clean,
      blocked: stats.blocked,
      quarantined: stats.quarantined,
      challenge: stats.challenge,
      fraudRatePct: safePercent(stats.blocked, stats.total),
      savedRub: allocatedSaved.get(key) ?? 0,
    };
  });

  const safeRecordedSavedRub =
    !Number.isFinite(recordedSavedRub) || recordedSavedRub > Number.MAX_SAFE_INTEGER
      ? MAX_SAFE_RUB
      : Math.round(recordedSavedRub);

  return {
    totalEvents,
    cleanCount,
    shadowbannedCount,
    tarpitCount,
    challengeCount,
    quarantinedCount,
    blockedCount,
    pixelsAllowed,
    pixelsBlocked,
    fraudRatePct: safePercent(blockedCount, totalEvents),
    pixelProtectionRatePct: safePercent(pixelsBlocked, totalPixels),
    estimatedSavedRub,
    recordedSavedRub: safeRecordedSavedRub,
    effectiveAvgCpaRub: safeCpa,
    byChannel,
  };
}

export function isBlockedVerdictHelper(verdict: FrownVerdict): boolean {
  return isBlockedVerdict(verdict);
}

const rubFormatter = new Intl.NumberFormat('ru-RU', {
  style: 'currency',
  currency: 'RUB',
  maximumFractionDigits: 0,
});

const compactFormatter = new Intl.NumberFormat('ru-RU', {
  maximumFractionDigits: 1,
});

export function formatRub(amount: number): string {
  const safe = sanitizeNonNegative(amount);
  return rubFormatter.format(safe);
}

export function formatCompactNumber(value: number): string {
  const safe = sanitizeNonNegative(value);
  if (safe >= 999_950) return `${compactFormatter.format(safe / 1_000_000)}M`;
  if (safe >= 999.5) return `${compactFormatter.format(safe / 1_000)}K`;
  return String(Math.round(safe));
}

import type {
  CoverageGap,
  RiskBreakdown,
  SignalEvaluation,
} from '@frown-detector/shared-types';
import { COVERAGE_GAP_PENALTIES } from '@frown-detector/shared-types';
import type { CoverageGapPenaltyOverrides } from './types.js';
import { clamp, clampNonNegativeInt, clampScore, isFiniteNumber } from './utils.js';

/**
 * Deduplicates coverage gaps preserving first-seen order.
 */
export function uniqueCoverageGaps(gaps: readonly CoverageGap[]): CoverageGap[] {
  const seen = new Set<CoverageGap>();
  const out: CoverageGap[] = [];
  for (const gap of gaps) {
    if (!seen.has(gap)) {
      seen.add(gap);
      out.push(gap);
    }
  }
  return out;
}

/**
 * Computes confidence in [0, 1] by subtracting weighted penalties for each
 * unique observed coverage gap.
 */
export function computeConfidence(
  coverageGaps: readonly CoverageGap[],
  penaltyOverrides?: CoverageGapPenaltyOverrides
): number {
  const unique = uniqueCoverageGaps(coverageGaps);
  let totalPenalty = 0;
  for (const gap of unique) {
    const override = penaltyOverrides?.[gap];
    const penalty = isFiniteNumber(override)
      ? clamp(override, 0, 1)
      : COVERAGE_GAP_PENALTIES[gap] ?? 0;
    totalPenalty += penalty;
  }
  return Number(clamp(1 - totalPenalty, 0, 1).toFixed(4));
}

function sanitizeEvidence(
  evidence?: Record<string, string | number | boolean>
): Record<string, string | number | boolean> | undefined {
  if (!evidence) return undefined;
  const out: Record<string, string | number | boolean> = {};
  for (const [key, value] of Object.entries(evidence)) {
    if (typeof value === 'number') {
      out[key] = Number.isFinite(value) ? value : 0;
    } else {
      out[key] = value;
    }
  }
  return out;
}

/**
 * Normalizes a single SignalEvaluation safely against NaN, Infinity, or negative deltas.
 */
export function sanitizeSignalEvaluation(raw: SignalEvaluation): SignalEvaluation {
  const safeDelta = raw.triggered ? clampNonNegativeInt(raw.scoreDelta) : 0;
  const hasFloor = raw.triggered && raw.hardFloor !== undefined && isFiniteNumber(raw.hardFloor);
  const safeFloor = hasFloor ? clampScore(raw.hardFloor!) : undefined;
  const safeEvidence = sanitizeEvidence(raw.evidence);

  return {
    signalId: raw.signalId,
    layer: raw.layer,
    triggered: Boolean(raw.triggered),
    scoreDelta: safeDelta,
    ...(safeFloor !== undefined ? { hardFloor: safeFloor } : {}),
    ...(safeEvidence ? { evidence: safeEvidence } : {}),
  };
}

/**
 * Computes the explainable RiskBreakdown using the exact Spec 03 formula:
 *
 *   additive  = sum(triggered.scoreDelta)
 *   floor     = max(0, ...triggered.hardFloor)
 *   riskScore = min(100, max(floor, additive))
 *
 * Safely clamps against NaN, Infinity, negative weights, and integer overflow.
 */
export function computeRiskBreakdown(
  rawSignals: readonly SignalEvaluation[],
  rawCoverageGaps: readonly CoverageGap[],
  penaltyOverrides?: CoverageGapPenaltyOverrides
): RiskBreakdown {
  const signals = rawSignals.map(sanitizeSignalEvaluation);
  const coverageGaps = uniqueCoverageGaps(rawCoverageGaps);

  let additive = 0;
  let floor = 0;
  const triggered: SignalEvaluation[] = [];

  for (const sig of signals) {
    if (!sig.triggered) continue;
    triggered.push(sig);
    additive = Math.min(10_000, additive + sig.scoreDelta);
    if (sig.hardFloor !== undefined && sig.hardFloor > floor) {
      floor = sig.hardFloor;
    }
  }

  const riskScore = clampScore(Math.max(floor, additive));
  const confidence = computeConfidence(coverageGaps, penaltyOverrides);

  // Sort triggered signals descending by effective impact, then scoreDelta, then signalId.
  const reasonCodes = [...triggered]
    .sort((a, b) => {
      const impactA = Math.max(a.hardFloor ?? 0, a.scoreDelta);
      const impactB = Math.max(b.hardFloor ?? 0, b.scoreDelta);
      if (impactB !== impactA) return impactB - impactA;
      if (b.scoreDelta !== a.scoreDelta) return b.scoreDelta - a.scoreDelta;
      return a.signalId.localeCompare(b.signalId);
    })
    .map((s) => s.signalId);

  return {
    riskScore,
    confidence,
    reasonCodes,
    coverageGaps,
    signals,
  };
}

import {
  DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP,
  VERIFIED_AGENT_CATEGORIES,
  type CoverageGap,
  type PointerSample,
  type SignalEvaluation,
  type SignalInput,
} from '@frown-detector/shared-types';
import type { LayerEvaluationContext, LayerEvaluationResult } from '../types.js';
import { addGapOnce, isFiniteNumber, isMobileUserAgent } from '../utils.js';

function mean(values: readonly number[]): number {
  if (values.length === 0) return 0;
  let sum = 0;
  for (const v of values) sum += v;
  return sum / values.length;
}

function stdDev(values: readonly number[], avg: number): number {
  if (values.length === 0) return 0;
  let sumSq = 0;
  for (const v of values) {
    const d = v - avg;
    sumSq += d * d;
  }
  return Math.sqrt(sumSq / values.length);
}

interface PointerAnalysis {
  anomalous: boolean;
  reason?: string;
  linearity?: number;
  velocityCv?: number;
  jerkCv?: number;
}

function analyzePointerKinematics(
  samples: readonly PointerSample[],
  ignoreTouchType: boolean
): PointerAnalysis {
  // Filter to finite samples; ignore type='touch' only in genuine mobile/touch-only contexts.
  const valid = samples.filter(
    (s) =>
      (!ignoreTouchType || s.type !== 'touch') &&
      isFiniteNumber(s.x) &&
      isFiniteNumber(s.y) &&
      isFiniteNumber(s.t)
  );
  if (valid.length < 4) return { anomalous: false };

  let pathLength = 0;
  const velocities: number[] = [];
  const dtList: number[] = [];

  for (let i = 1; i < valid.length; i++) {
    const prev = valid[i - 1]!;
    const curr = valid[i]!;
    const dt = curr.t - prev.t;
    const dist = Math.hypot(curr.x - prev.x, curr.y - prev.y);
    pathLength += dist;
    if (dt > 0 && dist >= 0) {
      velocities.push(dist / dt);
      dtList.push(dt);
    }
  }

  const first = valid[0]!;
  const last = valid[valid.length - 1]!;
  const directDist = Math.hypot(last.x - first.x, last.y - first.y);
  const linearity = pathLength > 0 ? directDist / pathLength : 0;

  // 1. Near-perfect straight-line path over meaningful distance
  if (directDist >= 80 && pathLength > 0 && linearity >= 0.995) {
    return {
      anomalous: true,
      reason: 'straight_line_move',
      linearity: Number(linearity.toFixed(4)),
    };
  }

  // 2. Constant velocity (synthetic linear interpolation / low entropy)
  if (velocities.length >= 4) {
    const vMean = mean(velocities);
    if (vMean > 0.01) {
      const vCv = stdDev(velocities, vMean) / vMean;
      if (vCv < 0.08) {
        return {
          anomalous: true,
          reason: 'constant_velocity',
          velocityCv: Number(vCv.toFixed(4)),
        };
      }
    }
  }

  // 3. Synthetic jerk regularity (da/dt nearly constant on Bezier-like generators)
  if (velocities.length >= 5) {
    const accelerations: number[] = [];
    for (let i = 1; i < velocities.length; i++) {
      const dt = dtList[i] ?? 0;
      if (dt > 0) {
        accelerations.push((velocities[i]! - velocities[i - 1]!) / dt);
      }
    }
    const jerks: number[] = [];
    for (let i = 1; i < accelerations.length; i++) {
      const dt = dtList[i + 1] ?? 0;
      if (dt > 0) {
        jerks.push(Math.abs((accelerations[i]! - accelerations[i - 1]!) / dt));
      }
    }
    if (jerks.length >= 3) {
      const jMean = mean(jerks);
      if (jMean > 0) {
        const jCv = stdDev(jerks, jMean) / jMean;
        if (jCv < 0.1) {
          return {
            anomalous: true,
            reason: 'synthetic_jerk_regularity',
            jerkCv: Number(jCv.toFixed(4)),
          };
        }
      }
    }
  }

  return { anomalous: false };
}

/**
 * Layer 3 — Behavioral Biometrics & Active Deception Traps.
 */
export function evaluateLayer3Behavior(
  input: SignalInput,
  ctx: LayerEvaluationContext
): LayerEvaluationResult {
  const signals: SignalEvaluation[] = [];
  const coverageGaps: CoverageGap[] = [];
  const behavior = input.behavior;
  const deception = input.deception;
  const browser = input.browser;

  // 1. BEH_UNTRUSTED_EVENT (verify isTrusted getter integrity too)
  const untrustedTriggered =
    behavior?.untrustedEventDetected === true ||
    behavior?.isTrustedGetterTampered === true;
  signals.push({
    signalId: 'BEH_UNTRUSTED_EVENT',
    layer: 3,
    triggered: untrustedTriggered,
    scoreDelta: untrustedTriggered ? ctx.weights.BEH_UNTRUSTED_EVENT : 0,
    evidence: untrustedTriggered
      ? {
          untrusted: behavior?.untrustedEventDetected === true,
          getterTampered: behavior?.isTrustedGetterTampered === true,
        }
      : undefined,
  });

  // 2. BEH_POINTER_KINEMATICS (disabled on touch-only mobile)
  const samples = behavior?.pointerSamples ?? [];
  const isMobileContext =
    browser?.isTouchOnly === true || isMobileUserAgent(input.userAgent);
  const allTouchSamples =
    isMobileContext && samples.length > 0 && samples.every((s) => s.type === 'touch');
  const skipPointer = browser?.isTouchOnly === true || allTouchSamples;

  let pointerTriggered = false;
  let pointerEvidence: Record<string, string | number | boolean> | undefined;
  if (!skipPointer && behavior) {
    if (behavior.pointerClickTeleport === true) {
      pointerTriggered = true;
      pointerEvidence = { reason: 'zero_hover_click_teleport' };
    } else if (samples.length >= 4) {
      const analysis = analyzePointerKinematics(samples, isMobileContext);
      if (analysis.anomalous) {
        pointerTriggered = true;
        pointerEvidence = {
          reason: analysis.reason ?? 'anomalous_kinematics',
          ...(analysis.linearity !== undefined ? { linearity: analysis.linearity } : {}),
          ...(analysis.velocityCv !== undefined ? { velocityCv: analysis.velocityCv } : {}),
          ...(analysis.jerkCv !== undefined ? { jerkCv: analysis.jerkCv } : {}),
        };
      }
    }
  }
  signals.push({
    signalId: 'BEH_POINTER_KINEMATICS',
    layer: 3,
    triggered: pointerTriggered,
    scoreDelta: pointerTriggered ? ctx.weights.BEH_POINTER_KINEMATICS : 0,
    evidence: pointerEvidence,
  });

  // 3. BEH_SCROLL_ANOMALY (require >= 3 scroll events)
  const scrollEvents = behavior?.scrollEvents ?? 0;
  let scrollAnomaly = false;
  if (scrollEvents >= 3 && behavior) {
    const zeroDeltaVar =
      isFiniteNumber(behavior.scrollDeltaVariance) &&
      behavior.scrollDeltaVariance >= 0 &&
      behavior.scrollDeltaVariance <= 0.01;
    const hasPauseVar = isFiniteNumber(behavior.scrollPauseVariance);
    const zeroPauseVar =
      hasPauseVar &&
      behavior.scrollPauseVariance! >= 0 &&
      behavior.scrollPauseVariance! <= 1;
    if (zeroDeltaVar && (!hasPauseVar || zeroPauseVar)) {
      scrollAnomaly = true;
    }
  }
  signals.push({
    signalId: 'BEH_SCROLL_ANOMALY',
    layer: 3,
    triggered: scrollAnomaly,
    scoreDelta: scrollAnomaly ? ctx.weights.BEH_SCROLL_ANOMALY : 0,
    evidence: scrollAnomaly ? { scrollEvents } : undefined,
  });

  // 4. BEH_KEYSTROKE_VELOCITY (autofill-safe & single-field paste safe)
  let keystrokeAnomaly = false;
  let keystrokeReason: string | undefined;
  const autofill = behavior?.autofillDetected === true;
  if (behavior && !autofill) {
    const pasteCount = behavior.pasteFieldCount ?? 0;
    const totalFields = behavior.totalFilledFields ?? 0;
    const ksCount = behavior.keystrokeCount ?? 0;

    // Bulk stolen-PII paste into multiple (>= 3 fields at >= 75%, or all fields on 2-field forms with 0 typing)
    if (
      (pasteCount >= 3 && totalFields >= 3 && pasteCount / totalFields >= 0.75) ||
      (pasteCount >= 2 && totalFields >= 2 && pasteCount === totalFields && ksCount === 0)
    ) {
      keystrokeAnomaly = true;
      keystrokeReason = 'bulk_multi_field_paste';
    } else if (
      ksCount >= 8 &&
      isFiniteNumber(behavior.keystrokeDwellVariance) &&
      isFiniteNumber(behavior.keystrokeFlightVariance) &&
      behavior.keystrokeDwellVariance < 1 &&
      behavior.keystrokeFlightVariance < 2
    ) {
      keystrokeAnomaly = true;
      keystrokeReason = 'uniform_synthetic_cadence';
    }
  }
  signals.push({
    signalId: 'BEH_KEYSTROKE_VELOCITY',
    layer: 3,
    triggered: keystrokeAnomaly,
    scoreDelta: keystrokeAnomaly ? ctx.weights.BEH_KEYSTROKE_VELOCITY : 0,
    evidence: keystrokeReason ? { reason: keystrokeReason } : undefined,
  });

  // 5. BEH_FAST_SUBMIT (autofill-safe lower floor: < 800ms autofill vs < 2000ms normal)
  let fastSubmit = false;
  let fastSubmitThreshold = ctx.thresholds.fastSubmitMs;
  if (behavior && isFiniteNumber(behavior.elapsedMs) && behavior.elapsedMs >= 0) {
    fastSubmitThreshold = autofill
      ? ctx.thresholds.fastSubmitAutofillMs
      : ctx.thresholds.fastSubmitMs;
    const zeroFocus = (behavior.focusEvents ?? 1) === 0;
    if (behavior.elapsedMs < fastSubmitThreshold) {
      // On autofill, still protect legitimate fast one-tap autofill unless sub-threshold
      fastSubmit = true;
    } else if (!autofill && zeroFocus && behavior.elapsedMs < fastSubmitThreshold * 2) {
      fastSubmit = true;
    }
  }
  signals.push({
    signalId: 'BEH_FAST_SUBMIT',
    layer: 3,
    triggered: fastSubmit,
    scoreDelta: fastSubmit ? ctx.weights.BEH_FAST_SUBMIT : 0,
    evidence:
      fastSubmit && isFiniteNumber(behavior?.elapsedMs)
        ? {
            elapsedMs: Math.max(0, Math.round(behavior.elapsedMs)),
            thresholdMs: fastSubmitThreshold,
            autofill,
          }
        : undefined,
  });

  // 6. BEH_MOBILE_TOUCH_MOTION (iOS Safari safe: ios_motion_gated gap only suppresses motion sensor, NOT touch radius)
  let mobileTouchAnomaly = false;
  const motionGated = browser?.iosMotionPermissionGated === true;
  if (motionGated) {
    addGapOnce(coverageGaps, 'ios_motion_gated');
  }
  const zeroRadius =
    isFiniteNumber(behavior?.touchRadiusZeroRatio) &&
    behavior.touchRadiusZeroRatio >= 0.9;
  const zeroMotion =
    !motionGated &&
    isFiniteNumber(behavior?.deviceMotionVariance) &&
    behavior.deviceMotionVariance === 0;
  if (browser?.isTouchOnly === true || isMobileUserAgent(input.userAgent)) {
    if (zeroRadius || zeroMotion) {
      mobileTouchAnomaly = true;
    }
  }
  signals.push({
    signalId: 'BEH_MOBILE_TOUCH_MOTION',
    layer: 3,
    triggered: mobileTouchAnomaly,
    scoreDelta: mobileTouchAnomaly ? ctx.weights.BEH_MOBILE_TOUCH_MOTION : 0,
    evidence: mobileTouchAnomaly ? { zeroRadius, zeroMotion } : undefined,
  });

  const isVerifiedUserActionAgent =
    input.verifiedAgent?.verified === true &&
    input.verifiedAgent.category === VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT;

  // 7. DEC_HONEYPOT_FILLED (Hard floor 85; per-signal cap 25 without hardFloor for verified user_action_agent)
  // Note: DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP is intentionally applied per signal so tripping both
  // honeypot and hidden-link traps yields 25 + 25 = 50 (gray-zone step-up, below 85/90 hard floors).
  const honeypot = deception?.honeypotFilled === true;
  signals.push({
    signalId: 'DEC_HONEYPOT_FILLED',
    layer: 3,
    triggered: honeypot,
    scoreDelta: honeypot
      ? isVerifiedUserActionAgent
        ? Math.min(ctx.weights.DEC_HONEYPOT_FILLED, DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP)
        : ctx.weights.DEC_HONEYPOT_FILLED
      : 0,
    hardFloor:
      honeypot && !isVerifiedUserActionAgent
        ? ctx.hardFloors.DEC_HONEYPOT_FILLED
        : undefined,
    evidence: honeypot
      ? isVerifiedUserActionAgent
        ? { trap: 'honeypot_input', suppressedHardFloorForVerifiedAgent: true }
        : { trap: 'honeypot_input' }
      : undefined,
  });

  // 8. DEC_HIDDEN_LINK_TRAP (Hard floor 90; capped without hardFloor for verified user_action_agent)
  const hiddenLink = deception?.hiddenLinkTrapClicked === true;
  signals.push({
    signalId: 'DEC_HIDDEN_LINK_TRAP',
    layer: 3,
    triggered: hiddenLink,
    scoreDelta: hiddenLink
      ? isVerifiedUserActionAgent
        ? Math.min(ctx.weights.DEC_HIDDEN_LINK_TRAP, DEFAULT_VERIFIED_AGENT_HONEYPOT_CAP)
        : ctx.weights.DEC_HIDDEN_LINK_TRAP
      : 0,
    hardFloor:
      hiddenLink && !isVerifiedUserActionAgent
        ? ctx.hardFloors.DEC_HIDDEN_LINK_TRAP
        : undefined,
    evidence: hiddenLink
      ? isVerifiedUserActionAgent
        ? { trap: 'hidden_link', suppressedHardFloorForVerifiedAgent: true }
        : { trap: 'hidden_link' }
      : undefined,
  });

  // 9. DEC_DOM_MUTATION_STALE
  const staleDom = deception?.staleDomMutationClicked === true;
  signals.push({
    signalId: 'DEC_DOM_MUTATION_STALE',
    layer: 3,
    triggered: staleDom,
    scoreDelta: staleDom ? ctx.weights.DEC_DOM_MUTATION_STALE : 0,
    evidence: staleDom ? { trap: 'stale_dom_token' } : undefined,
  });

  return { signals, coverageGaps };
}

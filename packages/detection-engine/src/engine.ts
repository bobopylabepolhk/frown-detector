import type {
  ClusterFeatureVector,
  CoverageGap,
  DetectionEngine,
  RiskBreakdown,
  SignalEvaluation,
  SignalInput,
} from '@frown-detector/shared-types';
import { computeClusterId, hammingDistanceHex64 } from './identity.js';
import { computeRiskBreakdown } from './scoring.js';
import {
  evaluateLayer1Network,
  evaluateLayer2Browser,
  evaluateLayer3Behavior,
  evaluateLayer4Pow,
  evaluateLayer5Velocity,
} from './signals/index.js';
import {
  DEFAULT_DETECTION_THRESHOLDS,
  type DetectionEngineOptions,
  type DetectionThresholds,
  type LayerEvaluationContext,
} from './types.js';
import { isFiniteNumber, resolveHardFloors, resolveWeights } from './utils.js';

const CLUSTER_OR_BEHAVIORAL_ANOMALY_IDS = new Set([
  'BRW_WORKER_DIFF',
  'BRW_CDP_RUNTIME_LEAK',
  'BRW_WEBDRIVER_ARTIFACTS',
  'BRW_WEBGL_SWIFTSHADER',
  'BRW_PROTO_LIE_DETECT',
  'BRW_CLIENT_HINTS_MISMATCH',
  'BRW_WASM_MATH_ENGINE',
  'BEH_UNTRUSTED_EVENT',
  'BEH_POINTER_KINEMATICS',
  'BEH_SCROLL_ANOMALY',
  'BEH_KEYSTROKE_VELOCITY',
  'BEH_FAST_SUBMIT',
  'BEH_MOBILE_TOUCH_MOTION',
  'DEC_HONEYPOT_FILLED',
  'DEC_HIDDEN_LINK_TRAP',
  'DEC_DOM_MUTATION_STALE',
  'POW_INVALID_OR_MISSING',
  'POW_TOKEN_REPLAY',
  'SCRIPT_STRIPPED_MISSING',
]);

function resolveThresholds(
  overrides?: Partial<DetectionThresholds>
): DetectionThresholds {
  const merged = { ...DEFAULT_DETECTION_THRESHOLDS };
  if (!overrides) return merged;
  for (const [key, value] of Object.entries(overrides)) {
    const k = key as keyof DetectionThresholds;
    if (Object.prototype.hasOwnProperty.call(DEFAULT_DETECTION_THRESHOLDS, k) && isFiniteNumber(value)) {
      merged[k] = value >= 0 ? value : DEFAULT_DETECTION_THRESHOLDS[k];
    }
  }
  return merged;
}

/**
 * Concrete 5-layer DetectionEngine implementation matching
 * `@frown-detector/shared-types`.
 */
export class DefaultDetectionEngine implements DetectionEngine {
  private readonly options: DetectionEngineOptions;
  private readonly thresholds: DetectionThresholds;

  constructor(options: DetectionEngineOptions = {}) {
    this.options = options;
    this.thresholds = resolveThresholds(options.thresholds);
  }

  evaluate(input: SignalInput): RiskBreakdown {
    const safeInput: SignalInput = input ?? { triggerType: 'form_submit' };
    const weights = resolveWeights(this.options.weightOverrides);
    const hardFloors = resolveHardFloors(this.options.hardFloorOverrides);
    const isMobileCgnat = safeInput.edge?.asnType === 'mobile_cgnat';

    const baseCtx: LayerEvaluationContext = {
      weights,
      hardFloors,
      thresholds: this.thresholds,
      isMobileCgnat,
    };

    const signals: SignalEvaluation[] = [];
    const coverageGaps: CoverageGap[] = [];

    const l1 = evaluateLayer1Network(safeInput, baseCtx);
    signals.push(...l1.signals);
    coverageGaps.push(...l1.coverageGaps);

    const l2 = evaluateLayer2Browser(safeInput, baseCtx);
    signals.push(...l2.signals);
    coverageGaps.push(...l2.coverageGaps);

    const l3 = evaluateLayer3Behavior(safeInput, baseCtx);
    signals.push(...l3.signals);
    coverageGaps.push(...l3.coverageGaps);

    const l4 = evaluateLayer4Pow(safeInput, baseCtx);
    signals.push(...l4.signals);
    coverageGaps.push(...l4.coverageGaps);

    // Inform Layer 5 whether Layer 2/3 raised cluster/behavioral anomalies
    // so CGNAT subnet suppression lifts strictly when corroborated.
    const hasPriorClusterOrBehavioralAnomaly = signals.some(
      (s) => s.triggered && CLUSTER_OR_BEHAVIORAL_ANOMALY_IDS.has(s.signalId)
    );
    const l5 = evaluateLayer5Velocity(safeInput, {
      ...baseCtx,
      hasPriorClusterOrBehavioralAnomaly,
    });
    signals.push(...l5.signals);
    coverageGaps.push(...l5.coverageGaps);

    return computeRiskBreakdown(
      signals,
      coverageGaps,
      this.options.coverageGapPenalties
    );
  }

  computeClusterId(features: ClusterFeatureVector, tenantPepper?: string): string {
    return computeClusterId(features, tenantPepper ?? this.options.defaultTenantPepper);
  }

  hammingDistanceHex(a: string, b: string): number {
    return hammingDistanceHex64(a, b);
  }
}

/**
 * Factory creating a configured 5-layer DetectionEngine instance.
 */
export function createDetectionEngine(
  options?: DetectionEngineOptions
): DetectionEngine {
  return new DefaultDetectionEngine(options);
}

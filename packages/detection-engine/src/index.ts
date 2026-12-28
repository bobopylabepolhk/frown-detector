// Concrete DetectionEngine implementation & factory
export { DefaultDetectionEngine, createDetectionEngine } from './engine.js';

// Dual-tier device identity & noise-resilient SimHash clustering
export {
  STRUCTURAL_BUCKET_NAMES,
  computeClusterId,
  computeRawSimHashHex64,
  deriveGlobalClusterHmac,
  deriveTenantClusterHmac,
  deriveTenantClusterId,
  hammingDistanceHex64,
  isClusterMatch,
  normalizeClusterBuckets,
  normalizeGpuFamily,
  resolveDeviceIdentity,
  validateClusterId,
  validateDeviceId,
  type StructuralBucketName,
} from './identity.js';

// Explainable scoring formula & safe clamping utilities
export {
  computeConfidence,
  computeRiskBreakdown,
  sanitizeSignalEvaluation,
  uniqueCoverageGaps,
} from './scoring.js';

// 5-layer signal evaluators & pure SHA-256 PoW helpers
export {
  buildPowChallengeInput,
  countLeadingZeroBits,
  evaluateLayer1Network,
  evaluateLayer2Browser,
  evaluateLayer3Behavior,
  evaluateLayer4Pow,
  evaluateLayer5Velocity,
  selectAdaptivePowDifficulty,
  solvePow,
  verifyPow,
} from './signals/index.js';

// Configuration & helper types
export {
  DEFAULT_DETECTION_THRESHOLDS,
  type ClusterMatchResult,
  type CoverageGapPenaltyOverrides,
  type DetectionEngineOptions,
  type DetectionThresholds,
  type DeviceIdentityMetadata,
  type DeviceStorageState,
  type LayerEvaluationContext,
  type LayerEvaluationResult,
  type PowChallengeParams,
  type PowSolveResult,
  type PowVerifyParams,
  type PowVerifyResult,
  type SignalHardFloorOverrides,
  type SignalWeightOverrides,
} from './types.js';

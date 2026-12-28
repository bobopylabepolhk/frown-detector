import type {
  CoverageGap,
  SignalEvaluation,
  SignalId,
} from '@frown-detector/shared-types';

/**
 * Per-agency or per-tenant weight overrides keyed by SignalId.
 * Non-finite or negative values are safely rejected/clamped during scoring.
 */
export type SignalWeightOverrides = Partial<Record<SignalId, number>>;

/**
 * Per-agency or per-tenant hard-floor overrides keyed by SignalId.
 * Values are clamped to [0, 100].
 */
export type SignalHardFloorOverrides = Partial<Record<SignalId, number>>;

/**
 * Optional penalty overrides for coverage gaps (values clamped to [0, 1]).
 */
export type CoverageGapPenaltyOverrides = Partial<Record<CoverageGap, number>>;

/**
 * Calibration thresholds tuned during Shadow Mode dry-runs.
 */
export interface DetectionThresholds {
  /** Minimum tlsRtt/tcpRtt ratio on non-CGNAT links to flag split-TCP relay. */
  rttProxyRatioDefault: number;
  /** Minimum tlsRtt/tcpRtt ratio on mobile_cgnat links (higher due to cellular jitter). */
  rttProxyRatioCgnat: number;
  /** Minimum tlsRtt - tcpRtt delta in microseconds before ratio check fires. */
  rttProxyMinDeltaUs: number;
  /** Minimum distance (km) to trigger mid-session geo jump. */
  geoJumpMinDistanceKm: number;
  /** Maximum elapsed time (ms) between geo observations for jump check. */
  geoJumpMaxElapsedMs: number;
  /** Minimum WebRTC IP-mismatch scoreDelta (spec 03: +35 vs +12 empty ICE). */
  webrtcIpMismatchWeight: number;
  /** Fast submit cutoff (ms) when no autofill is detected. */
  fastSubmitMs: number;
  /** Fast submit cutoff (ms) when autofill is detected. */
  fastSubmitAutofillMs: number;
  /** Default device burst threshold per 1h. */
  deviceBurstThreshold1h: number;
  /** Default device burst threshold per 24h. */
  deviceBurstThreshold24h: number;
  /** Default cluster burst threshold per 1h. */
  clusterBurstThreshold1h: number;
  /** Default cluster burst threshold per 24h. */
  clusterBurstThreshold24h: number;
  /** Default phone duplicate threshold per 24h. */
  phoneDuplicateThreshold24h: number;
  /** Default /24 or /48 subnet burst threshold per 1h. */
  subnetBurstThreshold1h: number;
  /** Minimum Global Threat Graph cluster fraud score to trigger. */
  gtgMinClusterFraudScore: number;
  /** Minimum distinct tenants hammering same phone HMAC to trigger. */
  gtgMinPhoneTenants: number;
  /** Maximum Hamming distance (bits) to treat two fd_cls_* IDs as same farm node. */
  clusterMaxHammingDistance: number;
  /** Maximum Linux software WebGL soft weight when OS legitimately matches Linux. */
  linuxSoftwareWebglSoftWeight: number;
}

export const DEFAULT_DETECTION_THRESHOLDS: Readonly<DetectionThresholds> = {
  rttProxyRatioDefault: 4.0,
  rttProxyRatioCgnat: 7.5,
  rttProxyMinDeltaUs: 30_000,
  geoJumpMinDistanceKm: 500,
  geoJumpMaxElapsedMs: 10 * 60 * 1000,
  webrtcIpMismatchWeight: 35,
  fastSubmitMs: 2_000,
  fastSubmitAutofillMs: 800,
  deviceBurstThreshold1h: 5,
  deviceBurstThreshold24h: 15,
  clusterBurstThreshold1h: 8,
  clusterBurstThreshold24h: 25,
  phoneDuplicateThreshold24h: 3,
  subnetBurstThreshold1h: 12,
  gtgMinClusterFraudScore: 60,
  gtgMinPhoneTenants: 3,
  clusterMaxHammingDistance: 4,
  linuxSoftwareWebglSoftWeight: 18,
};

export interface DetectionEngineOptions {
  weightOverrides?: SignalWeightOverrides;
  hardFloorOverrides?: SignalHardFloorOverrides;
  coverageGapPenalties?: CoverageGapPenaltyOverrides;
  thresholds?: Partial<DetectionThresholds>;
  /** Optional default tenant pepper used when computeClusterId is called without one. */
  defaultTenantPepper?: string;
}

export interface LayerEvaluationContext {
  weights: Readonly<Record<SignalId, number>>;
  hardFloors: Readonly<Partial<Record<SignalId, number>>>;
  thresholds: Readonly<DetectionThresholds>;
  isMobileCgnat: boolean;
  /** True if Layer 2/3 raised cluster/behavioral/deception anomalies. */
  hasPriorClusterOrBehavioralAnomaly?: boolean;
}

export interface LayerEvaluationResult {
  signals: SignalEvaluation[];
  coverageGaps: CoverageGap[];
}

export interface PowChallengeParams {
  projectId: string;
  nonce: string;
  ja4Hash: string;
  uaHash: string;
  exp: number;
  difficultyBits: number;
}

export interface PowVerifyParams extends PowChallengeParams {
  solution: string;
  nowSec?: number;
}

export interface PowVerifyResult {
  valid: boolean;
  reason?:
    | 'expired'
    | 'invalid_params'
    | 'invalid_difficulty'
    | 'missing_solution'
    | 'hash_mismatch';
  digest?: string;
  leadingZeroBits?: number;
}

export interface PowSolveResult {
  solution: string;
  digest: string;
  leadingZeroBits: number;
  iterations: number;
  challengeInput: string;
}

export interface DeviceStorageState {
  cookie?: string;
  localStorage?: string;
  indexedDb?: string;
  /** Fallback deviceId restored from Redis cluster->device map if all storage wiped. */
  clusterMappedDeviceId?: string;
  /** True when the clusterId is in a low-collision entropy bucket safe for stitching. */
  highUniquenessCluster?: boolean;
}

export interface DeviceIdentityMetadata {
  deviceId: string | null;
  valid: boolean;
  restoredFrom: 'cookie' | 'localStorage' | 'indexedDb' | 'cluster_map' | 'none';
  stitched: boolean;
  needsRepair: boolean;
  storageSourcesPresent: Array<'cookie' | 'localStorage' | 'indexedDb'>;
}

export interface ClusterMatchResult {
  match: boolean;
  distance: number;
  maxDistance: number;
}

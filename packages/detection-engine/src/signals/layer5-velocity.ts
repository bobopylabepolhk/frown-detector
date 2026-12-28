import type {
  CoverageGap,
  SignalEvaluation,
  SignalInput,
} from '@frown-detector/shared-types';
import type { LayerEvaluationContext, LayerEvaluationResult } from '../types.js';
import { addGapOnce, isFiniteNumber } from '../utils.js';

function safeCount(value: number | undefined): number {
  if (typeof value !== 'number' || Number.isNaN(value) || value <= 0) return 0;
  if (!Number.isFinite(value)) return Number.MAX_SAFE_INTEGER;
  return Math.floor(value);
}

function safeThreshold(value: number | undefined, fallback: number): number {
  return isFiniteNumber(value) && value >= 1 ? Math.floor(value) : fallback;
}

/**
 * Layer 5 — Velocity, CPA Context & Anonymized Global Threat Graph.
 */
export function evaluateLayer5Velocity(
  input: SignalInput,
  ctx: LayerEvaluationContext
): LayerEvaluationResult {
  const signals: SignalEvaluation[] = [];
  const coverageGaps: CoverageGap[] = [];
  const vel = input.velocity;
  const gtg = input.globalThreat;

  if (input.session?.redisDown === true) {
    addGapOnce(coverageGaps, 'redis_down');
  }

  // 1. VEL_DEVICE_BURST
  const devTh1h = safeThreshold(
    vel?.deviceBurstThreshold,
    ctx.thresholds.deviceBurstThreshold1h
  );
  const devCount1h = safeCount(vel?.deviceCount1h);
  const devCount24h = safeCount(vel?.deviceCount24h);
  const deviceBurst =
    devCount1h > devTh1h || devCount24h > ctx.thresholds.deviceBurstThreshold24h;
  signals.push({
    signalId: 'VEL_DEVICE_BURST',
    layer: 5,
    triggered: deviceBurst,
    scoreDelta: deviceBurst ? ctx.weights.VEL_DEVICE_BURST : 0,
    evidence: deviceBurst
      ? { count1h: devCount1h, count24h: devCount24h, threshold1h: devTh1h }
      : undefined,
  });

  // 2. VEL_CLUSTER_BURST
  const clsTh1h = safeThreshold(
    vel?.clusterBurstThreshold,
    ctx.thresholds.clusterBurstThreshold1h
  );
  const clsCount1h = safeCount(vel?.clusterCount1h);
  const clsCount24h = safeCount(vel?.clusterCount24h);
  const clusterBurst =
    clsCount1h > clsTh1h || clsCount24h > ctx.thresholds.clusterBurstThreshold24h;
  signals.push({
    signalId: 'VEL_CLUSTER_BURST',
    layer: 5,
    triggered: clusterBurst,
    scoreDelta: clusterBurst ? ctx.weights.VEL_CLUSTER_BURST : 0,
    evidence: clusterBurst
      ? { count1h: clsCount1h, count24h: clsCount24h, threshold1h: clsTh1h }
      : undefined,
  });

  // 3. VEL_PHONE_DUPLICATE (salted HMAC count only — zero raw PII)
  const phoneTh = safeThreshold(
    vel?.phoneDuplicateThreshold,
    ctx.thresholds.phoneDuplicateThreshold24h
  );
  const phoneCount24h = safeCount(vel?.phoneCount24h);
  const phoneDup = phoneCount24h >= phoneTh;
  signals.push({
    signalId: 'VEL_PHONE_DUPLICATE',
    layer: 5,
    triggered: phoneDup,
    scoreDelta: phoneDup ? ctx.weights.VEL_PHONE_DUPLICATE : 0,
    evidence: phoneDup ? { count24h: phoneCount24h, threshold: phoneTh } : undefined,
  });

  // 4. GTG_CLUSTER_REPUTATION (opt-in only)
  const gtgOptIn = gtg?.optIn === true;
  const minClusterScore =
    isFiniteNumber(gtg?.minClusterFraudScore) && gtg.minClusterFraudScore >= 0
      ? gtg.minClusterFraudScore
      : ctx.thresholds.gtgMinClusterFraudScore;
  const clusterFraudScore = gtg?.clusterFraudScore ?? 0;
  const gtgCluster =
    gtgOptIn &&
    isFiniteNumber(clusterFraudScore) &&
    clusterFraudScore >= minClusterScore;
  signals.push({
    signalId: 'GTG_CLUSTER_REPUTATION',
    layer: 5,
    triggered: gtgCluster,
    scoreDelta: gtgCluster ? ctx.weights.GTG_CLUSTER_REPUTATION : 0,
    evidence: gtgCluster
      ? {
          clusterFraudScore,
          tenantsCount: safeCount(gtg?.clusterTenantsCount),
        }
      : undefined,
  });

  // 5. VEL_SUBNET_CORRELATED
  // Strictly SUPPRESSED on mobile_cgnat unless accompanied by cluster/behavioral/PoW/velocity anomalies.
  const subTh = safeThreshold(
    vel?.subnetBurstThreshold,
    ctx.thresholds.subnetBurstThreshold1h
  );
  const subnetCount1h = safeCount(vel?.subnetCount1h);
  const subnetRawHit = subnetCount1h > subTh;
  const hasAccompanyingAnomaly =
    Boolean(ctx.hasPriorClusterOrBehavioralAnomaly) ||
    deviceBurst ||
    clusterBurst ||
    phoneDup ||
    gtgCluster;
  const subnetSuppressed = ctx.isMobileCgnat && !hasAccompanyingAnomaly;
  const subnetTriggered = subnetRawHit && !subnetSuppressed;
  signals.push({
    signalId: 'VEL_SUBNET_CORRELATED',
    layer: 5,
    triggered: subnetTriggered,
    scoreDelta: subnetTriggered ? ctx.weights.VEL_SUBNET_CORRELATED : 0,
    evidence: subnetRawHit
      ? {
          count1h: subnetCount1h,
          threshold1h: subTh,
          suppressedOnCgnat: subnetSuppressed,
        }
      : undefined,
  });

  // 6. GTG_PHONE_CROSS_TENANT (opt-in only — stolen PII / «слитые базы» & «буксы»)
  const minTenants = safeThreshold(
    gtg?.minTenantsPhoneBurst,
    ctx.thresholds.gtgMinPhoneTenants
  );
  const phoneCrossTenants = safeCount(gtg?.phoneCrossTenantCount);
  const gtgPhone = gtgOptIn && phoneCrossTenants >= minTenants;
  signals.push({
    signalId: 'GTG_PHONE_CROSS_TENANT',
    layer: 5,
    triggered: gtgPhone,
    scoreDelta: gtgPhone ? ctx.weights.GTG_PHONE_CROSS_TENANT : 0,
    evidence: gtgPhone
      ? { tenantsCount: phoneCrossTenants, minTenants }
      : undefined,
  });

  return { signals, coverageGaps };
}

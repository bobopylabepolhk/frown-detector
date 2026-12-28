import type { ClusterFeatureVector } from '@frown-detector/shared-types';
import {
  isValidClusterId,
  isValidDeviceId,
} from '@frown-detector/shared-types';
import { hmacSha256Hex, sha256Hex } from '@frown-detector/shared-types/crypto';
import type {
  ClusterMatchResult,
  DeviceIdentityMetadata,
  DeviceStorageState,
} from './types.js';
import { isFiniteNumber, normalizeJa4Family } from './utils.js';

const CLUSTER_PREFIX = 'fd_cls_';
const HEX16_RE = /^[0-9a-f]{16}$/;

// Ephemeral per-process fallback pepper when callers omit tenantPepper,
// ensuring raw SimHash is never emitted unmasked.
function createEphemeralFallbackPepper(): string {
  const bytes = new Uint8Array(32);
  if (typeof globalThis.crypto?.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(bytes);
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i]!.toString(16).padStart(2, '0');
    }
    return `fd_ephemeral_${hex}`;
  }
  return `fd_ephemeral_${sha256Hex(`${Date.now()}:${Math.random()}:fd_cls_v1`)}`;
}

const EPHEMERAL_DEFAULT_PEPPER = createEphemeralFallbackPepper();

interface TenantTransform {
  perm: Uint8Array;
  maskBytes: Uint8Array;
}

const tenantTransformCache = new Map<string, TenantTransform>();

function getTenantTransform(pepper: string): TenantTransform {
  const cached = tenantTransformCache.get(pepper);
  if (cached) return cached;

  const maskHex = hmacSha256Hex(pepper, 'fd_cls_mask_v1').slice(0, 16);
  const maskBytes = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    maskBytes[i] = Number.parseInt(maskHex.slice(i * 2, i * 2 + 2), 16);
  }

  const keyHex =
    hmacSha256Hex(pepper, 'fd_cls_perm_v1_0') +
    hmacSha256Hex(pepper, 'fd_cls_perm_v1_1');
  const perm = new Uint8Array(64);
  for (let i = 0; i < 64; i++) perm[i] = i;
  for (let i = 63; i > 0; i--) {
    const byteVal = Number.parseInt(keyHex.slice(i * 2, i * 2 + 2), 16);
    const j = byteVal % (i + 1);
    const tmp = perm[i]!;
    perm[i] = perm[j]!;
    perm[j] = tmp;
  }

  const transform: TenantTransform = { perm, maskBytes };
  if (tenantTransformCache.size >= 256) {
    tenantTransformCache.clear();
  }
  tenantTransformCache.set(pepper, transform);
  return transform;
}

function normalizeClusterInput(rawSimHashHex64: string): string {
  return rawSimHashHex64.trim().toLowerCase().replace(/^fd_cls_/, '');
}

function normalizeJa4ClusterBucket(raw?: string): string {
  const family = normalizeJa4Family(raw);
  const match = /^([tq]1[23][di])(\d{2})(\d{2})([a-z0-9]{2})$/.exec(family);
  if (!match) return family;
  const [, proto, cipherStr, extStr, alpn] = match;
  const tier = (n: number) => (n >= 12 ? 'hi' : n >= 7 ? 'md' : 'lo');
  return `${proto}_${tier(Number(cipherStr))}_${tier(Number(extStr))}_${alpn}`;
}

// 4-bit popcount lookup table for ultra-fast Hamming distance on hex strings
const NIBBLE_POPCOUNT = [0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4] as const;

export const STRUCTURAL_BUCKET_NAMES = [
  'webgl_ext_digest',
  'gpu_family',
  'cpu_mem_bucket',
  'screen_ratio_depth',
  'audio_hw_caps',
  'font_bitvec_64',
  'ja4_family',
  'engine_math_sig',
] as const;

export type StructuralBucketName = (typeof STRUCTURAL_BUCKET_NAMES)[number];

/** Validates a persistent visitor device ID (`fd_did_<22 base62 chars>`). */
export function validateDeviceId(deviceId: string | undefined | null): boolean {
  if (typeof deviceId !== 'string') return false;
  return isValidDeviceId(deviceId);
}

/** Validates a fuzzy cluster ID (`fd_cls_<16 lowercase hex chars>`). */
export function validateClusterId(clusterId: string | undefined | null): boolean {
  if (typeof clusterId !== 'string') return false;
  return isValidClusterId(clusterId);
}

/**
 * Resolves the canonical `deviceId` across the 3 redundant browser storage layers
 * (`cookie`, `localStorage`, `indexedDb`) plus optional Redis cluster stitching.
 *
 * Returns self-healing metadata (`needsRepair`, `stitched`, `restoredFrom`).
 */
export function resolveDeviceIdentity(
  state: DeviceStorageState
): DeviceIdentityMetadata {
  const present: Array<'cookie' | 'localStorage' | 'indexedDb'> = [];
  const validCookie = validateDeviceId(state.cookie);
  const validLocal = validateDeviceId(state.localStorage);
  const validIdb = validateDeviceId(state.indexedDb);

  if (validCookie) present.push('cookie');
  if (validLocal) present.push('localStorage');
  if (validIdb) present.push('indexedDb');

  if (validCookie && state.cookie) {
    return {
      deviceId: state.cookie,
      valid: true,
      restoredFrom: 'cookie',
      stitched: false,
      needsRepair: present.length < 3,
      storageSourcesPresent: present,
    };
  }
  if (validLocal && state.localStorage) {
    return {
      deviceId: state.localStorage,
      valid: true,
      restoredFrom: 'localStorage',
      stitched: false,
      needsRepair: true,
      storageSourcesPresent: present,
    };
  }
  if (validIdb && state.indexedDb) {
    return {
      deviceId: state.indexedDb,
      valid: true,
      restoredFrom: 'indexedDb',
      stitched: false,
      needsRepair: true,
      storageSourcesPresent: present,
    };
  }

  // All browser storage layers missing: stitch from Redis only when cluster entropy is high.
  if (state.highUniquenessCluster && validateDeviceId(state.clusterMappedDeviceId)) {
    return {
      deviceId: state.clusterMappedDeviceId!,
      valid: true,
      restoredFrom: 'cluster_map',
      stitched: true,
      needsRepair: true,
      storageSourcesPresent: [],
    };
  }

  return {
    deviceId: null,
    valid: false,
    restoredFrom: 'none',
    stitched: false,
    needsRepair: false,
    storageSourcesPresent: [],
  };
}

/**
 * Coarse GPU family normalization so minor renderer string edits do not split clusters.
 */
export function normalizeGpuFamily(raw?: string): string {
  if (!raw) return 'unknown';
  const r = raw.trim().toLowerCase();
  if (!r) return 'unknown';
  if (/swiftshader|llvmpipe|mesa\s+offscreen|softpipe/.test(r)) return 'swiftshader';
  if (/apple\s*m[1-9]|apple\s+gpu/.test(r)) return 'apple_m_series';
  if (/rtx\s*(40|50)\d\d|ada/.test(r)) return 'nvidia_ada';
  if (/rtx\s*30\d\d|ampere/.test(r)) return 'nvidia_ampere';
  if (/rtx\s*20\d\d|gtx\s*16\d\d|turing/.test(r)) return 'nvidia_turing';
  if (/nvidia|geforce|quadro|gtx/.test(r)) return 'nvidia_other';
  if (/radeon|rx\s*\d|amd/.test(r)) return 'amd_radeon';
  if (/intel.*(iris|arc)/.test(r)) return 'intel_iris_arc';
  if (/intel.*(uhd|hd)/.test(r)) return 'intel_uhd';
  if (/adreno/.test(r)) return 'qualcomm_adreno';
  if (/mali/.test(r)) return 'arm_mali';
  if (/powervr/.test(r)) return 'powervr';
  return r.replace(/\s+/g, '_').slice(0, 24);
}

/**
 * Normalizes the 8 noise-resistant structural buckets.
 * Strictly excludes Canvas/Audio pixel/sample noise.
 */
export function normalizeClusterBuckets(
  features: ClusterFeatureVector
): Record<StructuralBucketName, string> {
  const clean = (v: string | undefined) => (v ?? '').trim().toLowerCase() || 'unknown';
  return {
    webgl_ext_digest: clean(features.webglExtDigest),
    gpu_family: normalizeGpuFamily(features.gpuFamily),
    cpu_mem_bucket: clean(features.cpuMemBucket),
    screen_ratio_depth: clean(features.screenRatioDepth),
    audio_hw_caps: clean(features.audioHwCaps),
    font_bitvec_64: clean(features.fontBitvec64),
    ja4_family: normalizeJa4ClusterBucket(features.ja4Family),
    engine_math_sig: clean(features.engineMathSig),
  };
}

/**
 * Folds a 64-bit hex font bitvector into 1 byte using 8 disjoint lane-rotated
 * XOR lanes (`rotl8(byte, lane)`), preserving single-bit locality while
 * preventing identical paired bit changes across lanes from canceling out.
 */
function foldFontBitvecToByte(value: string): number {
  const cleaned = value.replace(/^0x/i, '').trim().toLowerCase();
  if (/^[0-9a-f]{16}$/.test(cleaned)) {
    let folded = 0;
    for (let i = 0; i < 8; i++) {
      const byteVal = Number.parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
      const rotated =
        i === 0 ? byteVal : ((byteVal << i) | (byteVal >>> (8 - i))) & 0xff;
      folded ^= rotated;
    }
    return folded & 0xff;
  }
  const digest = sha256Hex(`font_bitvec_64:${cleaned}`);
  return Number.parseInt(digest.slice(0, 2), 16) & 0xff;
}

function encodeCpuMemBucketToByte(value: string): number {
  const match = /^c(\d+)_m(\d+)$/.exec(value);
  if (!match) {
    const digest = sha256Hex(`cpu_mem_bucket:${value}`);
    return Number.parseInt(digest.slice(0, 2), 16) & 0xff;
  }
  const cores = Number(match[1]);
  const mem = Number(match[2]);
  const coreDigest = sha256Hex(`cpu_tier:${cores}`);
  const highNibble = Number.parseInt(coreDigest[0]!, 16) & 0x0f;
  const memThermometer =
    mem <= 2 ? 0b0001 : mem <= 4 ? 0b0011 : mem <= 8 ? 0b0111 : 0b1111;
  return ((highNibble << 4) | memThermometer) & 0xff;
}

function hashBucketToByte(bucket: StructuralBucketName, value: string): number {
  if (bucket === 'font_bitvec_64' && value !== 'unknown') {
    return foldFontBitvecToByte(value);
  }
  if (bucket === 'cpu_mem_bucket' && value !== 'unknown') {
    return encodeCpuMemBucketToByte(value);
  }
  const digest = sha256Hex(`${bucket}:${value}`);
  return Number.parseInt(digest.slice(0, 2), 16) & 0xff;
}

/**
 * Computes the raw 16-char hex 64-bit locality-sensitive structural SimHash
 * over the 8 noise-resistant hardware/transport feature buckets.
 *
 * Properties:
 * - Zero change under Canvas/Audio LSB noise (0-bit distance).
 * - Each structural bucket maps to an independent 8-bit band (64 bits total),
 *   so minor 1-bucket/font drift stays within small Hamming distance while
 *   distinct physical/VM devices diverge strongly (~32 bits expected).
 */
export function computeRawSimHashHex64(features: ClusterFeatureVector): string {
  const normalized = normalizeClusterBuckets(features);
  let hex = '';
  for (const bucket of STRUCTURAL_BUCKET_NAMES) {
    const byteVal = hashBucketToByte(bucket, normalized[bucket]);
    hex += byteVal.toString(16).padStart(2, '0');
  }
  return hex;
}

function applyTenantTransformHex64(hex64: string, pepper: string): string {
  const { perm, maskBytes } = getTenantTransform(pepper);
  const outBytes = new Uint8Array(8);
  for (let byteIdx = 0; byteIdx < 8; byteIdx++) {
    const b = Number.parseInt(hex64.slice(byteIdx * 2, byteIdx * 2 + 2), 16);
    for (let bit = 0; bit < 8; bit++) {
      if ((b >> (7 - bit)) & 1) {
        const dstPos = perm[byteIdx * 8 + bit]!;
        outBytes[dstPos >> 3]! |= 1 << (7 - (dstPos & 7));
      }
    }
  }
  let out = '';
  for (let i = 0; i < 8; i++) {
    out += ((outBytes[i]! ^ maskBytes[i]!) & 0xff).toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Derives a tenant-isolated, Hamming-preserving `fd_cls_<16hex>` cluster ID
 * using a tenant-keyed 64-bit permutation followed by an HMAC-derived XOR mask:
 *   `id = P_tenant(raw) ^ M_tenant`
 *
 * Because keyed bit-permutation + XOR is an exact Hamming isometry, intra-tenant
 * Hamming distances are preserved EXACTLY while preventing single-probe
 * cross-tenant XOR-delta recovery (many-time-pad attacks).
 *
 * When `tenantPepper` is omitted, an ephemeral per-process fallback pepper is
 * applied so raw SimHash values are never emitted unmasked.
 */
export function deriveTenantClusterId(
  rawSimHashHex64: string,
  tenantPepper?: string
): string {
  const cleanRaw = normalizeClusterInput(rawSimHashHex64);
  const base = HEX16_RE.test(cleanRaw)
    ? cleanRaw
    : sha256Hex(cleanRaw).slice(0, 16);

  const effectivePepper =
    tenantPepper && tenantPepper.length > 0 ? tenantPepper : EPHEMERAL_DEFAULT_PEPPER;
  return `${CLUSTER_PREFIX}${applyTenantTransformHex64(base, effectivePepper)}`;
}

/**
 * Avalanche tenant-salted HMAC for exact-match lookups inside a tenant.
 */
export function deriveTenantClusterHmac(
  rawSimHashHex64: string,
  tenantPepper: string
): string {
  const cleanRaw = normalizeClusterInput(rawSimHashHex64);
  return hmacSha256Hex(tenantPepper, `cls:${cleanRaw}`);
}

/**
 * Separate global-peppered HMAC for the opt-in Global Threat Graph (matches
 * `hashZeroPii` in `@frown-detector/shared-types/crypto`).
 * Prevents tenants from correlating raw cluster IDs across unrelated businesses.
 */
export function deriveGlobalClusterHmac(
  rawSimHashHex64: string,
  globalPepper: string
): string {
  const cleanRaw = normalizeClusterInput(rawSimHashHex64);
  return hmacSha256Hex(globalPepper, `cls:${cleanRaw}`);
}

/**
 * Computes the 64-bit structural SimHash cluster ID (`fd_cls_<16hex>`).
 */
export function computeClusterId(
  features: ClusterFeatureVector,
  tenantPepper?: string
): string {
  const raw = computeRawSimHashHex64(features);
  return deriveTenantClusterId(raw, tenantPepper);
}

/**
 * Computes bit Hamming distance between two 64-bit hex strings
 * (accepts optional `fd_cls_` prefix).
 * Returns 64 for malformed/mismatched inputs (fail-safe: never matches).
 */
export function hammingDistanceHex64(a: string, b: string): number {
  if (typeof a !== 'string' || typeof b !== 'string') return 64;
  const normA = a.trim().toLowerCase().replace(/^fd_cls_/, '');
  const normB = b.trim().toLowerCase().replace(/^fd_cls_/, '');
  if (!HEX16_RE.test(normA) || !HEX16_RE.test(normB)) {
    return 64;
  }
  let distance = 0;
  for (let i = 0; i < 16; i++) {
    const na = Number.parseInt(normA[i]!, 16);
    const nb = Number.parseInt(normB[i]!, 16);
    distance += NIBBLE_POPCOUNT[na ^ nb]!;
  }
  return distance;
}

/**
 * Evaluates whether two `fd_cls_*` (or raw 16-hex) cluster IDs belong to the
 * same probable physical/VM farm node (default threshold: `<= 4` bits).
 */
export function isClusterMatch(
  a: string,
  b: string,
  maxDistance = 4
): ClusterMatchResult {
  const distance = hammingDistanceHex64(a, b);
  if (!isFiniteNumber(maxDistance) || maxDistance < 0) {
    return {
      match: false,
      distance,
      maxDistance: isFiniteNumber(maxDistance) ? Math.floor(maxDistance) : -1,
    };
  }
  const safeMax = Math.min(Math.floor(maxDistance), 64);
  return {
    match: distance <= safeMax,
    distance,
    maxDistance: safeMax,
  };
}

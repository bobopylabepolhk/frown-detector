import type {
  CoverageGap,
  SignalEvaluation,
  SignalInput,
} from '@frown-detector/shared-types';
import { sha256Hex } from '@frown-detector/shared-types/crypto';
import type {
  LayerEvaluationContext,
  LayerEvaluationResult,
  PowChallengeParams,
  PowSolveResult,
  PowVerifyParams,
  PowVerifyResult,
} from '../types.js';
import { addGapOnce, clamp, isFiniteNumber } from '../utils.js';

const HEX_DIGEST_RE = /^[0-9a-fA-F]+$/;

/**
 * Counts leading zero bits in a lowercase/uppercase hexadecimal digest string.
 * Returns 0 if the input is empty or contains any non-hexadecimal character.
 */
export function countLeadingZeroBits(hexDigest: string): number {
  if (typeof hexDigest !== 'string' || hexDigest.length === 0 || !HEX_DIGEST_RE.test(hexDigest)) {
    return 0;
  }
  let bits = 0;
  for (let i = 0; i < hexDigest.length; i++) {
    const nibble = Number.parseInt(hexDigest[i]!, 16);
    if (nibble === 0) {
      bits += 4;
      continue;
    }
    if (nibble < 2) bits += 3;
    else if (nibble < 4) bits += 2;
    else if (nibble < 8) bits += 1;
    break;
  }
  return bits;
}

/**
 * Adaptive PoW leading-zero difficulty (Spec 03 Layer 4):
 * - Clean traffic (0..25): 14 bits
 * - Mild suspicion (26..45): 16 bits
 * - Elevated risk (46..70): 20 bits
 * - High risk (>70): 22 bits
 */
export function selectAdaptivePowDifficulty(
  riskScore: number,
  bounds: { minBits?: number; maxBits?: number } = {}
): number {
  const minBits = Math.max(1, Math.min(28, Math.round(bounds.minBits ?? 14)));
  const maxBits = Math.max(minBits, Math.min(28, Math.round(bounds.maxBits ?? 22)));
  const score = isFiniteNumber(riskScore) ? clamp(riskScore, 0, 100) : 0;

  let raw = 14;
  if (score > 70) raw = 22;
  else if (score > 45) raw = 20;
  else if (score > 25) raw = 16;

  return Math.max(minBits, Math.min(maxBits, raw));
}

/**
 * Builds the canonical PoW binding string bound to:
 * `projectId + nonce + ja4Hash + uaHash + exp`
 * Uses length-prefixed encoding so delimiters/newlines cannot collide.
 */
export function buildPowChallengeInput(
  params: Omit<PowChallengeParams, 'difficultyBits'>
): string {
  const encode = (v: string) => `${v.length}:${v}`;
  return [
    encode(params.projectId),
    encode(params.nonce),
    encode(params.ja4Hash),
    encode(params.uaHash),
    encode(String(Math.floor(params.exp))),
  ].join('|');
}

/**
 * Pure synchronous SHA-256 Proof-of-Work solver (useful in tests and reference workers).
 */
export function solvePow(
  params: PowChallengeParams,
  maxIterations = 5_000_000
): PowSolveResult | null {
  if (
    !params.projectId ||
    !params.nonce ||
    !params.ja4Hash ||
    !params.uaHash ||
    !isFiniteNumber(params.exp) ||
    !isFiniteNumber(params.difficultyBits) ||
    !Number.isInteger(params.difficultyBits) ||
    params.difficultyBits < 1 ||
    params.difficultyBits > 32
  ) {
    return null;
  }

  const targetBits = Math.floor(params.difficultyBits);
  const challengeInput = buildPowChallengeInput(params);
  const limit = Math.max(1, Math.floor(maxIterations));

  for (let counter = 0; counter < limit; counter++) {
    const solution = counter.toString(36);
    const digest = sha256Hex(`${challengeInput}:${solution}`);
    const leadingZeroBits = countLeadingZeroBits(digest);
    if (leadingZeroBits >= targetBits) {
      return {
        solution,
        digest,
        leadingZeroBits,
        iterations: counter + 1,
        challengeInput,
      };
    }
  }
  return null;
}

/**
 * Pure SHA-256 Proof-of-Work verifier bound to `projectId + nonce + ja4Hash + uaHash + exp`.
 */
export function verifyPow(params: PowVerifyParams): PowVerifyResult {
  if (
    !params.projectId ||
    !params.nonce ||
    !params.ja4Hash ||
    !params.uaHash ||
    !isFiniteNumber(params.exp)
  ) {
    return { valid: false, reason: 'invalid_params' };
  }
  if (
    !isFiniteNumber(params.difficultyBits) ||
    !Number.isInteger(params.difficultyBits) ||
    params.difficultyBits < 1 ||
    params.difficultyBits > 32
  ) {
    return { valid: false, reason: 'invalid_difficulty' };
  }
  if (typeof params.solution !== 'string' || params.solution.trim().length === 0) {
    return { valid: false, reason: 'missing_solution' };
  }

  const nowSec = isFiniteNumber(params.nowSec)
    ? params.nowSec
    : Math.floor(Date.now() / 1000);
  if (params.exp < nowSec) {
    return { valid: false, reason: 'expired' };
  }

  const challengeInput = buildPowChallengeInput(params);
  const digest = sha256Hex(`${challengeInput}:${params.solution}`);
  const leadingZeroBits = countLeadingZeroBits(digest);
  const required = Math.floor(params.difficultyBits);

  if (leadingZeroBits < required) {
    return {
      valid: false,
      reason: 'hash_mismatch',
      digest,
      leadingZeroBits,
    };
  }

  return {
    valid: true,
    digest,
    leadingZeroBits,
  };
}

/**
 * Layer 4 — Dynamic Proof-of-Work & Cryptographic Session Binding.
 */
export function evaluateLayer4Pow(
  input: SignalInput,
  ctx: LayerEvaluationContext
): LayerEvaluationResult {
  const signals: SignalEvaluation[] = [];
  const coverageGaps: CoverageGap[] = [];
  const pow = input.pow;

  if (pow?.timedOut === true) {
    addGapOnce(coverageGaps, 'pow_timed_out');
  }
  if (pow?.scriptStripped === true) {
    addGapOnce(coverageGaps, 'script_blocked');
  }

  // 1. POW_INVALID_OR_MISSING (fail closed when required=true and valid !== true)
  const required = pow?.required === true;
  const invalidOrMissing =
    required &&
    (pow?.valid !== true || pow?.tokenMissing === true) &&
    pow?.replayed !== true;
  signals.push({
    signalId: 'POW_INVALID_OR_MISSING',
    layer: 4,
    triggered: invalidOrMissing,
    scoreDelta: invalidOrMissing ? ctx.weights.POW_INVALID_OR_MISSING : 0,
    evidence: invalidOrMissing
      ? {
          tokenMissing: pow?.tokenMissing === true,
          valid: pow?.valid === true,
          timedOut: pow?.timedOut === true,
          ...(isFiniteNumber(pow?.difficultyBits)
            ? { difficultyBits: pow.difficultyBits }
            : {}),
        }
      : undefined,
  });

  // 2. POW_TOKEN_REPLAY (Hard floor 95)
  const replayed = pow?.replayed === true;
  signals.push({
    signalId: 'POW_TOKEN_REPLAY',
    layer: 4,
    triggered: replayed,
    scoreDelta: replayed ? ctx.weights.POW_TOKEN_REPLAY : 0,
    hardFloor: replayed ? ctx.hardFloors.POW_TOKEN_REPLAY : undefined,
    evidence: replayed ? { replay: true } : undefined,
  });

  // 3. SCRIPT_STRIPPED_MISSING
  const stripped = pow?.scriptStripped === true;
  signals.push({
    signalId: 'SCRIPT_STRIPPED_MISSING',
    layer: 4,
    triggered: stripped,
    scoreDelta: stripped ? ctx.weights.SCRIPT_STRIPPED_MISSING : 0,
    evidence: stripped ? { scriptStripped: true } : undefined,
  });

  return { signals, coverageGaps };
}

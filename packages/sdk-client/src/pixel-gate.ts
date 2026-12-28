import type { PassTokenClaims } from './types.js';

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

function decodeBase64Url(input: string): string | null {
  try {
    if (!BASE64URL_RE.test(input)) return null;
    const padLen = (4 - (input.length % 4)) % 4;
    const b64 = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
    if (typeof atob === 'function') {
      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder().decode(bytes);
    }
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(b64, 'base64').toString('utf8');
    }
    return null;
  } catch {
    return null;
  }
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export interface PassTokenValidationResult {
  valid: boolean;
  reason?: string;
  claims?: PassTokenClaims;
}

export interface RegisteredDecision {
  decisionId: string;
  deviceId: string;
  allowPixel: boolean;
  passToken?: string;
}

const DECISION_ID_RE = /^fd_dec_[A-Za-z0-9]{8,128}$/;
const DEVICE_ID_RE = /^fd_did_[A-Za-z0-9]{8,128}$/;

/**
 * Strictly parses and validates a compact `fdpt1.<payload>.<sig>` pass token on the client side.
 * Enforces structure, valid signature segment format, `allowPixel === true`, expiration,
 * active `deviceId` binding, and exact match against any registered server decision token.
 */
export function validatePassToken(
  passToken: string,
  options: {
    activeDeviceId?: string | null;
    registeredDecisions?: Map<string, RegisteredDecision>;
    requireRegisteredDecision?: boolean;
    nowMs?: number;
  } = {}
): PassTokenValidationResult {
  if (typeof passToken !== 'string' || passToken.trim().length === 0) {
    return { valid: false, reason: 'missing_token' };
  }
  const token = passToken.trim();
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'fdpt1') {
    return { valid: false, reason: 'malformed_format' };
  }
  const [, bodyB64, sigB64] = parts;
  if (!bodyB64 || !sigB64 || sigB64.length < 20 || !BASE64URL_RE.test(sigB64)) {
    return { valid: false, reason: 'malformed_signature' };
  }

  const decoded = decodeBase64Url(bodyB64);
  if (!decoded) {
    return { valid: false, reason: 'invalid_base64' };
  }

  let claims: Partial<PassTokenClaims>;
  try {
    claims = JSON.parse(decoded) as Partial<PassTokenClaims>;
  } catch {
    return { valid: false, reason: 'invalid_json' };
  }

  if (
    !claims ||
    typeof claims.decisionId !== 'string' ||
    !DECISION_ID_RE.test(claims.decisionId) ||
    typeof claims.deviceId !== 'string' ||
    !DEVICE_ID_RE.test(claims.deviceId) ||
    typeof claims.projectId !== 'string' ||
    claims.projectId.trim().length === 0 ||
    claims.allowPixel !== true ||
    typeof claims.iat !== 'number' ||
    !Number.isFinite(claims.iat) ||
    claims.iat <= 0 ||
    typeof claims.exp !== 'number' ||
    !Number.isFinite(claims.exp) ||
    claims.exp <= claims.iat
  ) {
    return { valid: false, reason: 'invalid_claims' };
  }

  const nowMs = options.nowMs ?? Date.now();
  if (claims.exp * 1000 <= nowMs) {
    return { valid: false, reason: 'token_expired' };
  }

  if (!options.activeDeviceId) {
    return { valid: false, reason: 'device_unresolved' };
  }
  if (claims.deviceId !== options.activeDeviceId) {
    return { valid: false, reason: 'device_mismatch' };
  }

  if (options.registeredDecisions !== undefined || options.requireRegisteredDecision) {
    const reg = options.registeredDecisions?.get(claims.decisionId);
    if (!reg) {
      return { valid: false, reason: 'decision_not_registered' };
    }
    if (!reg.allowPixel || !reg.passToken) {
      return { valid: false, reason: 'pixel_denied_by_decision' };
    }
    if (!constantTimeEqual(reg.passToken, token)) {
      return { valid: false, reason: 'token_tampered' };
    }
  }

  return { valid: true, claims: claims as PassTokenClaims };
}

export function invokeYandexMetrikaGoal(
  counterId: number,
  goalName: string,
  params?: Record<string, unknown>
): boolean {
  try {
    const win = globalThis as unknown as {
      ym?: (id: number, action: string, target: string, params?: Record<string, unknown>) => void;
    };
    if (typeof win.ym === 'function') {
      if (params !== undefined) {
        win.ym(counterId, 'reachGoal', goalName, params);
      } else {
        win.ym(counterId, 'reachGoal', goalName);
      }
      return true;
    }
  } catch {
    // ignore
  }
  return false;
}

import {
  normalizeEmail,
  normalizeRuPhone,
} from '@frown-detector/shared-types';
import { hmacSha256Hex } from '@frown-detector/shared-types/crypto';
import type { TransientPiiHashes, TransientPiiInput } from './types.js';

/**
 * Normalizes and HMAC-SHA256 hashes transient PII fields (phone/email) strictly in memory.
 * Never logs, throws with, or echoes raw PII strings.
 */
export function hashTransientPii(
  pii: TransientPiiInput | undefined,
  hmacKey: string
): TransientPiiHashes {
  if (!pii || !hmacKey) return {};
  const hashes: TransientPiiHashes = {};

  if (typeof pii.phone === 'string' && pii.phone.trim().length > 0) {
    const normalized = normalizeRuPhone(pii.phone);
    if (normalized) {
      hashes.phoneHash = hmacSha256Hex(hmacKey, `phone:${normalized}`);
    }
  }

  if (typeof pii.email === 'string' && pii.email.trim().length > 0) {
    const normalized = normalizeEmail(pii.email);
    if (normalized) {
      hashes.emailHash = hmacSha256Hex(hmacKey, `email:${normalized}`);
    }
  }

  return hashes;
}

const SENSITIVE_LOG_KEYS = new Set([
  'phone',
  'email',
  'transientpii',
  'secretkey',
  'authorization',
  'piihashkey',
  'apikey',
  'password',
  'cookie',
  'set-cookie',
  'x-fd-token',
]);

function redactValue(value: unknown, seen: WeakSet<object>): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (seen.has(value)) return '[CIRCULAR]';
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, seen));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (SENSITIVE_LOG_KEYS.has(k.toLowerCase())) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = redactValue(v, seen);
    }
  }
  return out;
}

/**
 * Helper that recursively strips raw PII and secrets from objects and arrays
 * before logging or serialization.
 */
export function redactPiiForLog(input: Record<string, unknown>): Record<string, unknown> {
  if (!input || typeof input !== 'object') return {};
  return redactValue(input, new WeakSet<object>()) as Record<string, unknown>;
}

import { createHmac, timingSafeEqual } from 'node:crypto';
import { signWebhookPayload } from '@frown-detector/shared-types/crypto';

export { signWebhookPayload };

const SIGNATURE_RE = /^sha256=[0-9a-f]{64}$/;

/**
 * Verifies an outbound Frown Detector CRM webhook signature using constant-time HMAC-SHA256
 * over raw bytes and enforces replay-window freshness (`maxSkewSec`, default 300s).
 *
 * Signature contract (Spec 05 §4.2):
 *   `X-FD-Signature: sha256=hex(HMAC-SHA256(secret, `${timestampSec}.${rawBody}`))`
 */
export function verifyWebhookSignature(
  rawBody: string | Buffer,
  signatureHeader: string | null | undefined,
  timestampHeader: string | number | null | undefined,
  secret: string | null | undefined,
  maxSkewSec = 300,
  nowSec = Math.floor(Date.now() / 1000)
): boolean {
  if (!secret || typeof secret !== 'string' || secret.trim().length === 0) return false;
  if (!signatureHeader || typeof signatureHeader !== 'string') return false;
  if (timestampHeader === null || timestampHeader === undefined) return false;
  if (typeof rawBody !== 'string' && !Buffer.isBuffer(rawBody)) return false;
  if (typeof maxSkewSec !== 'number' || !Number.isFinite(maxSkewSec) || maxSkewSec < 0) return false;
  if (typeof nowSec !== 'number' || !Number.isFinite(nowSec)) return false;

  const tsStr = String(timestampHeader).trim();
  if (!/^\d+$/.test(tsStr)) return false;
  const timestampSec = Number(tsStr);
  if (!Number.isSafeInteger(timestampSec) || timestampSec <= 0) return false;
  if (Math.abs(nowSec - timestampSec) > maxSkewSec) return false;

  const sig = signatureHeader.trim();
  if (!SIGNATURE_RE.test(sig)) return false;

  const rawBytes = typeof rawBody === 'string' ? Buffer.from(rawBody, 'utf8') : rawBody;
  const mac = createHmac('sha256', secret);
  mac.update(`${timestampSec}.`, 'utf8');
  mac.update(rawBytes);
  const expected = `sha256=${mac.digest('hex')}`;

  const expectedBuf = Buffer.from(expected, 'utf8');
  const providedBuf = Buffer.from(sig, 'utf8');
  if (expectedBuf.length !== providedBuf.length) return false;
  return timingSafeEqual(expectedBuf, providedBuf);
}

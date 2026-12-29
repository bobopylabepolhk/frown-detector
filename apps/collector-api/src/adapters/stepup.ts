import {
  constantTimeEqualStrings,
  hmacSha256Base64Url,
  hmacSha256Hex,
  verifyHmacSignature,
} from '@frown-detector/shared-types/crypto';
import {
  MAGIC_LINK_CONFIRM_PATH,
  MAGIC_LINK_TOKEN_PREFIX,
} from '../constants.js';

export type FetchLike = typeof globalThis.fetch;

// ---------------------------------------------------------------------------
// Step-Up Provider Adapter Interfaces (Mockable for hermetic tests)
// ---------------------------------------------------------------------------

export interface SmartCaptchaValidateInput {
  token: string;
  /** RAM-only client IP sent exclusively to Yandex /validate — NEVER logged! */
  transientIp?: string;
  secretKey?: string;
  config?: Record<string, unknown>;
}

export interface StepUpVerifyResult {
  ok: boolean;
  reason?: string;
}

export interface SmartCaptchaAdapter {
  validate(input: SmartCaptchaValidateInput): Promise<StepUpVerifyResult>;
}

export type FlashCallProvider = 'flashcall_zvonok' | 'flashcall_ucaller' | 'sms_ru';

export interface FlashCallInitiateInput {
  provider: FlashCallProvider;
  /** Transient RAM-only phone number — NEVER logged or persisted! */
  phone: string;
  pendingToken: string;
  credentials?: string;
  config?: Record<string, unknown>;
}

export interface FlashCallInitiateResult {
  ok: boolean;
  challengeId?: string;
  uiPayload?: Record<string, unknown>;
  error?: string;
}

export interface FlashCallVerifyInput {
  provider: FlashCallProvider;
  code: string;
  challengeId?: string;
  pendingToken: string;
  credentials?: string;
  config?: Record<string, unknown>;
}

export interface FlashCallAdapter {
  initiate(input: FlashCallInitiateInput): Promise<FlashCallInitiateResult>;
  verify(input: FlashCallVerifyInput): Promise<StepUpVerifyResult>;
}

export interface TelegramWebhookUpdate {
  update_id?: number;
  message?: {
    text?: string;
    from?: {
      id?: number | string;
    };
    chat?: {
      id?: number | string;
    };
  };
}

export interface TelegramStartResult {
  ok: boolean;
  pendingToken?: string;
  /** Irreversible hash of Telegram user ID (never raw TG username/phone/name). */
  verifiedUserHash?: string;
}

export interface TelegramBotAdapter {
  buildDeepLink(params: { botUsername: string; pendingToken: string }): string;
  parseStartUpdate(update: TelegramWebhookUpdate, tenantPepper: string): TelegramStartResult;
  verifyWebhookSecret(expectedSecret: string, providedSecret: string): boolean;
}

export interface MicroUxVerifyInput {
  payload: Record<string, unknown>;
  config?: Record<string, unknown>;
}

export interface MicroUxAdapter {
  verify(input: MicroUxVerifyInput): Promise<StepUpVerifyResult>;
}

export interface MagicLinkTokenPayload {
  /** Pending step-up token stored in Redis (Zero raw PII). */
  pendingToken: string;
  /** Project ID bound to the pending step-up state. */
  projectId: string;
  /** Unix expiration timestamp in seconds. */
  exp: number;
}

export interface MagicLinkAdapter {
  signToken(payload: MagicLinkTokenPayload): string;
  verifyToken(token: string, nowMs?: number): MagicLinkTokenPayload | null;
  buildConfirmationUrl(params: { baseUrl: string; token: string }): string;
}

export interface StepUpAdapterRegistry {
  smartcaptcha: SmartCaptchaAdapter;
  flashcall: FlashCallAdapter;
  telegram: TelegramBotAdapter;
  microUx: MicroUxAdapter;
  magicLink: MagicLinkAdapter;
}

// ---------------------------------------------------------------------------
// Default Implementations (Zero-PII safe: never log transient IP or phone!)
// ---------------------------------------------------------------------------

export class HttpSmartCaptchaAdapter implements SmartCaptchaAdapter {
  private readonly fetchFn: FetchLike;
  private readonly endpoint: string;

  constructor(options?: { fetchImpl?: FetchLike; endpoint?: string }) {
    this.fetchFn = options?.fetchImpl ?? globalThis.fetch;
    this.endpoint = options?.endpoint ?? 'https://smartcaptcha.yandexcloud.net/validate';
  }

  async validate(input: SmartCaptchaValidateInput): Promise<StepUpVerifyResult> {
    if (!input.token || typeof input.token !== 'string') {
      return { ok: false, reason: 'missing_smartcaptcha_token' };
    }
    if (!input.secretKey) {
      return { ok: false, reason: 'missing_smartcaptcha_secret' };
    }

    const body = new URLSearchParams();
    body.set('secret', input.secretKey);
    body.set('token', input.token);
    if (input.transientIp) {
      // Passed strictly transiently to /validate; never logged or persisted
      body.set('ip', input.transientIp);
    }

    try {
      const res = await this.fetchFn(this.endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      });
      if (!res.ok) {
        return { ok: false, reason: `smartcaptcha_http_${res.status}` };
      }
      const data = (await res.json()) as { status?: string; message?: string };
      if (data.status === 'ok') {
        return { ok: true };
      }
      return { ok: false, reason: 'smartcaptcha_rejected' };
    } catch {
      return { ok: false, reason: 'smartcaptcha_network_error' };
    }
  }
}

export class HttpFlashCallAdapter implements FlashCallAdapter {
  private readonly fetchFn: FetchLike;

  constructor(options?: { fetchImpl?: FetchLike }) {
    this.fetchFn = options?.fetchImpl ?? globalThis.fetch;
  }

  private endpointFor(provider: FlashCallProvider, action: 'initiate' | 'verify'): string {
    if (provider === 'flashcall_zvonok') {
      return action === 'initiate'
        ? 'https://zvonok.com/manager/cabapi_external/api/v1/phones/flashcall/'
        : 'https://zvonok.com/manager/cabapi_external/api/v1/phones/confirm/';
    }
    if (provider === 'flashcall_ucaller') {
      return action === 'initiate'
        ? 'https://api.ucaller.ru/v1.0/initCall'
        : 'https://api.ucaller.ru/v1.0/checkCode';
    }
    return action === 'initiate'
      ? 'https://sms.ru/code/call'
      : 'https://sms.ru/code/check';
  }

  async initiate(input: FlashCallInitiateInput): Promise<FlashCallInitiateResult> {
    if (!input.phone) {
      return { ok: false, error: 'missing_phone' };
    }
    if (!input.credentials) {
      return { ok: false, error: 'missing_provider_credentials' };
    }
    try {
      const url = this.endpointFor(input.provider, 'initiate');
      const res = await this.fetchFn(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${input.credentials}`,
        },
        body: JSON.stringify({
          phone: input.phone,
          reference: input.pendingToken,
          ...(input.config?.campaignId ? { campaign_id: input.config.campaignId } : {}),
        }),
      });
      if (!res.ok) {
        return { ok: false, error: `flashcall_http_${res.status}` };
      }
      const data = (await res.json()) as {
        status?: string;
        call_id?: string | number;
        id?: string | number;
      };
      const challengeId = data.call_id ?? data.id;
      return {
        ok: true,
        challengeId: challengeId !== undefined ? String(challengeId) : undefined,
        uiPayload: {
          provider: input.provider,
          codeLength: 4,
          fallbackSms: input.config?.fallbackSms !== false,
        },
      };
    } catch {
      return { ok: false, error: 'flashcall_network_error' };
    }
  }

  async verify(input: FlashCallVerifyInput): Promise<StepUpVerifyResult> {
    if (!input.code || typeof input.code !== 'string' || input.code.trim().length < 4) {
      return { ok: false, reason: 'invalid_otp_code' };
    }
    if (!input.credentials) {
      return { ok: false, reason: 'missing_provider_credentials' };
    }
    try {
      const url = this.endpointFor(input.provider, 'verify');
      const res = await this.fetchFn(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${input.credentials}`,
        },
        body: JSON.stringify({
          code: input.code.trim(),
          call_id: input.challengeId,
          reference: input.pendingToken,
        }),
      });
      if (!res.ok) {
        return { ok: false, reason: `flashcall_verify_http_${res.status}` };
      }
      const data = (await res.json()) as { status?: string; ok?: boolean; verified?: boolean };
      if (data.ok === true || data.verified === true || data.status === 'ok') {
        return { ok: true };
      }
      return { ok: false, reason: 'otp_mismatch' };
    } catch {
      return { ok: false, reason: 'flashcall_verify_network_error' };
    }
  }
}

export class DefaultTelegramBotAdapter implements TelegramBotAdapter {
  buildDeepLink(params: { botUsername: string; pendingToken: string }): string {
    const cleanBot = params.botUsername.replace(/^@+/, '').trim() || 'frown_verify_bot';
    return `https://t.me/${cleanBot}?start=fd_${encodeURIComponent(params.pendingToken)}`;
  }

  parseStartUpdate(update: TelegramWebhookUpdate, tenantPepper: string): TelegramStartResult {
    const text = update?.message?.text?.trim() ?? '';
    const match = /^\/start\s+fd_([0-9A-Za-z_-]{8,128})$/.exec(text);
    if (!match || !match[1]) {
      return { ok: false };
    }
    const rawUserId = update?.message?.from?.id;
    if (rawUserId === undefined || rawUserId === null || String(rawUserId).trim() === '') {
      return { ok: false };
    }
    const verifiedUserHash = hmacSha256Hex(tenantPepper, `tg_uid:${String(rawUserId).trim()}`);
    return {
      ok: true,
      pendingToken: match[1],
      verifiedUserHash,
    };
  }

  verifyWebhookSecret(expectedSecret: string, providedSecret: string): boolean {
    if (!expectedSecret || !providedSecret) return false;
    return constantTimeEqualStrings(expectedSecret, providedSecret);
  }
}

export class DefaultMicroUxAdapter implements MicroUxAdapter {
  async verify(input: MicroUxVerifyInput): Promise<StepUpVerifyResult> {
    const payload = input.payload ?? {};
    const isTrusted = payload.isTrusted === true;
    if (!isTrusted) {
      return { ok: false, reason: 'untrusted_micro_ux_event' };
    }
    const durationMs = typeof payload.durationMs === 'number' ? payload.durationMs : 0;
    const sampleCount = typeof payload.sampleCount === 'number' ? payload.sampleCount : 0;
    const completed = payload.completed === true;
    const entropy = typeof payload.entropy === 'number' ? payload.entropy : 0;

    if (!completed) {
      return { ok: false, reason: 'micro_ux_incomplete' };
    }
    if (durationMs < 250 || durationMs > 60_000) {
      return { ok: false, reason: 'micro_ux_invalid_duration' };
    }
    if (sampleCount < 4) {
      return { ok: false, reason: 'micro_ux_insufficient_samples' };
    }
    if (entropy <= 0.05) {
      return { ok: false, reason: 'micro_ux_low_entropy' };
    }
    return { ok: true };
  }
}

export class DefaultMagicLinkAdapter implements MagicLinkAdapter {
  private readonly secret: string;

  constructor(secret: string) {
    this.secret = secret;
  }

  signToken(payload: MagicLinkTokenPayload): string {
    const compact: MagicLinkTokenPayload = {
      pendingToken: payload.pendingToken,
      projectId: payload.projectId,
      exp: Math.floor(payload.exp),
    };
    const body = Buffer.from(JSON.stringify(compact), 'utf8').toString('base64url');
    const sig = hmacSha256Base64Url(this.secret, `${MAGIC_LINK_TOKEN_PREFIX}.${body}`);
    return `${MAGIC_LINK_TOKEN_PREFIX}.${body}.${sig}`;
  }

  verifyToken(token: string, nowMs = Date.now()): MagicLinkTokenPayload | null {
    if (!this.secret || !token || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3 || parts[0] !== MAGIC_LINK_TOKEN_PREFIX) return null;
    const [, body, sig] = parts;
    if (!body || !sig) return null;
    if (!verifyHmacSignature(this.secret, `${MAGIC_LINK_TOKEN_PREFIX}.${body}`, sig, 'base64url')) {
      return null;
    }
    try {
      const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
      const obj = parsed as Record<string, unknown>;
      // Enforce zero-PII minimal token payload (no extra unexpected claims accepted)
      const allowedKeys = ['pendingToken', 'projectId', 'exp'];
      const keys = Object.keys(obj);
      if (
        keys.length !== allowedKeys.length ||
        !keys.every((k) => allowedKeys.includes(k))
      ) {
        return null;
      }
      if (
        typeof obj.pendingToken !== 'string' ||
        obj.pendingToken.length < 8 ||
        typeof obj.projectId !== 'string' ||
        obj.projectId.length < 1 ||
        typeof obj.exp !== 'number' ||
        !Number.isFinite(obj.exp)
      ) {
        return null;
      }
      if (obj.exp * 1000 < nowMs) return null;
      return {
        pendingToken: obj.pendingToken,
        projectId: obj.projectId,
        exp: obj.exp,
      };
    } catch {
      return null;
    }
  }

  buildConfirmationUrl(params: { baseUrl: string; token: string }): string {
    const cleanBase = params.baseUrl.replace(/\/+$/, '');
    return `${cleanBase}${MAGIC_LINK_CONFIRM_PATH}?token=${encodeURIComponent(params.token)}`;
  }
}

export function createDefaultStepUpAdapters(
  fetchImpl?: FetchLike,
  magicLinkTokenSecret = 'dev-magic-link-token-secret-change-me'
): StepUpAdapterRegistry {
  return {
    smartcaptcha: new HttpSmartCaptchaAdapter({ fetchImpl }),
    flashcall: new HttpFlashCallAdapter({ fetchImpl }),
    telegram: new DefaultTelegramBotAdapter(),
    microUx: new DefaultMicroUxAdapter(),
    magicLink: new DefaultMagicLinkAdapter(magicLinkTokenSecret),
  };
}

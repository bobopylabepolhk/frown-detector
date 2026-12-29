import type {
  AgentChannel,
  CoverageGap,
  FrownDecision,
  FrownVerdict,
  VerifiedAgentInfo,
} from '@frown-detector/shared-types';

export type { FrownDecision, FrownVerdict, CoverageGap, AgentChannel, VerifiedAgentInfo };

export type FrownTriggerType = 'form_submit' | 'cta_click' | 'quiz_step' | 'api_check';

export type HeaderMapLike =
  | Headers
  | Record<string, string | string[] | undefined>;

export interface FrownRequestLike {
  headers: HeaderMapLike;
  url?: string;
  method?: string;
}

export interface TransientPiiInput {
  /** Normalized & HMAC-hashed transiently; NEVER logged or persisted raw. */
  phone?: string;
  /** Normalized & HMAC-hashed transiently; NEVER logged or persisted raw. */
  email?: string;
}

export interface VerifyContextInput {
  utmSource?: string;
  utmMedium?: string;
  utmCampaign?: string;
  yclid?: string;
  placement?: string;
  agentChannel?: AgentChannel;
}

export interface AgentChallengeResponseBody {
  ok: false;
  status: 'human_confirmation_required' | 'challenge_required';
  decisionId: string;
  agentAssisted: boolean;
  verifiedAgent?: VerifiedAgentInfo;
  allowPixel: false;
  challenge?: FrownDecision['challenge'];
}

export interface VerifyTestOptions {
  /** Honored by server ONLY when `secretKey` has `env === 'test'` (`fd_sec_test_*`). */
  forceVerdict?: FrownVerdict;
  /** Honored by server ONLY when `secretKey` has `env === 'test'` (`fd_sec_test_*`). */
  forceScore?: number;
}

export interface VerifyRequestOptions {
  /** Defaults to `process.env.FROWN_DETECTOR_SECRET_KEY`. */
  secretKey?: string;
  /** Defaults to `process.env.FROWN_DETECTOR_ENDPOINT` or RU ingress. */
  endpoint?: string;
  triggerType: FrownTriggerType;
  transientPii?: TransientPiiInput;
  /** Optional explicit HMAC key for client-side transient PII hashing before sending over HTTPS. */
  piiHashKey?: string;
  context?: VerifyContextInput;
  /** Pass hidden honeypot field value if present on the form submission. */
  honeypotValue?: string;
  /** Defaults to `fail_open`. */
  failMode?: 'fail_open' | 'fail_closed';
  /** Verdict returned on degraded `fail_closed` path (defaults to `quarantine_crm`). */
  failClosedVerdict?: 'quarantine_crm' | 'shadowban';
  /** Request timeout in ms (defaults to `2500`). */
  timeoutMs?: number;
  testOptions?: VerifyTestOptions;
  /** Optional custom fetch implementation for unit tests / instrumentation. */
  fetchImpl?: typeof fetch;
}

export interface TransientPiiHashes {
  phoneHash?: string;
  emailHash?: string;
}

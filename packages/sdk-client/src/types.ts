import type {
  ClientDirectives,
  FrownDecision,
  FrownVerdict,
  StepUpChallengeSpec,
  StepUpProvider,
} from '@frown-detector/shared-types';

export type { FrownDecision, FrownVerdict, StepUpChallengeSpec, StepUpProvider, ClientDirectives };

export type ProtectTriggerType = 'form_submit' | 'cta_click' | 'quiz_step' | 'api_check';

export interface ProtectRouteRule {
  /** Path pattern supporting `*` wildcard, e.g. `/api/leads/*`. */
  path: string;
  method: 'POST' | 'PUT' | 'PATCH' | 'GET' | '*';
  triggerType?: ProtectTriggerType;
}

export type ChallengeDirective = StepUpChallengeSpec;

export interface ChallengeResolution {
  pendingToken: string;
  completed: boolean;
  passToken?: string;
  proof?: Record<string, unknown>;
}

export interface FrownFetchRequestContext {
  input: RequestInfo | URL;
  init: RequestInit;
  headers: Headers;
  url: string;
  method: string;
  matchedRule: ProtectRouteRule | null;
}

export interface FrownFetchResponseContext {
  url: string;
  method: string;
  matchedRule: ProtectRouteRule | null;
}

export type FrownFetchRequestInterceptor = (
  context: FrownFetchRequestContext
) => void | Promise<void>;

export type FrownFetchResponseInterceptor = (
  response: Response,
  context: FrownFetchResponseContext
) => Response | void | Promise<Response | void>;

export interface FrownFetch {
  (input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  addRequestInterceptor(fn: FrownFetchRequestInterceptor): () => void;
  addResponseInterceptor(fn: FrownFetchResponseInterceptor): () => void;
}

export interface FrownClientConfig {
  /** `fd_pub_live_*` or `fd_pub_test_*` publishable key. */
  publicKey: string;
  /** Collector endpoint origin (defaults to first-party or platform RU ingress). */
  endpoint?: string;
  /** Protected request rules for `client.fetch` and `XMLHttpRequest`. */
  protect: ProtectRouteRule[];
  /** Optional custom request/response interceptors attached to `client.fetch`. */
  fetchInterceptors?: {
    request?: FrownFetchRequestInterceptor[];
    response?: FrownFetchResponseInterceptor[];
  };
  honeypot?: {
    enabled?: boolean;
    autoInjectForms?: boolean;
    hiddenLinkTrap?: boolean | HiddenLinkTrapConfig;
  };
  /** Convenience shorthand disabling honeypot injection (equivalent to `honeypot: { enabled: false }`). */
  disableHoneypot?: boolean;
  pixelGate?: {
    enabled: boolean;
    yandexCounterId?: number;
    onGoalAllowed?: (goalName: string, params?: Record<string, unknown>) => void;
    onGoalBlocked?: (goalName: string, reason: string) => void;
  };
  /** Optional custom fetch implementation (useful for tests/SSR shims). */
  fetchImpl?: typeof fetch;
  /** Disable automatic background `/v1/challenge` + `/v1/collect` call on init. */
  lazyInit?: boolean;
  /** PoW timeout in ms (default 4000). */
  powTimeoutMs?: number;
  onChallenge?: (spec: ChallengeDirective) => Promise<ChallengeResolution>;
  onShadowban?: (message?: string) => void;
}

export interface PointerSamplePoint {
  x: number;
  y: number;
  t: number;
  type: 'mouse' | 'touch' | 'pen';
}

export interface BehavioralSnapshot {
  elapsedMs: number;
  focusEvents: number;
  autofillDetected: boolean;
  untrustedEventDetected: boolean;
  isTrustedGetterTampered: boolean;
  pointerSamples: PointerSamplePoint[];
  pointerClickTeleport: boolean;
  scrollEvents: number;
  scrollDeltaVariance: number;
  scrollPauseVariance: number;
  keystrokeCount: number;
  keystrokeDwellVariance: number;
  keystrokeFlightVariance: number;
  pasteFieldCount: number;
  totalFilledFields: number;
  touchRadiusZeroRatio?: number;
  deviceMotionVariance?: number;
  iosMotionPermissionGated: boolean;
  isTouchOnly: boolean;
}

export interface WorkerProbeResult {
  workerUnavailable: boolean;
  userAgent?: string;
  platform?: string;
  hardwareConcurrency?: number;
  deviceMemory?: number;
  languages?: string[];
  webglRenderer?: string;
  offscreenCanvasSupported?: boolean;
  mathSig?: string;
  powNonce?: string;
  powHash?: string;
  powIterations?: number;
  powTimedOut?: boolean;
}

export interface MainProbeResult {
  userAgent: string;
  platform: string;
  language: string;
  timezone: string;
  hardwareConcurrency?: number;
  deviceMemory?: number;
  screenWidth: number;
  screenHeight: number;
  devicePixelRatio: number;
  colorDepth: number;
  webdriver: boolean;
  cdcArtifacts: boolean;
  automationGlobals: string[];
  cdpRuntimeLeak: boolean;
  cdpLeakConfirmCount: number;
  webglRenderer?: string;
  webglVendor?: string;
  webglExtDigest?: string;
  protoLieDetected: boolean;
  protoLieCount: number;
  canvasNoiseDetected: boolean;
  audioSampleRate?: number;
  audioChannels?: number;
  audioBaseLatency?: number;
  clientHintsPlatform?: string;
  clientHintsArchitecture?: string;
  clientHintsBrands?: string[];
  wasmMathEngine: 'v8' | 'spidermonkey' | 'jsc' | 'unknown';
  mathSig: string;
}

export interface HoneypotHandle {
  readonly fieldName: string;
  isTriggered(): boolean;
  isTrapClicked(): boolean;
  getValue(): string;
  destroy(): void;
}

export interface HiddenLinkTrapConfig {
  enabled?: boolean;
  /** Default `true` — only mount trap anchor when URL has `yclid`, `gclid`, or `utm_medium` in `['rsya', 'cpc', 'yan']`. */
  onlyOnPaidAttribution?: boolean;
  /** Optional non-CTA text override (defaults to empty string inside `hidden`+`inert`+`display:none` wrapper). */
  text?: string;
}

export interface MountHoneypotOptions {
  hiddenLinkTrap?: boolean | HiddenLinkTrapConfig;
  /** Default `true` — only mount hidden link trap when URL query carries paid ad attribution. */
  onlyOnPaidAttribution?: boolean;
  onTriggered?: (kind: 'input' | 'link_trap') => void;
}

export interface PassTokenClaims {
  decisionId: string;
  deviceId: string;
  projectId: string;
  allowPixel: true;
  iat: number;
  exp: number;
}

export interface EventContextPayload {
  formId?: string;
  elapsedMs: number;
  honeypotTriggered: boolean;
  trapClicked?: boolean;
  utm?: {
    source?: string;
    medium?: string;
    campaign?: string;
  };
  yclid?: string;
  triggerType?: ProtectTriggerType;
}

export interface FrownClientInstance {
  readonly fetch: FrownFetch;
  getDeviceId(): string | null;
  getClusterId(): string | null;
  getSessionToken(): Promise<string>;
  fireGatedGoal(
    goalName: string,
    passToken: string,
    params?: Record<string, unknown>
  ): boolean;
  mountHoneypot(formEl: HTMLFormElement, options?: MountHoneypotOptions): HoneypotHandle | null;
  /** Registers a server-returned decision so `fireGatedGoal` enforces exact passToken binding. */
  registerDecision(decision: Pick<FrownDecision, 'decisionId' | 'deviceId' | 'allowPixel' | 'passToken'>): void;
  destroy(): void;
}

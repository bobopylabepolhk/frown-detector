export { initFrownDetector } from './client.js';
export { mountHoneypot, hasPaidAttribution } from './honeypot.js';
export { annotateWebMcpForm, registerAgentLeadTool } from './webmcp.js';
export type {
  WebMcpFormOptions,
  WebMcpToolContext,
  WebMcpToolDefinition,
  AgentLeadToolOptions,
  AgentLeadToolHandle,
} from './webmcp.js';
export { BehavioralCollector } from './behavior.js';
export { runWorkerProbe } from './worker-probe.js';
export { collectMainProbes, diffMainAndWorker } from './probes.js';
export { sha256Hex, sha256Bytes, solvePow, hasLeadingZeroBits } from './sha256.js';
export {
  readAndHealIdentity,
  readIdentitySync,
  persistDeviceId,
  persistClusterId,
} from './storage.js';
export { validatePassToken, invokeYandexMetrikaGoal } from './pixel-gate.js';
export { mountShadowbanNotice, mountStepUpNotice } from './ui.js';
export { createFrownFetch, installNetworkInterceptors, matchProtectRule } from './interceptor.js';
export type { CreateFrownFetchOptions, InterceptorCallbacks, InterceptorHandle } from './interceptor.js';

export type {
  ProtectRouteRule,
  ProtectTriggerType,
  ChallengeDirective,
  ChallengeResolution,
  FrownClientConfig,
  FrownClientInstance,
  FrownFetch,
  FrownFetchRequestContext,
  FrownFetchResponseContext,
  FrownFetchRequestInterceptor,
  FrownFetchResponseInterceptor,
  BehavioralSnapshot,
  PointerSamplePoint,
  WorkerProbeResult,
  MainProbeResult,
  HoneypotHandle,
  HiddenLinkTrapConfig,
  MountHoneypotOptions,
  PassTokenClaims,
  EventContextPayload,
  FrownDecision,
  FrownVerdict,
  StepUpChallengeSpec,
  StepUpProvider,
  ClientDirectives,
} from './types.js';

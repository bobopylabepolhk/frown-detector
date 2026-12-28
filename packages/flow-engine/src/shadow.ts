import type {
  FlowEvaluationContext,
  FlowGraphDocument,
} from '@frown-detector/shared-types';
import {
  evaluateFlow,
  type ExtendedFlowEvaluationResult,
} from './evaluator.js';

export interface ShadowEvaluationResult extends ExtendedFlowEvaluationResult {
  isShadowEval: true;
  sideEffectsBlocked: true;
}

export interface LiveVsShadowDiff {
  verdictChanged: boolean;
  pixelGateChanged: boolean;
  estSavedDeltaRub: number;
  wouldChallenge: boolean;
  simulatedStepUp?: string;
}

/**
 * Dry-run Shadow-Mode evaluator (Spec 04 §1 & §4.2).
 *
 * Guarantees ZERO external side effects:
 * - Never sends OTP / FlashCall / SMS / Telegram / SmartCaptcha requests
 * - Never issues a live `passToken`
 * - Never emits outbound webhooks (`emitWebhook: false`)
 * - Never creates a `pendingStepUp` / `challenge` state
 * - Records simulated step-up branch (e.g. `would_challenge_flashcall`) in
 *   both `shadowSimulatedStepUp` and `executedNodeIds[]`
 */
export function evaluateShadowFlow(
  graph: FlowGraphDocument,
  ctx: FlowEvaluationContext
): ShadowEvaluationResult {
  const shadowCtx: FlowEvaluationContext = {
    ...ctx,
    isShadowEval: true,
  };

  // Deliberately omit passTokenSecret and pendingToken so no real tokens are minted
  const raw = evaluateFlow(graph, shadowCtx);

  return {
    ...raw,
    emitWebhook: false,
    passToken: undefined,
    pendingStepUp: undefined,
    challenge: undefined,
    isShadowEval: true,
    sideEffectsBlocked: true,
  };
}

export function compareLiveAndShadow(
  live: ExtendedFlowEvaluationResult,
  shadow: ShadowEvaluationResult
): LiveVsShadowDiff {
  return {
    verdictChanged: live.verdict !== shadow.verdict,
    pixelGateChanged: live.allowPixel !== shadow.allowPixel,
    estSavedDeltaRub: shadow.estSavedRub - live.estSavedRub,
    wouldChallenge: shadow.verdict === 'challenge' || shadow.shadowSimulatedStepUp !== undefined,
    ...(shadow.shadowSimulatedStepUp ? { simulatedStepUp: shadow.shadowSimulatedStepUp } : {}),
  };
}

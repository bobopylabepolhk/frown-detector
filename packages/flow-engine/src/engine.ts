import type {
  FlowEngine,
  FlowEvaluationContext,
  FlowGraphDocument,
  PendingStepUpState,
  StepUpConfigProvider,
} from '@frown-detector/shared-types';
import {
  evaluateFlow,
  resumeFlow,
  type ExtendedFlowEvaluationResult,
  type FlowEvaluateOptions,
} from './evaluator.js';
import { evaluateShadowFlow, type ShadowEvaluationResult } from './shadow.js';
import { validateFlow, type CompiledFlowValidationResult } from './validator.js';

export interface FlowEngineOptions {
  /** Default secret for HMAC-signing passTokens when allow_and_gate_pixel executes. */
  passTokenSecret?: string;
  /** Default projectId embedded in signed passTokens. */
  projectId?: string;
}

export interface ExtendedFlowEngine extends FlowEngine {
  validate(
    graph: FlowGraphDocument,
    options?: { enabledProviders?: StepUpConfigProvider[] }
  ): CompiledFlowValidationResult;
  evaluate(
    graph: FlowGraphDocument,
    ctx: FlowEvaluationContext,
    options?: FlowEvaluateOptions
  ): ExtendedFlowEvaluationResult;
  evaluateShadow(
    graph: FlowGraphDocument,
    ctx: FlowEvaluationContext
  ): ShadowEvaluationResult;
  resume(
    graph: FlowGraphDocument,
    pending: PendingStepUpState,
    outcome: 'pass' | 'fail' | 'timeout',
    ctx: FlowEvaluationContext,
    options?: FlowEvaluateOptions
  ): ExtendedFlowEvaluationResult;
}

/**
 * Factory creating a deterministic FlowEngine implementing the
 * `@frown-detector/shared-types` FlowEngine contract.
 */
export function createFlowEngine(defaultOptions?: FlowEngineOptions): ExtendedFlowEngine {
  return {
    validate(
      graph: FlowGraphDocument,
      options?: { enabledProviders?: StepUpConfigProvider[] }
    ): CompiledFlowValidationResult {
      return validateFlow(graph, options);
    },

    evaluate(
      graph: FlowGraphDocument,
      ctx: FlowEvaluationContext,
      options?: FlowEvaluateOptions
    ): ExtendedFlowEvaluationResult {
      if (ctx.isShadowEval) {
        return evaluateShadowFlow(graph, ctx);
      }
      return evaluateFlow(graph, ctx, {
        passTokenSecret: options?.passTokenSecret ?? defaultOptions?.passTokenSecret,
        projectId: options?.projectId ?? defaultOptions?.projectId,
        pendingToken: options?.pendingToken,
        nowMs: options?.nowMs,
      });
    },

    evaluateShadow(
      graph: FlowGraphDocument,
      ctx: FlowEvaluationContext
    ): ShadowEvaluationResult {
      return evaluateShadowFlow(graph, ctx);
    },

    resume(
      graph: FlowGraphDocument,
      pending: PendingStepUpState,
      outcome: 'pass' | 'fail' | 'timeout',
      ctx: FlowEvaluationContext,
      options?: FlowEvaluateOptions
    ): ExtendedFlowEvaluationResult {
      return resumeFlow(graph, pending, outcome, ctx, {
        passTokenSecret: options?.passTokenSecret ?? defaultOptions?.passTokenSecret,
        projectId: options?.projectId ?? defaultOptions?.projectId ?? pending.projectId,
        pendingToken: options?.pendingToken,
        nowMs: options?.nowMs,
      });
    },
  };
}

import { AGENT_CHANNELS } from '@frown-detector/shared-types';
import type { FrownClientInstance } from './types.js';

export interface WebMcpFormOptions {
  /** Machine-readable WebMCP tool name (e.g. `submit_lead`). */
  toolName: string;
  /** Human/agent-readable description of what submitting this form does. */
  toolDescription: string;
  /** Map of form field `name` attributes to `toolparamdescription` strings. */
  paramDescriptions?: Record<string, string>;
}

export interface WebMcpToolContext {
  requestUserInteraction?: (
    action: (() => Promise<unknown>) | { message?: string }
  ) => Promise<unknown>;
}

export interface WebMcpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  execute: (
    input: Record<string, unknown>,
    context?: WebMcpToolContext
  ) => Promise<unknown>;
}

interface ModelContextLike {
  registerTool?: (tool: WebMcpToolDefinition) => unknown;
  unregisterTool?: (name: string) => void;
}

export interface AgentLeadToolOptions {
  /** Tool name exposed via `modelContext.registerTool`. Defaults to `'submit_lead_intent'`. */
  name?: string;
  /** Tool description for agents. */
  description?: string;
  /** Endpoint URL submitted through `client.fetch` (never `globalThis.fetch`). */
  submitUrl: string;
  /** HTTP method used for submission. Defaults to `'POST'`. */
  method?: 'POST' | 'PUT' | 'PATCH';
  /** JSON Schema describing tool input fields. */
  inputSchema?: Record<string, unknown>;
  /**
   * When `true` (default), invokes W3C HITL `context.requestUserInteraction` if available
   * before sending the lead submission.
   */
  requireUserInteraction?: boolean;
  /** Optional custom message passed to `requestUserInteraction` when supported. */
  interactionMessage?: string;
  /** Optional body transformer; defaults to `{ ...input, agentChannel: 'webmcp' }`. */
  buildRequestBody?: (input: Record<string, unknown>) => Record<string, unknown>;
}

export interface AgentLeadToolHandle {
  readonly registered: boolean;
  readonly name: string;
  unregister(): void;
}

const DEFAULT_INPUT_SCHEMA: Record<string, unknown> = {
  type: 'object',
  properties: {
    name: { type: 'string', description: 'Contact name' },
    phone: { type: 'string', description: 'Contact phone number' },
    email: { type: 'string', description: 'Contact email address' },
    comment: { type: 'string', description: 'Lead request message' },
  },
  additionalProperties: true,
};

function getModelContext(): ModelContextLike | null {
  if (typeof document !== 'undefined') {
    const docMc = (document as unknown as { modelContext?: ModelContextLike }).modelContext;
    if (docMc && typeof docMc.registerTool === 'function') return docMc;
  }
  if (typeof navigator !== 'undefined') {
    const navMc = (navigator as unknown as { modelContext?: ModelContextLike }).modelContext;
    if (navMc && typeof navMc.registerTool === 'function') return navMc;
  }
  return null;
}

const FORBIDDEN_PARAM_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Annotates an HTML `<form>` declaratively for WebMCP-capable browser agents using
 * XSS-safe `setAttribute` calls only. Preserves existing site-owner attributes.
 */
export function annotateWebMcpForm(
  formEl: HTMLFormElement,
  options: WebMcpFormOptions
): void {
  if (!formEl || typeof formEl.setAttribute !== 'function') return;
  if (!options.toolName || !options.toolDescription) return;

  if (!formEl.getAttribute('toolname')?.trim()) {
    formEl.setAttribute('toolname', options.toolName);
  }
  if (!formEl.getAttribute('tooldescription')?.trim()) {
    formEl.setAttribute('tooldescription', options.toolDescription);
  }

  const paramDescriptions = options.paramDescriptions;
  if (!paramDescriptions || typeof paramDescriptions !== 'object') return;

  const elements = formEl.elements;
  if (!elements) return;

  for (let i = 0; i < elements.length; i++) {
    const el = elements[i] as HTMLElement | undefined;
    if (!el || typeof el.getAttribute !== 'function' || typeof el.setAttribute !== 'function') {
      continue;
    }
    const name = el.getAttribute('name');
    if (!name || FORBIDDEN_PARAM_KEYS.has(name)) continue;
    const desc = Object.prototype.hasOwnProperty.call(paramDescriptions, name)
      ? paramDescriptions[name]
      : undefined;
    if (typeof desc === 'string' && desc.length > 0) {
      el.setAttribute('toolparamdescription', desc);
    }
  }
}

/**
 * Registers an imperative WebMCP lead-submission tool on `document.modelContext`
 * (with `navigator.modelContext` fallback). Submissions always go through `client.fetch`
 * (never `globalThis.fetch`) and tag `agentChannel: 'webmcp'`.
 */
export function registerAgentLeadTool(
  client: Pick<FrownClientInstance, 'fetch'>,
  options: AgentLeadToolOptions
): AgentLeadToolHandle {
  const toolName = (options.name ?? 'submit_lead_intent').trim();
  const noopHandle: AgentLeadToolHandle = {
    registered: false,
    name: toolName,
    unregister: () => {},
  };

  if (!toolName || !client || typeof client.fetch !== 'function' || !options.submitUrl) {
    return noopHandle;
  }

  const modelContext = getModelContext();
  if (!modelContext || typeof modelContext.registerTool !== 'function') {
    return noopHandle;
  }

  const method = options.method ?? 'POST';
  const requireHitl = options.requireUserInteraction !== false;

  const performSubmit = async (input: Record<string, unknown>) => {
    const baseBody = options.buildRequestBody ? options.buildRequestBody(input) : { ...input };
    const payload: Record<string, unknown> = {
      ...baseBody,
      agentChannel: AGENT_CHANNELS.WEBMCP,
    };

    const res = await client.fetch(options.submitUrl, {
      method,
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(payload),
    });

    let data: unknown = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }

    const dataObj =
      data && typeof data === 'object' && !Array.isArray(data)
        ? (data as Record<string, unknown>)
        : null;
    const isChallengeOrRejected =
      res.status === 202 ||
      dataObj?.ok === false ||
      dataObj?.status === 'human_confirmation_required' ||
      dataObj?.status === 'challenge_required';

    return {
      ok: res.ok && !isChallengeOrRejected,
      status: res.status,
      agentChannel: AGENT_CHANNELS.WEBMCP,
      data,
    };
  };

  const toolDef: WebMcpToolDefinition = {
    name: toolName,
    description:
      options.description ??
      'Submit a lead intent on behalf of the user with Frown Detector verification.',
    inputSchema: options.inputSchema ?? DEFAULT_INPUT_SCHEMA,
    execute: async (input, toolContext) => {
      const safeInput =
        input && typeof input === 'object' && !Array.isArray(input) ? input : {};

      if (requireHitl) {
        if (typeof toolContext?.requestUserInteraction !== 'function') {
          return {
            ok: false,
            status: 'human_confirmation_required',
            agentChannel: AGENT_CHANNELS.WEBMCP,
            reason: 'USER_INTERACTION_REQUIRED',
          };
        }
        const result = await toolContext.requestUserInteraction(() => performSubmit(safeInput));
        if (result === false) {
          return {
            ok: false,
            status: 'cancelled',
            agentChannel: AGENT_CHANNELS.WEBMCP,
          };
        }
        return result;
      }

      return performSubmit(safeInput);
    },
  };

  const regResult = modelContext.registerTool(toolDef);
  let active = true;

  return {
    registered: true,
    name: toolName,
    unregister: () => {
      if (!active) return;
      active = false;
      if (typeof regResult === 'function') {
        (regResult as () => void)();
        return;
      }
      if (
        regResult &&
        typeof regResult === 'object' &&
        typeof (regResult as { unregister?: unknown }).unregister === 'function'
      ) {
        (regResult as { unregister: () => void }).unregister();
        return;
      }
      modelContext.unregisterTool?.(toolName);
    },
  };
}

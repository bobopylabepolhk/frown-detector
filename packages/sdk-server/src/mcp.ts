import { AGENT_CHANNELS } from '@frown-detector/shared-types';
import { verifyRequest } from './verify.js';
import type {
  FrownDecision,
  TransientPiiInput,
  VerifyContextInput,
  VerifyRequestOptions,
} from './types.js';

const DEFAULT_MAX_BODY_BYTES = 64 * 1024; // 64 KB
const DEFAULT_TOOL_NAME = 'submit_lead_intent';
const DEFAULT_PROTOCOL_VERSION = '2025-03-26';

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

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface AgentLeadMcpHandlerOptions
  extends Omit<VerifyRequestOptions, 'triggerType' | 'transientPii' | 'honeypotValue'> {
  /** MCP server name reported by `initialize`. */
  serverName?: string;
  /** MCP server version reported by `initialize`. */
  serverVersion?: string;
  /** MCP protocol version reported by `initialize`. */
  protocolVersion?: string;
  /** Tool name exposed in `tools/list` and handled in `tools/call`. Defaults to `'submit_lead_intent'`. */
  toolName?: string;
  /** Human/agent-readable description for the lead intent tool. */
  toolDescription?: string;
  /** JSON Schema for the tool input arguments. */
  inputSchema?: Record<string, unknown>;
  /** Maximum request body size in bytes. Defaults to `65536` (64 KB). */
  maxBodyBytes?: number;
  /** Optional extractor mapping tool arguments to transient PII / context / honeypot value. */
  extractLead?: (args: Record<string, unknown>) => {
    transientPii?: TransientPiiInput;
    context?: VerifyContextInput;
    honeypotValue?: string;
  };
  /** Optional callback invoked when `verifyRequest` returns `verdict: 'allow'`. */
  onLeadAllowed?: (payload: {
    args: Record<string, unknown>;
    decision: FrownDecision;
    request: Request;
  }) => Promise<Record<string, unknown> | void> | Record<string, unknown> | void;
  /** Optional callback invoked when `verifyRequest` returns `verdict: 'quarantine_crm'`. */
  onLeadQuarantined?: (payload: {
    args: Record<string, unknown>;
    decision: FrownDecision;
    request: Request;
  }) => Promise<void> | void;
}

function jsonRpcError(
  id: string | number | null,
  code: number,
  message: string,
  status: number
): Response {
  return Response.json(
    {
      jsonrpc: '2.0',
      id,
      error: { code, message },
    },
    { status }
  );
}

function jsonRpcResult(id: string | number | null, result: unknown, status = 200): Response {
  return Response.json(
    {
      jsonrpc: '2.0',
      id,
      result,
    },
    { status }
  );
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseJsonRpcRequest(raw: unknown): JsonRpcRequest | null {
  if (!isPlainObject(raw)) return null;
  if (raw.jsonrpc !== '2.0') return null;
  if (typeof raw.method !== 'string' || raw.method.trim().length === 0) return null;

  if ('id' in raw) {
    const id = raw.id;
    if (
      id !== null &&
      typeof id !== 'string' &&
      !(typeof id === 'number' && Number.isFinite(id))
    ) {
      return null;
    }
  }

  if ('params' in raw && raw.params !== undefined && !isPlainObject(raw.params)) {
    return null;
  }

  return raw as unknown as JsonRpcRequest;
}

async function readBodyWithCap(
  request: Request,
  maxBytes: number
): Promise<{ ok: true; text: string } | { ok: false }> {
  const clHeader = request.headers.get('content-length');
  if (clHeader !== null) {
    const parsedLen = Number(clHeader);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { ok: false };
    }
  }

  if (!request.body) {
    const text = await request.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) return { ok: false };
    return { ok: true, text };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return { ok: true, text: new TextDecoder('utf-8').decode(merged) };
}

function defaultExtractLead(args: Record<string, unknown>): {
  transientPii?: TransientPiiInput;
  context?: VerifyContextInput;
  honeypotValue?: string;
} {
  const phone = typeof args.phone === 'string' ? args.phone : undefined;
  const email = typeof args.email === 'string' ? args.email : undefined;
  if (!phone && !email) return {};
  return { transientPii: { phone, email } };
}

function buildToolResult(payload: Record<string, unknown>, isError: boolean) {
  return {
    isError,
    content: [
      {
        type: 'text',
        text: JSON.stringify(payload),
      },
    ],
    structuredContent: payload,
  };
}

/**
 * Creates a Streamable HTTP MCP JSON-RPC 2.0 `POST` handler supporting `initialize`,
 * `tools/list`, and `tools/call` (`submit_lead_intent`).
 *
 * - Enforces a strict request body cap (default 64 KB) and JSON-RPC 2.0 validation.
 * - Verifies every tool call through `verifyRequest` with `agentChannel: 'mcp'` and zero raw IP forwarding.
 * - Never emits deceptive fake success on MCP: `challenge` returns explicit
 *   `human_confirmation_required` details (`isError: false`, `allowPixel: false`), while
 *   `shadowban`/`tarpit`/`quarantine_crm` return `isError: true` with machine-readable reason codes.
 */
export function createAgentLeadMcpHandler(
  options: AgentLeadMcpHandlerOptions = {}
): (request: Request) => Promise<Response> {
  const maxBodyBytes =
    typeof options.maxBodyBytes === 'number' && options.maxBodyBytes > 0
      ? options.maxBodyBytes
      : DEFAULT_MAX_BODY_BYTES;
  const toolName = (options.toolName ?? DEFAULT_TOOL_NAME).trim() || DEFAULT_TOOL_NAME;
  const toolDescription =
    options.toolDescription ??
    'Submit a lead intent on behalf of a user. May require out-of-band human confirmation.';
  const inputSchema = options.inputSchema ?? DEFAULT_INPUT_SCHEMA;
  const serverName = options.serverName ?? 'frown-detector-lead-mcp';
  const serverVersion = options.serverVersion ?? '0.1.0';
  const protocolVersion = options.protocolVersion ?? DEFAULT_PROTOCOL_VERSION;

  const {
    serverName: _sn,
    serverVersion: _sv,
    protocolVersion: _pv,
    toolName: _tn,
    toolDescription: _td,
    inputSchema: _is,
    maxBodyBytes: _mb,
    extractLead,
    onLeadAllowed,
    onLeadQuarantined,
    context: baseContext,
    ...verifyBaseOptions
  } = options;

  return async (request: Request): Promise<Response> => {
    if (request.method.toUpperCase() !== 'POST') {
      return Response.json(
        {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Only POST requests are supported' },
        },
        { status: 405, headers: { Allow: 'POST' } }
      );
    }

    const bodyRead = await readBodyWithCap(request, maxBodyBytes);
    if (!bodyRead.ok) {
      return jsonRpcError(null, -32600, `Request body exceeds ${maxBodyBytes} byte limit`, 413);
    }

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(bodyRead.text);
    } catch {
      return jsonRpcError(null, -32700, 'Parse error: invalid JSON', 400);
    }

    const rpc = parseJsonRpcRequest(rawJson);
    if (!rpc) {
      return jsonRpcError(null, -32600, 'Invalid Request: expected JSON-RPC 2.0 object', 400);
    }

    const hasId = 'id' in rpc;
    const rpcId = hasId ? (rpc.id ?? null) : null;

    if (!hasId && rpc.method.startsWith('notifications/')) {
      return new Response(null, { status: 202 });
    }

    if (rpc.method === 'initialize') {
      return jsonRpcResult(rpcId, {
        protocolVersion,
        capabilities: { tools: {} },
        serverInfo: { name: serverName, version: serverVersion },
      });
    }

    if (rpc.method === 'tools/list') {
      return jsonRpcResult(rpcId, {
        tools: [
          {
            name: toolName,
            description: toolDescription,
            inputSchema,
          },
        ],
      });
    }

    if (rpc.method === 'tools/call') {
      const params = rpc.params ?? {};
      const calledName = params.name;
      if (typeof calledName !== 'string' || calledName !== toolName) {
        return jsonRpcError(rpcId, -32602, `Unknown tool: ${String(calledName ?? '')}`, 400);
      }

      const rawArgs = params.arguments;
      if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
        return jsonRpcError(rpcId, -32602, 'Tool arguments must be a JSON object', 400);
      }
      const args = rawArgs ?? {};
      const extracted = extractLead ? extractLead(args) : defaultExtractLead(args);

      const decision = await verifyRequest(request, {
        ...verifyBaseOptions,
        triggerType: 'api_check',
        transientPii: extracted.transientPii,
        honeypotValue: extracted.honeypotValue,
        context: {
          ...baseContext,
          ...extracted.context,
          agentChannel: AGENT_CHANNELS.MCP,
        },
      });

      if (decision.verdict === 'challenge') {
        const ch = decision.challenge;
        const payload: Record<string, unknown> = {
          ok: false,
          status: 'human_confirmation_required',
          decisionId: decision.decisionId,
          agentAssisted: Boolean(decision.agentAssisted ?? true),
          verifiedAgent: decision.verifiedAgent,
          pendingToken: ch?.pendingToken,
          confirmationChannel: ch?.confirmationChannel ?? ch?.provider,
          confirmationUrl: ch?.confirmationUrl,
          agentHint:
            ch?.agentHint ??
            'Ask the human user to complete the out-of-band confirmation link before retrying.',
          allowPixel: false,
        };
        return jsonRpcResult(rpcId, buildToolResult(payload, false));
      }

      if (decision.verdict === 'allow') {
        const extra = (await onLeadAllowed?.({ args, decision, request })) ?? undefined;
        const payload: Record<string, unknown> = {
          ok: true,
          status: 'accepted',
          decisionId: decision.decisionId,
          agentAssisted: true,
          verifiedAgent: decision.verifiedAgent,
          allowPixel: false,
          ...(extra ? { result: extra } : {}),
        };
        return jsonRpcResult(rpcId, buildToolResult(payload, false));
      }

      if (decision.verdict === 'quarantine_crm') {
        await onLeadQuarantined?.({ args, decision, request });
        const payload: Record<string, unknown> = {
          ok: false,
          status: 'quarantined',
          message: 'Lead submission requires manual review and cannot be auto-confirmed via MCP.',
          decisionId: decision.decisionId,
          reasonCodes: decision.reasonCodes,
          allowPixel: false,
        };
        return jsonRpcResult(rpcId, buildToolResult(payload, true));
      }

      // shadowban / tarpit: NEVER return deceptive fake success on MCP.
      const payload: Record<string, unknown> = {
        ok: false,
        status: 'blocked',
        message: 'Submission was rejected or rate-limited by anti-fraud verification.',
        decisionId: decision.decisionId,
        reasonCodes: decision.reasonCodes,
        allowPixel: false,
      };
      return jsonRpcResult(rpcId, buildToolResult(payload, true));
    }

    return jsonRpcError(rpcId, -32601, `Method not found: ${rpc.method}`, 404);
  };
}

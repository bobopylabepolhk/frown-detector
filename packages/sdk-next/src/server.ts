import {
  createAgentLeadMcpHandler,
  formatAgentChallengeResponse,
  verifyRequest,
  type AgentChallengeResponseBody,
  type AgentLeadMcpHandlerOptions,
  type FrownDecision,
  type HeaderMapLike,
  type VerifyRequestOptions,
} from '@frown-detector/sdk-server';

export {
  createAgentLeadMcpHandler,
  formatAgentChallengeResponse,
  type AgentChallengeResponseBody,
  type AgentLeadMcpHandlerOptions,
};

export interface WithFrownContext<TParams = Record<string, string | string[]>> {
  params?: TParams;
  frown: FrownDecision;
}

export interface WithFrownOptions extends Omit<VerifyRequestOptions, 'triggerType'> {
  triggerType?: VerifyRequestOptions['triggerType'];
  /**
   * When `true` (default), automatically returns:
   * - Zero-oracle HTTP 200 JSON for `shadowban` / `tarpit` (no CRM write, `allowPixel: false`)
   * - HTTP 202 JSON with `challenge` for `challenge`
   * Set to `false` to always invoke `handler` and handle `ctx.frown.verdict` manually.
   */
  autoHandleVerdicts?: boolean;
  /** Optional hook to extract transient PII / context / honeypot value from the request. */
  extractOptions?: (
    request: Request
  ) =>
    | Promise<Partial<VerifyRequestOptions>>
    | Partial<VerifyRequestOptions>;
  /** Optional custom handler when `autoHandleVerdicts` intercepts a verdict. */
  onIntercept?: (decision: FrownDecision, request: Request) => Response | Promise<Response>;
}

export type FrownRouteHandler<TParams = Record<string, string | string[]>> = (
  request: Request,
  context: WithFrownContext<TParams>
) => Promise<Response> | Response;

/**
 * Wraps a Next.js App Router Route Handler (`GET`, `POST`, etc.) with Frown Detector
 * server-side verification and zero-oracle shadowban / challenge responses.
 */
export function withFrownDetector<TParams = Record<string, string | string[]>>(
  handler: FrownRouteHandler<TParams>,
  options: WithFrownOptions = {}
): (request: Request, routeContext?: { params?: TParams }) => Promise<Response> {
  return async (request: Request, routeContext?: { params?: TParams }): Promise<Response> => {
    const extracted = options.extractOptions ? await options.extractOptions(request) : {};
    const merged: VerifyRequestOptions = {
      ...options,
      triggerType: extracted.triggerType ?? options.triggerType ?? 'form_submit',
      transientPii: extracted.transientPii ?? options.transientPii,
      honeypotValue: extracted.honeypotValue ?? options.honeypotValue,
      context: { ...options.context, ...extracted.context },
    };

    const decision = await verifyRequest(request, merged);
    const autoHandle = options.autoHandleVerdicts ?? true;

    if (autoHandle) {
      if (decision.verdict === 'shadowban' || decision.verdict === 'tarpit') {
        if (options.onIntercept) return options.onIntercept(decision, request);
        // Zero oracle: identical HTTP 200 shape to legitimate success; NO CRM write,
        // NO pixel, and NEVER expose tarpitDelayMs / tarpitPowBits / fdDirective.
        return Response.json(
          {
            ok: true,
            message: decision.clientDirectives?.shadowbanMessage ?? 'Спасибо! Заявка принята.',
            allowPixel: false,
          },
          { status: 200 }
        );
      }

      if (decision.verdict === 'challenge') {
        if (options.onIntercept) return options.onIntercept(decision, request);
        return Response.json(formatAgentChallengeResponse(decision), { status: 202 });
      }
    }

    return handler(request, {
      params: routeContext?.params,
      frown: decision,
    });
  };
}

export interface CheckFrownActionOptions extends Omit<VerifyRequestOptions, 'triggerType'> {
  triggerType?: VerifyRequestOptions['triggerType'];
  /** Optional explicit headers map (useful in tests or custom server runtimes). */
  headers?: HeaderMapLike;
}

/**
 * Server Action helper that reads Next.js request headers via dynamic `import('next/headers')`
 * (or accepts an explicit `headers` override for tests) and runs `verifyRequest`.
 */
export async function checkFrownAction(
  options: CheckFrownActionOptions = {}
): Promise<FrownDecision> {
  let reqHeaders: HeaderMapLike | undefined = options.headers;

  if (!reqHeaders) {
    try {
      const specifier = 'next/headers';
      const nextHeaders = (await import(specifier)) as {
        headers?: () => Promise<Headers> | Headers;
      };
      if (typeof nextHeaders.headers === 'function') {
        const h = await nextHeaders.headers();
        reqHeaders = h as unknown as Headers;
      } else {
        reqHeaders = {};
      }
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code !== 'ERR_MODULE_NOT_FOUND' && code !== 'MODULE_NOT_FOUND') {
        console.warn('[frown-detector/sdk-next] failed to read next/headers');
      }
      reqHeaders = {};
    }
  }

  return verifyRequest(
    { headers: reqHeaders },
    {
      ...options,
      triggerType: options.triggerType ?? 'form_submit',
    }
  );
}

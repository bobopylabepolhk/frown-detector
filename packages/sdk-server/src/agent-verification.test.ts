import { describe, expect, it, vi } from 'vitest';
import {
  createAgentLeadMcpHandler,
  formatAgentChallengeResponse,
  verifyRequest,
} from './index.js';

const SECRET_TEST = 'fd_sec_test_' + 'a'.repeat(48);

function makeDecision(overrides: Record<string, unknown> = {}) {
  return {
    decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
    deviceId: 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
    clusterId: 'fd_cls_9f4e2a7c1b8d3056',
    verdict: 'allow',
    riskScore: 10,
    confidence: 0.95,
    reasonCodes: [],
    coverageGaps: [],
    allowPixel: true,
    ...overrides,
  };
}

describe('sdk-server agent verification & Streamable HTTP MCP kit', () => {
  it('forwards RFC 9421 headers and original request metadata while NEVER forwarding client IP', async () => {
    let capturedHeaders: Record<string, string> = {};
    let capturedBody: Record<string, unknown> = {};

    const fetchImpl = vi.fn(async (_url: unknown, init?: RequestInit) => {
      capturedHeaders = init?.headers as Record<string, string>;
      capturedBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response(JSON.stringify(makeDecision()), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as unknown as typeof fetch;

    const req = new Request('https://shop.example.ru/api/leads?utm_medium=cpc', {
      method: 'POST',
      headers: {
        'Signature-Input': 'sig1=("@authority" "@method" "@path");created=1700000000;keyid="k1"',
        Signature: 'sig1=:AAAA:',
        'Signature-Agent': '"https://agent.example.com"',
        'X-Forwarded-For': '203.0.113.42',
        'X-Real-IP': '198.51.100.7',
        'CF-Connecting-IP': '192.0.2.99',
      },
    });

    await verifyRequest(req, {
      secretKey: SECRET_TEST,
      triggerType: 'api_check',
      context: { agentChannel: 'mcp' },
      fetchImpl,
    });

    expect(capturedHeaders['signature-input']).toContain('sig1=');
    expect(capturedHeaders['signature']).toBe('sig1=:AAAA:');
    expect(capturedHeaders['signature-agent']).toBe('"https://agent.example.com"');
    expect(capturedHeaders['x-fd-orig-authority']).toBe('shop.example.ru');
    expect(capturedHeaders['x-fd-orig-method']).toBe('POST');
    expect(capturedHeaders['x-fd-orig-path']).toBe('/api/leads?utm_medium=cpc');

    // Zero client IP forwarding (152-FZ strict invariant)
    const lowerKeys = Object.keys(capturedHeaders).map((k) => k.toLowerCase());
    expect(lowerKeys).not.toContain('x-forwarded-for');
    expect(lowerKeys).not.toContain('x-real-ip');
    expect(lowerKeys).not.toContain('cf-connecting-ip');
    expect(JSON.stringify(capturedHeaders)).not.toContain('203.0.113.42');
    expect(JSON.stringify(capturedHeaders)).not.toContain('198.51.100.7');
    expect(JSON.stringify(capturedBody)).not.toContain('203.0.113.42');
    expect((capturedBody.context as Record<string, unknown>).agentChannel).toBe('mcp');
  });

  it('formatAgentChallengeResponse returns human_confirmation_required for agent-assisted sessions', () => {
    const challenge = {
      pendingToken: 'pend_ml_123',
      provider: 'magic_link' as const,
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      uiPayload: {},
      confirmationChannel: 'magic_link' as const,
      confirmationUrl: 'https://api.frown-detector.ru/v1/stepup/magic-link/pend_ml_123',
      agentHint: 'Ask the user to open confirmationUrl.',
    };

    const agentResp = formatAgentChallengeResponse(
      makeDecision({
        verdict: 'challenge',
        allowPixel: false,
        agentAssisted: true,
        verifiedAgent: {
          verified: true,
          name: 'ExampleAgent',
          category: 'user_action_agent',
          method: 'web_bot_auth',
        },
        challenge,
      }) as never
    );
    expect(agentResp).toEqual({
      ok: false,
      status: 'human_confirmation_required',
      decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
      agentAssisted: true,
      verifiedAgent: {
        verified: true,
        name: 'ExampleAgent',
        category: 'user_action_agent',
        method: 'web_bot_auth',
      },
      allowPixel: false,
      challenge,
    });

    const humanResp = formatAgentChallengeResponse(
      makeDecision({ verdict: 'challenge', allowPixel: false, agentAssisted: false, challenge }) as never
    );
    expect(humanResp.status).toBe('challenge_required');
    expect(humanResp.agentAssisted).toBe(false);
    expect(humanResp.allowPixel).toBe(false);
  });

  it('MCP handler supports initialize, tools/list, and tools/call for challenge and block without fake success', async () => {
    const challenge = {
      pendingToken: 'pend_mcp_1',
      provider: 'magic_link',
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      uiPayload: {},
      confirmationChannel: 'magic_link',
      confirmationUrl: 'https://api.frown-detector.ru/v1/stepup/magic-link/pend_mcp_1',
      agentHint: 'User must confirm via magic link.',
    };

    let nextVerdict: 'challenge' | 'shadowban' | 'allow' = 'challenge';
    let capturedHeaders: Record<string, string> = {};
    let capturedBody: Record<string, unknown> = {};
    const onLeadAllowed = vi.fn().mockResolvedValue({ leadId: 'crm_42' });

    const handler = createAgentLeadMcpHandler({
      secretKey: SECRET_TEST,
      onLeadAllowed,
      fetchImpl: vi.fn(async (_u: unknown, init?: RequestInit) => {
        capturedHeaders = init?.headers as Record<string, string>;
        capturedBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return new Response(
          JSON.stringify(
            makeDecision({
              verdict: nextVerdict,
              allowPixel: false,
              agentAssisted: true,
              challenge: nextVerdict === 'challenge' ? challenge : undefined,
              reasonCodes: nextVerdict === 'shadowban' ? ['VEL_DEVICE_BURST'] : [],
            })
          ),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }) as unknown as typeof fetch,
    });

    // initialize
    const initRes = await handler(
      new Request('https://shop.example.ru/api/mcp', {
        method: 'POST',
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
      })
    );
    expect(initRes.status).toBe(200);
    const initJson = (await initRes.json()) as { result: { capabilities: { tools: object } } };
    expect(initJson.result.capabilities.tools).toBeDefined();

    // tools/list
    const listRes = await handler(
      new Request('https://shop.example.ru/api/mcp', {
        method: 'POST',
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
      })
    );
    const listJson = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
    expect(listJson.result.tools[0]?.name).toBe('submit_lead_intent');

    // tools/call -> challenge (isError: false, human_confirmation_required)
    const chRes = await handler(
      new Request('https://shop.example.ru/api/mcp', {
        method: 'POST',
        headers: {
          'X-Forwarded-For': '203.0.113.99',
          'Signature-Agent': '"https://agent.example.com"',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'submit_lead_intent', arguments: { phone: '+79991234567' } },
        }),
      })
    );
    const chJson = (await chRes.json()) as {
      result: { isError: boolean; structuredContent: Record<string, unknown> };
    };
    expect(chJson.result.isError).toBe(false);
    expect(chJson.result.structuredContent).toMatchObject({
      status: 'human_confirmation_required',
      pendingToken: 'pend_mcp_1',
      confirmationChannel: 'magic_link',
      confirmationUrl: 'https://api.frown-detector.ru/v1/stepup/magic-link/pend_mcp_1',
      agentHint: 'User must confirm via magic link.',
      allowPixel: false,
    });
    expect(capturedHeaders['x-forwarded-for']).toBeUndefined();
    expect(JSON.stringify(capturedBody)).not.toContain('203.0.113.99');
    expect(JSON.stringify(capturedBody)).not.toContain('+79991234567');
    expect((capturedBody.context as Record<string, unknown>).agentChannel).toBe('mcp');
    expect(onLeadAllowed).not.toHaveBeenCalled();

    // tools/call -> shadowban (isError: true, NEVER fake success!)
    nextVerdict = 'shadowban';
    const blkRes = await handler(
      new Request('https://shop.example.ru/api/mcp', {
        method: 'POST',
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: { name: 'submit_lead_intent', arguments: { name: 'Bot' } },
        }),
      })
    );
    const blkJson = (await blkRes.json()) as {
      result: { isError: boolean; structuredContent: Record<string, unknown> };
    };
    expect(blkJson.result.isError).toBe(true);
    expect(blkJson.result.structuredContent.status).toBe('blocked');
    expect(blkJson.result.structuredContent.allowPixel).toBe(false);

    // tools/call -> allow
    nextVerdict = 'allow';
    const okRes = await handler(
      new Request('https://shop.example.ru/api/mcp', {
        method: 'POST',
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: { name: 'submit_lead_intent', arguments: { name: 'Human' } },
        }),
      })
    );
    const okJson = (await okRes.json()) as {
      result: { isError: boolean; structuredContent: Record<string, unknown> };
    };
    expect(okJson.result.isError).toBe(false);
    expect(okJson.result.structuredContent.status).toBe('accepted');
    expect(okJson.result.structuredContent.allowPixel).toBe(false);
    expect(onLeadAllowed).toHaveBeenCalledTimes(1);
  });

  it('MCP handler enforces 64 KB body cap, POST-only method, and strict JSON-RPC 2.0 validation', async () => {
    const handler = createAgentLeadMcpHandler({ secretKey: SECRET_TEST });

    const getRes = await handler(new Request('https://shop.example.ru/api/mcp', { method: 'GET' }));
    expect(getRes.status).toBe(405);

    const bigPayload = 'x'.repeat(70 * 1024);
    const bigRes = await handler(
      new Request('https://shop.example.ru/api/mcp', {
        method: 'POST',
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { pad: bigPayload } }),
      })
    );
    expect(bigRes.status).toBe(413);

    const badJsonRes = await handler(
      new Request('https://shop.example.ru/api/mcp', { method: 'POST', body: '{broken' })
    );
    expect(badJsonRes.status).toBe(400);

    const badVersionRes = await handler(
      new Request('https://shop.example.ru/api/mcp', {
        method: 'POST',
        body: JSON.stringify({ jsonrpc: '1.0', id: 1, method: 'tools/list' }),
      })
    );
    expect(badVersionRes.status).toBe(400);
  });
});

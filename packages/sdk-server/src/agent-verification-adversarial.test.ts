import { describe, expect, it, vi } from 'vitest';
import {
  createAgentLeadMcpHandler,
  formatAgentChallengeResponse,
  verifyRequest,
} from './index.js';

const SECRET_TEST = 'fd_sec_test_' + 'b'.repeat(48);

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

describe('sdk-server agent verification & MCP kit adversarial attacks', () => {
  it('forwards RFC 9421 headers & orig meta and strips x-forwarded-for, x-real-ip, cf-connecting-ip, true-client-ip (plain object headers)', async () => {
    let capturedHeaders: Record<string, string> = {};
    let capturedBody: Record<string, unknown> = {};

    const fetchImpl = vi.fn(async (_url: unknown, init?: RequestInit) => {
      capturedHeaders = init?.headers as Record<string, string>;
      capturedBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return Response.json(makeDecision());
    }) as unknown as typeof fetch;

    await verifyRequest(
      {
        url: 'https://shop.example.ru/api/leads?utm_source=yandex',
        method: 'post',
        headers: {
          'signature-input': 'sig1=("@authority");created=1700000000;keyid="k1"',
          SIGNATURE: 'sig1=:BBBB:',
          'Signature-Agent': '"https://bot.example.com"',
          'X-Forwarded-For': '203.0.113.55',
          'x-real-ip': '198.51.100.88',
          'CF-Connecting-IP': '192.0.2.77',
          'True-Client-IP': '203.0.113.99',
        },
      },
      { secretKey: SECRET_TEST, triggerType: 'api_check', fetchImpl }
    );

    expect(capturedHeaders['signature-input']).toContain('sig1=');
    expect(capturedHeaders['signature']).toBe('sig1=:BBBB:');
    expect(capturedHeaders['signature-agent']).toBe('"https://bot.example.com"');
    expect(capturedHeaders['x-fd-orig-authority']).toBe('shop.example.ru');
    expect(capturedHeaders['x-fd-orig-method']).toBe('POST');
    expect(capturedHeaders['x-fd-orig-path']).toBe('/api/leads?utm_source=yandex');

    const lowerKeys = Object.keys(capturedHeaders).map((k) => k.toLowerCase());
    for (const forbidden of ['x-forwarded-for', 'x-real-ip', 'cf-connecting-ip', 'true-client-ip']) {
      expect(lowerKeys).not.toContain(forbidden);
    }
    const serialized = JSON.stringify({ capturedHeaders, capturedBody });
    for (const ip of ['203.0.113.55', '198.51.100.88', '192.0.2.77', '203.0.113.99']) {
      expect(serialized).not.toContain(ip);
    }
  });

  it('[SECURITY] verifyRequest must strip CRLF from relative request.url and Host header before forwarding x-fd-orig-*', async () => {
    let capturedHeaders: Record<string, string> = {};
    const fetchImpl = vi.fn(async (_url: unknown, init?: RequestInit) => {
      capturedHeaders = init?.headers as Record<string, string>;
      return Response.json(makeDecision());
    }) as unknown as typeof fetch;

    await verifyRequest(
      {
        url: '/api/leads\r\nX-Injected: evil',
        method: 'POST',
        headers: {
          host: 'shop.example.ru\r\nX-Host-Inject: evil',
        },
      },
      { secretKey: SECRET_TEST, triggerType: 'api_check', fetchImpl }
    );

    expect(capturedHeaders['x-fd-orig-path'] ?? '').not.toMatch(/[\r\n]/);
    expect(capturedHeaders['x-fd-orig-authority'] ?? '').not.toMatch(/[\r\n]/);
  });

  it('formatAgentChallengeResponse never leaks passToken and forces ok:false + allowPixel:false', () => {
    const decisionWithLeak = makeDecision({
      verdict: 'challenge',
      allowPixel: true,
      agentAssisted: true,
      passToken: 'fdpt1.SHOULD_NEVER_LEAK.SIGNATURE_PLACEHOLDER_123456',
      challenge: {
        pendingToken: 'pend_1',
        provider: 'magic_link',
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        uiPayload: {},
        confirmationChannel: 'magic_link',
        confirmationUrl: 'https://api.frown-detector.ru/v1/stepup/magic-link/pend_1',
        agentHint: 'Confirm out-of-band.',
      },
    });

    const formatted = formatAgentChallengeResponse(decisionWithLeak as never);
    expect(formatted.ok).toBe(false);
    expect(formatted.allowPixel).toBe(false);
    expect(formatted.status).toBe('human_confirmation_required');
    expect(JSON.stringify(formatted)).not.toContain('passToken');
    expect(JSON.stringify(formatted)).not.toContain('SHOULD_NEVER_LEAK');

    const nonAgent = formatAgentChallengeResponse(
      makeDecision({ verdict: 'challenge', allowPixel: true, agentAssisted: false }) as never
    );
    expect(nonAgent.status).toBe('challenge_required');
    expect(nonAgent.allowPixel).toBe(false);
    expect(nonAgent.ok).toBe(false);
  });

  it('MCP handler rejects non-POST methods, malformed JSON-RPC payloads, unknown methods, and missing tool names', async () => {
    const handler = createAgentLeadMcpHandler({ secretKey: SECRET_TEST });

    for (const method of ['GET', 'PUT', 'DELETE', 'OPTIONS']) {
      const res = await handler(new Request('https://shop.example.ru/api/mcp', { method }));
      expect(res.status, method).toBe(405);
      expect(res.headers.get('allow')).toBe('POST');
    }

    const cases: Array<{ label: string; body: string; expectedStatus: number }> = [
      { label: 'invalid JSON', body: '{not-json', expectedStatus: 400 },
      { label: 'missing jsonrpc', body: JSON.stringify({ id: 1, method: 'tools/list' }), expectedStatus: 400 },
      { label: 'batch array', body: JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'tools/list' }]), expectedStatus: 400 },
      { label: 'non-object params', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: 'bad' }), expectedStatus: 400 },
      { label: 'missing params.name', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: {} }), expectedStatus: 400 },
      { label: 'non-object arguments', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'submit_lead_intent', arguments: [] } }), expectedStatus: 400 },
      { label: 'unknown method', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'resources/read' }), expectedStatus: 404 },
    ];

    for (const c of cases) {
      const res = await handler(
        new Request('https://shop.example.ru/api/mcp', { method: 'POST', body: c.body })
      );
      expect(res.status, c.label).toBe(c.expectedStatus);
    }
  });

  it('MCP handler enforces 64 KB cap on chunked stream WITHOUT Content-Length AND with spoofed small Content-Length', async () => {
    const handler = createAgentLeadMcpHandler({ secretKey: SECRET_TEST });

    const makeOversizedStream = () =>
      new ReadableStream<Uint8Array>({
        start(controller) {
          const chunk = new Uint8Array(16 * 1024).fill(0x61); // 16 KB
          for (let i = 0; i < 5; i++) controller.enqueue(chunk); // 80 KB total
          controller.close();
        },
      });

    // 1. Chunked stream without Content-Length
    const noClReq = new Request('https://shop.example.ru/api/mcp', {
      method: 'POST',
      body: makeOversizedStream(),
      // @ts-expect-error Node undici duplex option for streaming request body
      duplex: 'half',
    });
    expect((await handler(noClReq)).status).toBe(413);

    // 2. Spoofed small Content-Length header
    const spoofClReq = new Request('https://shop.example.ru/api/mcp', {
      method: 'POST',
      headers: { 'Content-Length': '12' },
      body: makeOversizedStream(),
      // @ts-expect-error Node undici duplex option for streaming request body
      duplex: 'half',
    });
    expect((await handler(spoofClReq)).status).toBe(413);
  });

  it('MCP tools/call returns isError:true on shadowban, tarpit, and quarantine_crm and never logs raw PII', async () => {
    const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    let currentVerdict: 'shadowban' | 'tarpit' | 'quarantine_crm' = 'shadowban';
    const onLeadAllowed = vi.fn();
    const onLeadQuarantined = vi.fn();
    let capturedHeaders: Record<string, string> = {};

    const handler = createAgentLeadMcpHandler({
      secretKey: SECRET_TEST,
      onLeadAllowed,
      onLeadQuarantined,
      extractLead: (args) => ({
        transientPii: { phone: String(args.phone ?? ''), email: String(args.email ?? '') },
        context: { agentChannel: 'web' as never }, // must be overridden to 'mcp'
      }),
      fetchImpl: vi.fn(async (_u: unknown, init?: RequestInit) => {
        capturedHeaders = init?.headers as Record<string, string>;
        return Response.json(
          makeDecision({
            verdict: currentVerdict,
            allowPixel: false,
            reasonCodes: ['RATE_LIMITED_AGENT'],
          })
        );
      }) as unknown as typeof fetch,
    });

    for (const verdict of ['shadowban', 'tarpit', 'quarantine_crm'] as const) {
      currentVerdict = verdict;
      const res = await handler(
        new Request('https://shop.example.ru/api/mcp', {
          method: 'POST',
          headers: {
            'Signature-Input': 'sig1=("@authority")',
            Signature: 'sig1=:CCCC:',
            'Signature-Agent': '"https://agent.test"',
            'X-Forwarded-For': '203.0.113.10',
            'True-Client-IP': '198.51.100.10',
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: verdict,
            method: 'tools/call',
            params: {
              name: 'submit_lead_intent',
              arguments: {
                name: 'Secret Raw Name',
                phone: '+79998887766',
                email: 'secret-lead@example.ru',
              },
            },
          }),
        })
      );
      const json = (await res.json()) as {
        result: { isError: boolean; structuredContent: Record<string, unknown> };
      };
      expect(json.result.isError, verdict).toBe(true);
      expect(json.result.structuredContent.ok, verdict).toBe(false);
      expect(json.result.structuredContent.allowPixel, verdict).toBe(false);
      expect(capturedHeaders['signature-input']).toBe('sig1=("@authority")');
      expect(capturedHeaders['signature']).toBe('sig1=:CCCC:');
      expect(capturedHeaders['signature-agent']).toBe('"https://agent.test"');
      expect(capturedHeaders['x-forwarded-for']).toBeUndefined();
      expect(capturedHeaders['true-client-ip']).toBeUndefined();
    }

    expect(onLeadAllowed).not.toHaveBeenCalled();
    expect(onLeadQuarantined).toHaveBeenCalledTimes(1);

    const allLogs = JSON.stringify([
      ...consoleSpy.mock.calls,
      ...warnSpy.mock.calls,
      ...errSpy.mock.calls,
    ]);
    expect(allLogs).not.toContain('+79998887766');
    expect(allLogs).not.toContain('secret-lead@example.ru');
    expect(allLogs).not.toContain('Secret Raw Name');
    consoleSpy.mockRestore();
    warnSpy.mockRestore();
    errSpy.mockRestore();
  });

  it('[SECURITY] MCP tools/call must force allowPixel:false and agentAssisted:true even on degraded fail_open allow response', async () => {
    const handler = createAgentLeadMcpHandler({
      secretKey: SECRET_TEST,
      failMode: 'fail_open',
      fetchImpl: vi.fn(async () => {
        throw new Error('UPSTREAM_DOWN');
      }) as unknown as typeof fetch,
    });

    const res = await handler(
      new Request('https://shop.example.ru/api/mcp', {
        method: 'POST',
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 99,
          method: 'tools/call',
          params: { name: 'submit_lead_intent', arguments: { name: 'Test' } },
        }),
      })
    );

    const json = (await res.json()) as {
      result: { isError: boolean; structuredContent: Record<string, unknown> };
    };
    expect(json.result.structuredContent.status).toBe('accepted');
    expect(json.result.structuredContent.allowPixel).toBe(false);
    expect(json.result.structuredContent.agentAssisted).toBe(true);
  });
});

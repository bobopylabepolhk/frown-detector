import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  annotateWebMcpForm,
  createFrownFetch,
  hasPaidAttribution,
  initFrownDetector,
  mountHoneypot,
  registerAgentLeadTool,
  type WebMcpToolDefinition,
} from './index.js';

describe('sdk-client agent-safe honeypot & WebMCP adversarial attacks', () => {
  const origFetchDesc = Object.getOwnPropertyDescriptor(globalThis, 'fetch');

  beforeEach(() => {
    document.body.innerHTML = '';
    history.replaceState({}, '', '/');
  });

  afterEach(() => {
    if (origFetchDesc) {
      Object.defineProperty(globalThis, 'fetch', origFetchDesc);
    }
    delete (document as unknown as Record<string, unknown>).modelContext;
    delete (navigator as unknown as Record<string, unknown>).modelContext;
    history.replaceState({}, '', '/');
    vi.restoreAllMocks();
  });

  it('never monkey-patches or mutates globalThis.fetch across initFrownDetector, createFrownFetch, and registerAgentLeadTool', () => {
    const sentinelFetch = vi.fn().mockResolvedValue(Response.json({ ok: true }));
    Object.defineProperty(globalThis, 'fetch', {
      value: sentinelFetch,
      writable: false,
      configurable: true,
    });
    const descBefore = Object.getOwnPropertyDescriptor(globalThis, 'fetch');

    const client = initFrownDetector({
      publicKey: 'fd_pub_test_1234567890',
      protect: [{ path: '/api/*', method: 'POST' }],
      lazyInit: true,
    });

    const standalone = createFrownFetch({
      rules: [{ path: '/api/*', method: 'POST' }],
      callbacks: {
        getSessionToken: async () => 'tok_1',
        getDeviceId: () => 'fd_did_1234567890123456',
        buildEventContext: () => ({ elapsedMs: 100, honeypotTriggered: false }),
      },
    });

    (document as unknown as Record<string, unknown>).modelContext = {
      registerTool: () => () => {},
    };
    const toolHandle = registerAgentLeadTool(client, { submitUrl: '/api/leads' });

    const descAfter = Object.getOwnPropertyDescriptor(globalThis, 'fetch');
    expect(descAfter?.value).toBe(sentinelFetch);
    expect(descAfter?.writable).toBe(descBefore?.writable);
    expect(client.fetch).not.toBe(globalThis.fetch);
    expect(standalone).not.toBe(globalThis.fetch);

    toolHandle.unregister();
    client.destroy();
  });

  it('static browser-safety audit: zero node:*, /crypto, innerHTML/outerHTML/insertAdjacentHTML/document.write/eval, or fetch patching in src/', () => {
    const srcDir = join(process.cwd(), 'src');
    const files = readdirSync(srcDir).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'));
    expect(files.length).toBeGreaterThan(5);

    const forbidden: Array<{ name: string; re: RegExp }> = [
      { name: 'node: import', re: /from\s+['"]node:/ },
      { name: 'shared-types/crypto import', re: /shared-types\/crypto/ },
      { name: 'innerHTML sink', re: /\.innerHTML\b/ },
      { name: 'outerHTML sink', re: /\.outerHTML\b/ },
      { name: 'insertAdjacentHTML sink', re: /\.insertAdjacentHTML\b/ },
      { name: 'document.write sink', re: /document\.write\b/ },
      { name: 'eval call', re: /\beval\s*\(/ },
      { name: 'new Function', re: /new\s+Function\s*\(/ },
      { name: 'globalThis.fetch assignment', re: /globalThis\.fetch\s*=(?!=)/ },
      { name: 'window.fetch assignment', re: /window\.fetch\s*=(?!=)/ },
    ];

    const violations: string[] = [];
    for (const file of files) {
      const code = readFileSync(join(srcDir, file), 'utf8');
      for (const rule of forbidden) {
        if (rule.re.test(code)) {
          violations.push(`${file}: ${rule.name}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it('sets all required honeypot hardening attributes (hidden, inert, display:none, aria-hidden, tabindex=-1, autocomplete=off)', () => {
    const form = document.createElement('form');
    document.body.appendChild(form);

    const hp = mountHoneypot(form);
    expect(hp).not.toBeNull();

    const wrap = form.querySelector('[data-fd-hp-wrap="1"]') as HTMLElement;
    const input = form.querySelector('input[data-fd-hp="1"]') as HTMLInputElement;
    expect(wrap.hasAttribute('hidden')).toBe(true);
    expect(wrap.hasAttribute('inert')).toBe(true);
    expect(wrap.style.display).toBe('none');
    expect(wrap.getAttribute('aria-hidden')).toBe('true');

    expect(input.getAttribute('aria-hidden')).toBe('true');
    expect(input.getAttribute('tabindex')).toBe('-1');
    expect(input.getAttribute('autocomplete')).toBe('off');
    expect(input.getAttribute('autocorrect')).toBe('off');
    expect(input.getAttribute('autocapitalize')).toBe('off');
    expect(input.getAttribute('spellcheck')).toBe('false');
    hp?.destroy();
  });

  it('honors disableHoneypot precedence in both directions (true beats enabled:true, enabled:false beats disableHoneypot:false)', () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const form = document.createElement('form');
    document.body.appendChild(form);

    const c1 = initFrownDetector({
      publicKey: 'fd_pub_test_1234567890',
      protect: [],
      lazyInit: true,
      disableHoneypot: true,
      honeypot: { enabled: true, autoInjectForms: true },
    });
    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(form.querySelector('[data-fd-hp-wrap="1"]')).toBeNull();
    expect(c1.mountHoneypot(form)).toBeNull();
    c1.destroy();

    warnSpy.mockClear();
    const c2 = initFrownDetector({
      publicKey: 'fd_pub_test_1234567890',
      protect: [],
      lazyInit: true,
      disableHoneypot: false,
      honeypot: { enabled: false, autoInjectForms: true },
    });
    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(form.querySelector('[data-fd-hp-wrap="1"]')).toBeNull();
    expect(c2.mountHoneypot(form)).toBeNull();
    c2.destroy();
  });

  it('handles hiddenLinkTrap gating for organic vs paid URLs including uppercase utm_medium values', () => {
    const organicForm = document.createElement('form');
    document.body.appendChild(organicForm);
    history.replaceState({}, '', '/catalog?utm_source=seo&utm_medium=organic');
    mountHoneypot(organicForm, { hiddenLinkTrap: true });
    expect(organicForm.querySelector('a[data-fd-trap="1"]')).toBeNull();

    for (const qs of ['?yclid=999', '?utm_medium=rsya', '?utm_medium=cpc', '?utm_medium=RSYA', '?utm_medium=CPC']) {
      history.replaceState({}, '', `/landing${qs}`);
      const form = document.createElement('form');
      document.body.appendChild(form);
      mountHoneypot(form, { hiddenLinkTrap: true });
      const trap = form.querySelector('a[data-fd-trap="1"]');
      expect(trap, `expected trap for ${qs}`).not.toBeNull();
      expect(trap?.textContent).not.toMatch(/continue/i);
      expect(trap?.getAttribute('tabindex')).toBe('-1');
      expect(trap?.getAttribute('aria-hidden')).toBe('true');
    }
  });

  it('[BUG] hasPaidAttribution should match uppercase ad query parameter keys (?UTM_MEDIUM=RSYA, ?YCLID=123, ?GCLID=456)', () => {
    expect(hasPaidAttribution('?UTM_MEDIUM=RSYA')).toBe(true);
    expect(hasPaidAttribution('?UTM_MEDIUM=CPC')).toBe(true);
    expect(hasPaidAttribution('?YCLID=12345')).toBe(true);
    expect(hasPaidAttribution('?GCLID=67890')).toBe(true);
  });

  it('annotateWebMcpForm blocks DOM XSS and skips __proto__ keys in paramDescriptions', () => {
    const form = document.createElement('form');
    const nameInput = document.createElement('input');
    nameInput.setAttribute('name', 'phone');
    const protoInput = document.createElement('input');
    protoInput.setAttribute('name', '__proto__');
    form.appendChild(nameInput);
    form.appendChild(protoInput);

    const payload = '" onmouseover="alert(1)" ><svg onload=alert(2)>';
    const params = JSON.parse('{"phone":"ok","__proto__":"should_ignore"}') as Record<string, string>;
    params.phone = payload;

    annotateWebMcpForm(form, {
      toolName: payload,
      toolDescription: payload,
      paramDescriptions: params,
    });

    expect(form.getAttribute('toolname')).toBe(payload);
    expect(form.getAttribute('tooldescription')).toBe(payload);
    expect(form.getAttribute('onmouseover')).toBeNull();
    expect(nameInput.getAttribute('toolparamdescription')).toBe(payload);
    expect(protoInput.getAttribute('toolparamdescription')).toBeNull();
    expect(form.querySelector('svg')).toBeNull();
    expect(form.querySelector('script')).toBeNull();
  });

  it('[BUG] annotateWebMcpForm should preserve an existing site-owner toolname instead of overwriting it', () => {
    const form = document.createElement('form');
    form.setAttribute('toolname', 'owner_custom_lead_tool');
    form.setAttribute('tooldescription', 'Owner custom description');

    annotateWebMcpForm(form, {
      toolName: 'sdk_default_tool',
      toolDescription: 'SDK overwritten description',
    });

    expect(form.getAttribute('toolname')).toBe('owner_custom_lead_tool');
    expect(form.getAttribute('tooldescription')).toBe('Owner custom description');
  });

  it('registerAgentLeadTool does NOT submit when requestUserInteraction throws/rejects or returns false, and overrides spoofed agentChannel', async () => {
    let tool: WebMcpToolDefinition | null = null;
    const unregisterSpy = vi.fn();
    (document as unknown as Record<string, unknown>).modelContext = {
      registerTool: (t: WebMcpToolDefinition) => {
        tool = t;
        return { unregister: unregisterSpy };
      },
    };

    const clientFetch = vi.fn().mockResolvedValue(
      Response.json({ ok: true, status: 'accepted' }, { status: 200 })
    );
    const globalFetchSpy = vi.spyOn(globalThis, 'fetch');

    const handle = registerAgentLeadTool(
      { fetch: clientFetch as never },
      {
        submitUrl: '/api/leads',
        buildRequestBody: (input) => ({ ...input, agentChannel: 'human_spoof' }),
      }
    );

    // 1. Throws/rejects
    await expect(
      tool!.execute(
        { name: 'Alice' },
        {
          requestUserInteraction: async () => {
            throw new Error('USER_DENIED');
          },
        }
      )
    ).rejects.toThrow('USER_DENIED');
    expect(clientFetch).not.toHaveBeenCalled();

    // 2. Returns false
    const cancelled = await tool!.execute(
      { name: 'Alice' },
      { requestUserInteraction: async () => false }
    );
    expect(cancelled).toEqual({
      ok: false,
      status: 'cancelled',
      agentChannel: 'webmcp',
    });
    expect(clientFetch).not.toHaveBeenCalled();

    // 3. Approved: uses client.fetch, never globalThis.fetch, overrides agentChannel
    await tool!.execute(
      { name: 'Alice' },
      { requestUserInteraction: async (action) => (typeof action === 'function' ? action() : undefined) }
    );
    expect(clientFetch).toHaveBeenCalledTimes(1);
    expect(globalFetchSpy).not.toHaveBeenCalled();
    expect(JSON.parse(String(clientFetch.mock.calls[0]![1].body)).agentChannel).toBe('webmcp');

    // 4. Object unregister handle cleanup (idempotent)
    handle.unregister();
    handle.unregister();
    expect(unregisterSpy).toHaveBeenCalledTimes(1);
  });

  it('[BUG] registerAgentLeadTool must NOT return ok:true on HTTP 202 human_confirmation_required challenge', async () => {
    let tool: WebMcpToolDefinition | null = null;
    (document as unknown as Record<string, unknown>).modelContext = {
      registerTool: (t: WebMcpToolDefinition) => {
        tool = t;
      },
    };

    const challengeBody = {
      ok: false,
      status: 'human_confirmation_required',
      decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
      agentAssisted: true,
      allowPixel: false,
      challenge: {
        pendingToken: 'pend_ml_99',
        provider: 'magic_link',
        confirmationChannel: 'magic_link',
        confirmationUrl: 'https://api.frown-detector.ru/v1/stepup/magic-link/pend_ml_99',
        agentHint: 'Ask user to confirm out-of-band.',
      },
    };

    const clientFetch = vi.fn().mockResolvedValue(
      Response.json(challengeBody, { status: 202 })
    );

    registerAgentLeadTool(
      { fetch: clientFetch as never },
      { submitUrl: '/api/leads', requireUserInteraction: false }
    );

    const result = (await tool!.execute({ phone: '+79991112233' })) as Record<string, unknown>;
    expect(result.status).toBe(202);
    expect(result.ok).toBe(false);
  });

  it('[BUG] registerAgentLeadTool silently bypasses HITL when requireUserInteraction:true and context.requestUserInteraction is missing', async () => {
    let tool: WebMcpToolDefinition | null = null;
    (document as unknown as Record<string, unknown>).modelContext = {
      registerTool: (t: WebMcpToolDefinition) => {
        tool = t;
      },
    };

    const clientFetch = vi.fn().mockResolvedValue(Response.json({ ok: true }, { status: 200 }));
    registerAgentLeadTool(
      { fetch: clientFetch as never },
      { submitUrl: '/api/leads', requireUserInteraction: true }
    );

    await tool!.execute({ name: 'AgentNoContext' }, {});
    expect(clientFetch).not.toHaveBeenCalled();
  });

  it('[BUG] registerAgentLeadTool registers empty tool name when options.name is whitespace-only', () => {
    const registerTool = vi.fn();
    (document as unknown as Record<string, unknown>).modelContext = { registerTool };

    const handle = registerAgentLeadTool(
      { fetch: vi.fn() as never },
      { submitUrl: '/api/leads', name: '   ' }
    );

    expect(handle.registered).toBe(false);
    expect(registerTool).not.toHaveBeenCalled();
  });
});

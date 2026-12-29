import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  annotateWebMcpForm,
  hasPaidAttribution,
  initFrownDetector,
  mountHoneypot,
  registerAgentLeadTool,
  type WebMcpToolDefinition,
} from './index.js';

describe('sdk-client agent-safe honeypot & WebMCP compatibility', () => {
  beforeEach(() => {
    document.body.innerHTML = '';
    history.replaceState({}, '', '/');
  });

  afterEach(() => {
    vi.restoreAllMocks();
    delete (document as unknown as Record<string, unknown>).modelContext;
    delete (navigator as unknown as Record<string, unknown>).modelContext;
    history.replaceState({}, '', '/');
  });

  describe('hardened honeypot & hiddenLinkTrap', () => {
    it('adds hidden, inert, and display:none to wrapper and removes "Continue" CTA text', () => {
      history.replaceState({}, '', '/landing?yclid=123456');
      const form = document.createElement('form');
      document.body.appendChild(form);

      const hp = mountHoneypot(form, { hiddenLinkTrap: true });
      expect(hp).not.toBeNull();

      const wrap = form.querySelector('[data-fd-hp-wrap="1"]') as HTMLElement;
      expect(wrap.getAttribute('aria-hidden')).toBe('true');
      expect(wrap.hasAttribute('hidden')).toBe(true);
      expect(wrap.hasAttribute('inert')).toBe(true);
      expect(wrap.style.display).toBe('none');

      const trap = form.querySelector('a[data-fd-trap="1"]') as HTMLAnchorElement;
      expect(trap).not.toBeNull();
      expect(trap.textContent).toBe('');
      expect(trap.textContent).not.toMatch(/continue/i);
    });

    it('defaults hiddenLinkTrap to off and gates opt-in trap on paid attribution by default', () => {
      const form1 = document.createElement('form');
      document.body.appendChild(form1);
      mountHoneypot(form1);
      expect(form1.querySelector('a[data-fd-trap="1"]')).toBeNull();

      const form2 = document.createElement('form');
      document.body.appendChild(form2);
      mountHoneypot(form2, { hiddenLinkTrap: true });
      expect(form2.querySelector('a[data-fd-trap="1"]')).toBeNull();

      expect(hasPaidAttribution('?utm_medium=organic')).toBe(false);
      expect(hasPaidAttribution('?utm_medium=rsya')).toBe(true);
      expect(hasPaidAttribution('?utm_medium=cpc')).toBe(true);
      expect(hasPaidAttribution('?utm_medium=yan')).toBe(true);
      expect(hasPaidAttribution('?gclid=abc')).toBe(true);
      expect(hasPaidAttribution('?yclid=xyz')).toBe(true);

      history.replaceState({}, '', '/promo?utm_medium=CPC');
      const form3 = document.createElement('form');
      document.body.appendChild(form3);
      mountHoneypot(form3, { hiddenLinkTrap: { enabled: true } });
      expect(form3.querySelector('a[data-fd-trap="1"]')).not.toBeNull();
    });

    it('disables honeypot creation with console.warn for disableHoneypot and honeypot.enabled=false', () => {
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
      expect(warnSpy.mock.calls[0]?.[0]).toMatch(/honeypot/i);
      expect(form.querySelector('[data-fd-hp-wrap="1"]')).toBeNull();
      expect(c1.mountHoneypot(form)).toBeNull();
      c1.destroy();

      warnSpy.mockClear();
      const c2 = initFrownDetector({
        publicKey: 'fd_pub_test_1234567890',
        protect: [],
        lazyInit: true,
        honeypot: { enabled: false, autoInjectForms: true },
      });
      expect(warnSpy).toHaveBeenCalledTimes(1);
      expect(c2.mountHoneypot(form)).toBeNull();
      expect(form.querySelector('[data-fd-hp-wrap="1"]')).toBeNull();
      c2.destroy();
    });
  });

  describe('WebMCP helpers', () => {
    it('annotates forms declaratively with XSS-safe attribute setters only', () => {
      const form = document.createElement('form');
      const nameInput = document.createElement('input');
      nameInput.setAttribute('name', 'full_name');
      const quoteInput = document.createElement('input');
      quoteInput.setAttribute('name', 'a"b[c]');
      form.appendChild(nameInput);
      form.appendChild(quoteInput);

      annotateWebMcpForm(form, {
        toolName: 'submit_lead',
        toolDescription: 'Send a callback request',
        paramDescriptions: {
          full_name: 'Visitor full name',
          'a"b[c]': '<img src=x onerror=alert(1)>',
        },
      });

      expect(form.getAttribute('toolname')).toBe('submit_lead');
      expect(form.getAttribute('tooldescription')).toBe('Send a callback request');
      expect(nameInput.getAttribute('toolparamdescription')).toBe('Visitor full name');
      expect(quoteInput.getAttribute('toolparamdescription')).toBe('<img src=x onerror=alert(1)>');
      expect(form.querySelector('img')).toBeNull();
    });

    it('registers imperative tool on document.modelContext using client.fetch and HITL', async () => {
      let registeredTool: WebMcpToolDefinition | null = null;
      const unregisterSpy = vi.fn();
      (document as unknown as Record<string, unknown>).modelContext = {
        registerTool: (tool: WebMcpToolDefinition) => {
          registeredTool = tool;
          return unregisterSpy;
        },
      };

      const clientFetch = vi.fn().mockResolvedValue(
        Response.json({ ok: true, status: 'human_confirmation_required' }, { status: 202 })
      );
      const globalFetchSpy = vi.spyOn(globalThis, 'fetch');

      const handle = registerAgentLeadTool(
        { fetch: clientFetch as unknown as typeof fetch as never },
        {
          submitUrl: '/api/leads',
          name: 'lead_intent',
          description: 'Submit user lead intent',
        }
      );

      expect(handle.registered).toBe(true);
      expect(registeredTool).not.toBeNull();

      const hitl = vi.fn(async (action: (() => Promise<unknown>) | { message?: string }) =>
        typeof action === 'function' ? action() : undefined
      );
      const res = (await registeredTool!.execute(
        { name: 'Alice', phone: '+79991112233' },
        { requestUserInteraction: hitl }
      )) as Record<string, unknown>;

      expect(hitl).toHaveBeenCalledTimes(1);
      expect(clientFetch).toHaveBeenCalledTimes(1);
      expect(globalFetchSpy).not.toHaveBeenCalled();

      const [url, init] = clientFetch.mock.calls[0]!;
      expect(url).toBe('/api/leads');
      expect(JSON.parse(String(init.body))).toEqual({
        name: 'Alice',
        phone: '+79991112233',
        agentChannel: 'webmcp',
      });
      expect(res.agentChannel).toBe('webmcp');
      expect(res.status).toBe(202);

      handle.unregister();
      expect(unregisterSpy).toHaveBeenCalledTimes(1);
    });

    it('falls back to navigator.modelContext and handles missing modelContext safely', async () => {
      const missing = registerAgentLeadTool(
        { fetch: vi.fn() as never },
        { submitUrl: '/api/leads' }
      );
      expect(missing.registered).toBe(false);
      missing.unregister();

      let registeredTool: WebMcpToolDefinition | null = null;
      const unregisterTool = vi.fn();
      (navigator as unknown as Record<string, unknown>).modelContext = {
        registerTool: (tool: WebMcpToolDefinition) => {
          registeredTool = tool;
        },
        unregisterTool,
      };

      const clientFetch = vi.fn().mockResolvedValue(Response.json({ ok: true }, { status: 200 }));
      const handle = registerAgentLeadTool(
        { fetch: clientFetch as never },
        { submitUrl: '/api/leads' }
      );

      expect(handle.registered).toBe(true);
      const cancelled = await registeredTool!.execute(
        { name: 'Bob' },
        { requestUserInteraction: async () => false }
      );
      expect(cancelled).toEqual({
        ok: false,
        status: 'cancelled',
        agentChannel: 'webmcp',
      });
      expect(clientFetch).not.toHaveBeenCalled();

      handle.unregister();
      expect(unregisterTool).toHaveBeenCalledWith('submit_lead_intent');
    });
  });
});

// @vitest-environment jsdom
import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, waitFor } from '@testing-library/react';
import {
  FrownProvider,
  useFrownDetector,
  withFrownDetector,
  type FrownContextValue,
} from './index.js';

const SECRET_TEST = 'fd_sec_test_' + 'c'.repeat(48);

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

describe('sdk-next agent-challenge & MCP adversarial attacks', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('withFrownDetector returns HTTP 202 without passToken on challenge and zero-oracle 200 on shadowban/tarpit', async () => {
    const chHandler = vi.fn();
    const challengeWrapped = withFrownDetector(chHandler, {
      secretKey: SECRET_TEST,
      fetchImpl: vi.fn().mockResolvedValue(
        Response.json(
          makeDecision({
            verdict: 'challenge',
            allowPixel: false,
            agentAssisted: true,
            passToken: 'fdpt1.MUST_NOT_LEAK.12345678901234567890',
            challenge: {
              pendingToken: 'pend_next_1',
              provider: 'magic_link',
              expiresAt: new Date(Date.now() + 60_000).toISOString(),
              uiPayload: {},
              confirmationChannel: 'magic_link',
              confirmationUrl: 'https://api.frown-detector.ru/v1/stepup/magic-link/pend_next_1',
              agentHint: 'Confirm via magic link.',
            },
          })
        )
      ) as unknown as typeof fetch,
    });

    const chRes = await challengeWrapped(new Request('https://client.ru/api/leads', { method: 'POST' }));
    expect(chRes.status).toBe(202);
    expect(chHandler).not.toHaveBeenCalled();
    const chRaw = await chRes.text();
    expect(chRaw).not.toContain('passToken');
    expect(chRaw).not.toContain('MUST_NOT_LEAK');
    const chJson = JSON.parse(chRaw) as Record<string, unknown>;
    expect(chJson.ok).toBe(false);
    expect(chJson.allowPixel).toBe(false);
    expect(chJson.status).toBe('human_confirmation_required');

    for (const verdict of ['shadowban', 'tarpit'] as const) {
      const sbHandler = vi.fn();
      const sbWrapped = withFrownDetector(sbHandler, {
        secretKey: SECRET_TEST,
        fetchImpl: vi.fn().mockResolvedValue(
          Response.json(
            makeDecision({
              verdict,
              allowPixel: false,
              clientDirectives: {
                shadowbanMessage: 'Спасибо! Заявка принята.',
                tarpitDelayMs: 6000,
                tarpitPowBits: 21,
              },
            })
          )
        ) as unknown as typeof fetch,
      });

      const sbRes = await sbWrapped(new Request('https://client.ru/api/leads', { method: 'POST' }));
      expect(sbRes.status).toBe(200);
      expect(sbHandler).not.toHaveBeenCalled();
      const raw = await sbRes.text();
      expect(raw).not.toContain('tarpitDelayMs');
      expect(raw).not.toContain('tarpitPowBits');
      expect(raw).not.toContain('fdDirective');
    }
  });

  it('FrownProvider propagates disableHoneypot toggle, creates zero honeypot DOM nodes when true, and re-initializes on toggle change', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const origFetch = globalThis.fetch;
    let ctxRef: FrownContextValue | null = null;

    function Consumer() {
      ctxRef = useFrownDetector();
      return React.createElement('div', { 'data-testid': 'ready' }, String(ctxRef.ready));
    }

    const form = document.createElement('form');
    document.body.appendChild(form);

    const { rerender } = render(
      React.createElement(
        FrownProvider,
        {
          config: {
            publicKey: 'fd_pub_test_1234567890',
            protect: [],
            lazyInit: true,
            disableHoneypot: true,
            honeypot: { enabled: true, autoInjectForms: true },
          },
        },
        React.createElement(Consumer)
      )
    );

    await waitFor(() => expect(ctxRef?.ready).toBe(true));
    expect(warnSpy).toHaveBeenCalled();
    expect(form.querySelector('[data-fd-hp-wrap="1"]')).toBeNull();
    expect(ctxRef!.mountHoneypot(form)).toBeNull();
    expect(globalThis.fetch).toBe(origFetch);

    // Toggle disableHoneypot to false -> should re-init and inject honeypot
    rerender(
      React.createElement(
        FrownProvider,
        {
          config: {
            publicKey: 'fd_pub_test_1234567890',
            protect: [],
            lazyInit: true,
            disableHoneypot: false,
            honeypot: { enabled: true, autoInjectForms: true },
          },
        },
        React.createElement(Consumer)
      )
    );

    await waitFor(() => {
      expect(form.querySelector('[data-fd-hp-wrap="1"]')).not.toBeNull();
    });
    expect(globalThis.fetch).toBe(origFetch);

    // Toggle back to true -> destroy removes honeypot and new mount returns null
    rerender(
      React.createElement(
        FrownProvider,
        {
          config: {
            publicKey: 'fd_pub_test_1234567890',
            protect: [],
            lazyInit: true,
            disableHoneypot: true,
            honeypot: { enabled: true, autoInjectForms: true },
          },
        },
        React.createElement(Consumer)
      )
    );

    await waitFor(() => {
      expect(form.querySelector('[data-fd-hp-wrap="1"]')).toBeNull();
      expect(ctxRef!.mountHoneypot(form)).toBeNull();
    });
    form.remove();
  });

  it('[BUG] FrownProvider ignores updates to config.honeypot.hiddenLinkTrap and autoInjectForms after mount', async () => {
    history.replaceState({}, '', '/landing?yclid=777');
    const form = document.createElement('form');
    document.body.appendChild(form);
    let ctxRef: FrownContextValue | null = null;

    function Consumer() {
      ctxRef = useFrownDetector();
      return React.createElement('div', null, String(ctxRef.ready));
    }

    const { rerender } = render(
      React.createElement(
        FrownProvider,
        {
          config: {
            publicKey: 'fd_pub_test_1234567890',
            protect: [],
            lazyInit: true,
            honeypot: { enabled: true, autoInjectForms: false, hiddenLinkTrap: false },
          },
        },
        React.createElement(Consumer)
      )
    );

    await waitFor(() => expect(ctxRef?.ready).toBe(true));
    expect(form.querySelector('a[data-fd-trap="1"]')).toBeNull();

    // Update autoInjectForms and hiddenLinkTrap while enabled stays true
    rerender(
      React.createElement(
        FrownProvider,
        {
          config: {
            publicKey: 'fd_pub_test_1234567890',
            protect: [],
            lazyInit: true,
            honeypot: { enabled: true, autoInjectForms: true, hiddenLinkTrap: true },
          },
        },
        React.createElement(Consumer)
      )
    );

    await waitFor(() => {
      expect(form.querySelector('a[data-fd-trap="1"]')).not.toBeNull();
    });
    form.remove();
  });
});

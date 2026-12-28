import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { gzipSync } from 'node:zlib';

const DIST_PATH = resolve(process.cwd(), 'dist/fd.min.js');
const SRC_PATH = resolve(process.cwd(), 'src/index.ts');
const BUNDLE_CODE = readFileSync(DIST_PATH, 'utf8');
const BUNDLE_BYTES = readFileSync(DIST_PATH);

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function makePassToken(
  claims: Record<string, unknown>,
  sig = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
): string {
  return `fdpt1.${b64url(claims)}.${sig}`;
}

function loadDropin(attrs: Record<string, string>, search = ''): void {
  window.history.replaceState({}, '', `/${search}`);
  const script = document.createElement('script');
  for (const [k, v] of Object.entries(attrs)) {
    script.setAttribute(k, v);
  }
  document.head.appendChild(script);
  // Execute the real compiled dist/fd.min.js inside jsdom!
  const fn = new Function(BUNDLE_CODE);
  fn();
}

async function flushAsync(ms = 40): Promise<void> {
  await new Promise((r) => setTimeout(r, ms));
}

describe('dropin-script adversarial suite (dist/fd.min.js)', () => {
  const origFetch = globalThis.fetch;
  const origYm = (window as { ym?: unknown }).ym;
  const origMarquiz = (window as { Marquiz?: unknown }).Marquiz;

  beforeEach(() => {
    document.head.innerHTML = '';
    document.body.innerHTML = '';
    document.cookie = '_fd_did=; Max-Age=0; Path=/';
    localStorage.clear();
    delete (window as { FrownDetector?: unknown }).FrownDetector;
    delete (window as { Marquiz?: unknown }).Marquiz;
    (window as { ym?: unknown }).ym = vi.fn();

    globalThis.fetch = vi.fn(async (url: RequestInfo | URL) => {
      const u = String(url);
      if (u.includes('/v1/challenge')) {
        return new Response(JSON.stringify({ nonce: 'n_test_1', difficulty: 4, issuedDid: 'fd_did_4kLm9pQr2sTuVwXyZaBcDe' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify({
          sessionToken: 'fdst1.session.token_xyz',
          fd_did: 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
          fd_cls: 'fd_cls_9f4e2a7c1b8d3056',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }) as unknown as typeof fetch;
  });

  afterEach(() => {
    globalThis.fetch = origFetch;
    (window as { ym?: unknown }).ym = origYm;
    (window as { Marquiz?: unknown }).Marquiz = origMarquiz;
    vi.restoreAllMocks();
  });

  // -------------------------------------------------------------------------
  // 1. Hard Byte Budget & Static Security Checks
  // -------------------------------------------------------------------------
  describe('Bundle budget & static audit', () => {
    it('strictly obeys gzipSync(dist/fd.min.js, { level: 9 }).length <= 14336 bytes', () => {
      const gz = gzipSync(BUNDLE_BYTES, { level: 9 });
      expect(gz.length).toBeLessThanOrEqual(14_336);
    });

    it('contains zero node:* imports, zero innerHTML/outerHTML/eval/document.write, zero foreign URLs', () => {
      const src = readFileSync(SRC_PATH, 'utf8');
      for (const [label, content] of [
        ['src/index.ts', src],
        ['dist/fd.min.js', BUNDLE_CODE],
      ] as const) {
        expect(content, label).not.toMatch(/node:[a-z]+/);
        expect(content, label).not.toMatch(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|\bdocument\.write\b/);
        expect(content, label).not.toMatch(/\beval\s*\(/);
        expect(content, label).not.toMatch(/\bzod\b/);
        const urls = content.match(/https?:\/\/[^\s"'`)]+/g) ?? [];
        for (const u of urls) {
          expect(u, `${label} unexpected URL ${u}`).toMatch(/^https:\/\/api\.frown-detector\.ru/);
        }
      }
    });

    it('exits cleanly without registering window.FrownDetector when data-fd-key is missing', () => {
      loadDropin({ 'data-fd-mode': 'tilda' });
      expect(window.FrownDetector).toBeUndefined();
    });

    it('[BUG] exits cleanly when data-fd-key is whitespace-only', () => {
      loadDropin({ 'data-fd-key': '   ', 'data-fd-mode': 'tilda' });
      expect(window.FrownDetector).toBeUndefined();
    });
  });

  // -------------------------------------------------------------------------
  // 2. Tilda Mode
  // -------------------------------------------------------------------------
  describe('Tilda mode (dist/fd.min.js)', () => {
    it('injects hidden fields (_fd_token, _fd_did, _fd_cls, _fd_yclid, _fd_hp_*) into static & dynamic .t-form', async () => {
      document.body.innerHTML = '<form class="t-form"><input name="phone" /></form>';
      loadDropin(
        {
          'data-fd-key': 'fd_pub_test_1234567890abcdef1234567890ab',
          'data-fd-endpoint': 'https://fd.test.ru',
          'data-fd-mode': 'tilda',
          'data-fd-gate-metrika': '12345678',
        },
        '?yclid=9876543210'
      );
      await flushAsync();

      const staticForm = document.querySelector('.t-form') as HTMLFormElement;
      expect((staticForm.querySelector('input[name="_fd_token"]') as HTMLInputElement)?.value).toBe('fdst1.session.token_xyz');
      expect((staticForm.querySelector('input[name="_fd_did"]') as HTMLInputElement)?.value).toBe('fd_did_4kLm9pQr2sTuVwXyZaBcDe');
      expect((staticForm.querySelector('input[name="_fd_cls"]') as HTMLInputElement)?.value).toBe('fd_cls_9f4e2a7c1b8d3056');
      expect((staticForm.querySelector('input[name="_fd_yclid"]') as HTMLInputElement)?.value).toBe('9876543210');

      const hpName = staticForm.getAttribute('data-fd-hp');
      expect(hpName).toMatch(/^_fd_hp_[a-z0-9]+$/);
      const hpInput = staticForm.querySelector(`input[name="${hpName}"]`) as HTMLInputElement;
      expect(hpInput.getAttribute('aria-hidden')).toBe('true');
      expect(hpInput.tabIndex).toBe(-1);
      expect(hpInput.autocomplete).toBe('off');

      // Dynamically append a new .t-form and verify MutationObserver injects it
      const dynForm = document.createElement('form');
      dynForm.className = 't-form';
      document.body.appendChild(dynForm);
      await flushAsync(20);

      expect(dynForm.querySelector('input[name="_fd_token"]')).not.toBeNull();
      expect(dynForm.querySelector('input[name="_fd_did"]')).not.toBeNull();
      expect(dynForm.querySelector('input[name="_fd_cls"]')).not.toBeNull();
      expect(dynForm.getAttribute('data-fd-hp')).toMatch(/^_fd_hp_/);
    });

    it('blocks rapid double-submit race within 2500ms on .t-form', async () => {
      document.body.innerHTML = '<form class="t-form"><button type="submit">Go</button></form>';
      loadDropin({
        'data-fd-key': 'fd_pub_test_1234567890abcdef1234567890ab',
        'data-fd-endpoint': 'https://fd.test.ru',
        'data-fd-mode': 'tilda',
      });
      await flushAsync();

      const form = document.querySelector('.t-form') as HTMLFormElement;
      const ev1 = new Event('submit', { bubbles: true, cancelable: true });
      const ev2 = new Event('submit', { bubbles: true, cancelable: true });
      form.dispatchEvent(ev1);
      form.dispatchEvent(ev2);

      expect(ev1.defaultPrevented).toBe(false);
      expect(ev2.defaultPrevented).toBe(true);
    });

    it('suppresses Metrika ym(reachGoal) on tildaform:aftersuccess when passToken is missing/invalid/expired/allowPixel:false', async () => {
      const ym = vi.fn();
      (window as { ym?: unknown }).ym = ym;
      document.body.innerHTML = '<form class="t-form"></form>';
      loadDropin({
        'data-fd-key': 'fd_pub_test_1234567890abcdef1234567890ab',
        'data-fd-endpoint': 'https://fd.test.ru',
        'data-fd-mode': 'tilda',
        'data-fd-gate-metrika': '12345678',
      });
      await flushAsync();

      const badCases = [
        undefined,
        { goal: 'lead' },
        { goal: 'lead', passToken: '' },
        { goal: 'lead', passToken: 'fdst1.wrong.prefix_12345678901234567890' },
        { goal: 'lead', passToken: makePassToken({ allowPixel: false, exp: Math.floor(Date.now() / 1000) + 300 }) },
        { goal: 'lead', passToken: makePassToken({ allowPixel: true, exp: Math.floor(Date.now() / 1000) - 10 }) },
        {
          goal: 'lead',
          passToken: makePassToken({
            allowPixel: true,
            deviceId: 'fd_did_OTHER00000000000000000',
            exp: Math.floor(Date.now() / 1000) + 300,
          }),
        },
      ];

      for (const detail of badCases) {
        document.dispatchEvent(new CustomEvent('tildaform:aftersuccess', { detail }));
      }
      expect(ym).not.toHaveBeenCalled();

      // Valid registered passToken succeeds
      const goodTok = makePassToken({
        decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
        deviceId: 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
        allowPixel: true,
        exp: Math.floor(Date.now() / 1000) + 300,
      });
      window.FrownDetector!.setPassToken(goodTok, 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ');
      document.dispatchEvent(new CustomEvent('tildaform:aftersuccess', { detail: { goal: 'lead', passToken: goodTok } }));
      expect(ym).toHaveBeenCalledTimes(1);
      expect(ym).toHaveBeenCalledWith(12345678, 'reachGoal', 'lead');
    });

    it('[SECURITY] tildaform:aftersuccess rejects forged passToken missing deviceId when setPassToken was never called', async () => {
      const ym = vi.fn();
      (window as { ym?: unknown }).ym = ym;
      loadDropin({
        'data-fd-key': 'fd_pub_test_1234567890abcdef1234567890ab',
        'data-fd-endpoint': 'https://fd.test.ru',
        'data-fd-mode': 'tilda',
        'data-fd-gate-metrika': '12345678',
      });
      await flushAsync();

      const forged = makePassToken(
        { allowPixel: true, exp: Math.floor(Date.now() / 1000) + 300 },
        'FORGED_SIGNATURE_1234567890'
      );
      document.dispatchEvent(new CustomEvent('tildaform:aftersuccess', { detail: { goal: 'lead', passToken: forged } }));
      expect(ym).not.toHaveBeenCalled();
    });

    it('[BUG] CSP-blocked / missing Worker falls back to main-thread PoW instead of empty solution', async () => {
      loadDropin({
        'data-fd-key': 'fd_pub_test_1234567890abcdef1234567890ab',
        'data-fd-endpoint': 'https://fd.test.ru',
        'data-fd-mode': 'tilda',
      });
      await flushAsync();

      const collectCall = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls.find((c) =>
        String(c[0]).includes('/v1/collect')
      );
      expect(collectCall).toBeDefined();
      const body = JSON.parse(String(collectCall![1].body));
      // Challenge requested difficulty: 4, so PoW solution must be solved even without Worker
      expect(body.pow.solution).not.toBe('');
    });
  });

  // -------------------------------------------------------------------------
  // 3. Marquiz Mode
  // -------------------------------------------------------------------------
  describe('Marquiz mode (dist/fd.min.js)', () => {
    it('populates and preserves Marquiz.extra, syncs on marquiz:step, and collects on marquiz:finish', async () => {
      (window as { Marquiz?: { extra?: Record<string, string> } }).Marquiz = {
        extra: { campaign_tag: 'quiz_v1' },
      };
      loadDropin(
        {
          'data-fd-key': 'fd_pub_test_1234567890abcdef1234567890ab',
          'data-fd-endpoint': 'https://fd.test.ru',
          'data-fd-mode': 'marquiz',
        },
        '?yclid=555666'
      );
      await flushAsync();

      expect(window.Marquiz?.extra?.campaign_tag).toBe('quiz_v1');
      expect(window.Marquiz?.extra?._fd_token).toBe('fdst1.session.token_xyz');
      expect(window.Marquiz?.extra?._fd_did).toBe('fd_did_4kLm9pQr2sTuVwXyZaBcDe');
      expect(window.Marquiz?.extra?._fd_cls).toBe('fd_cls_9f4e2a7c1b8d3056');
      expect(window.Marquiz?.extra?._fd_yclid).toBe('555666');

      const fetchMock = globalThis.fetch as ReturnType<typeof vi.fn>;
      const beforeFinish = fetchMock.mock.calls.filter((c) => String(c[0]).includes('/v1/collect')).length;

      document.dispatchEvent(new CustomEvent('marquiz:step', { detail: { step: 2 } }));
      document.dispatchEvent(new CustomEvent('marquiz:finish'));
      await flushAsync();

      const afterFinish = fetchMock.mock.calls.filter((c) => String(c[0]).includes('/v1/collect')).length;
      expect(afterFinish).toBe(beforeFinish + 1);
    });
  });

  // -------------------------------------------------------------------------
  // 4. Lazy Step-Up Modal Loader & Lifecycle
  // -------------------------------------------------------------------------
  describe('Lazy step-up loader & lifecycle', () => {
    it('loads external step-up modal script once and invokes FrownStepUp.open(spec)', async () => {
      loadDropin({
        'data-fd-key': 'fd_pub_test_1234567890abcdef1234567890ab',
        'data-fd-endpoint': 'https://fd.test.ru',
        'data-fd-stepup-url': 'https://fd.test.ru/custom-stepup.js',
      });
      await flushAsync();

      const openSpy = vi.fn();
      (window as unknown as { FrownStepUp?: { open: typeof openSpy } }).FrownStepUp = { open: openSpy };
      const spec = {
        pendingToken: 'pend_1',
        provider: 'smartcaptcha' as const,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        uiPayload: { sitekey: 'sk' },
      };

      const p1 = window.FrownDetector!.loadStepUpModal(spec);
      const s = document.head.querySelector('script[src="https://fd.test.ru/custom-stepup.js"]') as HTMLScriptElement;
      expect(s).not.toBeNull();
      s.dispatchEvent(new Event('load'));
      await p1;

      await window.FrownDetector!.loadStepUpModal(spec);
      expect(document.head.querySelectorAll('script[src="https://fd.test.ru/custom-stepup.js"]')).toHaveLength(1);
      expect(openSpy).toHaveBeenCalledTimes(2);
    });

    it('[BUG] window.FrownDetector exposes destroy() for SPA teardown', async () => {
      loadDropin({
        'data-fd-key': 'fd_pub_test_1234567890abcdef1234567890ab',
        'data-fd-endpoint': 'https://fd.test.ru',
      });
      await flushAsync();
      expect(typeof (window.FrownDetector as unknown as { destroy?: unknown }).destroy).toBe('function');
    });

    it('[BUG] concurrent collect() calls deduplicate into a single in-flight /v1/collect request', async () => {
      loadDropin({
        'data-fd-key': 'fd_pub_test_1234567890abcdef1234567890ab',
        'data-fd-endpoint': 'https://fd.test.ru',
      });
      const p1 = window.FrownDetector!.collect();
      const p2 = window.FrownDetector!.collect();
      await Promise.all([p1, p2]);
      await flushAsync();

      const collectCalls = (globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls.filter((c) =>
        String(c[0]).includes('/v1/collect')
      );
      expect(collectCalls.length).toBe(1);
    });
  });
});

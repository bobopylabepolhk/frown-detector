import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const DIST_PATH = resolve(process.cwd(), 'dist/fd.min.js');
const SRC_PATH = resolve(process.cwd(), 'src/index.ts');
const BUNDLE_CODE = readFileSync(DIST_PATH, 'utf8');
const SRC_CODE = readFileSync(SRC_PATH, 'utf8');

function loadDropin(attrs: Record<string, string>): void {
  const script = document.createElement('script');
  for (const [k, v] of Object.entries(attrs)) {
    script.setAttribute(k, v);
  }
  document.head.appendChild(script);
  const fn = new Function(BUNDLE_CODE);
  fn();
}

describe('dropin-script agent-safe honeypot & WebMCP adversarial attacks', () => {
  const origFetch = globalThis.fetch;

  beforeEach(() => {
    document.head.innerHTML = '';
    document.body.innerHTML = '';
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ nonce: 'n_adv', difficulty: 0 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    ) as unknown as typeof fetch;
  });

  afterEach(() => {
    window.FrownDetector?.destroy?.();
    globalThis.fetch = origFetch;
    vi.restoreAllMocks();
  });

  it('keeps dist/fd.min.js strictly <= 14,336 B gzipped (level 9)', () => {
    const gz = gzipSync(readFileSync(DIST_PATH), { level: 9 });
    expect(gz.length).toBeLessThanOrEqual(14_336);
  });

  it('static safety audit: zero globalThis.fetch patching, node:*, or DOM HTML sinks in src and dist', () => {
    const checks: Array<{ name: string; re: RegExp }> = [
      { name: 'node: import', re: /from\s+['"]node:/ },
      { name: 'shared-types/crypto', re: /shared-types\/crypto/ },
      { name: 'innerHTML', re: /\.innerHTML\b/ },
      { name: 'outerHTML', re: /\.outerHTML\b/ },
      { name: 'insertAdjacentHTML', re: /\.insertAdjacentHTML\b/ },
      { name: 'document.write', re: /document\.write\b/ },
      { name: 'eval call', re: /\beval\s*\(/ },
      { name: 'globalThis.fetch assignment', re: /globalThis\.fetch\s*=/ },
      { name: 'window.fetch assignment', re: /window\.fetch\s*=/ },
    ];
    for (const check of checks) {
      expect(check.re.test(SRC_CODE), `src: ${check.name}`).toBe(false);
      expect(check.re.test(BUNDLE_CODE), `dist: ${check.name}`).toBe(false);
    }

    const fetchBefore = globalThis.fetch;
    loadDropin({
      'data-fd-key': 'fd_pub_test_1234567890',
      'data-fd-endpoint': 'https://api.example.ru',
    });
    expect(globalThis.fetch).toBe(fetchBefore);
  });

  it('sets hidden, inert, display:none, aria-hidden on wrapper and tabindex=-1, autocomplete=off on input', () => {
    const form = document.createElement('form');
    document.body.appendChild(form);

    loadDropin({
      'data-fd-key': 'fd_pub_test_1234567890',
      'data-fd-endpoint': 'https://api.example.ru',
    });

    const hpName = form.getAttribute('data-fd-hp');
    expect(hpName).toMatch(/^_fd_hp_[a-z0-9]{10}$/);
    const hpInput = form.querySelector(`input[name="${hpName}"]`) as HTMLInputElement;
    const wrap = hpInput.parentElement as HTMLElement;

    expect(wrap.hasAttribute('hidden')).toBe(true);
    expect(wrap.hasAttribute('inert')).toBe(true);
    expect(wrap.style.display).toBe('none');
    expect(wrap.getAttribute('aria-hidden')).toBe('true');

    expect(hpInput.getAttribute('tabindex')).toBe('-1');
    expect(hpInput.getAttribute('autocomplete')).toBe('off');
    expect(hpInput.getAttribute('aria-hidden')).toBe('true');
    expect(hpInput.getAttribute('autocorrect')).toBe('off');
    expect(hpInput.getAttribute('autocapitalize')).toBe('off');
    expect(hpInput.getAttribute('spellcheck')).toBe('false');
  });

  it('data-fd-honeypot="false" (and case/whitespace variant) creates ZERO honeypots on initial and MutationObserver forms', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const initialForm = document.createElement('form');
    initialForm.className = 't-form';
    document.body.appendChild(initialForm);

    loadDropin({
      'data-fd-key': 'fd_pub_test_1234567890',
      'data-fd-endpoint': 'https://api.example.ru',
      'data-fd-mode': 'tilda',
      'data-fd-honeypot': ' FALSE ',
    });

    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(initialForm.getAttribute('data-fd-hp')).toBeNull();
    expect(initialForm.querySelector('input[type="text"]')).toBeNull();

    // Dynamically injected form via MutationObserver
    const container = document.createElement('div');
    const dynForm = document.createElement('form');
    dynForm.className = 't-form';
    container.appendChild(dynForm);
    document.body.appendChild(container);

    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 10));

    expect(dynForm.getAttribute('data-fd-bound')).toBe('1');
    expect(dynForm.getAttribute('data-fd-hp')).toBeNull();
    expect(dynForm.querySelector('input[type="text"]')).toBeNull();
  });

  it('data-fd-webmcp="true" uses setAttribute only, neutralizes XSS, preserves existing toolname, and annotates dynamic forms', async () => {
    const xss = '" onclick="alert(1)"><img src=x onerror=alert(2)>';
    const existing = document.createElement('form');
    existing.setAttribute('toolname', 'keep_my_tool');
    existing.setAttribute('tooldescription', 'Keep my desc');
    document.body.appendChild(existing);

    const xssForm = document.createElement('form');
    xssForm.setAttribute('data-fd-toolname', xss);
    xssForm.setAttribute('data-fd-tooldescription', xss);
    document.body.appendChild(xssForm);

    loadDropin({
      'data-fd-key': 'fd_pub_test_1234567890',
      'data-fd-endpoint': 'https://api.example.ru',
      'data-fd-webmcp': 'true',
    });

    expect(existing.getAttribute('toolname')).toBe('keep_my_tool');
    expect(existing.getAttribute('tooldescription')).toBe('Keep my desc');
    expect(xssForm.getAttribute('toolname')).toBe(xss);
    expect(xssForm.getAttribute('tooldescription')).toBe(xss);
    expect(xssForm.getAttribute('onclick')).toBeNull();
    expect(document.querySelectorAll('img')).toHaveLength(0);
    expect(document.querySelectorAll('script[src]')).toHaveLength(0);

    // Dynamic form via MutationObserver
    const dyn = document.createElement('form');
    dyn.id = 'dyn_lead';
    document.body.appendChild(dyn);
    await new Promise((r) => setTimeout(r, 10));
    expect(dyn.getAttribute('toolname')).toBe('dyn_lead');
    expect(dyn.getAttribute('tooldescription')).toBe('Submit lead form');
  });
});

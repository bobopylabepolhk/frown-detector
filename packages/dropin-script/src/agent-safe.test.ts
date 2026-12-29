import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const DIST_PATH = resolve(process.cwd(), 'dist/fd.min.js');
const BUNDLE_CODE = readFileSync(DIST_PATH, 'utf8');

function loadDropin(attrs: Record<string, string>): void {
  const script = document.createElement('script');
  for (const [k, v] of Object.entries(attrs)) {
    script.setAttribute(k, v);
  }
  document.head.appendChild(script);
  const fn = new Function(BUNDLE_CODE);
  fn();
}

describe('dropin-script agent-safe honeypot & WebMCP (dist/fd.min.js)', () => {
  const origFetch = globalThis.fetch;

  beforeEach(() => {
    document.head.innerHTML = '';
    document.body.innerHTML = '';
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ nonce: 'n1', difficulty: 0 }), {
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

  it('hardens injected honeypot wrapper with hidden, inert, aria-hidden, and display:none', () => {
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
    expect(wrap.getAttribute('aria-hidden')).toBe('true');
    expect(wrap.hasAttribute('hidden')).toBe(true);
    expect(wrap.hasAttribute('inert')).toBe(true);
    expect(wrap.style.display).toBe('none');
  });

  it('skips honeypot creation and emits console.warn when data-fd-honeypot="false"', () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const form = document.createElement('form');
    document.body.appendChild(form);

    loadDropin({
      'data-fd-key': 'fd_pub_test_1234567890',
      'data-fd-endpoint': 'https://api.example.ru',
      'data-fd-honeypot': 'false',
    });

    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(warnSpy.mock.calls[0]?.[0]).toMatch(/honeypot/i);
    expect(form.getAttribute('data-fd-hp')).toBeNull();
    expect(form.querySelector('input[type="text"]')).toBeNull();
  });

  it('annotates forms with toolname/tooldescription when data-fd-webmcp="true"', () => {
    const f1 = document.createElement('form');
    f1.id = 'lead_form';
    const f2 = document.createElement('form');
    f2.setAttribute('data-fd-toolname', 'book_demo');
    f2.setAttribute('data-fd-tooldescription', 'Book a clinic demo');
    const f3 = document.createElement('form');
    f3.setAttribute('toolname', 'existing_tool');
    f3.setAttribute('tooldescription', 'Keep existing');
    document.body.appendChild(f1);
    document.body.appendChild(f2);
    document.body.appendChild(f3);

    loadDropin({
      'data-fd-key': 'fd_pub_test_1234567890',
      'data-fd-endpoint': 'https://api.example.ru',
      'data-fd-webmcp': 'true',
    });

    expect(f1.getAttribute('toolname')).toBe('lead_form');
    expect(f1.getAttribute('tooldescription')).toBe('Submit lead form');
    expect(f2.getAttribute('toolname')).toBe('book_demo');
    expect(f2.getAttribute('tooldescription')).toBe('Book a clinic demo');
    expect(f3.getAttribute('toolname')).toBe('existing_tool');
    expect(f3.getAttribute('tooldescription')).toBe('Keep existing');
  });
});

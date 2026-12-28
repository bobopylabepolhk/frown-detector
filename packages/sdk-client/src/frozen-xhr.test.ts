import { describe, it, expect, vi } from 'vitest';
import { installNetworkInterceptors } from './interceptor.js';

describe('sdk-client frozen globals resilience', () => {
  it('never modifies locked globalThis.fetch, degrades XHR cleanly, and keeps handle.fetch working', async () => {
    const fakeFetch = vi.fn().mockResolvedValue(new Response('{}'));
    Object.defineProperty(globalThis, 'fetch', {
      value: fakeFetch,
      writable: false,
      configurable: false,
    });
    Object.freeze(XMLHttpRequest.prototype);

    let handle: ReturnType<typeof installNetworkInterceptors> | undefined;
    expect(() => {
      handle = installNetworkInterceptors(
        [{ path: '/api/*', method: '*' }],
        {
          getSessionToken: async () => 'tok',
          getDeviceId: () => 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
          buildEventContext: () => ({ elapsedMs: 0, honeypotTriggered: false }),
        }
      );
    }).not.toThrow();
    expect(handle!.fetchPatched).toBe(false);
    expect(handle!.xhrPatched).toBe(false);
    expect(globalThis.fetch).toBe(fakeFetch);

    await handle!.fetch('/api/leads', { method: 'POST' });
    const headers = new Headers(fakeFetch.mock.calls[0]?.[1]?.headers);
    expect(headers.get('X-FD-Token')).toBe('tok');
    expect(headers.get('X-FD-DID')).toBe('fd_did_4kLm9pQr2sTuVwXyZaBcDe');
    expect(() => handle!.destroy()).not.toThrow();
  });
});

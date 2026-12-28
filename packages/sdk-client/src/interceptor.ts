import type {
  EventContextPayload,
  FrownFetch,
  FrownFetchRequestContext,
  FrownFetchRequestInterceptor,
  FrownFetchResponseContext,
  FrownFetchResponseInterceptor,
  ProtectRouteRule,
} from './types.js';

function encodeBase64UrlJson(value: unknown): string {
  const json = JSON.stringify(value);
  try {
    if (typeof TextEncoder !== 'undefined' && typeof btoa === 'function') {
      const bytes = new TextEncoder().encode(json);
      let bin = '';
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
      return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(json, 'utf8').toString('base64url');
    }
  } catch {
    // ignore
  }
  return '';
}

/**
 * Linear-time / backtracking-free wildcard matcher supporting `*` without ReDoS risk.
 */
function matchWildcard(pattern: string, input: string): boolean {
  let p = 0;
  let s = 0;
  let starIdx = -1;
  let matchIdx = 0;
  const pLen = pattern.length;
  const sLen = input.length;

  while (s < sLen) {
    if (p < pLen && pattern.charCodeAt(p) === 42 /* '*' */) {
      starIdx = p++;
      matchIdx = s;
    } else if (p < pLen && pattern.charCodeAt(p) === input.charCodeAt(s)) {
      p++;
      s++;
    } else if (starIdx !== -1) {
      p = starIdx + 1;
      s = ++matchIdx;
    } else {
      return false;
    }
  }

  while (p < pLen && pattern.charCodeAt(p) === 42 /* '*' */) {
    p++;
  }
  return p === pLen;
}

function getBaseOrigin(): string {
  return typeof location !== 'undefined' && location.origin ? location.origin : 'https://localhost';
}

function parseUrlSafe(rawUrl: string): URL | null {
  try {
    return new URL(rawUrl, getBaseOrigin());
  } catch {
    return null;
  }
}

export function matchProtectRule(
  rules: ProtectRouteRule[],
  rawUrl: string,
  method: string,
  excludeOrigin?: string
): ProtectRouteRule | null {
  if (!rules.length) return null;
  const baseOrigin = getBaseOrigin();
  const reqUrl = parseUrlSafe(rawUrl);

  if (excludeOrigin && reqUrl) {
    try {
      const exclUrl = new URL(excludeOrigin, baseOrigin);
      if (
        reqUrl.origin === exclUrl.origin &&
        (reqUrl.pathname.startsWith('/v1/challenge') ||
          reqUrl.pathname.startsWith('/v1/collect') ||
          reqUrl.pathname.startsWith('/v1/stepup'))
      ) {
        return null;
      }
    } catch {
      // ignore
    }
  }

  const pathname = reqUrl ? reqUrl.pathname : (() => {
    const qIdx = rawUrl.indexOf('?');
    return qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
  })();
  const isSameOrigin = reqUrl ? reqUrl.origin === baseOrigin : false;
  const upperMethod = (method || 'GET').toUpperCase();

  for (const rule of rules) {
    const methodMatch = rule.method === '*' || rule.method.toUpperCase() === upperMethod;
    if (!methodMatch) continue;
    const isAbsoluteRule = /^https?:\/\//i.test(rule.path);
    if (isAbsoluteRule) {
      if (reqUrl && matchWildcard(rule.path, `${reqUrl.origin}${reqUrl.pathname}`)) {
        return rule;
      }
      continue;
    }
    // Relative rules ONLY match same-origin requests to prevent leaking X-FD-Token cross-origin.
    if (!isSameOrigin) continue;
    if (matchWildcard(rule.path, pathname)) {
      return rule;
    }
  }
  return null;
}

export interface InterceptorCallbacks {
  getSessionToken(): Promise<string>;
  getSessionTokenSync?(): string | null;
  getDeviceId(): string | null;
  buildEventContext(rule: ProtectRouteRule): EventContextPayload;
}

export interface InterceptorHandle {
  destroy(): void;
  readonly fetch: FrownFetch;
  readonly fetchPatched: boolean;
  readonly xhrPatched: boolean;
}

export interface CreateFrownFetchOptions {
  rules: ProtectRouteRule[];
  callbacks: InterceptorCallbacks;
  baseFetch?: typeof fetch;
  excludeOrigin?: string;
  requestInterceptors?: FrownFetchRequestInterceptor[];
  responseInterceptors?: FrownFetchResponseInterceptor[];
  isDestroyed?: () => boolean;
}

interface InterceptorLayer {
  rules: ProtectRouteRule[];
  callbacks: InterceptorCallbacks;
  excludeOrigin?: string;
  cachedToken: string;
}

const xhrLayers: InterceptorLayer[] = [];
let globalXhrState: {
  origOpen: typeof XMLHttpRequest.prototype.open;
  origSend: typeof XMLHttpRequest.prototype.send;
  origAbort: typeof XMLHttpRequest.prototype.abort;
  wrappedOpen: typeof XMLHttpRequest.prototype.open;
  wrappedSend: typeof XMLHttpRequest.prototype.send;
  wrappedAbort: typeof XMLHttpRequest.prototype.abort;
  openDesc?: PropertyDescriptor;
  sendDesc?: PropertyDescriptor;
  abortDesc?: PropertyDescriptor;
  metaMap: WeakMap<XMLHttpRequest, { url: string; method: string; async: boolean; aborted: boolean }>;
} | null = null;

function findMatchingLayer(
  layers: InterceptorLayer[],
  url: string,
  method: string
): { layer: InterceptorLayer; rule: ProtectRouteRule } | null {
  for (let i = layers.length - 1; i >= 0; i--) {
    const layer = layers[i]!;
    const rule = matchProtectRule(layer.rules, url, method, layer.excludeOrigin);
    if (rule) return { layer, rule };
  }
  return null;
}

/**
 * Creates a dedicated, non-mutating Fetch API wrapper with pluggable request/response
 * interceptors and automatic Frown Detector header injection for matching `protect` rules.
 * Never modifies `globalThis.fetch`.
 */
export function createFrownFetch(options: CreateFrownFetchOptions): FrownFetch {
  const reqInterceptors: FrownFetchRequestInterceptor[] = [
    ...(options.requestInterceptors ?? []),
  ];
  const resInterceptors: FrownFetchResponseInterceptor[] = [
    ...(options.responseInterceptors ?? []),
  ];
  let cachedToken = options.callbacks.getSessionTokenSync?.() ?? '';

  const frownFetch = async function frownFetchImpl(
    input: RequestInfo | URL,
    init?: RequestInit
  ): Promise<Response> {
    const baseFetch =
      options.baseFetch ??
      (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined);
    if (!baseFetch) {
      throw new Error('fetch unavailable');
    }

    const url =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const method =
      init?.method ?? (typeof input === 'object' && 'method' in input ? input.method : 'GET');
    const matchedRule = options.isDestroyed?.()
      ? null
      : matchProtectRule(options.rules, url, method, options.excludeOrigin);

    const headers = new Headers(
      init?.headers ?? (typeof input === 'object' && 'headers' in input ? input.headers : undefined)
    );

    if (matchedRule) {
      try {
        const token = await options.callbacks.getSessionToken();
        if (token) {
          cachedToken = token;
          headers.set('X-FD-Token', token);
        } else if (cachedToken) {
          headers.set('X-FD-Token', cachedToken);
        }
      } catch {
        // continue without token; server applies fail_mode
      }
      const did = options.callbacks.getDeviceId();
      if (did) headers.set('X-FD-DID', did);
      const ctxEncoded = encodeBase64UrlJson(options.callbacks.buildEventContext(matchedRule));
      if (ctxEncoded) headers.set('X-FD-Event-Ctx', ctxEncoded);
    }

    const reqCtx: FrownFetchRequestContext = {
      input,
      init: init ? { ...init } : {},
      headers,
      url,
      method,
      matchedRule,
    };

    for (const interceptor of reqInterceptors) {
      await interceptor(reqCtx);
    }

    let response: Response;
    if (typeof Request !== 'undefined' && reqCtx.input instanceof Request) {
      const req = new Request(reqCtx.input, { ...reqCtx.init, headers: reqCtx.headers });
      response = await baseFetch(req);
    } else {
      response = await baseFetch(reqCtx.input, { ...reqCtx.init, headers: reqCtx.headers });
    }

    const resCtx: FrownFetchResponseContext = {
      url,
      method,
      matchedRule,
    };

    for (const interceptor of resInterceptors) {
      const next = await interceptor(response, resCtx);
      if (next instanceof Response) {
        response = next;
      }
    }

    return response;
  } as FrownFetch;

  frownFetch.addRequestInterceptor = (fn: FrownFetchRequestInterceptor) => {
    reqInterceptors.push(fn);
    return () => {
      const idx = reqInterceptors.indexOf(fn);
      if (idx >= 0) reqInterceptors.splice(idx, 1);
    };
  };

  frownFetch.addResponseInterceptor = (fn: FrownFetchResponseInterceptor) => {
    resInterceptors.push(fn);
    return () => {
      const idx = resInterceptors.indexOf(fn);
      if (idx >= 0) resInterceptors.splice(idx, 1);
    };
  };

  return frownFetch;
}

function ensureXhrPatched(): boolean {
  if (
    globalXhrState &&
    typeof XMLHttpRequest !== 'undefined' &&
    XMLHttpRequest.prototype &&
    XMLHttpRequest.prototype.open === globalXhrState.wrappedOpen &&
    XMLHttpRequest.prototype.send === globalXhrState.wrappedSend &&
    XMLHttpRequest.prototype.abort === globalXhrState.wrappedAbort
  ) {
    return true;
  }
  if (globalXhrState) {
    globalXhrState = null;
  }
  if (typeof XMLHttpRequest === 'undefined' || !XMLHttpRequest.prototype) return false;
  const proto = XMLHttpRequest.prototype;
  const openDesc = Object.getOwnPropertyDescriptor(proto, 'open');
  const sendDesc = Object.getOwnPropertyDescriptor(proto, 'send');
  const abortDesc = Object.getOwnPropertyDescriptor(proto, 'abort');
  const canPatchProto =
    !Object.isFrozen(proto) &&
    (!openDesc || openDesc.configurable || openDesc.writable) &&
    (!sendDesc || sendDesc.configurable || sendDesc.writable) &&
    (!abortDesc || abortDesc.configurable || abortDesc.writable);
  if (!canPatchProto) return false;

  const origOpen = proto.open;
  const origSend = proto.send;
  const origAbort = proto.abort;
  const metaMap = new WeakMap<
    XMLHttpRequest,
    { url: string; method: string; async: boolean; aborted: boolean }
  >();

  const wrappedOpen = function (
    this: XMLHttpRequest,
    method: string,
    url: string | URL,
    async = true,
    username?: string | null,
    password?: string | null
  ) {
    metaMap.set(this, {
      method: String(method || 'GET'),
      url: String(url),
      async: async !== false,
      aborted: false,
    });
    return origOpen.call(this, method, url, async, username ?? null, password ?? null);
  };

  const wrappedAbort = function (this: XMLHttpRequest) {
    const meta = metaMap.get(this);
    if (meta) meta.aborted = true;
    return origAbort.call(this);
  };

  const wrappedSend = function (this: XMLHttpRequest, body?: Document | XMLHttpRequestBodyInit | null) {
    const meta = metaMap.get(this);
    if (meta) {
      const hit = findMatchingLayer(xhrLayers, meta.url, meta.method);
      if (hit) {
        const { layer, rule } = hit;
        const did = layer.callbacks.getDeviceId();
        if (did) {
          try {
            this.setRequestHeader('X-FD-DID', did);
          } catch {
            // ignore
          }
        }
        const ctxEncoded = encodeBase64UrlJson(layer.callbacks.buildEventContext(rule));
        if (ctxEncoded) {
          try {
            this.setRequestHeader('X-FD-Event-Ctx', ctxEncoded);
          } catch {
            // ignore
          }
        }
        const syncTok =
          layer.callbacks.getSessionTokenSync?.() || layer.cachedToken || '';
        if (syncTok) {
          try {
            this.setRequestHeader('X-FD-Token', syncTok);
          } catch {
            // ignore
          }
          try {
            void layer.callbacks.getSessionToken().then(
              (tok) => {
                if (tok) layer.cachedToken = tok;
              },
              () => {}
            );
          } catch {
            // ignore
          }
          return origSend.call(this, (body ?? null) as XMLHttpRequestBodyInit | null);
        }

        if (meta.async) {
          const xhr = this;
          const sendNow = () => {
            if (meta.aborted || xhr.readyState !== 1 /* OPENED */) return;
            origSend.call(xhr, (body ?? null) as XMLHttpRequestBodyInit | null);
          };
          try {
            void layer.callbacks.getSessionToken().then(
              (tok) => {
                if (tok) layer.cachedToken = tok;
                if (meta.aborted || xhr.readyState !== 1 /* OPENED */) return;
                if (tok) {
                  try {
                    xhr.setRequestHeader('X-FD-Token', tok);
                  } catch {
                    // ignore
                  }
                }
                sendNow();
              },
              () => {
                sendNow();
              }
            );
          } catch {
            sendNow();
          }
          return;
        }

        // Synchronous XHR without cached token: warm cache in background and send immediately.
        try {
          void layer.callbacks.getSessionToken().then(
            (tok) => {
              if (tok) layer.cachedToken = tok;
            },
            () => {}
          );
        } catch {
          // ignore
        }
      }
    }
    return origSend.call(this, (body ?? null) as XMLHttpRequestBodyInit | null);
  };

  try {
    Object.defineProperty(proto, 'open', {
      value: wrappedOpen,
      writable: true,
      configurable: true,
    });
    Object.defineProperty(proto, 'send', {
      value: wrappedSend,
      writable: true,
      configurable: true,
    });
    Object.defineProperty(proto, 'abort', {
      value: wrappedAbort,
      writable: true,
      configurable: true,
    });
    globalXhrState = {
      origOpen,
      origSend,
      origAbort,
      wrappedOpen,
      wrappedSend,
      wrappedAbort,
      openDesc,
      sendDesc,
      abortDesc,
      metaMap,
    };
    return true;
  } catch {
    return false;
  }
}

function maybeRestoreXhr(): void {
  if (xhrLayers.length > 0 || !globalXhrState) return;
  const state = globalXhrState;
  globalXhrState = null;
  if (typeof XMLHttpRequest === 'undefined' || !XMLHttpRequest.prototype) return;
  const proto = XMLHttpRequest.prototype;
  try {
    if (proto.open === state.wrappedOpen) {
      Object.defineProperty(proto, 'open', {
        value: state.origOpen,
        writable: state.openDesc?.writable ?? true,
        configurable: state.openDesc?.configurable ?? true,
      });
    }
    if (proto.send === state.wrappedSend) {
      Object.defineProperty(proto, 'send', {
        value: state.origSend,
        writable: state.sendDesc?.writable ?? true,
        configurable: state.sendDesc?.configurable ?? true,
      });
    }
    if (proto.abort === state.wrappedAbort) {
      Object.defineProperty(proto, 'abort', {
        value: state.origAbort,
        writable: state.abortDesc?.writable ?? true,
        configurable: state.abortDesc?.configurable ?? true,
      });
    }
  } catch {
    // ignore
  }
}

/**
 * Installs `XMLHttpRequest.prototype.open/send/abort` interception for configured
 * `protect` routes and returns a dedicated non-mutating `fetch` wrapper (`createFrownFetch`).
 * Never modifies `globalThis.fetch`. Safely handles frozen / non-configurable prototypes.
 */
export function installNetworkInterceptors(
  rules: ProtectRouteRule[],
  callbacks: InterceptorCallbacks,
  excludeOrigin?: string,
  baseFetch?: typeof fetch
): InterceptorHandle {
  const layer: InterceptorLayer = {
    rules,
    callbacks,
    excludeOrigin,
    cachedToken: callbacks.getSessionTokenSync?.() ?? '',
  };

  const xhrPatched = ensureXhrPatched();
  if (xhrPatched) xhrLayers.push(layer);

  let destroyed = false;
  const frownFetch = createFrownFetch({
    rules,
    callbacks,
    baseFetch,
    excludeOrigin,
    isDestroyed: () => destroyed,
  });

  return {
    fetch: frownFetch,
    fetchPatched: false,
    xhrPatched,
    destroy: () => {
      if (destroyed) return;
      destroyed = true;
      const xi = xhrLayers.indexOf(layer);
      if (xi >= 0) xhrLayers.splice(xi, 1);
      maybeRestoreXhr();
    },
  };
}

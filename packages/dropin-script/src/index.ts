/* Frown Detector Drop-In Script (fd.min.js) — Zero-dependency, <= 14 KB gzipped. */
import type { StepUpChallengeSpec } from '@frown-detector/shared-types';

type Mode = 'tilda' | 'marquiz' | 'generic';

interface FdGlobalApi {
  version: string;
  getDeviceId(): string | null;
  getClusterId(): string | null;
  getSessionToken(): string | null;
  setPassToken(token: string, decisionId?: string): void;
  fireGatedGoal(goalName: string, passToken?: string, params?: Record<string, unknown>): boolean;
  loadStepUpModal(spec: StepUpChallengeSpec): Promise<void>;
  collect(): Promise<string>;
  destroy(): void;
}

declare global {
  interface Window {
    FrownDetector?: FdGlobalApi;
    ym?: (id: number, action: string, target: string, params?: Record<string, unknown>) => void;
    Marquiz?: {
      add?: (...args: unknown[]) => void;
      extra?: Record<string, string>;
    };
  }
}

(function () {
  const doc = document;
  const win = window;
  const nav = navigator;
  const MAX_BUF = 48;
  const DID_KEY = '_fd_did';
  const CLS_KEY = '_fd_cls';
  const IDB_DB = 'fd_idb_store';
  const IDB_ST = 'kv';
  const DEFAULT_EP = 'https://api.frown-detector.ru';
  const TEARDOWN_SYM = Symbol.for('fd.dropin.destroy');
  const PUB_KEY_RE = /^fd_pub_[A-Za-z0-9_-]{8,}$/;
  const ID_SUFFIX_RE = /^[A-Za-z0-9]{8,128}$/;
  const B64URL_RE = /^[A-Za-z0-9_-]+$/;
  const AUTO_GLOBALS = [
    '_phantom',
    'callPhantom',
    '__nightmare',
    'domAutomation',
    'domAutomationController',
    '_Selenium_IDE_Recorder',
    '__webdriver_evaluate',
    '__selenium_evaluate',
    '__fxdriver_evaluate',
    '__driver_evaluate',
    '_WEBDRIVER_ELEM_CACHE',
  ];

  const scriptEl = (doc.currentScript ||
    doc.querySelector('script[data-fd-key]')) as HTMLScriptElement | null;
  if (!scriptEl) return;

  const publicKey = (scriptEl.getAttribute('data-fd-key') || '').trim();
  if (!publicKey || !PUB_KEY_RE.test(publicKey)) return;

  // Singleton guard: tear down any prior instance (even if window.FrownDetector was deleted).
  const docBag = doc as unknown as Record<symbol, (() => void) | undefined>;
  try {
    docBag[TEARDOWN_SYM]?.();
  } catch {}
  try {
    win.FrownDetector?.destroy?.();
  } catch {}

  let endpoint = (scriptEl.getAttribute('data-fd-endpoint') || '').trim();
  if (!endpoint) {
    try {
      endpoint = scriptEl.src ? new URL(scriptEl.src).origin : DEFAULT_EP;
    } catch {
      endpoint = DEFAULT_EP;
    }
  }
  endpoint = endpoint.replace(/\/+$/, '');

  const rawMode = (scriptEl.getAttribute('data-fd-mode') || 'generic').toLowerCase();
  const mode: Mode = rawMode === 'tilda' || rawMode === 'marquiz' ? rawMode : 'generic';
  const metrikaId = Number(scriptEl.getAttribute('data-fd-gate-metrika') || '0') || 0;
  const stepUpUrl = scriptEl.getAttribute('data-fd-stepup-url') || `${endpoint}/fd-stepup.min.js`;
  const hpDisabled = (scriptEl.getAttribute('data-fd-honeypot') || '').trim().toLowerCase() === 'false';
  const webmcpOn = (scriptEl.getAttribute('data-fd-webmcp') || '').trim().toLowerCase() === 'true';

  if (hpDisabled) {
    try {
      console.warn(
        '[frown-detector] Honeypot disabled (data-fd-honeypot="false"): removes naive HTML-spam trap; pair with WebMCP/MCP or Flow Builder policies.'
      );
    } catch {}
  }

  let deviceId: string | null = null;
  let clusterId: string | null = null;
  let sessionToken: string | null = null;
  let activePassToken = '';
  let activePassDec = '';
  let hpTriggered = false;
  let stepUpLoaded = false;
  let destroyed = false;
  let pendingCollect: Promise<string> | null = null;
  let observer: MutationObserver | null = null;
  const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const cleanups: Array<() => void> = [];

  const on = (
    target: EventTarget,
    type: string,
    handler: EventListenerOrEventListenerObject,
    options?: AddEventListenerOptions | boolean
  ): void => {
    try {
      target.addEventListener(type, handler, options);
      cleanups.push(() => {
        try {
          target.removeEventListener(type, handler, options);
        } catch {}
      });
    } catch {}
  };

  // --- Attribution ---
  const qs = new URLSearchParams(location.search || '');
  const yclid = qs.get('yclid') || '';

  // --- Strict ID & Self-healing storage (cookie + localStorage + IndexedDB) ---
  const validId = (v: unknown, p: string): v is string =>
    typeof v === 'string' && v.indexOf(p) === 0 && ID_SUFFIX_RE.test(v.slice(p.length));

  const getCk = (n: string): string | null => {
    try {
      const m = doc.cookie.match(new RegExp('(?:^|;\\s*)' + n + '=([^;]*)'));
      return m ? decodeURIComponent(m[1]!) : null;
    } catch {
      return null;
    }
  };
  const setCk = (n: string, v: string): void => {
    try {
      const sec = location.protocol === 'https:' ? '; Secure' : '';
      doc.cookie = `${n}=${encodeURIComponent(v)}; Max-Age=31536000; Path=/; SameSite=Lax${sec}`;
    } catch {}
  };
  const getLs = (k: string): string | null => {
    try {
      return localStorage.getItem(k);
    } catch {
      return null;
    }
  };
  const setLs = (k: string, v: string): void => {
    try {
      localStorage.setItem(k, v);
    } catch {}
  };
  const idbOp = (k: string, v?: string): Promise<string | null> =>
    new Promise((res) => {
      try {
        if (typeof indexedDB === 'undefined') return res(null);
        const r = indexedDB.open(IDB_DB, 1);
        r.onupgradeneeded = () => {
          try {
            const d = r.result;
            if (!d.objectStoreNames.contains(IDB_ST)) d.createObjectStore(IDB_ST);
          } catch {}
        };
        r.onerror = r.onblocked = () => res(null);
        r.onsuccess = () => {
          try {
            const d = r.result;
            const tx = d.transaction(IDB_ST, v !== undefined ? 'readwrite' : 'readonly');
            const st = tx.objectStore(IDB_ST);
            const op = v !== undefined ? st.put(v, k) : st.get(k);
            op.onsuccess = () => {
              d.close();
              res(v !== undefined ? v : typeof op.result === 'string' ? op.result : null);
            };
            op.onerror = () => {
              d.close();
              res(null);
            };
          } catch {
            res(null);
          }
        };
      } catch {
        res(null);
      }
    });

  const healStorage = async (): Promise<void> => {
    const ck = getCk(DID_KEY);
    const ls = getLs(DID_KEY);
    const idb = await idbOp('did');
    const c = validId(ck, 'fd_did_')
      ? ck
      : validId(ls, 'fd_did_')
        ? ls
        : validId(idb, 'fd_did_')
          ? idb
          : null;
    if (c) {
      deviceId = c;
      if (ck !== c) setCk(DID_KEY, c);
      if (ls !== c) setLs(DID_KEY, c);
      if (idb !== c) void idbOp('did', c);
    }
    const lc = getLs(CLS_KEY);
    const ic = await idbOp('cls');
    const cls = validId(lc, 'fd_cls_') ? lc : validId(ic, 'fd_cls_') ? ic : null;
    if (cls) {
      clusterId = cls;
      if (lc !== cls) setLs(CLS_KEY, cls);
      if (ic !== cls) void idbOp('cls', cls);
    }
  };

  // --- 48-sample circular behavioral ring buffer ---
  const t0 = Date.now();
  const ptr: Array<[number, number, number, string]> = new Array(MAX_BUF);
  let pIdx = 0;
  let pCnt = 0;
  let scCnt = 0;
  const scDel: number[] = [];
  let lastY = win.scrollY || 0;
  let ksCnt = 0;
  const kdMap = new Map<string, number>();
  const ksDwell: number[] = [];
  const ksFlight: number[] = [];
  let lastKu = 0;
  let pasteCnt = 0;
  let focusCnt = 0;
  let autofill = false;
  let teleport = false;
  let untrusted = false;
  let touchZero = 0;
  let touchAll = 0;
  const mot: number[] = [];
  let quizSteps = 0;
  let quizStepTs = t0;
  const quizStepDurations: number[] = [];

  const isTrustedTampered = (() => {
    try {
      const desc =
        typeof Event !== 'undefined' && Event.prototype
          ? Object.getOwnPropertyDescriptor(Event.prototype, 'isTrusted')
          : undefined;
      return Boolean(
        desc &&
          typeof desc.get === 'function' &&
          Function.prototype.toString.call(desc.get).indexOf('[native code]') < 0
      );
    } catch {
      return false;
    }
  })();

  const iosGated =
    typeof DeviceMotionEvent !== 'undefined' &&
    typeof (DeviceMotionEvent as unknown as { requestPermission?: unknown }).requestPermission ===
      'function';

  const varOf = (a: number[]): number => {
    if (a.length < 2) return 0;
    let s = 0;
    for (let i = 0; i < a.length; i++) s += a[i]!;
    const m = s / a.length;
    let v = 0;
    for (let i = 0; i < a.length; i++) v += (a[i]! - m) * (a[i]! - m);
    return v / a.length;
  };

  const trackTrust = (e: Event): void => {
    if (e.isTrusted === false) untrusted = true;
  };

  const pushPtr = (x: number, y: number, t: number, tp: string): void => {
    ptr[pIdx] = [x | 0, y | 0, t, tp];
    pIdx = (pIdx + 1) % MAX_BUF;
    if (pCnt < MAX_BUF) pCnt++;
  };

  on(
    doc,
    'pointermove',
    (e) => {
      const pe = e as PointerEvent;
      pushPtr(pe.clientX || 0, pe.clientY || 0, Date.now(), pe.pointerType || 'mouse');
    },
    { passive: true, capture: true }
  );
  on(
    doc,
    'pointerdown',
    (e) => {
      const pe = e as PointerEvent;
      trackTrust(pe);
      const now = Date.now();
      const tp = pe.pointerType || 'mouse';
      if (tp === 'mouse' && pCnt > 0) {
        const prev = ptr[(pIdx - 1 + MAX_BUF) % MAX_BUF];
        if (prev && Math.hypot((pe.clientX || 0) - prev[0], (pe.clientY || 0) - prev[1]) > 180 && now - prev[2] > 200) {
          teleport = true;
        }
      }
      pushPtr(pe.clientX || 0, pe.clientY || 0, now, tp);
    },
    { passive: true, capture: true }
  );
  on(doc, 'click', trackTrust, { passive: true, capture: true });
  on(doc, 'focusin', () => focusCnt++, { passive: true, capture: true });
  on(
    doc,
    'keydown',
    (e) => {
      const ke = e as KeyboardEvent;
      trackTrust(ke);
      const now = Date.now();
      const k = ke.code || ke.key || 'k';
      if (!kdMap.has(k) && kdMap.size >= MAX_BUF) {
        const old = kdMap.keys().next().value;
        if (old !== undefined) kdMap.delete(old);
      }
      kdMap.set(k, now);
      if (lastKu > 0) {
        const fl = now - lastKu;
        if (fl >= 0 && fl < 5000) {
          if (ksFlight.length >= MAX_BUF) ksFlight.shift();
          ksFlight.push(fl);
        }
      }
      ksCnt++;
    },
    { passive: true, capture: true }
  );
  on(
    doc,
    'keyup',
    (e) => {
      const ke = e as KeyboardEvent;
      const now = Date.now();
      const k = ke.code || ke.key || 'k';
      const st = kdMap.get(k);
      if (st !== undefined) {
        const dw = now - st;
        if (dw >= 0 && dw < 2000) {
          if (ksDwell.length >= MAX_BUF) ksDwell.shift();
          ksDwell.push(dw);
        }
        kdMap.delete(k);
      }
      lastKu = now;
    },
    { passive: true, capture: true }
  );
  on(
    doc,
    'input',
    (e) => {
      trackTrust(e);
      const ie = e as InputEvent;
      const tgt = e.target as HTMLInputElement | null;
      if (ie.inputType === 'insertReplacementText') autofill = true;
      else if (ksCnt === 0 && tgt && (tgt.value?.length || 0) >= 3) autofill = true;
    },
    { passive: true, capture: true }
  );
  on(doc, 'paste', () => pasteCnt++, { passive: true, capture: true });
  on(
    doc,
    'touchstart',
    (e) => {
      const te = e as TouchEvent;
      for (let i = 0; i < te.touches.length; i++) {
        const t = te.touches[i]!;
        touchAll++;
        if (!t.radiusX && !t.radiusY) touchZero++;
      }
    },
    { passive: true, capture: true }
  );
  on(
    win,
    'scroll',
    () => {
      const y = win.scrollY || 0;
      scCnt++;
      if (scDel.length >= MAX_BUF) scDel.shift();
      scDel.push(Math.abs(y - lastY));
      lastY = y;
    },
    { passive: true }
  );
  if (!iosGated && typeof DeviceMotionEvent !== 'undefined') {
    on(
      win,
      'devicemotion',
      (e) => {
        const me = e as DeviceMotionEvent;
        const a = me.accelerationIncludingGravity || me.acceleration;
        if (!a) return;
        if (mot.length >= MAX_BUF) mot.shift();
        mot.push(Math.hypot(a.x || 0, a.y || 0, a.z || 0));
      },
      { passive: true }
    );
  }

  // --- Shared compact SHA-256 PoW solver (used both in Worker and CSP fallback) ---
  const POW_FN_SRC = `function fdPow(p,b,lim){
var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
var R=function(x,n){return(x>>>n)|(x<<(32-n));};
var H=function(s){
var m=new TextEncoder().encode(s),bl=m.length*8,pl=Math.ceil((m.length+9)/64)*64,buf=new Uint8Array(pl);buf.set(m);buf[m.length]=128;
var v=new DataView(buf.buffer);v.setUint32(pl-8,Math.floor(bl/4294967296),false);v.setUint32(pl-4,bl>>>0,false);
var h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],w=new Uint32Array(64);
for(var i=0;i<pl;i+=64){
for(var t=0;t<16;t++)w[t]=v.getUint32(i+t*4,false);
for(t=16;t<64;t++){var s0=R(w[t-15],7)^R(w[t-15],18)^(w[t-15]>>>3),s1=R(w[t-2],17)^R(w[t-2],19)^(w[t-2]>>>10);w[t]=(w[t-16]+s0+w[t-7]+s1)>>>0;}
var a=h[0],bb=h[1],cc=h[2],dd=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
for(t=0;t<64;t++){var S1=R(e,6)^R(e,11)^R(e,25),ch=(e&f)^(~e&g),t1=(hh+S1+ch+K[t]+w[t])>>>0,S0=R(a,2)^R(a,13)^R(a,22),mj=(a&bb)^(a&cc)^(bb&cc),t2=(S0+mj)>>>0;hh=g;g=f;f=e;e=(dd+t1)>>>0;dd=cc;cc=bb;bb=a;a=(t1+t2)>>>0;}
h[0]=(h[0]+a)>>>0;h[1]=(h[1]+bb)>>>0;h[2]=(h[2]+cc)>>>0;h[3]=(h[3]+dd)>>>0;h[4]=(h[4]+e)>>>0;h[5]=(h[5]+f)>>>0;h[6]=(h[6]+g)>>>0;h[7]=(h[7]+hh)>>>0;}
var o=new Uint8Array(32),ov=new DataView(o.buffer);for(t=0;t<8;t++)ov.setUint32(t*4,h[t],false);return o;};
var Z=function(bs,bt){for(var i=0;i<bs.length&&bt>0;i++){if(bt>=8){if(bs[i])return false;bt-=8;}else return!(bs[i]&((255<<(8-bt))&255));}return true;};
for(var n=0,st=Date.now();n<lim;n++){if(!(n&1023)&&n&&Date.now()-st>3500)return{pt:true,pi:n};var dg=H(p+':'+n);if(Z(dg,b)){var hx='';for(var j=0;j<dg.length;j++)hx+=('0'+dg[j].toString(16)).slice(-2);return{pn:String(n),ph:hx,pi:n+1,pt:false};}}
return{pt:true,pi:lim};}`;

  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const rotr = (x: number, n: number): number => (x >>> n) | (x << (32 - n));
  const sha256Bytes = (s: string): Uint8Array => {
    const m = new TextEncoder().encode(s);
    const bl = m.length * 8;
    const pl = Math.ceil((m.length + 9) / 64) * 64;
    const buf = new Uint8Array(pl);
    buf.set(m);
    buf[m.length] = 128;
    const v = new DataView(buf.buffer);
    v.setUint32(pl - 8, Math.floor(bl / 4294967296), false);
    v.setUint32(pl - 4, bl >>> 0, false);
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);
    for (let i = 0; i < pl; i += 64) {
      for (let t = 0; t < 16; t++) w[t] = v.getUint32(i + t * 4, false);
      for (let t = 16; t < 64; t++) {
        const s0 = rotr(w[t - 15]!, 7) ^ rotr(w[t - 15]!, 18) ^ (w[t - 15]! >>> 3);
        const s1 = rotr(w[t - 2]!, 17) ^ rotr(w[t - 2]!, 19) ^ (w[t - 2]! >>> 10);
        w[t] = (w[t - 16]! + s0 + w[t - 7]! + s1) >>> 0;
      }
      let a = h0, bb = h1, cc = h2, dd = h3, e = h4, f = h5, g = h6, hh = h7;
      for (let t = 0; t < 64; t++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (hh + S1 + ch + K[t]! + w[t]!) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const mj = (a & bb) ^ (a & cc) ^ (bb & cc);
        const t2 = (S0 + mj) >>> 0;
        hh = g; g = f; f = e; e = (dd + t1) >>> 0;
        dd = cc; cc = bb; bb = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + bb) >>> 0; h2 = (h2 + cc) >>> 0; h3 = (h3 + dd) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + hh) >>> 0;
    }
    const o = new Uint8Array(32);
    const ov = new DataView(o.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((hv, i) => ov.setUint32(i * 4, hv, false));
    return o;
  };
  const hasZeroBits = (bs: Uint8Array, bt: number): boolean => {
    for (let i = 0; i < bs.length && bt > 0; i++) {
      if (bt >= 8) {
        if (bs[i]) return false;
        bt -= 8;
      } else {
        return (bs[i]! & ((255 << (8 - bt)) & 255)) === 0;
      }
    }
    return true;
  };
  const solvePowMain = (p: string, b: number): Record<string, unknown> => {
    if (!p || b <= 0) return { wu: true };
    const bits = Math.max(0, Math.min(24, b | 0));
    const st = Date.now();
    for (let n = 0; n < 100000; n++) {
      if (!(n & 1023) && n && Date.now() - st > 3000) return { wu: true, pt: true, pi: n };
      const dg = sha256Bytes(`${p}:${n}`);
      if (hasZeroBits(dg, bits)) {
        let hx = '';
        for (let j = 0; j < dg.length; j++) hx += ('0' + dg[j]!.toString(16)).slice(-2);
        return { wu: true, pn: String(n), ph: hx, pi: n + 1, pt: false };
      }
    }
    return { wu: true, pt: true, pi: 100000 };
  };

  // --- Inline Blob Dedicated Worker (cross-realm diff + OffscreenCanvas + SHA-256 PoW) ---
  const WORKER_SRC = `${POW_FN_SRC}
self.onmessage=function(ev){
var d=ev.data||{},r={wu:false};
try{var n=self.navigator||{};r.ua=n.userAgent;r.pl=n.platform;r.hc=n.hardwareConcurrency;r.dm=n.deviceMemory;}catch(e){}
try{if(typeof OffscreenCanvas!=='undefined'){var c=new OffscreenCanvas(32,32),g=c.getContext('webgl');if(g){var x=g.getExtension('WEBGL_debug_renderer_info');if(x)r.gl=String(g.getParameter(x.UNMASKED_RENDERER_WEBGL)||'');}}}catch(e){}
if(d.p&&d.b>0){var pw=fdPow(d.p,d.b,180000);r.pn=pw.pn;r.ph=pw.ph;r.pi=pw.pi;r.pt=pw.pt;}
self.postMessage(r);};`;

  const runWorker = (p: string, b: number): Promise<Record<string, unknown>> =>
    new Promise((res) => {
      try {
        if (typeof Worker === 'undefined' || typeof Blob === 'undefined' || typeof URL.createObjectURL !== 'function') {
          return res(solvePowMain(p, b));
        }
        const url = URL.createObjectURL(new Blob([WORKER_SRC], { type: 'application/javascript' }));
        const w = new Worker(url);
        let settled = false;
        const done = (v: Record<string, unknown>) => {
          if (settled) return;
          settled = true;
          clearTimeout(tm);
          try {
            w.terminate();
            URL.revokeObjectURL(url);
          } catch {}
          res(v);
        };
        const tm = setTimeout(() => done({ wu: false, pt: true }), 4000);
        w.onmessage = (e) => done(e.data || solvePowMain(p, b));
        w.onerror = () => done(solvePowMain(p, b));
        w.postMessage({ p, b });
      } catch {
        res(solvePowMain(p, b));
      }
    });

  // --- Main-thread probes ---
  const getGl = (): string => {
    try {
      const c = doc.createElement('canvas');
      const g = (c.getContext('webgl') || c.getContext('experimental-webgl')) as WebGLRenderingContext | null;
      if (!g) return '';
      const x = g.getExtension('WEBGL_debug_renderer_info');
      return x ? String(g.getParameter(x.UNMASKED_RENDERER_WEBGL) || '') : '';
    } catch {
      return '';
    }
  };
  const getCdc = (): boolean => {
    try {
      for (const k of Object.getOwnPropertyNames(win)) {
        if (k.indexOf('cdc_') === 0 || k.indexOf('$cdc_') === 0) return true;
      }
      for (const k of Object.getOwnPropertyNames(doc)) {
        if (k.indexOf('cdc_') === 0 || k.indexOf('$cdc_') === 0) return true;
      }
    } catch {}
    return false;
  };
  const getAutoGlobals = (): string[] => {
    const out: string[] = [];
    const bag = win as unknown as Record<string, unknown>;
    for (let i = 0; i < AUTO_GLOBALS.length; i++) {
      if (AUTO_GLOBALS[i]! in bag) out.push(AUTO_GLOBALS[i]!);
    }
    return out;
  };
  const getCdp = (): boolean => {
    let hits = 0;
    try {
      const ua = nav.userAgent || '';
      if (/jsdom/i.test(ua)) return false;
      for (let i = 0; i < 2; i++) {
        let h = false;
        const e = new Error();
        Object.defineProperty(e, 'stack', {
          get: () => {
            h = true;
            return '';
          },
        });
        console.debug(e);
        if (h) hits++;
      }
    } catch {}
    return hits >= 2;
  };
  const getLie = (): boolean => {
    try {
      const f = doc.createElement('iframe');
      f.style.display = 'none';
      doc.body?.appendChild(f);
      const cw = f.contentWindow as unknown as { Function?: { prototype?: { toString?: () => string } } } | null;
      const ok = !cw?.Function?.prototype?.toString || cw.Function.prototype.toString.call(Function.prototype.toString).indexOf('[native code]') >= 0;
      f.remove();
      return !ok;
    } catch {
      return false;
    }
  };
  const getCanvasNoise = (): boolean => {
    try {
      const draw = (): string => {
        const c = doc.createElement('canvas');
        c.width = 48;
        c.height = 18;
        const x = c.getContext('2d');
        if (!x) return '';
        x.fillStyle = '#123456';
        x.fillRect(0, 0, 48, 18);
        x.fillStyle = '#fedcba';
        x.fillText('fd', 2, 12);
        return c.toDataURL();
      };
      const a = draw();
      const b = draw();
      return Boolean(a && b && a !== b);
    } catch {
      return false;
    }
  };
  const getAudio = (): { sr?: number; ch?: number; bl?: number } => {
    try {
      const AC =
        (win as unknown as { AudioContext?: typeof AudioContext; webkitAudioContext?: typeof AudioContext }).AudioContext ||
        (win as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (!AC) return {};
      const ctx = new AC();
      const out = {
        sr: ctx.sampleRate,
        ch: ctx.destination?.maxChannelCount,
        bl: (ctx as unknown as { baseLatency?: number }).baseLatency,
      };
      ctx.close?.().catch?.(() => {});
      return out;
    } catch {
      return {};
    }
  };
  const getHints = async (): Promise<{ p?: string; a?: string; b?: string[] }> => {
    try {
      const ud = (nav as unknown as {
        userAgentData?: {
          platform?: string;
          brands?: Array<{ brand: string; version: string }>;
          getHighEntropyValues?: (hs: string[]) => Promise<{ architecture?: string; platform?: string }>;
        };
      }).userAgentData;
      if (!ud) return {};
      const out: { p?: string; a?: string; b?: string[] } = {
        p: ud.platform,
        b: Array.isArray(ud.brands) ? ud.brands.map((x) => `${x.brand}/${x.version}`) : undefined,
      };
      if (typeof ud.getHighEntropyValues === 'function') {
        const hi = await ud.getHighEntropyValues(['architecture', 'platform']).catch(() => null);
        if (hi?.architecture) out.a = hi.architecture;
        if (hi?.platform) out.p = hi.platform;
      }
      return out;
    } catch {
      return {};
    }
  };

  // --- Collect flow (/v1/challenge -> PoW -> /v1/collect) with in-flight deduplication ---
  const doCollect = async (): Promise<string> => {
    if (destroyed) return sessionToken || '';
    await healStorage();
    if (destroyed) return sessionToken || '';
    let nonce = '';
    let diff = 0;
    try {
      const cr = await fetch(`${endpoint}/v1/challenge?key=${encodeURIComponent(publicKey)}`, {
        credentials: 'include',
        signal: ac?.signal,
        headers: deviceId ? { 'X-FD-DID': deviceId } : undefined,
      });
      if (destroyed) return sessionToken || '';
      if (cr.ok) {
        const cj = (await cr.json()) as { nonce?: string; difficulty?: number; issuedDid?: string };
        if (destroyed) return sessionToken || '';
        nonce = cj.nonce || '';
        diff = cj.difficulty || 0;
        if (cj.issuedDid && validId(cj.issuedDid, 'fd_did_') && !deviceId) {
          deviceId = cj.issuedDid;
          setCk(DID_KEY, deviceId);
          setLs(DID_KEY, deviceId);
          void idbOp('did', deviceId);
        }
      }
    } catch {
      return sessionToken || '';
    }

    const [wk, hints] = await Promise.all([runWorker(nonce, diff), getHints()]);
    if (destroyed) return sessionToken || '';
    const gl = getGl();
    const audio = getAudio();
    let tz = '';
    try {
      tz = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    } catch {}
    const samples = [];
    for (let i = 0; i < pCnt; i++) {
      const s = ptr[pCnt < MAX_BUF ? i : (pIdx + i) % MAX_BUF];
      if (s) samples.push({ x: s[0], y: s[1], t: s[2], type: s[3] });
    }

    try {
      const col = await fetch(`${endpoint}/v1/collect`, {
        method: 'POST',
        credentials: 'include',
        signal: ac?.signal,
        headers: {
          'Content-Type': 'application/json',
          'X-FD-Key': publicKey,
          ...(deviceId ? { 'X-FD-DID': deviceId } : {}),
        },
        body: JSON.stringify({
          publicKey,
          nonce,
          deviceId,
          clusterId,
          pow: {
            solution: wk.pn || '',
            hash: wk.ph || '',
            iterations: wk.pi || 0,
            timedOut: !!wk.pt,
            difficultyBits: diff,
          },
          signals: {
            userAgent: nav.userAgent,
            browser: {
              webdriver: !!nav.webdriver,
              cdcArtifacts: getCdc(),
              automationGlobals: getAutoGlobals(),
              cdpRuntimeLeak: getCdp(),
              protoLieDetected: getLie(),
              canvasNoiseDetected: getCanvasNoise(),
              audioSampleRate: audio.sr,
              audioChannels: audio.ch,
              audioBaseLatency: audio.bl,
              clientHintsPlatform: hints.p,
              clientHintsArchitecture: hints.a,
              clientHintsBrands: hints.b,
              workerUnavailable: !!wk.wu,
              workerNavigatorDiff: !!(wk.ua && wk.ua !== nav.userAgent),
              workerPlatformDiff: !!(wk.pl && wk.pl !== nav.platform),
              workerCanvasDiff: !!(wk.gl && gl && String(wk.gl).toLowerCase() !== gl.toLowerCase()),
              webglRenderer: gl,
              timezone: tz,
              platform: nav.platform,
              hardwareConcurrency: nav.hardwareConcurrency,
              iosMotionPermissionGated: iosGated,
            },
            behavior: {
              elapsedMs: Date.now() - t0,
              focusEvents: focusCnt,
              autofillDetected: autofill,
              pointerClickTeleport: teleport,
              untrustedEventDetected: untrusted,
              isTrustedGetterTampered: isTrustedTampered,
              pointerSamples: samples,
              scrollEvents: scCnt,
              scrollDeltaVariance: scCnt >= 3 ? varOf(scDel) : 0,
              keystrokeCount: ksCnt,
              keystrokeDwellVariance: varOf(ksDwell),
              keystrokeFlightVariance: varOf(ksFlight),
              pasteFieldCount: pasteCnt,
              touchRadiusZeroRatio: touchAll ? touchZero / touchAll : undefined,
              deviceMotionVariance: !iosGated && mot.length >= 2 ? varOf(mot) : undefined,
              ...(mode === 'marquiz' ? { quizStepCount: quizSteps, quizStepDurations } : {}),
            },
            deception: { honeypotFilled: hpTriggered },
          },
        }),
      });
      if (destroyed) return sessionToken || '';
      if (col.ok) {
        const dj = (await col.json()) as {
          sessionToken?: string;
          fd_did?: string;
          fd_cls?: string;
        };
        if (destroyed) return sessionToken || '';
        if (dj.fd_did && validId(dj.fd_did, 'fd_did_')) {
          deviceId = dj.fd_did;
          setCk(DID_KEY, deviceId);
          setLs(DID_KEY, deviceId);
          void idbOp('did', deviceId);
        }
        if (dj.fd_cls && validId(dj.fd_cls, 'fd_cls_')) {
          clusterId = dj.fd_cls;
          setLs(CLS_KEY, clusterId);
          void idbOp('cls', clusterId);
        }
        if (dj.sessionToken) sessionToken = dj.sessionToken;
        syncForms();
        if (mode === 'marquiz') syncMarquizExtra();
      }
    } catch {}
    return sessionToken || '';
  };

  const collect = (): Promise<string> => {
    if (destroyed) return Promise.resolve(sessionToken || '');
    if (pendingCollect) return pendingCollect;
    pendingCollect = doCollect().finally(() => {
      pendingCollect = null;
    });
    return pendingCollect;
  };

  // --- Hidden field + CSPRNG autofill-hardened honeypot injection ---
  const upsertHidden = (form: HTMLFormElement, name: string, val: string): void => {
    let inp = form.querySelector(`input[name="${name}"]`) as HTMLInputElement | null;
    if (!inp) {
      inp = doc.createElement('input');
      inp.type = 'hidden';
      inp.name = name;
      form.appendChild(inp);
    }
    inp.value = val;
  };

  const randHpName = (): string => {
    const ch = 'abcdefghijklmnopqrstuvwxyz0123456789';
    let s = '';
    try {
      if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
        const b = new Uint8Array(10);
        crypto.getRandomValues(b);
        for (let i = 0; i < 10; i++) s += ch[b[i]! % 36];
        return '_fd_hp_' + s;
      }
    } catch {}
    for (let i = 0; i < 10; i++) s += ch[Math.floor(Math.random() * 36)];
    return '_fd_hp_' + s;
  };

  const submittedForms = new WeakSet<HTMLFormElement>();
  const formSel = mode === 'tilda' ? '.t-form' : 'form';

  const injectForm = (form: HTMLFormElement): void => {
    upsertHidden(form, '_fd_token', sessionToken || '');
    upsertHidden(form, '_fd_did', deviceId || '');
    upsertHidden(form, '_fd_cls', clusterId || '');
    if (yclid) upsertHidden(form, '_fd_yclid', yclid);

    if (webmcpOn && !form.getAttribute('toolname')) {
      form.setAttribute('toolname', form.getAttribute('data-fd-toolname') || form.id || 'submit_lead');
      form.setAttribute(
        'tooldescription',
        form.getAttribute('data-fd-tooldescription') || 'Submit lead form'
      );
    }

    if (!hpDisabled && !form.getAttribute('data-fd-hp')) {
      const hpName = randHpName();
      form.setAttribute('data-fd-hp', hpName);
      const wrap = doc.createElement('div');
      wrap.setAttribute('aria-hidden', 'true');
      wrap.setAttribute('hidden', '');
      wrap.setAttribute('inert', '');
      wrap.style.cssText =
        'display:none;position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none';
      const hp = doc.createElement('input');
      hp.type = 'text';
      hp.name = hpName;
      hp.tabIndex = -1;
      hp.autocomplete = 'off';
      hp.setAttribute('autocorrect', 'off');
      hp.setAttribute('autocapitalize', 'off');
      hp.setAttribute('spellcheck', 'false');
      hp.setAttribute('aria-hidden', 'true');
      on(hp, 'input', () => {
        if (hp.value.trim()) hpTriggered = true;
      });
      wrap.appendChild(hp);
      form.appendChild(wrap);
    }

    if (!form.getAttribute('data-fd-bound')) {
      form.setAttribute('data-fd-bound', '1');
      on(
        form,
        'submit',
        (ev) => {
          if (mode === 'tilda' && submittedForms.has(form)) {
            ev.preventDefault();
            ev.stopImmediatePropagation();
            return;
          }
          upsertHidden(form, '_fd_token', sessionToken || '');
          upsertHidden(form, '_fd_did', deviceId || '');
          upsertHidden(form, '_fd_cls', clusterId || '');
          if (mode === 'tilda') {
            submittedForms.add(form);
            setTimeout(() => submittedForms.delete(form), 2500);
          }
        },
        true
      );
    }
  };

  const syncForms = (): void => {
    const forms = doc.querySelectorAll(formSel);
    for (let i = 0; i < forms.length; i++) {
      injectForm(forms[i] as HTMLFormElement);
    }
  };

  // --- Marquiz extra param injection + step buffering ---
  const syncMarquizExtra = (): void => {
    try {
      const m = (win.Marquiz = win.Marquiz || {});
      m.extra = Object.assign(m.extra || {}, {
        _fd_token: sessionToken || '',
        _fd_did: deviceId || '',
        _fd_cls: clusterId || '',
        ...(yclid ? { _fd_yclid: yclid } : {}),
        ...(quizSteps ? { _fd_steps: String(quizSteps) } : {}),
      });
    } catch {}
  };

  const ctEq = (a: string, b: string): boolean => {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return d === 0;
  };

  // --- Pixel Gatekeeper (strict passToken validation) ---
  const validatePass = (tok: string): boolean => {
    if (!tok || typeof tok !== 'string') return false;
    const p = tok.split('.');
    if (p.length !== 3 || p[0] !== 'fdpt1' || !p[1] || !p[2] || p[2].length < 20) return false;
    if (!B64URL_RE.test(p[1]) || !B64URL_RE.test(p[2])) return false;
    if (!activePassToken || !ctEq(tok, activePassToken)) return false;
    try {
      const b64 = p[1].replace(/-/g, '+').replace(/_/g, '/');
      const pad = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
      const claims = JSON.parse(atob(pad)) as {
        allowPixel?: boolean;
        exp?: number;
        decisionId?: string;
        deviceId?: string;
      };
      if (claims.allowPixel !== true) return false;
      if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp) || claims.exp * 1000 <= Date.now()) {
        return false;
      }
      if (!validId(claims.deviceId, 'fd_did_') || !validId(claims.decisionId, 'fd_dec_')) {
        return false;
      }
      if (!deviceId || claims.deviceId !== deviceId) return false;
      if (activePassDec && claims.decisionId !== activePassDec) return false;
      return true;
    } catch {
      return false;
    }
  };

  const fireGatedGoal = (
    goalName: string,
    passToken?: string,
    params?: Record<string, unknown>
  ): boolean => {
    const tok = passToken || activePassToken;
    if (!goalName || !validatePass(tok)) return false;
    if (metrikaId && typeof win.ym === 'function') {
      params ? win.ym(metrikaId, 'reachGoal', goalName, params) : win.ym(metrikaId, 'reachGoal', goalName);
    }
    return true;
  };

  // --- Lazy-loader hook for Step-Up UI modals ---
  const loadStepUpModal = (spec: StepUpChallengeSpec): Promise<void> =>
    new Promise((resolve) => {
      const mount = () => {
        const ui = (win as unknown as { FrownStepUp?: { open?: (s: StepUpChallengeSpec) => void } })
          .FrownStepUp;
        ui?.open?.(spec);
        resolve();
      };
      if (stepUpLoaded) return mount();
      const s = doc.createElement('script');
      s.async = true;
      s.src = stepUpUrl;
      s.onload = () => {
        stepUpLoaded = true;
        mount();
      };
      s.onerror = () => resolve();
      doc.head.appendChild(s);
    });

  // --- Mode hooks (incremental MutationObserver) ---
  const bootDom = (): void => {
    if (destroyed) return;
    syncForms();
    if (mode === 'marquiz') {
      syncMarquizExtra();
      on(
        doc,
        'marquiz:step',
        () => {
          const now = Date.now();
          quizSteps++;
          if (quizStepDurations.length >= MAX_BUF) quizStepDurations.shift();
          quizStepDurations.push(now - quizStepTs);
          quizStepTs = now;
          syncMarquizExtra();
        },
        true
      );
      on(
        doc,
        'marquiz:finish',
        () => {
          const now = Date.now();
          if (quizStepDurations.length >= MAX_BUF) quizStepDurations.shift();
          quizStepDurations.push(now - quizStepTs);
          quizStepTs = now;
          syncMarquizExtra();
          void collect().then(() => syncMarquizExtra());
        },
        true
      );
    }
    if (mode === 'tilda') {
      on(
        doc,
        'tildaform:aftersuccess',
        (ev: Event) => {
          const detail = (ev as CustomEvent<{ passToken?: string; goal?: string }>).detail;
          const tok = detail?.passToken || activePassToken;
          if (!validatePass(tok)) {
            ev.stopImmediatePropagation?.();
            return;
          }
          if (detail?.goal) fireGatedGoal(detail.goal, tok);
        },
        true
      );
    }
    if (typeof MutationObserver !== 'undefined') {
      observer = new MutationObserver((mutations) => {
        for (let i = 0; i < mutations.length; i++) {
          const added = mutations[i]!.addedNodes;
          for (let j = 0; j < added.length; j++) {
            const node = added[j] as Element;
            if (!node || node.nodeType !== 1) continue;
            if (typeof node.matches === 'function' && node.matches(formSel)) {
              injectForm(node as HTMLFormElement);
            }
            if (typeof node.querySelectorAll === 'function') {
              const nested = node.querySelectorAll(formSel);
              for (let k = 0; k < nested.length; k++) {
                injectForm(nested[k] as HTMLFormElement);
              }
            }
          }
        }
      });
      observer.observe(doc.documentElement, { childList: true, subtree: true });
    }
  };

  if (doc.readyState === 'loading') {
    on(doc, 'DOMContentLoaded', bootDom);
  } else {
    bootDom();
  }

  let api: FdGlobalApi;
  const destroy = (): void => {
    if (destroyed) return;
    destroyed = true;
    ac?.abort();
    observer?.disconnect();
    observer = null;
    while (cleanups.length > 0) cleanups.pop()?.();
    if (docBag[TEARDOWN_SYM] === destroy) delete docBag[TEARDOWN_SYM];
    if (win.FrownDetector === api) delete win.FrownDetector;
  };

  api = {
    version: '0.1.0',
    getDeviceId: () => deviceId,
    getClusterId: () => clusterId,
    getSessionToken: () => sessionToken,
    setPassToken: (token: string, decisionId?: string) => {
      activePassToken = token;
      if (decisionId) activePassDec = decisionId;
    },
    fireGatedGoal,
    loadStepUpModal,
    collect,
    destroy,
  };

  docBag[TEARDOWN_SYM] = destroy;
  win.FrownDetector = api;

  void collect();
})();

import type { WorkerProbeResult } from './types.js';
import { solvePow } from './sha256.js';

export interface WorkerProbeOptions {
  powPrefix?: string;
  powDifficulty?: number;
  timeoutMs?: number;
}

// Self-contained inline Blob Worker source (cross-realm navigator, OffscreenCanvas, Math sig, SHA-256 PoW).
const WORKER_SCRIPT = `
self.onmessage = function(ev) {
  var d = ev.data || {};
  var res = { workerUnavailable: false };
  try {
    var nav = self.navigator || {};
    res.userAgent = nav.userAgent || '';
    res.platform = nav.platform || '';
    res.hardwareConcurrency = nav.hardwareConcurrency;
    res.deviceMemory = nav.deviceMemory;
    res.languages = nav.languages ? Array.prototype.slice.call(nav.languages) : [];
  } catch (e) {}
  try {
    res.mathSig = [Math.sin(1e-5), Math.tan(1.23), Math.pow(Math.PI, 1.5), Math.exp(0.7)]
      .map(function(n){ return n.toString(16).slice(0, 12); }).join('|');
  } catch (e) {}
  try {
    if (typeof OffscreenCanvas !== 'undefined') {
      res.offscreenCanvasSupported = true;
      var c = new OffscreenCanvas(64, 64);
      var gl = c.getContext('webgl') || c.getContext('webgl2');
      if (gl) {
        var ext = gl.getExtension('WEBGL_debug_renderer_info');
        if (ext) res.webglRenderer = String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '');
      }
    } else {
      res.offscreenCanvasSupported = false;
    }
  } catch (e) {
    res.offscreenCanvasSupported = false;
  }
  if (d.powPrefix && typeof d.powDifficulty === 'number' && d.powDifficulty > 0) {
    var K = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];
    function rotr(x,n){return (x>>>n)|(x<<(32-n));}
    function sha256(str){
      var m = new TextEncoder().encode(str);
      var bl = m.length * 8;
      var pl = Math.ceil((m.length + 9) / 64) * 64;
      var b = new Uint8Array(pl); b.set(m); b[m.length] = 0x80;
      var v = new DataView(b.buffer);
      v.setUint32(pl - 8, Math.floor(bl / 0x100000000), false);
      v.setUint32(pl - 4, bl >>> 0, false);
      var h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
      var w = new Uint32Array(64);
      for(var i=0;i<pl;i+=64){
        for(var t=0;t<16;t++) w[t]=v.getUint32(i+t*4,false);
        for(var t=16;t<64;t++){
          var s0=rotr(w[t-15],7)^rotr(w[t-15],18)^(w[t-15]>>>3);
          var s1=rotr(w[t-2],17)^rotr(w[t-2],19)^(w[t-2]>>>10);
          w[t]=(w[t-16]+s0+w[t-7]+s1)>>>0;
        }
        var a=h0,bb=h1,cc=h2,dd=h3,e=h4,f=h5,g=h6,h=h7;
        for(var t=0;t<64;t++){
          var S1=rotr(e,6)^rotr(e,11)^rotr(e,25);
          var ch=(e&f)^(~e&g);
          var t1=(h+S1+ch+K[t]+w[t])>>>0;
          var S0=rotr(a,2)^rotr(a,13)^rotr(a,22);
          var maj=(a&bb)^(a&cc)^(bb&cc);
          var t2=(S0+maj)>>>0;
          h=g;g=f;f=e;e=(dd+t1)>>>0;dd=cc;cc=bb;bb=a;a=(t1+t2)>>>0;
        }
        h0=(h0+a)>>>0;h1=(h1+bb)>>>0;h2=(h2+cc)>>>0;h3=(h3+dd)>>>0;
        h4=(h4+e)>>>0;h5=(h5+f)>>>0;h6=(h6+g)>>>0;h7=(h7+h)>>>0;
      }
      var o=new Uint8Array(32),ov=new DataView(o.buffer);
      ov.setUint32(0,h0,false);ov.setUint32(4,h1,false);ov.setUint32(8,h2,false);ov.setUint32(12,h3,false);
      ov.setUint32(16,h4,false);ov.setUint32(20,h5,false);ov.setUint32(24,h6,false);ov.setUint32(28,h7,false);
      return o;
    }
    function zeroBits(bytes, bits){
      var rem = bits;
      for(var i=0;i<bytes.length&&rem>0;i++){
        if(rem>=8){ if(bytes[i]!==0) return false; rem-=8; }
        else { return (bytes[i] & ((0xff<<(8-rem))&0xff)) === 0; }
      }
      return rem<=0;
    }
    var bits = Math.max(0, Math.min(24, d.powDifficulty|0));
    var t0 = Date.now(), maxIt = 250000, limit = d.timeoutMs || 3500;
    res.powTimedOut = true;
    for(var n=0;n<maxIt;n++){
      if((n&1023)===0 && n>0 && Date.now()-t0>limit){ res.powIterations=n; break; }
      var dg = sha256(d.powPrefix + ':' + n);
      if(zeroBits(dg, bits)){
        var hx=''; for(var j=0;j<dg.length;j++) hx+=('0'+dg[j].toString(16)).slice(-2);
        res.powNonce = String(n);
        res.powHash = hx;
        res.powIterations = n + 1;
        res.powTimedOut = false;
        break;
      }
    }
  }
  self.postMessage(res);
};
`;

/**
 * Executes cross-realm probe & optional SHA-256 PoW inside an inline Blob Dedicated Worker.
 * Gracefully handles CSP-blocked `blob:` workers or environments lacking `Worker` / `Blob`.
 */
export async function runWorkerProbe(options: WorkerProbeOptions = {}): Promise<WorkerProbeResult> {
  const timeoutMs = options.timeoutMs ?? 4000;

  const canUseWorker =
    typeof Worker !== 'undefined' &&
    typeof Blob !== 'undefined' &&
    typeof URL !== 'undefined' &&
    typeof URL.createObjectURL === 'function';

  if (!canUseWorker) {
    return fallbackProbe(options);
  }

  let blobUrl: string | null = null;
  let worker: Worker | null = null;

  try {
    const blob = new Blob([WORKER_SCRIPT], { type: 'application/javascript' });
    blobUrl = URL.createObjectURL(blob);
    worker = new Worker(blobUrl);

    return await new Promise<WorkerProbeResult>((resolve) => {
      let settled = false;
      const done = (result: WorkerProbeResult) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          worker?.terminate();
        } catch {
          // ignore
        }
        if (blobUrl) {
          try {
            URL.revokeObjectURL(blobUrl);
          } catch {
            // ignore
          }
        }
        resolve(result);
      };

      const timer = setTimeout(() => {
        done({
          workerUnavailable: false,
          powTimedOut: Boolean(options.powPrefix && options.powDifficulty),
        });
      }, timeoutMs);

      worker!.onmessage = (ev: MessageEvent<WorkerProbeResult>) => {
        done(ev.data ?? { workerUnavailable: true });
      };
      worker!.onerror = () => {
        done(fallbackProbe(options));
      };

      worker!.postMessage({
        powPrefix: options.powPrefix,
        powDifficulty: options.powDifficulty,
        timeoutMs: Math.max(500, timeoutMs - 250),
      });
    });
  } catch {
    if (blobUrl) {
      try {
        URL.revokeObjectURL(blobUrl);
      } catch {
        // ignore
      }
    }
    try {
      worker?.terminate();
    } catch {
      // ignore
    }
    return fallbackProbe(options);
  }
}

function fallbackProbe(options: WorkerProbeOptions): WorkerProbeResult {
  const result: WorkerProbeResult = { workerUnavailable: true };
  if (options.powPrefix && options.powDifficulty && options.powDifficulty > 0) {
    const pow = solvePow(
      options.powPrefix,
      options.powDifficulty,
      100_000,
      Math.max(500, (options.timeoutMs ?? 4000) - 250)
    );
    result.powNonce = pow.solution;
    result.powHash = pow.hash;
    result.powIterations = pow.iterations;
    result.powTimedOut = pow.timedOut;
  }
  return result;
}

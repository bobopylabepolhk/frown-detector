import type { BehavioralSnapshot, PointerSamplePoint } from './types.js';

const RING_CAPACITY = 48;

function variance(values: number[]): number {
  if (values.length < 2) return 0;
  let sum = 0;
  for (let i = 0; i < values.length; i++) sum += values[i]!;
  const mean = sum / values.length;
  let acc = 0;
  for (let i = 0; i < values.length; i++) {
    const d = values[i]! - mean;
    acc += d * d;
  }
  return acc / values.length;
}

function checkIsTrustedGetterIntegrity(): boolean {
  try {
    if (typeof Event === 'undefined' || !Event.prototype) return false;
    const desc = Object.getOwnPropertyDescriptor(Event.prototype, 'isTrusted');
    if (desc && typeof desc.get === 'function') {
      const src = Function.prototype.toString.call(desc.get);
      return !src.includes('[native code]');
    }
    return false;
  } catch {
    return false;
  }
}

function isIosMotionPermissionGated(): boolean {
  try {
    const dme = (globalThis as unknown as { DeviceMotionEvent?: { requestPermission?: unknown } })
      .DeviceMotionEvent;
    return typeof dme?.requestPermission === 'function';
  } catch {
    return false;
  }
}

/**
 * Fixed 48-sample circular behavioral ring-buffer collecting pointer kinematics,
 * scroll deltas, keystroke dwell/flight & paste ratios, touch radius, and iOS-safe DeviceMotion.
 */
export class BehavioralCollector {
  private readonly startMs: number;
  private readonly pointerRing: Array<PointerSamplePoint | undefined> = new Array(RING_CAPACITY);
  private pointerWriteIdx = 0;
  private pointerTotal = 0;

  private readonly scrollDeltas: number[] = [];
  private readonly scrollPauses: number[] = [];
  private lastScrollY = 0;
  private lastScrollTs = 0;
  private scrollEvents = 0;

  private readonly keyDownMap = new Map<string, number>();
  private readonly dwellTimes: number[] = [];
  private readonly flightTimes: number[] = [];
  private lastKeyUpTs = 0;
  private keystrokeCount = 0;

  private readonly filledFields = new Set<string>();
  private readonly pastedFields = new Set<string>();
  private autofillDetected = false;
  private focusEvents = 0;

  private untrustedEventDetected = false;
  private isTrustedGetterTampered = false;
  private pointerClickTeleport = false;
  private seenPointerTypes = new Set<string>();
  private touchTotal = 0;
  private touchZeroRadius = 0;
  private readonly motionMagnitudes: number[] = [];
  private readonly iosMotionGated: boolean;

  private readonly cleanups: Array<() => void> = [];

  constructor(nowFn: () => number = () => Date.now()) {
    this.startMs = nowFn();
    this.isTrustedGetterTampered = checkIsTrustedGetterIntegrity();
    this.iosMotionGated = isIosMotionPermissionGated();
    if (typeof window !== 'undefined' && typeof document !== 'undefined') {
      this.lastScrollY = window.scrollY || 0;
      this.attachListeners();
    }
  }

  private on(
    target: EventTarget,
    type: string,
    handler: EventListenerOrEventListenerObject,
    options?: AddEventListenerOptions
  ): void {
    try {
      target.addEventListener(type, handler, options);
      this.cleanups.push(() => {
        try {
          target.removeEventListener(type, handler, options);
        } catch {
          // ignore
        }
      });
    } catch {
      // ignore
    }
  }

  private recordPointerSample(x: number, y: number, t: number, type: 'mouse' | 'touch' | 'pen'): void {
    this.pointerRing[this.pointerWriteIdx] = { x, y, t, type };
    this.pointerWriteIdx = (this.pointerWriteIdx + 1) % RING_CAPACITY;
    if (this.pointerTotal < RING_CAPACITY) this.pointerTotal++;
    this.seenPointerTypes.add(type);
  }

  private trackTrust(ev: Event): void {
    if (ev && typeof ev.isTrusted === 'boolean' && ev.isTrusted === false) {
      this.untrustedEventDetected = true;
    }
  }

  private attachListeners(): void {
    const passive: AddEventListenerOptions = { passive: true, capture: true };

    this.on(
      document,
      'pointermove',
      (ev) => {
        const pe = ev as PointerEvent;
        const pType: 'mouse' | 'touch' | 'pen' =
          pe.pointerType === 'touch' ? 'touch' : pe.pointerType === 'pen' ? 'pen' : 'mouse';
        this.recordPointerSample(pe.clientX || 0, pe.clientY || 0, Date.now(), pType);
      },
      passive
    );

    this.on(
      document,
      'pointerdown',
      (ev) => {
        const pe = ev as PointerEvent;
        this.trackTrust(ev);
        const pType: 'mouse' | 'touch' | 'pen' =
          pe.pointerType === 'touch' ? 'touch' : pe.pointerType === 'pen' ? 'pen' : 'mouse';
        const now = Date.now();
        if (pType === 'mouse' && this.pointerTotal > 0) {
          const prevIdx = (this.pointerWriteIdx - 1 + RING_CAPACITY) % RING_CAPACITY;
          const prev = this.pointerRing[prevIdx];
          if (prev) {
            const dist = Math.hypot((pe.clientX || 0) - prev.x, (pe.clientY || 0) - prev.y);
            if (dist > 180 && now - prev.t > 200) {
              this.pointerClickTeleport = true;
            }
          }
        }
        this.recordPointerSample(pe.clientX || 0, pe.clientY || 0, now, pType);
      },
      passive
    );

    this.on(
      document,
      'click',
      (ev) => {
        this.trackTrust(ev);
      },
      passive
    );

    this.on(
      document,
      'touchstart',
      (ev) => {
        const te = ev as TouchEvent;
        this.seenPointerTypes.add('touch');
        if (te.touches && te.touches.length > 0) {
          for (let i = 0; i < te.touches.length; i++) {
            const t = te.touches[i]!;
            this.touchTotal++;
            const rx = t.radiusX ?? 0;
            const ry = t.radiusY ?? 0;
            if (rx === 0 && ry === 0) this.touchZeroRadius++;
          }
        }
      },
      passive
    );

    this.on(
      window,
      'scroll',
      () => {
        const now = Date.now();
        const y = window.scrollY || 0;
        const delta = Math.abs(y - this.lastScrollY);
        this.lastScrollY = y;
        this.scrollEvents++;
        if (this.scrollDeltas.length >= RING_CAPACITY) this.scrollDeltas.shift();
        this.scrollDeltas.push(delta);
        if (this.lastScrollTs > 0) {
          if (this.scrollPauses.length >= RING_CAPACITY) this.scrollPauses.shift();
          this.scrollPauses.push(now - this.lastScrollTs);
        }
        this.lastScrollTs = now;
      },
      passive
    );

    this.on(
      document,
      'focusin',
      () => {
        this.focusEvents++;
      },
      passive
    );

    this.on(
      document,
      'keydown',
      (ev) => {
        const ke = ev as KeyboardEvent;
        this.trackTrust(ev);
        const now = Date.now();
        const keyId = ke.code || ke.key || 'k';
        if (!this.keyDownMap.has(keyId) && this.keyDownMap.size >= RING_CAPACITY) {
          const oldest = this.keyDownMap.keys().next().value;
          if (oldest !== undefined) this.keyDownMap.delete(oldest);
        }
        this.keyDownMap.set(keyId, now);
        if (this.lastKeyUpTs > 0) {
          const flight = now - this.lastKeyUpTs;
          if (flight >= 0 && flight < 5000) {
            if (this.flightTimes.length >= RING_CAPACITY) this.flightTimes.shift();
            this.flightTimes.push(flight);
          }
        }
        this.keystrokeCount++;
      },
      passive
    );

    this.on(
      document,
      'keyup',
      (ev) => {
        const ke = ev as KeyboardEvent;
        const now = Date.now();
        const keyId = ke.code || ke.key || 'k';
        const downAt = this.keyDownMap.get(keyId);
        if (downAt !== undefined) {
          const dwell = now - downAt;
          if (dwell >= 0 && dwell < 2000) {
            if (this.dwellTimes.length >= RING_CAPACITY) this.dwellTimes.shift();
            this.dwellTimes.push(dwell);
          }
          this.keyDownMap.delete(keyId);
        }
        this.lastKeyUpTs = now;
      },
      passive
    );

    this.on(
      document,
      'input',
      (ev) => {
        this.trackTrust(ev);
        const ie = ev as InputEvent;
        const target = ev.target as HTMLInputElement | HTMLTextAreaElement | null;
        if (!target) return;
        const id = target.name || target.id || target.tagName;
        if (target.value && target.value.length > 0) {
          this.filledFields.add(id);
        }
        if (ie.inputType === 'insertFromPaste') {
          this.pastedFields.add(id);
        } else if (ie.inputType === 'insertReplacementText') {
          this.autofillDetected = true;
        } else if (this.keystrokeCount === 0 && (target.value?.length ?? 0) >= 3) {
          this.autofillDetected = true;
        }
      },
      passive
    );

    this.on(
      document,
      'paste',
      (ev) => {
        const target = ev.target as HTMLInputElement | HTMLTextAreaElement | null;
        if (target) {
          this.pastedFields.add(target.name || target.id || target.tagName);
        }
      },
      passive
    );

    // Only attach DeviceMotion if not permission-gated on iOS Safari.
    if (!this.iosMotionGated && typeof DeviceMotionEvent !== 'undefined') {
      this.on(
        window,
        'devicemotion',
        (ev) => {
          const me = ev as DeviceMotionEvent;
          const acc = me.accelerationIncludingGravity ?? me.acceleration;
          if (!acc) return;
          const mag = Math.hypot(acc.x ?? 0, acc.y ?? 0, acc.z ?? 0);
          if (this.motionMagnitudes.length >= RING_CAPACITY) this.motionMagnitudes.shift();
          this.motionMagnitudes.push(mag);
        },
        passive
      );
    }
  }

  getPointerSamples(): PointerSamplePoint[] {
    const out: PointerSamplePoint[] = [];
    const start = this.pointerTotal < RING_CAPACITY ? 0 : this.pointerWriteIdx;
    for (let i = 0; i < this.pointerTotal; i++) {
      const sample = this.pointerRing[(start + i) % RING_CAPACITY];
      if (sample) out.push(sample);
    }
    return out;
  }

  getSnapshot(nowMs = Date.now()): BehavioralSnapshot {
    const isTouchOnly =
      this.seenPointerTypes.size > 0 &&
      this.seenPointerTypes.has('touch') &&
      !this.seenPointerTypes.has('mouse');

    return {
      elapsedMs: Math.max(0, nowMs - this.startMs),
      focusEvents: this.focusEvents,
      autofillDetected: this.autofillDetected,
      untrustedEventDetected: this.untrustedEventDetected,
      isTrustedGetterTampered: this.isTrustedGetterTampered,
      pointerSamples: this.getPointerSamples(),
      pointerClickTeleport: isTouchOnly ? false : this.pointerClickTeleport,
      scrollEvents: this.scrollEvents,
      scrollDeltaVariance: this.scrollEvents >= 3 ? variance(this.scrollDeltas) : 0,
      scrollPauseVariance: this.scrollEvents >= 3 ? variance(this.scrollPauses) : 0,
      keystrokeCount: this.keystrokeCount,
      keystrokeDwellVariance: variance(this.dwellTimes),
      keystrokeFlightVariance: variance(this.flightTimes),
      pasteFieldCount: this.pastedFields.size,
      totalFilledFields: this.filledFields.size,
      touchRadiusZeroRatio:
        this.touchTotal > 0 ? this.touchZeroRadius / this.touchTotal : undefined,
      deviceMotionVariance:
        !this.iosMotionGated && this.motionMagnitudes.length >= 2
          ? variance(this.motionMagnitudes)
          : undefined,
      iosMotionPermissionGated: this.iosMotionGated,
      isTouchOnly,
    };
  }

  destroy(): void {
    while (this.cleanups.length > 0) {
      this.cleanups.pop()?.();
    }
  }
}

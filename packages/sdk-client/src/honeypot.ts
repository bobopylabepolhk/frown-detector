import type { HiddenLinkTrapConfig, HoneypotHandle, MountHoneypotOptions } from './types.js';

const MOUNTED_ATTR = 'data-fd-hp-mounted';
const PAID_UTM_MEDIUMS = new Set(['rsya', 'cpc', 'yan']);
const mountedHandles = new WeakMap<HTMLFormElement, HoneypotHandle>();

/**
 * Returns true when URL search params indicate paid ad attribution (`yclid`, `gclid`,
 * or `utm_medium` in `['rsya', 'cpc', 'yan']`).
 */
export function hasPaidAttribution(search?: string): boolean {
  try {
    const raw =
      typeof search === 'string'
        ? search
        : typeof location !== 'undefined' && typeof location.search === 'string'
          ? location.search
          : '';
    if (!raw) return false;
    const params = new URLSearchParams(raw);
    for (const [rawKey, rawVal] of params.entries()) {
      const key = rawKey.trim().toLowerCase();
      if ((key === 'yclid' || key === 'gclid') && rawVal.trim().length > 0) {
        return true;
      }
      if (key === 'utm_medium' && PAID_UTM_MEDIUMS.has(rawVal.trim().toLowerCase())) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}

function resolveHiddenLinkTrap(options: MountHoneypotOptions): {
  shouldMount: boolean;
  text: string;
} {
  const raw = options.hiddenLinkTrap;
  if (!raw) return { shouldMount: false, text: '' };

  const cfg: HiddenLinkTrapConfig = typeof raw === 'object' ? raw : { enabled: true };
  if (cfg.enabled === false) return { shouldMount: false, text: '' };

  const onlyOnPaid = options.onlyOnPaidAttribution ?? cfg.onlyOnPaidAttribution ?? true;
  if (onlyOnPaid && !hasPaidAttribution()) {
    return { shouldMount: false, text: '' };
  }

  return {
    shouldMount: true,
    text: typeof cfg.text === 'string' ? cfg.text : '',
  };
}

function randomToken(len = 8): string {
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let out = '';
  try {
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      const bytes = new Uint8Array(len);
      crypto.getRandomValues(bytes);
      for (let i = 0; i < len; i++) out += chars[bytes[i]! % chars.length];
      return out;
    }
  } catch {
    // fallback
  }
  for (let i = 0; i < len; i++) out += chars[Math.floor(Math.random() * chars.length)];
  return out;
}

/**
 * Mounts an autofill-safe randomized honeypot field (`fd_hp_<rand>`) inside a form element,
 * plus an optional hidden-link trap reproducing the Tilda CPA bot trap defense.
 */
export function mountHoneypot(
  formEl: HTMLFormElement,
  options: MountHoneypotOptions = {}
): HoneypotHandle | null {
  if (typeof document === 'undefined' || !formEl || typeof formEl.appendChild !== 'function') {
    return null;
  }

  // Prevent duplicate injection on the same form and return canonical handle.
  if (formEl.getAttribute(MOUNTED_ATTR) === '1') {
    const canonical = mountedHandles.get(formEl);
    if (canonical) return canonical;
    const existingInput = formEl.querySelector<HTMLInputElement>('input[data-fd-hp="1"]');
    if (existingInput) {
      return {
        fieldName: existingInput.name,
        isTriggered: () => existingInput.value.trim().length > 0,
        isTrapClicked: () => formEl.getAttribute('data-fd-trap-hit') === '1',
        getValue: () => existingInput.value,
        destroy: () => {
          existingInput.closest('[data-fd-hp-wrap="1"]')?.remove();
          formEl.removeAttribute(MOUNTED_ATTR);
          formEl.removeAttribute('data-fd-trap-hit');
          mountedHandles.delete(formEl);
        },
      };
    }
  }

  const fieldName = `fd_hp_${randomToken(10)}`;
  const wrap = document.createElement('div');
  wrap.setAttribute('aria-hidden', 'true');
  wrap.setAttribute('hidden', '');
  wrap.setAttribute('inert', '');
  wrap.setAttribute('data-fd-hp-wrap', '1');
  wrap.style.display = 'none';
  wrap.style.position = 'absolute';
  wrap.style.left = '-9999px';
  wrap.style.top = '-9999px';
  wrap.style.width = '1px';
  wrap.style.height = '1px';
  wrap.style.overflow = 'hidden';
  wrap.style.opacity = '0';
  wrap.style.pointerEvents = 'none';

  const input = document.createElement('input');
  input.type = 'text';
  input.name = fieldName;
  input.setAttribute('data-fd-hp', '1');
  input.setAttribute('aria-hidden', 'true');
  input.setAttribute('tabindex', '-1');
  input.setAttribute('autocomplete', 'off');
  input.setAttribute('autocorrect', 'off');
  input.setAttribute('autocapitalize', 'off');
  input.setAttribute('spellcheck', 'false');
  input.value = '';

  let trapClicked = false;
  const onInput = () => {
    if (input.value.trim().length > 0) {
      options.onTriggered?.('input');
    }
  };
  input.addEventListener('input', onInput);
  wrap.appendChild(input);

  let trapLink: HTMLAnchorElement | null = null;
  const onTrapClick = (ev: Event) => {
    ev.preventDefault();
    ev.stopPropagation();
    trapClicked = true;
    formEl.setAttribute('data-fd-trap-hit', '1');
    options.onTriggered?.('link_trap');
  };

  const trapConfig = resolveHiddenLinkTrap(options);
  if (trapConfig.shouldMount) {
    trapLink = document.createElement('a');
    trapLink.href = '#fd-action-verify';
    trapLink.setAttribute('aria-hidden', 'true');
    trapLink.setAttribute('tabindex', '-1');
    trapLink.setAttribute('data-fd-trap', '1');
    trapLink.textContent = trapConfig.text;
    trapLink.addEventListener('click', onTrapClick);
    wrap.appendChild(trapLink);
  }

  formEl.setAttribute(MOUNTED_ATTR, '1');
  formEl.appendChild(wrap);

  const handle: HoneypotHandle = {
    fieldName,
    isTriggered: () => input.value.trim().length > 0,
    isTrapClicked: () => trapClicked || formEl.getAttribute('data-fd-trap-hit') === '1',
    getValue: () => input.value,
    destroy: () => {
      input.removeEventListener('input', onInput);
      trapLink?.removeEventListener('click', onTrapClick);
      wrap.parentNode?.removeChild(wrap);
      formEl.removeAttribute(MOUNTED_ATTR);
      formEl.removeAttribute('data-fd-trap-hit');
      mountedHandles.delete(formEl);
    },
  };
  mountedHandles.set(formEl, handle);
  return handle;
}

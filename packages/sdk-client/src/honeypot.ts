import type { HoneypotHandle, MountHoneypotOptions } from './types.js';

const MOUNTED_ATTR = 'data-fd-hp-mounted';
const mountedHandles = new WeakMap<HTMLFormElement, HoneypotHandle>();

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
  wrap.setAttribute('data-fd-hp-wrap', '1');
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

  if (options.hiddenLinkTrap) {
    trapLink = document.createElement('a');
    trapLink.href = '#fd-action-verify';
    trapLink.setAttribute('aria-hidden', 'true');
    trapLink.setAttribute('tabindex', '-1');
    trapLink.setAttribute('data-fd-trap', '1');
    trapLink.textContent = 'Continue';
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

// Safe text-only Shadowban & Step-Up UI mount helpers (strictly zero innerHTML sinks!).

import type { ChallengeDirective } from './types.js';

export interface MountedUiHandle {
  readonly element: HTMLElement;
  destroy(): void;
}

function applyBoxStyles(el: HTMLElement, accentColor: string): void {
  el.style.position = 'fixed';
  el.style.right = '16px';
  el.style.bottom = '16px';
  el.style.zIndex = '2147483000';
  el.style.maxWidth = '360px';
  el.style.padding = '16px 18px';
  el.style.borderRadius = '10px';
  el.style.backgroundColor = '#111827';
  el.style.color = '#f9fafb';
  el.style.border = `1px solid ${accentColor}`;
  el.style.boxShadow = '0 10px 25px rgba(0,0,0,0.3)';
  el.style.fontFamily = 'system-ui, -apple-system, sans-serif';
  el.style.fontSize = '14px';
  el.style.lineHeight = '1.45';
}

/**
 * Displays a neutral shadowban acknowledgement banner using ONLY `textContent`.
 * Never uses `innerHTML`, `outerHTML`, or untrusted HTML strings.
 */
export function mountShadowbanNotice(
  message = 'Спасибо! Заявка принята.',
  container?: HTMLElement
): MountedUiHandle | null {
  if (typeof document === 'undefined') return null;
  const root = container ?? document.body;
  if (!root) return null;

  const box = document.createElement('div');
  box.setAttribute('role', 'status');
  box.setAttribute('aria-live', 'polite');
  box.setAttribute('data-fd-ui', 'shadowban');
  applyBoxStyles(box, '#374151');

  const text = document.createElement('p');
  text.style.margin = '0';
  text.textContent =
    typeof message === 'string' && message.length > 0 ? message : 'Спасибо! Заявка принята.';
  box.appendChild(text);

  root.appendChild(box);
  return {
    element: box,
    destroy: () => {
      box.parentNode?.removeChild(box);
    },
  };
}

/**
 * Mounts a safe text-only Step-Up verification dialog with an optional sanitized deep-link URL.
 * Zero `innerHTML` usage.
 */
export function mountStepUpNotice(
  spec: ChallengeDirective,
  options: {
    title?: string;
    description?: string;
    actionLabel?: string;
    onCancel?: () => void;
    container?: HTMLElement;
  } = {}
): MountedUiHandle | null {
  if (typeof document === 'undefined') return null;
  const root = options.container ?? document.body;
  if (!root) return null;

  const box = document.createElement('div');
  box.setAttribute('role', 'dialog');
  box.setAttribute('aria-modal', 'false');
  box.setAttribute('data-fd-ui', 'stepup');
  box.setAttribute('data-fd-provider', String(spec.provider));
  applyBoxStyles(box, '#3b82f6');

  const titleEl = document.createElement('div');
  titleEl.style.fontWeight = '600';
  titleEl.style.marginBottom = '6px';
  titleEl.textContent = options.title ?? 'Подтвердите, что вы человек';
  box.appendChild(titleEl);

  const descEl = document.createElement('p');
  descEl.style.margin = '0 0 12px 0';
  descEl.style.color = '#d1d5db';
  const defaultDesc =
    spec.provider === 'telegram_deeplink'
      ? 'Перейдите в Telegram-бот для быстрого подтверждения заявки.'
      : 'Для завершения отправки требуется дополнительная проверка.';
  descEl.textContent = options.description ?? defaultDesc;
  box.appendChild(descEl);

  const actions = document.createElement('div');
  actions.style.display = 'flex';
  actions.style.gap = '8px';
  actions.style.alignItems = 'center';

  // Only allow safe https:// links from uiPayload.deepLinkUrl
  const rawUrl = spec.uiPayload?.['deepLinkUrl'];
  if (typeof rawUrl === 'string') {
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol === 'https:') {
        const link = document.createElement('a');
        link.href = parsed.toString();
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = options.actionLabel ?? 'Подтвердить';
        link.style.padding = '7px 12px';
        link.style.borderRadius = '6px';
        link.style.backgroundColor = '#2563eb';
        link.style.color = '#ffffff';
        link.style.textDecoration = 'none';
        link.style.fontWeight = '500';
        actions.appendChild(link);
      }
    } catch {
      // Ignore invalid URL safely
    }
  }

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.textContent = 'Закрыть';
  closeBtn.style.padding = '7px 12px';
  closeBtn.style.borderRadius = '6px';
  closeBtn.style.backgroundColor = '#374151';
  closeBtn.style.color = '#f9fafb';
  closeBtn.style.border = 'none';
  closeBtn.style.cursor = 'pointer';

  const destroy = () => {
    closeBtn.removeEventListener('click', onClose);
    box.parentNode?.removeChild(box);
  };
  const onClose = () => {
    destroy();
    options.onCancel?.();
  };
  closeBtn.addEventListener('click', onClose);
  actions.appendChild(closeBtn);
  box.appendChild(actions);

  root.appendChild(box);
  return { element: box, destroy };
}

// ---------------------------------------------------------------------------
// White-Label Agency Theme Sanitizer
// Prevents CSS injection & javascript:/data: URL XSS in agency branding.
// ---------------------------------------------------------------------------

const HEX_COLOR_RE = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/;
const SAFE_RELATIVE_PATH_RE = /^\/(?!\/)[a-zA-Z0-9._\-/]+$/;
const SAFE_DOMAIN_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$/;

export const DEFAULT_BRAND_ACCENT = '#0f62fe';

export function sanitizeBrandColor(raw: unknown, fallback = DEFAULT_BRAND_ACCENT): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  return HEX_COLOR_RE.test(trimmed) ? trimmed : fallback;
}

export function sanitizeLogoUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) return null;

  if (SAFE_RELATIVE_PATH_RE.test(trimmed)) {
    const segments = trimmed.split('/');
    if (segments.includes('..') || segments.includes('.')) {
      return null;
    }
    try {
      const decoded = decodeURIComponent(trimmed);
      if (decoded.includes('..') || decoded.includes('\\')) {
        return null;
      }
    } catch {
      return null;
    }
    return trimmed;
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' && !parsed.username && !parsed.password) {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function sanitizeBrandDomain(raw: unknown, fallback = 'admin.local'): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim().toLowerCase().slice(0, 253);
  if (!trimmed || trimmed.includes('..') || !SAFE_DOMAIN_RE.test(trimmed)) {
    return fallback;
  }
  return trimmed;
}

export function sanitizeBrandName(raw: unknown, fallback = 'Frown Detector Agency'): string {
  if (typeof raw !== 'string') return fallback;
  const cleaned = raw.trim().slice(0, 80);
  return cleaned.length > 0 ? cleaned : fallback;
}

export function hexToRgba(hex: string, alpha: number): string {
  const safe = sanitizeBrandColor(hex);
  const full =
    safe.length === 4
      ? `#${safe[1]}${safe[1]}${safe[2]}${safe[2]}${safe[3]}${safe[3]}`
      : safe;
  const r = parseInt(full.slice(1, 3), 16);
  const g = parseInt(full.slice(3, 5), 16);
  const b = parseInt(full.slice(5, 7), 16);
  const a = Number.isFinite(alpha) ? Math.min(1, Math.max(0, alpha)) : 0.12;
  return `rgba(${r}, ${g}, ${b}, ${a})`;
}

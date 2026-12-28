import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import fs from 'node:fs';
import path from 'node:path';
import type { HourlyRoiBucket } from '@frown-detector/shared-types';
import {
  DEFAULT_BRAND_ACCENT,
  hexToRgba,
  sanitizeBrandColor,
  sanitizeBrandName,
  sanitizeLogoUrl,
} from '@/lib/theme';
import {
  calculateSavedBudgetRub,
  computeRoiSummary,
  formatCompactNumber,
  formatRub,
  safePercent,
  sanitizeFiniteNumber,
  sanitizeNonNegative,
} from '@/lib/roi';
import {
  AdminApiError,
  createAdminApiClient,
  createMockAdminApi,
  type AdminApiClient,
  type ClientRoiData,
} from '@/lib/api-client';
import { AdminProvider, useAdmin } from '@/components/AdminContext';
import { ClientRoiDashboard } from '@/components/ClientRoiDashboard';
import { IntegrationsHub } from '@/components/IntegrationsHub';

describe('White-Label Theme Sanitization & 152-FZ Origin Safety', () => {
  it('blocks CSS injection in accent color and allows valid #RGB / #RRGGBB', () => {
    expect(sanitizeBrandColor('red; background:url(javascript:alert(1))')).toBe(DEFAULT_BRAND_ACCENT);
    expect(sanitizeBrandColor('#fff; expression(alert(1))')).toBe(DEFAULT_BRAND_ACCENT);
    expect(sanitizeBrandColor('rgb(0,0,0)')).toBe(DEFAULT_BRAND_ACCENT);
    expect(sanitizeBrandColor('#12345678')).toBe(DEFAULT_BRAND_ACCENT);
    expect(sanitizeBrandColor('#abc')).toBe('#abc');
    expect(sanitizeBrandColor('#0F62FE')).toBe('#0F62FE');
    expect(hexToRgba('#0f6', 0.25)).toBe('rgba(0, 255, 102, 0.25)');
    expect(hexToRgba('invalid', NaN)).toBe('rgba(15, 98, 254, 0.12)');
  });

  it('blocks javascript:, data:, protocol-relative //, and oversized brandLogoUrl', () => {
    expect(sanitizeLogoUrl('javascript:alert(1)')).toBeNull();
    expect(sanitizeLogoUrl('JAVASCRIPT:alert(1)')).toBeNull();
    expect(sanitizeLogoUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(sanitizeLogoUrl('data:image/svg+xml,<svg onload=alert(1)>')).toBeNull();
    expect(sanitizeLogoUrl('//evil.example/x.png')).toBeNull();
    expect(sanitizeLogoUrl(`https://example.ru/${'a'.repeat(520)}.png`)).toBeNull();
    expect(sanitizeLogoUrl('/logos/agency.png')).toBe('/logos/agency.png');
    expect(sanitizeLogoUrl('https://cdn.agency.ru/logo.png')).toBe('https://cdn.agency.ru/logo.png');
  });

  it('SECURITY: sanitizeLogoUrl should reject insecure http:// logo URLs (mixed-content / MITM risk)', () => {
    expect(sanitizeLogoUrl('http://evil.example/logo.png')).toBeNull();
  });

  it('SECURITY: sanitizeLogoUrl should reject path traversal relative paths (/../../secret)', () => {
    expect(sanitizeLogoUrl('/../../etc/passwd')).toBeNull();
  });

  it('sanitizes brand name fallbacks and truncation', () => {
    expect(sanitizeBrandName('   ')).toBe('Frown Detector Agency');
    expect(sanitizeBrandName(null)).toBe('Frown Detector Agency');
    expect(sanitizeBrandName('A'.repeat(120)).length).toBe(80);
  });
});

describe('ROI Calculator Numeric Edge Cases', () => {
  it('handles zero, negative, NaN, Infinity, -Infinity, and div-by-zero safely', () => {
    expect(sanitizeFiniteNumber(NaN)).toBe(0);
    expect(sanitizeFiniteNumber(Infinity)).toBe(0);
    expect(sanitizeFiniteNumber(-Infinity)).toBe(0);
    expect(sanitizeNonNegative(-500)).toBe(0);
    expect(calculateSavedBudgetRub(250, 0)).toBe(0);
    expect(calculateSavedBudgetRub(NaN, 5000)).toBe(0);
    expect(calculateSavedBudgetRub(-10, 5000)).toBe(0);
    expect(calculateSavedBudgetRub(10, -5000)).toBe(0);
    expect(safePercent(0, 0)).toBe(0);
    expect(safePercent(5, 0)).toBe(0);
    expect(safePercent(NaN, 100)).toBe(0);
    expect(calculateSavedBudgetRub(1e9, 1e9)).toBe(1_000_000_000_000);
    expect(computeRoiSummary([], 4500).estimatedSavedRub).toBe(0);
    expect(formatRub(0).replace(/\s+/g, ' ')).toBe('0 ₽');
    expect(formatRub(NaN).replace(/\s+/g, ' ')).toBe('0 ₽');
  });

  it('counts shadowban + tarpit as saved budget and excludes quarantine_crm', () => {
    const buckets: HourlyRoiBucket[] = [
      { tenantId: 't', projectId: 'p', hour: 'h', verdict: 'shadowban', utmMedium: 'rsya', events: 3, savedRub: 15000, pixelsAllowed: 0, pixelsBlocked: 3 },
      { tenantId: 't', projectId: 'p', hour: 'h', verdict: 'tarpit', utmMedium: 'cpc', events: 2, savedRub: 10000, pixelsAllowed: 0, pixelsBlocked: 2 },
      { tenantId: 't', projectId: 'p', hour: 'h', verdict: 'quarantine_crm', utmMedium: 'rsya', events: 4, savedRub: 0, pixelsAllowed: 0, pixelsBlocked: 4 },
      { tenantId: 't', projectId: 'p', hour: 'h', verdict: 'allow', utmMedium: 'direct', events: 11, savedRub: 0, pixelsAllowed: 11, pixelsBlocked: 0 },
    ];
    const s = computeRoiSummary(buckets, 5000);
    expect(s.blockedCount).toBe(5);
    expect(s.quarantinedCount).toBe(4);
    expect(s.estimatedSavedRub).toBe(25000);
    expect(s.totalEvents).toBe(20);
    expect(s.fraudRatePct).toBe(25);
  });

  it('BUG: channel savedRub sum fails to reconcile with summary.estimatedSavedRub for fractional avg_cpa_rub', () => {
    const buckets: HourlyRoiBucket[] = [
      { tenantId: 't', projectId: 'p', hour: 'h', verdict: 'shadowban', utmMedium: 'rsya', events: 1, savedRub: 0, pixelsAllowed: 0, pixelsBlocked: 1 },
      { tenantId: 't', projectId: 'p', hour: 'h', verdict: 'shadowban', utmMedium: 'cpc', events: 1, savedRub: 0, pixelsAllowed: 0, pixelsBlocked: 1 },
    ];
    const s = computeRoiSummary(buckets, 0.6);
    const channelSum = s.byChannel.reduce((acc, c) => acc + c.savedRub, 0);
    expect(channelSum).toBe(s.estimatedSavedRub);
  });

  it('BUG: formatCompactNumber prints "1000" / "1 000K" at rounding boundaries instead of "1K" / "1M"', () => {
    expect(formatCompactNumber(999.6).replace(/\s+/g, ' ')).toBe('1K');
    expect(formatCompactNumber(999_999.6).replace(/\s+/g, ' ')).toBe('1M');
  });

  it('BUG: unknown verdict increments channel total without incrementing summary.totalEvents', () => {
    const buckets = [
      { tenantId: 't', projectId: 'p', hour: 'h', verdict: 'unknown_future_verdict' as never, utmMedium: 'rsya', events: 5, savedRub: 0, pixelsAllowed: 0, pixelsBlocked: 5 },
    ];
    const s = computeRoiSummary(buckets, 1000);
    const channelTotalSum = s.byChannel.reduce((acc, c) => acc + c.total, 0);
    expect(channelTotalSum).toBe(s.totalEvents);
  });

  it('BUG: classifyChannel misclassifies "not_rsya" as RSYA and "research" as Search via substring match', () => {
    const buckets: HourlyRoiBucket[] = [
      { tenantId: 't', projectId: 'p', hour: 'h', verdict: 'allow', utmMedium: 'not_rsya', events: 10, savedRub: 0, pixelsAllowed: 10, pixelsBlocked: 0 },
      { tenantId: 't', projectId: 'p', hour: 'h', verdict: 'allow', utmMedium: 'research', events: 7, savedRub: 0, pixelsAllowed: 7, pixelsBlocked: 0 },
    ];
    const s = computeRoiSummary(buckets, 1000);
    expect(s.byChannel.find((c) => c.channel === 'other')?.total).toBe(17);
  });

  it('BUG: Number.MAX_SAFE_INTEGER is silently clamped to 1T ₽ in calculateSavedBudgetRub', () => {
    const res = calculateSavedBudgetRub(1, Number.MAX_SAFE_INTEGER);
    expect(res).toBe(Number.MAX_SAFE_INTEGER);
  });
});

describe('API Client Error Handling & Async Race Conditions', () => {
  it('throws AdminApiError with correct status, code, retryable flag for 401/403/404/429/500/503 and network failure', async () => {
    for (const [status, retryable] of [
      [401, false],
      [403, false],
      [404, false],
      [429, true],
      [500, true],
      [503, true],
    ] as const) {
      const fetchMock = vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ message: `Err ${status}` }), {
          status,
          headers: { 'Content-Type': 'application/json' },
        })
      );
      const client = createAdminApiClient({
        baseUrl: 'https://api.example.ru/',
        authToken: 'tok_secret_123',
        fetchImpl: fetchMock as unknown as typeof fetch,
      });

      await expect(client.getPortfolioOverview()).rejects.toMatchObject({
        name: 'AdminApiError',
        status,
        code: `HTTP_${status}`,
        retryable,
      });
      const lastCall = fetchMock.mock.calls[0];
      expect(lastCall[0]).toBe('https://api.example.ru/v1/admin/portfolio');
      expect((lastCall[1].headers as Record<string, string>).Authorization).toBe('Bearer tok_secret_123');
      expect(lastCall[1].cache).toBe('no-store');
    }

    const netClient = createAdminApiClient({
      fetchImpl: vi.fn().mockRejectedValue(new TypeError('Failed to fetch')) as unknown as typeof fetch,
    });
    await expect(netClient.getPortfolioOverview()).rejects.toMatchObject({
      status: 0,
      code: 'NETWORK_ERROR',
      retryable: true,
    });
  });

  it('converts HTTP 404 in getForensicsDetail into null', async () => {
    const client = createAdminApiClient({
      fetchImpl: vi.fn().mockResolvedValue(new Response('Not found', { status: 404 })) as unknown as typeof fetch,
    });
    expect(await client.getForensicsDetail('fd_dec_missing')).toBeNull();
  });

  it('BUG: malformed JSON on HTTP 200 throws raw SyntaxError instead of AdminApiError', async () => {
    const client = createAdminApiClient({
      fetchImpl: vi.fn().mockResolvedValue(
        new Response('<html>502 Bad Gateway</html>', {
          status: 200,
          headers: { 'Content-Type': 'text/html' },
        })
      ) as unknown as typeof fetch,
    });
    await expect(client.getPortfolioOverview()).rejects.toBeInstanceOf(AdminApiError);
  });

  it('BUG: validateFlowRemote trusts malformed HTTP 200 {} response without checking issues array', async () => {
    const client = createAdminApiClient({
      fetchImpl: vi.fn().mockResolvedValue(
        new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })
      ) as unknown as typeof fetch,
    });
    const res = await client.validateFlowRemote({
      schemaVersion: '1.0',
      flowId: 'x',
      version: 1,
      name: 'x',
      entryNodeId: 't',
      maxSteps: 10,
      nodes: [],
      edges: [],
    });
    expect(Array.isArray(res.issues)).toBe(true);
  });

  it('BUG: mock API silently leaks tenants[0] (MSK Dental Clinic) for unknown tenantId in getClientRoi & getIntegrationsSummary', async () => {
    const mock = createMockAdminApi();
    await expect(mock.getClientRoi('tnt_nonexistent_attacker')).rejects.toThrow();
    await expect(mock.getIntegrationsSummary('tnt_nonexistent_attacker')).rejects.toThrow();
  });

  it('BUG: ClientRoiDashboard race condition — slow response from previous tenant overwrites fresh tenant ROI!', async () => {
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    let resolveOld!: (d: ClientRoiData) => void;
    const clinicRoi = await base.getClientRoi('tnt_clinic_msk', 7);
    const autoRoi = await base.getClientRoi('tnt_auto_spb', 7);

    const api: AdminApiClient = {
      ...base,
      getClientRoi: (tid) => {
        if (tid === 'tnt_clinic_msk') {
          return new Promise((res) => {
            resolveOld = res;
          });
        }
        return Promise.resolve(autoRoi);
      },
    };

    function Switcher() {
      const { setActiveTenantId } = useAdmin();
      return (
        <button type="button" onClick={() => setActiveTenantId('tnt_auto_spb')}>
          Go Auto SPB
        </button>
      );
    }

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <Switcher />
        <ClientRoiDashboard />
      </AdminProvider>
    );

    // Switch immediately to Auto SPB before Clinic MSK finishes loading
    fireEvent.click(screen.getByRole('button', { name: 'Go Auto SPB' }));
    await screen.findByText(/Auto Dealer SPB — ROI & Saved Budget/);
    const autoSaved = screen.getByTestId('roi-saved-budget').textContent;

    // Now Clinic MSK's stale response arrives
    resolveOld({ ...clinicRoi, avgCpaRub: 99999 });
    await new Promise((r) => setTimeout(r, 30));

    // Must still display Auto Dealer SPB's saved budget, NOT stale MSK Clinic data!
    expect(screen.getByTestId('roi-saved-budget').textContent).toBe(autoSaved);
  });

  it('ClientRoiDashboard recovers cleanly via Retry button after HTTP 500 error', async () => {
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    const orig = base.getClientRoi.bind(base);
    let fail = true;

    const api: AdminApiClient = {
      ...base,
      getClientRoi: (tid, days) => {
        if (fail) {
          fail = false;
          return Promise.reject(new AdminApiError('API 500: boom', { status: 500 }));
        }
        return orig(tid, days);
      },
    };

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <ClientRoiDashboard />
      </AdminProvider>
    );

    expect(await screen.findByRole('alert')).toHaveTextContent('API 500: boom');
    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));
    await waitFor(() => {
      expect(screen.getByTestId('roi-saved-budget')).toBeInTheDocument();
    });
  });

  it('BUG: IntegrationsHub reports false-positive "Copied" when navigator.clipboard is undefined', async () => {
    const origClipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true });
    try {
      const base = createMockAdminApi();
      const session = await base.getSessionContext();

      render(
        <AdminProvider apiClient={base} initialSession={session}>
          <IntegrationsHub />
        </AdminProvider>
      );

      const copyBtn = await screen.findByRole('button', { name: /Copy \.env/i });
      fireEvent.click(copyBtn);
      await new Promise((r) => setTimeout(r, 20));
      expect(screen.queryByRole('button', { name: /^Copied$/i })).not.toBeInTheDocument();
    } finally {
      if (origClipboard) {
        Object.defineProperty(navigator, 'clipboard', origClipboard);
      }
    }
  });
});

describe('152-FZ Zero Foreign Dependency Check', () => {
  it('contains zero foreign CDN, font, or analytics URLs across apps/admin/src/', () => {
    const srcDir = path.resolve(__dirname, '..');
    const badPatterns = /fonts\.googleapis\.com|fonts\.gstatic\.com|googletagmanager\.com|google-analytics\.com|cloudflare\.com|cdnjs\.cloudflare|vercel\.app|unpkg\.com|jsdelivr\.net|sentry\.io|intercom\.io|mixpanel\.com|amplitude\.com/i;
    const violations: string[] = [];

    const walk = (dir: string) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, e.name);
        if (e.isDirectory()) {
          if (e.name === '__tests__') continue;
          walk(full);
        } else if (/\.(ts|tsx|css|mjs)$/.test(e.name)) {
          const content = fs.readFileSync(full, 'utf8');
          if (badPatterns.test(content)) violations.push(path.relative(srcDir, full));
        }
      }
    };
    walk(srcDir);
    expect(violations).toEqual([]);
  });
});

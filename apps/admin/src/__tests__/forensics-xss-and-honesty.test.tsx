import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import fs from 'node:fs';
import path from 'node:path';
import type { DecisionRecord } from '@frown-detector/shared-types';
import { createMockAdminApi, type AdminApiClient, type ForensicsDetail } from '@/lib/api-client';
import { AdminProvider } from '@/components/AdminContext';
import { ForensicsInspector } from '@/components/ForensicsInspector';

function collectFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectFiles(full));
    else if (/\.(ts|tsx|css|mjs)$/.test(entry.name) && !full.includes('__tests__')) out.push(full);
  }
  return out;
}

describe('Forensics Inspector XSS Security & Honesty', () => {
  it('static audit: zero dangerouslySetInnerHTML, innerHTML, outerHTML, eval, new Function, or document.write in apps/admin/src/', () => {
    const srcDir = path.resolve(__dirname, '..');
    const files = collectFiles(srcDir);
    expect(files.length).toBeGreaterThan(10);
    const forbidden = /dangerouslySetInnerHTML|\binnerHTML\b|\bouterHTML\b|\beval\s*\(|new\s+Function\s*\(|document\.write\s*\(/;
    const hits: string[] = [];
    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      if (forbidden.test(content)) hits.push(path.relative(srcDir, file));
    }
    expect(hits).toEqual([]);
  });

  it('renders XSS payloads in decisionId, reasonCodes, coverageGaps, executedNodeIds, signalId, metaJson, and ja4Observed as plain text with zero injected DOM elements', async () => {
    const xssImg = '<img src=x onerror=alert(1)>';
    const xssScript = '<script>alert(1)</script>';
    const xssJs = 'javascript:alert(1)';

    const base = createMockAdminApi();
    const session = await base.getSessionContext();

    const evilDecision: DecisionRecord = {
      ts: '2026-12-26T22:00:00Z',
      agencyId: session.agency.id,
      tenantId: 'tnt_clinic_msk',
      projectId: 'prj_clinic_msk',
      decisionId: `fd_dec_${xssImg}`,
      deviceId: `fd_did_${xssScript}`,
      clusterId: `fd_cls_${xssJs}`,
      triggerType: 'form_submit',
      flowVersionId: `fv_${xssImg}`,
      isShadowEval: false,
      verdict: 'quarantine_crm',
      allowPixel: false,
      riskScore: 88,
      confidence: 0.77,
      reasonCodes: [xssImg, xssScript, xssJs],
      coverageGaps: [xssImg, xssScript],
      executedNodeIds: [xssImg, xssJs],
      asn: 49505,
      asnType: 'datacenter',
      geoCc: 'RU',
      geoRegion: 'MOW',
      ja4Family: xssScript,
      tcpRttUs: 50000,
      tlsRttUs: 120000,
      utmSource: 'yandex',
      utmMedium: 'rsya',
      utmCampaignHash: 'abc',
      placementHash: 'def',
      phoneHmacShort: '123',
      estSavedRub: 0,
      latencyMs: 12,
      humanLabel: 'unlabeled',
    };

    const evilDetail: ForensicsDetail = {
      decision: evilDecision,
      signals: [
        {
          ts: '2026-12-26T22:00:00Z',
          tenantId: 'tnt_clinic_msk',
          projectId: 'prj_clinic_msk',
          decisionId: evilDecision.decisionId,
          signalId: `NET_${xssImg}`,
          triggered: true,
          scoreDelta: 40,
          metaJson: `{"evil":"${xssScript}","url":"${xssJs}"}`,
        },
      ],
      ja4Observed: xssScript,
      h2Observed: xssImg,
      workerDiffSummary: xssImg,
      subnetPrefixLabel: xssScript,
    };

    const api: AdminApiClient = {
      ...base,
      searchForensics: async () => [evilDecision],
      getForensicsDetail: async () => evilDetail,
    };

    const { container } = render(
      <AdminProvider apiClient={api} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    await screen.findByTestId('coverage-gaps-panel');

    // Assert zero injected <script> or <img> elements anywhere
    expect(container.querySelectorAll('script')).toHaveLength(0);
    expect(container.querySelectorAll('img')).toHaveLength(0);
    expect(container.querySelectorAll('a[href^="javascript:"]')).toHaveLength(0);

    // Assert payloads appear as harmless literal escaped text
    expect(container.textContent).toContain(xssImg);
    expect(container.textContent).toContain(xssScript);
    expect(container.textContent).toContain(xssJs);
  });

  it('always displays coverageGaps[] panel for both populated and empty arrays', async () => {
    const base = createMockAdminApi();
    const session = await base.getSessionContext();

    render(
      <AdminProvider apiClient={base} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    const panel = await screen.findByTestId('coverage-gaps-panel');
    expect(panel).toHaveTextContent('ios_motion_gated');

    // Switch to clean decision with empty coverageGaps[]
    fireEvent.click(screen.getByText('fd_dec_01JFX9G8K2M4P6Q8R0S2T4V6AB'));
    await waitFor(() => {
      expect(screen.getByTestId('coverage-gaps-panel')).toHaveTextContent(
        'No coverage gaps recorded — all expected probes completed cleanly.'
      );
    });
  });

  it('BUG: coverageGaps containing JS prototype key "toString" or "constructor" must NOT resolve Function.prototype properties', async () => {
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    const list = await base.searchForensics('');
    const detail = await base.getForensicsDetail(list[0].decisionId);
    const protoGapDetail: ForensicsDetail = {
      ...detail!,
      decision: {
        ...detail!.decision,
        coverageGaps: ['toString', 'constructor'],
      },
    };
    const api: AdminApiClient = {
      ...base,
      searchForensics: async () => [protoGapDetail.decision],
      getForensicsDetail: async () => protoGapDetail,
    };

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    const panel = await screen.findByTestId('coverage-gaps-panel');
    // Should fall back to 'Probe unavailable during evaluation.', never Object.prototype.toString function!
    expect(panel).toHaveTextContent('Probe unavailable during evaluation.');
    consoleSpy.mockRestore();
  });

  it('BUG: partial API response missing coverageGaps/executedNodeIds/signals must NOT crash ForensicsInspector', async () => {
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    const list = await base.searchForensics('');
    const partialDecision = {
      ...list[0],
      coverageGaps: undefined,
      executedNodeIds: undefined,
      reasonCodes: undefined,
    } as unknown as DecisionRecord;

    const api: AdminApiClient = {
      ...base,
      searchForensics: async () => [partialDecision],
      getForensicsDetail: async () =>
        ({
          decision: partialDecision,
          signals: undefined,
          ja4Observed: '',
          h2Observed: '',
          workerDiffSummary: '',
          subnetPrefixLabel: '',
        }) as unknown as ForensicsDetail,
    };

    expect(() => {
      render(
        <AdminProvider apiClient={api} initialSession={session}>
          <ForensicsInspector />
        </AdminProvider>
      );
    }).not.toThrow();

    await waitFor(() => {
      expect(screen.getByTestId('coverage-gaps-panel')).toBeInTheDocument();
    });
    consoleSpy.mockRestore();
  });

  it('clears stale detail panel when search returns zero results', async () => {
    const base = createMockAdminApi();
    const session = await base.getSessionContext();

    render(
      <AdminProvider apiClient={base} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    await screen.findByTestId('coverage-gaps-panel');
    const searchInput = screen.getByLabelText('Search decisionId, deviceId, or clusterId');
    fireEvent.change(searchInput, { target: { value: 'fd_dec_nonexistent_xyz' } });
    fireEvent.submit(searchInput.closest('form')!);

    expect(await screen.findByText('No matching Zero-PII decision records found.')).toBeInTheDocument();
    expect(screen.queryByTestId('coverage-gaps-panel')).not.toBeInTheDocument();
  });

  it('keeps humanLabel unchanged and shows error banner when submitHumanLabel fails', async () => {
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    const api: AdminApiClient = {
      ...base,
      submitHumanLabel: async () => {
        throw new Error('API 500: ClickHouse unavailable');
      },
    };

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    await screen.findByTestId('coverage-gaps-panel');
    fireEvent.click(screen.getByRole('button', { name: /Mark Human/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent('API 500: ClickHouse unavailable');
    expect(screen.getByText('Label: unlabeled')).toBeInTheDocument();
  });

  it('BUG: failed getForensicsDetail on decision switch must clear stale previous decision detail', async () => {
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    const origDetail = base.getForensicsDetail.bind(base);

    const api: AdminApiClient = {
      ...base,
      getForensicsDetail: async (id, tid) => {
        if (id === 'fd_dec_01JFX9G8K2M4P6Q8R0S2T4V6AB') {
          throw new Error('API 500: detail fetch failed');
        }
        return origDetail(id, tid);
      },
    };

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    await screen.findByRole('heading', { name: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ' });
    fireEvent.click(screen.getByText('fd_dec_01JFX9G8K2M4P6Q8R0S2T4V6AB'));

    expect(await screen.findByRole('alert')).toHaveTextContent('detail fetch failed');
    // Stale detail heading from previous decision must NOT remain visible for labeling!
    expect(
      screen.queryByRole('heading', { name: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ' })
    ).not.toBeInTheDocument();
  });

  it('settles on latest decision when getForensicsDetail resolves out of order', async () => {
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    const origDetail = base.getForensicsDetail.bind(base);
    let resolveSlow!: (v: ForensicsDetail | null) => void;

    const api: AdminApiClient = {
      ...base,
      getForensicsDetail: (id, tid) => {
        if (id === 'fd_dec_01JFX9J0N8P2Q4R6S8T0V2W4XY') {
          return new Promise((res) => {
            resolveSlow = res;
          });
        }
        return origDetail(id, tid);
      },
    };

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    await screen.findByTestId('coverage-gaps-panel');
    // Click slow decision A, then immediately click fast decision B
    fireEvent.click(screen.getByText('fd_dec_01JFX9J0N8P2Q4R6S8T0V2W4XY'));
    fireEvent.click(screen.getByText('fd_dec_01JFX9G8K2M4P6Q8R0S2T4V6AB'));
    await screen.findByRole('heading', { name: 'fd_dec_01JFX9G8K2M4P6Q8R0S2T4V6AB' });

    // Now resolve slow decision A
    resolveSlow(await origDetail('fd_dec_01JFX9J0N8P2Q4R6S8T0V2W4XY'));
    await waitFor(() => {
      expect(
        screen.getByRole('heading', { name: 'fd_dec_01JFX9G8K2M4P6Q8R0S2T4V6AB' })
      ).toBeInTheDocument();
    });
  });

  it('BUG: out-of-order searchForensics responses overwrite fresh search results', async () => {
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    const all = await base.searchForensics('');
    let resolveStale!: (v: DecisionRecord[]) => void;
    let callCount = 0;

    const api: AdminApiClient = {
      ...base,
      searchForensics: (q) => {
        callCount++;
        if (callCount === 2) {
          return new Promise((res) => {
            resolveStale = res;
          });
        }
        if (q === 'fresh') return Promise.resolve([all[2]]);
        return Promise.resolve(all);
      },
    };

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    await screen.findByTestId('coverage-gaps-panel');
    const searchInput = screen.getByLabelText('Search decisionId, deviceId, or clusterId');
    fireEvent.change(searchInput, { target: { value: 'stale' } });
    fireEvent.submit(searchInput.closest('form')!);
    fireEvent.change(searchInput, { target: { value: 'fresh' } });
    fireEvent.submit(searchInput.closest('form')!);

    await screen.findByText('Matching Decisions (1)');

    // Late stale response arrives with all 5 records
    resolveStale(all);
    await new Promise((r) => setTimeout(r, 30));
    expect(screen.getByText('Matching Decisions (1)')).toBeInTheDocument();
  });

  it('renders verifiedAgent badge and agentAssisted indicator safely as plain text with XSS neutralization', async () => {
    const xssPayload = '<img src=x onerror=alert(99)>';
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    const list = await base.searchForensics('');
    const baseDetail = await base.getForensicsDetail(list[0].decisionId);

    const agentDecision = {
      ...baseDetail!.decision,
      verifiedAgent: {
        verified: true,
        name: `ChatGPT-Agent ${xssPayload}`,
        category: 'user_action_agent',
        method: 'web_bot_auth',
      },
      agentAssisted: true,
    } as DecisionRecord;

    const api: AdminApiClient = {
      ...base,
      searchForensics: async () => [agentDecision],
      getForensicsDetail: async () => ({
        ...baseDetail!,
        decision: agentDecision,
      }),
    };

    const { container } = render(
      <AdminProvider apiClient={api} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    const badge = await screen.findByTestId('verified-agent-badge');
    expect(badge).toHaveTextContent(`ChatGPT-Agent ${xssPayload}`);
    expect(badge).toHaveTextContent('user_action_agent');
    expect(badge).toHaveTextContent('web_bot_auth');
    expect(screen.getByTestId('agent-assisted-badge')).toHaveTextContent('Agent-Assisted');
    expect(container.querySelectorAll('img')).toHaveLength(0);
    expect(container.querySelectorAll('script')).toHaveLength(0);
  });

  it('handles missing or partial verifiedAgent fields gracefully without crashing', async () => {
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    const list = await base.searchForensics('');
    const baseDetail = await base.getForensicsDetail(list[0].decisionId);

    const partialAgentDecision = {
      ...baseDetail!.decision,
      verifiedAgent: { verified: false },
      agentAssisted: false,
    } as unknown as DecisionRecord;

    const api: AdminApiClient = {
      ...base,
      searchForensics: async () => [partialAgentDecision],
      getForensicsDetail: async () => ({
        ...baseDetail!,
        decision: partialAgentDecision,
      }),
    };

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    const badge = await screen.findByTestId('verified-agent-badge');
    expect(badge).toHaveTextContent('Unverified Agent');
    expect(badge).toHaveTextContent('unknown');
    expect(screen.queryByTestId('agent-assisted-badge')).not.toBeInTheDocument();
  });
});

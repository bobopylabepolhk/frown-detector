import React from 'react';
import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { validateFlow } from '@frown-detector/flow-engine/validator';
import type { DecisionRecord } from '@frown-detector/shared-types';
import { createMockAdminApi, type AdminApiClient } from '@/lib/api-client';
import { AdminProvider } from '@/components/AdminContext';
import { FlowBuilderStudio } from '@/components/FlowBuilderStudio';
import { ForensicsInspector } from '@/components/ForensicsInspector';
import { IntegrationsHub } from '@/components/IntegrationsHub';
import {
  FLOW_NODE_CATALOG,
  GEO_AGENT_SAFE_BLUEPRINT,
  PALETTE_GROUPS,
  validateFlowBrowserSafe,
} from '@/lib/flow-catalog';

describe('apps/admin verified-agent & honeypot adversarial attacks', () => {
  it('verifies 27-node catalog integrity and Blueprint 5 (geo_agent_safe) passes both browser and flow-engine validators', () => {
    const allPaletteTypes = PALETTE_GROUPS.flatMap((g) => [...g.types]);
    expect(allPaletteTypes).toHaveLength(27);
    expect(new Set(allPaletteTypes).size).toBe(27);
    expect(Object.keys(FLOW_NODE_CATALOG)).toHaveLength(27);

    const browserRes = validateFlowBrowserSafe(GEO_AGENT_SAFE_BLUEPRINT.graph);
    expect(browserRes.valid).toBe(true);
    expect(browserRes.issues).toEqual([]);

    const engineRes = validateFlow(GEO_AGENT_SAFE_BLUEPRINT.graph, {
      enabledProviders: ['magic_link'],
    });
    expect(engineRes.valid).toBe(true);
    expect(engineRes.issues).toEqual([]);
  });

  it('[SECURITY] challenge_magic_link must reject unsafe javascript: confirmUrlBase in FlowBuilderStudio and flow validator', async () => {
    const badGraph = structuredClone(GEO_AGENT_SAFE_BLUEPRINT.graph);
    const mlNode = badGraph.nodes.find((n) => n.type === 'challenge_magic_link')!;
    mlNode.config = { provider: 'magic_link', ttlSec: 600, confirmUrlBase: 'javascript:alert(1)' };

    const validation = validateFlowBrowserSafe(badGraph);
    expect(validation.valid).toBe(false);

    const api = createMockAdminApi();
    const session = await api.getSessionContext();
    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <FlowBuilderStudio />
      </AdminProvider>
    );

    await screen.findByLabelText('27-node palette');
    fireEvent.click(screen.getByRole('button', { name: /Magic-Link Confirmation/i }));
    const mlPanel = screen.getByTestId('inspector-magic-link-fields');
    const urlInput = mlPanel.querySelector('input[type="url"]')!;
    fireEvent.change(urlInput, { target: { value: 'javascript:alert(1)' } });

    const configJson = (screen.getByLabelText(/Config JSON/i) as HTMLTextAreaElement).value;
    expect(configJson).not.toContain('javascript:');
  });

  it('[BUG] challenge_magic_link TTL inspector accepts out-of-range ttlSec (10 / 99999) into node config JSON', async () => {
    const api = createMockAdminApi();
    const session = await api.getSessionContext();
    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <FlowBuilderStudio />
      </AdminProvider>
    );

    await screen.findByLabelText('27-node palette');
    fireEvent.click(screen.getByRole('button', { name: /Magic-Link Confirmation/i }));
    const mlPanel = screen.getByTestId('inspector-magic-link-fields');
    const ttlInput = mlPanel.querySelector('input[type="number"]')!;

    fireEvent.change(ttlInput, { target: { value: '10' } });
    const jsonAfterLow = JSON.parse(
      (screen.getByLabelText(/Config JSON/i) as HTMLTextAreaElement).value
    ) as { ttlSec: number };
    expect(jsonAfterLow.ttlSec).toBeGreaterThanOrEqual(60);

    fireEvent.change(ttlInput, { target: { value: '99999' } });
    const jsonAfterHigh = JSON.parse(
      (screen.getByLabelText(/Config JSON/i) as HTMLTextAreaElement).value
    ) as { ttlSec: number };
    expect(jsonAfterHigh.ttlSec).toBeLessThanOrEqual(900);
  });

  it('[BUG] IntegrationsHub WebMCP snippet must match actual registerAgentLeadTool(client, { submitUrl }) signature', async () => {
    const api = createMockAdminApi();
    const session = await api.getSessionContext();
    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <IntegrationsHub />
      </AdminProvider>
    );

    const webMcp = (await screen.findByTestId('snippet-webmcp')).textContent ?? '';
    expect(webMcp).toContain('submitUrl:');
    expect(webMcp).not.toContain('frownFetch:');
    expect(webMcp).toMatch(/registerAgentLeadTool\(\s*fd\s*,/);
  });

  it('[BUG] IntegrationsHub MCP route snippet must use onLeadAllowed and NOT export GET for POST-only handler', async () => {
    const api = createMockAdminApi();
    const session = await api.getSessionContext();
    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <IntegrationsHub />
      </AdminProvider>
    );

    const mcp = (await screen.findByTestId('snippet-mcp-route')).textContent ?? '';
    expect(mcp).toContain('onLeadAllowed:');
    expect(mcp).not.toContain('onVerifiedLead:');
    expect(mcp).not.toContain('export const GET = handler');
  });

  it('[SPEC-GAP] IntegrationsHub default-ON SDK snippet accidentally enables hiddenLinkTrap and displays stale 13.0 KB size', async () => {
    const api = createMockAdminApi();
    const session = await api.getSessionContext();
    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <IntegrationsHub />
      </AdminProvider>
    );

    const sdk = (await screen.findByTestId('snippet-sdk-init')).textContent ?? '';
    // In sdk-client/src/honeypot.ts, passing hiddenLinkTrap: { onlyOnPaidAttribution: true }
    // without `enabled: false` turns hiddenLinkTrap ON (agent-safe honeypot policy specifies default OFF / opt-in).
    expect(sdk).not.toMatch(/hiddenLinkTrap:\s*\{\s*onlyOnPaidAttribution:\s*true\s*\}/);
    expect(screen.queryByText(/13\.0 KB gz/)).not.toBeInTheDocument();
  });

  it('ForensicsInspector renders XSS payloads in verifiedAgent.name/category/method strictly as plain text across list & detail', async () => {
    const xss = '<svg/onload=alert(1)><img src=x onerror=alert(2)>';
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    const list = await base.searchForensics('');
    const baseDetail = await base.getForensicsDetail(list[0].decisionId);

    const decision = {
      ...baseDetail!.decision,
      verifiedAgent: {
        verified: true,
        name: `Name ${xss}`,
        category: `Cat ${xss}`,
        method: `Method ${xss}`,
      },
      agentAssisted: true,
    } as unknown as DecisionRecord;

    const api: AdminApiClient = {
      ...base,
      searchForensics: async () => [decision],
      getForensicsDetail: async () => ({ ...baseDetail!, decision }),
    };

    const { container } = render(
      <AdminProvider apiClient={api} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    const badge = await screen.findByTestId('verified-agent-badge');
    expect(badge).toHaveTextContent(`Name ${xss}`);
    expect(badge).toHaveTextContent(`Cat ${xss}`);
    expect(badge).toHaveTextContent(`Method ${xss}`);
    expect(container.querySelectorAll('img')).toHaveLength(0);
    expect(container.querySelectorAll('script')).toHaveLength(0);
    // Only lucide icon SVGs (class lucide), no injected SVG with onload
    expect(container.querySelectorAll('svg[onload]')).toHaveLength(0);
  });

  it('[BUG] ForensicsInspector must NOT treat string "false" as verified or render a badge for array verifiedAgent', async () => {
    const base = createMockAdminApi();
    const session = await base.getSessionContext();
    const list = await base.searchForensics('');
    const baseDetail = await base.getForensicsDetail(list[0].decisionId);

    const badBooleanDecision = {
      ...baseDetail!.decision,
      verifiedAgent: {
        verified: 'false',
        name: 'SpoofBot',
        category: 'user_action_agent',
        method: 'fcrdns',
      },
    } as unknown as DecisionRecord;

    const api1: AdminApiClient = {
      ...base,
      searchForensics: async () => [badBooleanDecision],
      getForensicsDetail: async () => ({ ...baseDetail!, decision: badBooleanDecision }),
    };

    const { unmount } = render(
      <AdminProvider apiClient={api1} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    const badge = await screen.findByTestId('verified-agent-badge');
    expect(badge).toHaveTextContent('Unverified Agent');
    unmount();

    const arrayDecision = {
      ...baseDetail!.decision,
      verifiedAgent: [],
    } as unknown as DecisionRecord;

    const api2: AdminApiClient = {
      ...base,
      searchForensics: async () => [arrayDecision],
      getForensicsDetail: async () => ({ ...baseDetail!, decision: arrayDecision }),
    };

    render(
      <AdminProvider apiClient={api2} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId('coverage-gaps-panel')).toBeInTheDocument();
    });
    expect(screen.queryByTestId('verified-agent-badge')).not.toBeInTheDocument();
  });
});

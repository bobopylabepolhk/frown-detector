import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createMockAdminApi } from '@/lib/api-client';
import { AdminProvider } from '@/components/AdminContext';
import { IntegrationsHub } from '@/components/IntegrationsHub';

describe('IntegrationsHub Agent-Safe Honeypot Toggle & Agent Snippets', () => {
  it('renders honeypot toggle defaulted ON with prominent trade-off warning and live-updates SDK & script snippets when toggled OFF', async () => {
    const api = createMockAdminApi();
    const session = await api.getSessionContext();

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <IntegrationsHub />
      </AdminProvider>
    );

    const toggle = await screen.findByTestId('honeypot-toggle-switch');
    const warning = screen.getByTestId('honeypot-warning-callout');
    const sdkSnippet = screen.getByTestId('snippet-sdk-init');
    const tildaSnippet = screen.getByTestId('snippet-tilda');
    const marquizSnippet = screen.getByTestId('snippet-marquiz');

    // Default ON
    expect(toggle).toHaveAttribute('aria-checked', 'true');
    expect(warning).toHaveTextContent('DEC_HONEYPOT_FILLED');
    expect(warning).toHaveTextContent('verified_agent_branch');
    expect(warning).toHaveTextContent('disableHoneypot: true');
    expect(warning).toHaveTextContent('data-fd-honeypot="false"');
    expect(warning).toHaveTextContent('challenge_magic_link');

    expect(sdkSnippet).toHaveTextContent('enabled: true');
    expect(sdkSnippet).not.toHaveTextContent('disableHoneypot: true');
    expect(tildaSnippet).not.toHaveTextContent('data-fd-honeypot="false"');
    expect(marquizSnippet).not.toHaveTextContent('data-fd-honeypot="false"');

    // Toggle OFF
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-checked', 'false');
    expect(warning).toHaveTextContent(/Naive HTML-form spam bots lose the honeypot trap/i);
    expect(sdkSnippet).toHaveTextContent('disableHoneypot: true');
    expect(tildaSnippet).toHaveTextContent('data-fd-honeypot="false"');
    expect(marquizSnippet).toHaveTextContent('data-fd-honeypot="false"');

    // Toggle back ON
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-checked', 'true');
    expect(sdkSnippet).not.toHaveTextContent('disableHoneypot: true');
    expect(tildaSnippet).not.toHaveTextContent('data-fd-honeypot="false"');
  });

  it('renders WebMCP and Next.js Streamable HTTP MCP snippets and copies them via clipboard', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const api = createMockAdminApi();
    const session = await api.getSessionContext();

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <IntegrationsHub />
      </AdminProvider>
    );

    const webMcp = await screen.findByTestId('snippet-webmcp');
    const mcpRoute = screen.getByTestId('snippet-mcp-route');

    expect(webMcp).toHaveTextContent('registerAgentLeadTool');
    expect(webMcp).toHaveTextContent('annotateWebMcpForm');
    expect(webMcp).toHaveTextContent('fd.fetch');

    expect(mcpRoute).toHaveTextContent('createAgentLeadMcpHandler');
    expect(mcpRoute).toHaveTextContent('@frown-detector/sdk-next');

    const webMcpCard = webMcp.closest('section')!;
    fireEvent.click(webMcpCard.querySelector('button')!);
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(expect.stringContaining('registerAgentLeadTool'));
    });
  });
});

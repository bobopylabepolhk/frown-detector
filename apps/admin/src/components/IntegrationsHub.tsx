'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Bot,
  AlertTriangle,
  Check,
  Copy,
  Globe,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  Webhook,
} from 'lucide-react';
import {
  SIGNAL_IDS,
  STEPUP_NODE_TYPE_MAP,
} from '@frown-detector/shared-types';
import { useAdmin } from './AdminContext';
import type { IntegrationsSummary } from '@/lib/api-client';
import {
  canRotateKeysAndWebhooks,
  canToggleGlobalThreatGraph,
} from '@/lib/rbac';

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

export function IntegrationsHub() {
  const { api, subject, activeTenant } = useAdmin();
  const [data, setData] = useState<IntegrationsSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [honeypotEnabled, setHoneypotEnabled] = useState(true);
  const loadSeqRef = useRef(0);

  const tenantId = activeTenant?.id ?? null;
  const allowManageKeys = canRotateKeysAndWebhooks(subject, tenantId);
  const allowToggleGtg = canToggleGlobalThreatGraph(subject, tenantId);

  const loadData = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    if (!tenantId || !allowManageKeys) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const summary = await api.getIntegrationsSummary(tenantId);
      if (seq !== loadSeqRef.current) return;
      setData(summary);
    } catch (err) {
      if (seq !== loadSeqRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load integrations settings.');
    } finally {
      if (seq === loadSeqRef.current) setLoading(false);
    }
  }, [api, tenantId, allowManageKeys]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleCopy = async (id: string, text: string) => {
    try {
      if (!navigator.clipboard?.writeText) {
        setError('Clipboard API is unavailable in this browser context. Please copy the snippet manually.');
        return;
      }
      await navigator.clipboard.writeText(text);
      setCopiedKey(id);
      setTimeout(() => setCopiedKey((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      setError('Clipboard copy failed. Please copy the snippet manually.');
    }
  };

  const handleToggleGtg = async () => {
    if (!data || !allowToggleGtg) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.toggleGlobalThreatGraph(data.tenantId, !data.globalThreatOptIn);
      setData((prev) => (prev ? { ...prev, globalThreatOptIn: res.optIn } : prev));
      setNotice(
        res.optIn
          ? 'Global Threat Graph enabled (uses isolated anonymized global_pepper HMACs).'
          : 'Global Threat Graph disabled for this tenant.'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update Threat Graph opt-in.');
    } finally {
      setBusy(false);
    }
  };

  const handleRotate = async (keyType: 'publishable' | 'secret', env: 'live' | 'test') => {
    if (!data || !allowManageKeys) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const created = await api.rotateApiKey(data.tenantId, keyType, env);
      const updated = await api.getIntegrationsSummary(data.tenantId);
      setData(updated);
      setNotice(
        `Rotated ${env} ${keyType} key to prefix ${created.keyPrefix}… (previous key revoked).`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Key rotation failed.');
    } finally {
      setBusy(false);
    }
  };

  if (!allowManageKeys) {
    return (
      <section className="fd-card fd-restricted" data-testid="integrations-restricted">
        <Lock size={24} />
        <h2>Integrations & Keys Restricted</h2>
        <p className="fd-muted">
          Your role ({subject.role}) cannot manage API keys, webhooks, or Global Threat Graph
          settings.
        </p>
      </section>
    );
  }

  if (loading) {
    return <div className="fd-card fd-loading-state">Loading integrations & API keys…</div>;
  }

  if (!data) {
    return (
      <div role="alert" className="fd-card fd-error-state">
        <div className="fd-error-state__header">
          <AlertTriangle size={20} />
          <h3>Unable to load integrations</h3>
        </div>
        <p className="fd-muted">{error ?? 'No tenant integration data returned.'}</p>
        <button type="button" className="fd-btn fd-btn--secondary" onClick={() => void loadData()}>
          <RefreshCw size={15} />
          Retry
        </button>
      </div>
    );
  }

  const pubKey =
    data.apiKeys.find((k) => k.keyType === 'publishable' && k.env === 'live' && !k.revokedAt)
      ?.keyPrefix ?? 'fd_pub_live_XXXX';
  const secLive =
    data.apiKeys.find((k) => k.keyType === 'secret' && k.env === 'live' && !k.revokedAt)
      ?.keyPrefix ?? 'fd_sec_live_XXXX';
  const secTest =
    data.apiKeys.find((k) => k.keyType === 'secret' && k.env === 'test' && !k.revokedAt)
      ?.keyPrefix ?? 'fd_sec_test_XXXX';

  const envSnippet = `# .env (${data.projectSlug})
NEXT_PUBLIC_FD_KEY=${pubKey}...
NEXT_PUBLIC_FD_ENDPOINT=https://${data.cnameHost}
FROWN_DETECTOR_SECRET_KEY=${secLive}...
# CI / Deterministic E2E Test Mode (honors X-FD-Test-Verdict only on env='test'):
# FROWN_DETECTOR_SECRET_KEY=${secTest}...`;

  const safeHostAttr = escapeHtmlAttr(data.cnameHost);
  const safePubKeyAttr = escapeHtmlAttr(pubKey);
  const safeCounterAttr = escapeHtmlAttr(String(data.yandexCounterId));
  const honeypotScriptAttr = honeypotEnabled ? '' : '\n  data-fd-honeypot="false"';

  const tildaSnippet = `<script async src="https://${safeHostAttr}/fd.min.js"
  data-fd-key="${safePubKeyAttr}..."
  data-fd-mode="tilda"
  data-fd-gate-metrika="${safeCounterAttr}"${honeypotScriptAttr}></script>`;

  const marquizSnippet = `<script async src="https://${safeHostAttr}/fd.min.js"
  data-fd-key="${safePubKeyAttr}..."
  data-fd-mode="marquiz"
  data-fd-gate-metrika="${safeCounterAttr}"${honeypotScriptAttr}></script>`;

  const sdkInitSnippet = `import { initFrownDetector } from '@frown-detector/sdk-client';

export const fd = initFrownDetector({
  publicKey: process.env.NEXT_PUBLIC_FD_KEY!, // ${pubKey}...
  endpoint: 'https://${data.cnameHost}',
  protect: [{ path: '/api/leads/*', method: 'POST', triggerType: 'form_submit' }],${
    honeypotEnabled
      ? `
  honeypot: {
    enabled: true,
    autoInjectForms: true,
    hiddenLinkTrap: { enabled: false, onlyOnPaidAttribution: true },
  },`
      : `
  disableHoneypot: true, // Explicit opt-out: rely on Flow Builder + WebMCP/MCP + OOB confirmation`
  }
  pixelGate: { enabled: true, yandexCounterId: ${data.yandexCounterId} },
});`;

  const webMcpSnippet = `import {
  annotateWebMcpForm,
  registerAgentLeadTool,
} from '@frown-detector/sdk-client';

// 1) Annotate HTML form with declarative WebMCP attributes
const formEl = document.querySelector<HTMLFormElement>('#lead-form');
if (formEl) {
  annotateWebMcpForm(formEl, {
    toolName: 'submit_lead',
    toolDescription: 'Submit a callback request on behalf of the user.',
  });
}

// 2) Register non-mutating imperative WebMCP tool routed via fd.fetch
const toolHandle = registerAgentLeadTool(fd, {
  name: 'submit_lead',
  description: 'Submit a user-approved lead through Frown Detector.',
  submitUrl: '/api/leads/submit',
});`;

  const mcpRouteSnippet = `// app/api/mcp/leads/route.ts
import { createAgentLeadMcpHandler } from '@frown-detector/sdk-next';

export const runtime = 'nodejs';

const handler = createAgentLeadMcpHandler({
  secretKey: process.env.FROWN_DETECTOR_SECRET_KEY!,
  endpoint: 'https://${data.cnameHost}',
  onLeadAllowed: async ({ args, decision }) => {
    // decision.allowPixel is forced false for agent-assisted leads
    return { ok: true, decisionId: decision.decisionId, args };
  },
});

export const POST = handler;`;

  return (
    <div className="fd-page">
      <div className="fd-page__header">
        <div>
          <h1 className="fd-page__title">Integrations, Keys & Webhooks Hub</h1>
          <p className="fd-page__subtitle">
            {activeTenant?.name ?? data.projectSlug} · First-party CNAME, drop-in script snippets,
            scoped API keys, and opt-in Global Threat Graph.
          </p>
        </div>
        <button type="button" className="fd-btn fd-btn--secondary" onClick={() => void loadData()}>
          <RefreshCw size={15} />
          Refresh
        </button>
      </div>

      {error && (
        <div role="alert" className="fd-banner fd-banner--error">
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div role="status" className="fd-banner fd-banner--success">
          <ShieldCheck size={16} />
          <span>{notice}</span>
        </div>
      )}

      <div className="fd-grid-2">
        <section className="fd-card">
          <div className="fd-section-header">
            <div className="fd-section-header__title">
              <KeyRound size={18} />
              <h2>.env Snippet Generator</h2>
            </div>
            <button
              type="button"
              className="fd-btn fd-btn--secondary"
              onClick={() => void handleCopy('env', envSnippet)}
            >
              {copiedKey === 'env' ? <Check size={14} /> : <Copy size={14} />}
              {copiedKey === 'env' ? 'Copied' : 'Copy .env'}
            </button>
          </div>
          <pre className="fd-codeblock fd-mono">{envSnippet}</pre>
          <div className="fd-btn-row fd-mt-sm">
            <button
              type="button"
              className="fd-btn fd-btn--secondary"
              disabled={busy}
              onClick={() => void handleRotate('publishable', 'live')}
            >
              Rotate fd_pub_live_*
            </button>
            <button
              type="button"
              className="fd-btn fd-btn--secondary"
              disabled={busy}
              onClick={() => void handleRotate('secret', 'live')}
            >
              Rotate fd_sec_live_*
            </button>
            <button
              type="button"
              className="fd-btn fd-btn--secondary"
              disabled={busy}
              onClick={() => void handleRotate('secret', 'test')}
            >
              Rotate fd_sec_test_*
            </button>
          </div>
        </section>

        <section className="fd-card">
          <div className="fd-section-header">
            <div className="fd-section-header__title">
              <Globe size={18} />
              <h2>First-Party CNAME DNS Guide</h2>
            </div>
            <span
              className={`fd-badge ${data.cnameVerified ? 'fd-badge--success' : 'fd-badge--warning'}`}
            >
              {data.cnameVerified ? 'TLS Verified' : 'DNS Pending'}
            </span>
          </div>
          <p className="fd-muted fd-mb-sm">
            Serve <code>fd.min.js</code> (9.06 KB gz) and collector endpoints under the
            client&apos;s own domain for adblock resilience and TSPU/DPI compliance.
          </p>
          <div className="fd-table-wrap">
            <table className="fd-table fd-table--compact">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Host</th>
                  <th>Value</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td className="fd-mono">CNAME</td>
                  <td className="fd-mono">{data.cnameHost}</td>
                  <td className="fd-mono">{data.cnameTarget}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div className="fd-gtg-box fd-mt-md" data-testid="gtg-toggle-panel">
            <div>
              <strong>Opt-In Global Threat Graph</strong>
              <p className="fd-muted fd-text-sm">
                Share irreversible anonymized <code>global_pepper</code> cluster/phone HLL hashes
                to stop cross-tenant bursts («слитые базы»). Zero raw PII ever leaves the tenant.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={data.globalThreatOptIn}
              aria-label="Toggle Global Threat Graph"
              className={`fd-switch${data.globalThreatOptIn ? ' fd-switch--on' : ''}`}
              disabled={busy || !allowToggleGtg}
              onClick={() => void handleToggleGtg()}
            >
              <span>{data.globalThreatOptIn ? 'ON' : 'OFF'}</span>
            </button>
          </div>
        </section>
      </div>

      <section className="fd-card" data-testid="honeypot-toggle-panel">
        <div className="fd-section-header">
          <div className="fd-section-header__title">
            <Bot size={18} />
            <h2>Honeypot Protection &amp; AI Agent Trade-Off</h2>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={honeypotEnabled}
            aria-label="Toggle honeypot protection"
            data-testid="honeypot-toggle-switch"
            className={`fd-switch${honeypotEnabled ? ' fd-switch--on' : ''}`}
            onClick={() => setHoneypotEnabled((prev) => !prev)}
          >
            <span>{honeypotEnabled ? 'ON' : 'OFF'}</span>
          </button>
        </div>

        <p className="fd-muted fd-mb-sm">
          Current mode:{' '}
          <strong>
            {honeypotEnabled
              ? 'Honeypot Enabled (default hardened hidden + inert + display:none)'
              : 'Honeypot Disabled (disableHoneypot: true / data-fd-honeypot="false")'}
          </strong>
          . Changes update the SDK and drop-in script snippets below live.
        </p>

        <div
          role="alert"
          className={`fd-banner ${honeypotEnabled ? 'fd-banner--info' : 'fd-banner--error'}`}
          data-testid="honeypot-warning-callout"
        >
          <div className="fd-banner__content">
            <AlertTriangle size={16} />
            <strong>
              {honeypotEnabled
                ? 'Agent Warning: DOM-scanning agents may trigger honeypot traps'
                : 'Bot Warning: Naive HTML-form spam bots lose the honeypot trap'}
            </strong>
          </div>
          <p className="fd-text-sm">
            When enabled on raw DOM forms, DOM-scanning agents may trigger high fraud scores (
            <code className="fd-mono">{SIGNAL_IDS.DEC_HONEYPOT_FILLED}</code>) unless routed via
            WebMCP/MCP or customized in Flow Builder (
            <code className="fd-mono">verified_agent_branch</code>).
          </p>
          <p className="fd-text-sm">
            When disabled (<code className="fd-mono">disableHoneypot: true</code> /{' '}
            <code className="fd-mono">data-fd-honeypot=&quot;false&quot;</code>), naive HTML-form
            spam bots lose the honeypot trap; rely on Flow Builder scoring + WebMCP/MCP + OOB
            confirmation (<code className="fd-mono">{STEPUP_NODE_TYPE_MAP.MAGIC_LINK}</code>).
          </p>
        </div>

        <div className="fd-mt-md">
          <div className="fd-section-header">
            <h3>Client SDK (initFrownDetector) Snippet</h3>
            <button
              type="button"
              className="fd-btn fd-btn--secondary"
              onClick={() => void handleCopy('sdk', sdkInitSnippet)}
            >
              {copiedKey === 'sdk' ? <Check size={14} /> : <Copy size={14} />}
              {copiedKey === 'sdk' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="fd-codeblock fd-mono" data-testid="snippet-sdk-init">{sdkInitSnippet}</pre>
        </div>
      </section>

      <div className="fd-grid-2">
        <section className="fd-card">
          <div className="fd-section-header">
            <h2>Tilda Drop-In &lt;script&gt; Snippet</h2>
            <button
              type="button"
              className="fd-btn fd-btn--secondary"
              onClick={() => void handleCopy('tilda', tildaSnippet)}
            >
              {copiedKey === 'tilda' ? <Check size={14} /> : <Copy size={14} />}
              {copiedKey === 'tilda' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="fd-codeblock fd-mono" data-testid="snippet-tilda">{tildaSnippet}</pre>
        </section>

        <section className="fd-card">
          <div className="fd-section-header">
            <h2>Marquiz Drop-In &lt;script&gt; Snippet</h2>
            <button
              type="button"
              className="fd-btn fd-btn--secondary"
              onClick={() => void handleCopy('marquiz', marquizSnippet)}
            >
              {copiedKey === 'marquiz' ? <Check size={14} /> : <Copy size={14} />}
              {copiedKey === 'marquiz' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="fd-codeblock fd-mono" data-testid="snippet-marquiz">{marquizSnippet}</pre>
        </section>
      </div>

      <div className="fd-grid-2">
        <section className="fd-card">
          <div className="fd-section-header">
            <h2>WebMCP Snippet (Browser Agents)</h2>
            <button
              type="button"
              className="fd-btn fd-btn--secondary"
              onClick={() => void handleCopy('webmcp', webMcpSnippet)}
            >
              {copiedKey === 'webmcp' ? <Check size={14} /> : <Copy size={14} />}
              {copiedKey === 'webmcp' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="fd-codeblock fd-mono" data-testid="snippet-webmcp">{webMcpSnippet}</pre>
        </section>

        <section className="fd-card">
          <div className="fd-section-header">
            <h2>Next.js Streamable HTTP MCP Route</h2>
            <button
              type="button"
              className="fd-btn fd-btn--secondary"
              onClick={() => void handleCopy('mcp', mcpRouteSnippet)}
            >
              {copiedKey === 'mcp' ? <Check size={14} /> : <Copy size={14} />}
              {copiedKey === 'mcp' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="fd-codeblock fd-mono" data-testid="snippet-mcp-route">{mcpRouteSnippet}</pre>
        </section>
      </div>

      <section className="fd-card">
        <div className="fd-section-header">
          <div className="fd-section-header__title">
            <Webhook size={18} />
            <h2>Webhook Endpoints & Delivery Health</h2>
          </div>
          <span className="fd-badge fd-badge--neutral">Zero-PII RAM-only retries</span>
        </div>
        <div className="fd-table-wrap">
          <table className="fd-table">
            <thead>
              <tr>
                <th>Direction</th>
                <th>Name</th>
                <th>URL</th>
                <th>Last Status</th>
                <th>Errors (24h)</th>
              </tr>
            </thead>
            <tbody>
              {data.webhooks.map((wh) => (
                <tr key={wh.id}>
                  <td>
                    <span className="fd-badge fd-badge--neutral">{wh.direction}</span>
                  </td>
                  <td><strong>{wh.name}</strong></td>
                  <td className="fd-mono fd-text-sm fd-break-all">{wh.url}</td>
                  <td>
                    <span
                      className={`fd-badge ${
                        wh.lastStatusCode === 200 ? 'fd-badge--success' : 'fd-badge--danger'
                      }`}
                    >
                      HTTP {wh.lastStatusCode ?? '—'}
                    </span>
                  </td>
                  <td className={wh.errorCount24h > 0 ? 'fd-text-danger' : ''}>
                    {wh.errorCount24h}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

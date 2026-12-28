'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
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

  const tildaSnippet = `<script async src="https://${safeHostAttr}/fd.min.js"
  data-fd-key="${safePubKeyAttr}..."
  data-fd-mode="tilda"
  data-fd-gate-metrika="${safeCounterAttr}"></script>`;

  const marquizSnippet = `<script async src="https://${safeHostAttr}/fd.min.js"
  data-fd-key="${safePubKeyAttr}..."
  data-fd-mode="marquiz"
  data-fd-gate-metrika="${safeCounterAttr}"></script>`;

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
            Serve <code>fd.min.js</code> (13.0 KB gz) and collector endpoints under the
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
              className={`fd-switch${data.globalThreatOptIn ? ' fd-switch--on' : ''}`}
              disabled={busy || !allowToggleGtg}
              onClick={() => void handleToggleGtg()}
            >
              <span>{data.globalThreatOptIn ? 'ON' : 'OFF'}</span>
            </button>
          </div>
        </section>
      </div>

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
          <pre className="fd-codeblock fd-mono">{tildaSnippet}</pre>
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
          <pre className="fd-codeblock fd-mono">{marquizSnippet}</pre>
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

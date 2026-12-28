'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  GitCompare,
  Lock,
  Radio,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { useAdmin } from './AdminContext';
import type { PortfolioOverviewData } from '@/lib/api-client';
import { canViewPortfolioOverview } from '@/lib/rbac';
import { formatCompactNumber, formatRub, safePercent } from '@/lib/roi';

export function PortfolioOverview() {
  const { api, subject, accessibleTenants } = useAdmin();
  const [data, setData] = useState<PortfolioOverviewData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const loadSeqRef = useRef(0);

  const allowed = canViewPortfolioOverview(subject);

  const loadData = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    if (!allowed) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const overview = await api.getPortfolioOverview();
      if (seq !== loadSeqRef.current) return;
      setData(overview);
    } catch (err) {
      if (seq !== loadSeqRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load portfolio overview.');
    } finally {
      if (seq === loadSeqRef.current) setLoading(false);
    }
  }, [api, allowed]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  if (!allowed) {
    return (
      <section className="fd-card fd-restricted" data-testid="portfolio-restricted">
        <Lock size={24} />
        <h2>Portfolio Overview Restricted</h2>
        <p className="fd-muted">
          Your role ({subject.role}) is scoped to your own tenant. Open the Branded Client ROI
          Dashboard or Forensics Inspector instead.
        </p>
        <Link href="/roi" className="fd-btn fd-btn--primary">
          Open Client ROI Dashboard
        </Link>
      </section>
    );
  }

  if (loading) {
    return <div className="fd-card fd-loading-state">Loading cross-client portfolio health…</div>;
  }

  if (error || !data) {
    return (
      <div role="alert" className="fd-card fd-error-state">
        <div className="fd-error-state__header">
          <AlertTriangle size={20} />
          <h3>Portfolio metrics unavailable</h3>
        </div>
        <p className="fd-muted">{error ?? 'No data returned by API.'}</p>
        <button type="button" className="fd-btn fd-btn--secondary" onClick={() => void loadData()}>
          <RefreshCw size={15} />
          Retry
        </button>
      </div>
    );
  }

  const accessibleIds = new Set(accessibleTenants.map((t) => t.id));
  const visibleTenants = data.tenants.filter((row) => accessibleIds.has(row.tenantId));
  const visibleShadowDiffs = data.shadowDiffs.filter((diff) => accessibleIds.has(diff.tenantId));

  const scopedEvents = visibleTenants.reduce((sum, r) => sum + r.events24h, 0);
  const scopedBlocked = visibleTenants.reduce((sum, r) => sum + r.blocked24h, 0);
  const scopedSaved = visibleTenants.reduce((sum, r) => sum + r.savedRub24h, 0);
  const scopedAttacks = visibleTenants.filter((r) => r.status === 'under_attack').length;

  return (
    <div className="fd-page">
      <div className="fd-page__header">
        <div>
          <h1 className="fd-page__title">Agency Portfolio Overview</h1>
          <p className="fd-page__subtitle">
            Cross-client traffic health, active bot attacks, Shadow-Mode diffs, and RU ISP 16 KB
            reachability probes.
          </p>
        </div>
        <button type="button" className="fd-btn fd-btn--secondary" onClick={() => void loadData()}>
          <RefreshCw size={15} />
          Refresh
        </button>
      </div>

      <section className="fd-kpi-grid" aria-label="Portfolio summary KPIs">
        <article className="fd-card fd-kpi">
          <span className="fd-kpi__label">24h Evaluated Traffic</span>
          <strong className="fd-kpi__value">{formatCompactNumber(scopedEvents)}</strong>
          <span className="fd-kpi__meta">{visibleTenants.length} visible client tenants</span>
        </article>
        <article className="fd-card fd-kpi">
          <span className="fd-kpi__label">Fraud Blocked (24h)</span>
          <strong className="fd-kpi__value fd-text-danger">
            {formatCompactNumber(scopedBlocked)}
          </strong>
          <span className="fd-kpi__meta">
            {safePercent(scopedBlocked, scopedEvents)}% of evaluated events
          </span>
        </article>
        <article className="fd-card fd-kpi">
          <span className="fd-kpi__label">Aggregate CPA Saved (24h)</span>
          <strong className="fd-kpi__value fd-text-success">{formatRub(scopedSaved)}</strong>
          <span className="fd-kpi__meta">Estimated: blocked × client avg_cpa_rub</span>
        </article>
        <article className="fd-card fd-kpi">
          <span className="fd-kpi__label">Active Bot Attacks</span>
          <strong className="fd-kpi__value">
            {scopedAttacks}
          </strong>
          <span className="fd-kpi__meta">
            {scopedAttacks > 0 ? 'Elevated RSYA / CDP activity' : 'All clients nominal'}
          </span>
        </article>
      </section>

      <section className="fd-card">
        <div className="fd-section-header">
          <div className="fd-section-header__title">
            <Activity size={18} />
            <h2>Client Traffic Health</h2>
          </div>
          <span className="fd-muted">Updated {new Date(data.updatedAtIso).toLocaleString('ru-RU')}</span>
        </div>

        <div className="fd-table-wrap">
          <table className="fd-table">
            <thead>
              <tr>
                <th>Client Tenant</th>
                <th>Status</th>
                <th>Events (24h)</th>
                <th>Blocked</th>
                <th>Quarantined</th>
                <th>Fraud Rate</th>
                <th>CPA Saved</th>
                <th>Flow Version</th>
              </tr>
            </thead>
            <tbody>
              {visibleTenants.length === 0 ? (
                <tr>
                  <td colSpan={8} className="fd-table__empty">
                    No tenants assigned to this account.
                  </td>
                </tr>
              ) : (
                visibleTenants.map((row) => (
                  <tr key={row.tenantId}>
                    <td>
                      <div className="fd-cell-stack">
                        <strong>{row.tenantName}</strong>
                        <span className="fd-mono fd-muted">{row.projectSlug}</span>
                      </div>
                    </td>
                    <td>
                      <span
                        className={`fd-badge ${
                          row.status === 'under_attack'
                            ? 'fd-badge--danger'
                            : row.status === 'shadow_testing'
                            ? 'fd-badge--warning'
                            : 'fd-badge--success'
                        }`}
                      >
                        {row.status === 'under_attack'
                          ? 'Active Attack'
                          : row.status === 'shadow_testing'
                          ? 'Shadow Testing'
                          : 'Healthy'}
                      </span>
                    </td>
                    <td>{row.events24h.toLocaleString('ru-RU')}</td>
                    <td>{row.blocked24h.toLocaleString('ru-RU')}</td>
                    <td>{row.quarantined24h.toLocaleString('ru-RU')}</td>
                    <td>{safePercent(row.blocked24h, row.events24h)}%</td>
                    <td className="fd-text-success">{formatRub(row.savedRub24h)}</td>
                    <td>
                      <span className="fd-mono">v{row.activeFlowVersion} live</span>
                      {row.shadowFlowVersion !== null && (
                        <span className="fd-badge fd-badge--info fd-ml-xs">
                          v{row.shadowFlowVersion} shadow
                        </span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <div className="fd-grid-2">
        <section className="fd-card">
          <div className="fd-section-header">
            <div className="fd-section-header__title">
              <GitCompare size={18} />
              <h2>Active Shadow-Mode Diffs</h2>
            </div>
            <Link href="/flows" className="fd-link">
              Open Flow Builder
            </Link>
          </div>
          {visibleShadowDiffs.length === 0 ? (
            <p className="fd-muted">No Shadow-Mode dry runs active for your visible tenants.</p>
          ) : (
            <div className="fd-stack">
              {visibleShadowDiffs.map((diff) => (
                <article key={`${diff.tenantId}-${diff.shadowVersion}`} className="fd-subcard">
                  <div className="fd-subcard__top">
                    <strong>{diff.tenantName}</strong>
                    <span
                      className={`fd-badge ${
                        diff.falsePositiveRisk === 'low'
                          ? 'fd-badge--success'
                          : diff.falsePositiveRisk === 'medium'
                          ? 'fd-badge--warning'
                          : 'fd-badge--danger'
                      }`}
                    >
                      FP Risk: {diff.falsePositiveRisk}
                    </span>
                  </div>
                  <p className="fd-muted fd-mono">
                    v{diff.liveVersion} (live) → v{diff.shadowVersion} (shadow) ·{' '}
                    {diff.comparedEvents.toLocaleString('ru-RU')} events
                  </p>
                  <div className="fd-pill-row">
                    <span className="fd-pill">+{diff.wouldBlockMore} would block</span>
                    <span className="fd-pill">+{diff.wouldQuarantineMore} would quarantine</span>
                    <span className="fd-pill fd-pill--success">
                      +{formatRub(diff.estimatedDeltaRub)} est. delta
                    </span>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="fd-card" data-testid="ru-isp-probe-panel">
          <div className="fd-section-header">
            <div className="fd-section-header__title">
              <Radio size={18} />
              <h2>RU ISP 16 KB Probe Monitor</h2>
            </div>
            <span className="fd-badge fd-badge--success">
              <ShieldCheck size={13} />
              Bundle 13.0 / 14.0 KB gz
            </span>
          </div>
          <p className="fd-muted fd-mb-sm">
            Synthetic reachability monitor checking first-party script delivery below the 16 KB
            TSPU/DPI threshold across Russian ISPs.
          </p>
          <div className="fd-table-wrap">
            <table className="fd-table fd-table--compact">
              <thead>
                <tr>
                  <th>ISP</th>
                  <th>Region</th>
                  <th>Payload</th>
                  <th>RTT</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {data.ispProbes.map((probe) => (
                  <tr key={`${probe.isp}-${probe.region}`}>
                    <td><strong>{probe.isp}</strong></td>
                    <td className="fd-mono">{probe.region}</td>
                    <td className="fd-mono">{probe.payloadKbGz.toFixed(1)} KB gz</td>
                    <td className="fd-mono">{probe.rttMs} ms</td>
                    <td>
                      <span
                        className={`fd-badge ${
                          probe.status === 'healthy'
                            ? 'fd-badge--success'
                            : probe.status === 'degraded'
                            ? 'fd-badge--warning'
                            : 'fd-badge--danger'
                        }`}
                      >
                        {probe.status === 'healthy' && <CheckCircle2 size={12} />}
                        {probe.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}

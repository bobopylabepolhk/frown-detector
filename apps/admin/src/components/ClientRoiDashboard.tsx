'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  BarChart3,
  Lock,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { useAdmin } from './AdminContext';
import type { ClientRoiData } from '@/lib/api-client';
import { canViewRoiDashboard } from '@/lib/rbac';
import { computeRoiSummary, formatRub, safePercent } from '@/lib/roi';

export function ClientRoiDashboard() {
  const { api, subject, agency, activeTenant } = useAdmin();
  const [rangeDays, setRangeDays] = useState<number>(7);
  const [data, setData] = useState<ClientRoiData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const reqSeqRef = useRef(0);

  const allowed = activeTenant ? canViewRoiDashboard(subject, activeTenant.id) : false;

  const loadRoi = useCallback(async () => {
    const seq = ++reqSeqRef.current;
    if (!activeTenant || !allowed) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await api.getClientRoi(activeTenant.id, rangeDays);
      if (seq !== reqSeqRef.current) return;
      setData(res);
    } catch (err) {
      if (seq !== reqSeqRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load ROI telemetry.');
    } finally {
      if (seq === reqSeqRef.current) setLoading(false);
    }
  }, [api, activeTenant, allowed, rangeDays]);

  useEffect(() => {
    void loadRoi();
  }, [loadRoi]);

  const summary = useMemo(
    () => computeRoiSummary(data?.buckets ?? [], data?.avgCpaRub ?? activeTenant?.avgCpaRub ?? 0),
    [data, activeTenant]
  );

  if (!activeTenant) {
    return (
      <section className="fd-card fd-restricted">
        <Lock size={24} />
        <h2>No Accessible Tenant</h2>
        <p className="fd-muted">You do not have access to any client tenant dashboards.</p>
      </section>
    );
  }

  if (!allowed) {
    return (
      <section className="fd-card fd-restricted">
        <Lock size={24} />
        <h2>Access Denied</h2>
        <p className="fd-muted">Your role does not have permission to view this client tenant.</p>
      </section>
    );
  }

  const maxReasonCount = Math.max(
    1,
    ...(data?.topReasonCodes.map((r) => r.count) ?? [1])
  );

  return (
    <div className="fd-page">
      <div className="fd-page__header">
        <div>
          <span className="fd-eyebrow">{agency.name} · Executive Antifraud Report</span>
          <h1 className="fd-page__title">{activeTenant.name} — ROI & Saved Budget</h1>
          <p className="fd-page__subtitle">
            Clean vs Shadowbanned vs Step-Up vs Quarantined outcomes with Yandex Direct RSYA vs
            Search breakdown.
          </p>
        </div>

        <div className="fd-toolbar">
          <div className="fd-segmented" role="group" aria-label="Date range">
            {[1, 7, 30].map((days) => (
              <button
                key={days}
                type="button"
                className={`fd-segmented__btn${rangeDays === days ? ' fd-segmented__btn--active' : ''}`}
                onClick={() => setRangeDays(days)}
              >
                {days}d
              </button>
            ))}
          </div>
          <button type="button" className="fd-btn fd-btn--secondary" onClick={() => void loadRoi()}>
            <RefreshCw size={15} />
            Refresh
          </button>
        </div>
      </div>

      {loading ? (
        <div className="fd-card fd-loading-state">Calculating ROI & saved budget…</div>
      ) : error ? (
        <div role="alert" className="fd-card fd-error-state">
          <div className="fd-error-state__header">
            <AlertTriangle size={20} />
            <h3>Unable to load ROI metrics</h3>
          </div>
          <p className="fd-muted">{error}</p>
          <button type="button" className="fd-btn fd-btn--secondary" onClick={() => void loadRoi()}>
            <RefreshCw size={15} />
            Retry
          </button>
        </div>
      ) : (
        <>
          <section className="fd-kpi-grid" aria-label="Client verdict KPIs">
            <article className="fd-card fd-kpi fd-kpi--highlight">
              <span className="fd-kpi__label">Estimated Saved Budget</span>
              <strong className="fd-kpi__value fd-text-success" data-testid="roi-saved-budget">
                {formatRub(summary.estimatedSavedRub)}
              </strong>
              <span className="fd-kpi__meta">
                {summary.blockedCount.toLocaleString('ru-RU')} blocked ×{' '}
                {formatRub(summary.effectiveAvgCpaRub)} avg CPA
              </span>
            </article>
            <article className="fd-card fd-kpi">
              <span className="fd-kpi__label">Clean (Allow + Pixel)</span>
              <strong className="fd-kpi__value">{summary.cleanCount.toLocaleString('ru-RU')}</strong>
              <span className="fd-kpi__meta">
                {safePercent(summary.cleanCount, summary.totalEvents)}% of total
              </span>
            </article>
            <article className="fd-card fd-kpi">
              <span className="fd-kpi__label">Shadowbanned / Tarpit</span>
              <strong className="fd-kpi__value fd-text-danger">
                {summary.blockedCount.toLocaleString('ru-RU')}
              </strong>
              <span className="fd-kpi__meta">
                {summary.shadowbannedCount} shadowban · {summary.tarpitCount} tarpit
              </span>
            </article>
            <article className="fd-card fd-kpi">
              <span className="fd-kpi__label">Step-Up Challenges</span>
              <strong className="fd-kpi__value fd-text-warning">
                {summary.challengeCount.toLocaleString('ru-RU')}
              </strong>
              <span className="fd-kpi__meta">SmartCaptcha / FlashCall / TG</span>
            </article>
            <article className="fd-card fd-kpi">
              <span className="fd-kpi__label">Quarantined (CRM Only)</span>
              <strong className="fd-kpi__value">
                {summary.quarantinedCount.toLocaleString('ru-RU')}
              </strong>
              <span className="fd-kpi__meta">
                Pixel blocked ({summary.pixelProtectionRatePct}% gated)
              </span>
            </article>
          </section>

          <div className="fd-grid-2">
            <section className="fd-card">
              <div className="fd-section-header">
                <div className="fd-section-header__title">
                  <BarChart3 size={18} />
                  <h2>RSYA vs Search Breakdown</h2>
                </div>
                <span className="fd-badge fd-badge--success">
                  <ShieldCheck size={13} />
                  Fraud rate: {summary.fraudRatePct}%
                </span>
              </div>
              <div className="fd-table-wrap">
                <table className="fd-table">
                  <thead>
                    <tr>
                      <th>Channel</th>
                      <th>Total</th>
                      <th>Clean</th>
                      <th>Blocked</th>
                      <th>Step-Up</th>
                      <th>Quarantine</th>
                      <th>Fraud %</th>
                      <th>Saved</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.byChannel.map((ch) => (
                      <tr key={ch.channel}>
                        <td><strong>{ch.label}</strong></td>
                        <td>{ch.total.toLocaleString('ru-RU')}</td>
                        <td>{ch.clean.toLocaleString('ru-RU')}</td>
                        <td className="fd-text-danger">{ch.blocked.toLocaleString('ru-RU')}</td>
                        <td>{ch.challenge.toLocaleString('ru-RU')}</td>
                        <td>{ch.quarantined.toLocaleString('ru-RU')}</td>
                        <td>{ch.fraudRatePct}%</td>
                        <td className="fd-text-success">{formatRub(ch.savedRub)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="fd-card">
              <div className="fd-section-header">
                <div className="fd-section-header__title">
                  <h2>Top Triggered Reason Codes</h2>
                </div>
                <span className="fd-muted">Last {rangeDays} days</span>
              </div>
              <div className="fd-bar-list">
                {(data?.topReasonCodes ?? []).length === 0 ? (
                  <p className="fd-muted">No fraud reason codes triggered in this period.</p>
                ) : (
                  (data?.topReasonCodes ?? []).map((item) => (
                    <div key={item.code} className="fd-bar-row">
                      <div className="fd-bar-row__top">
                        <div className="fd-bar-row__code">
                          <span className="fd-badge fd-badge--neutral">L{item.layer}</span>
                          <code className="fd-mono">{item.code}</code>
                        </div>
                        <strong>{item.count.toLocaleString('ru-RU')}</strong>
                      </div>
                      <div className="fd-bar-track">
                        <div
                          className="fd-bar-fill"
                          style={{ width: `${safePercent(item.count, maxReasonCount)}%` }}
                        />
                      </div>
                      <span className="fd-muted fd-text-sm">{item.description}</span>
                    </div>
                  ))
                )}
              </div>
            </section>
          </div>
        </>
      )}
    </div>
  );
}

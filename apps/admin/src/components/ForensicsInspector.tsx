'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  EyeOff,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ThumbsDown,
  ThumbsUp,
} from 'lucide-react';
import type { DecisionRecord, HumanLabel, VerifiedAgentInfo } from '@frown-detector/shared-types';
import { useAdmin } from './AdminContext';
import { ErrorBoundary } from './ErrorBoundary';
import type { ForensicsDetail } from '@/lib/api-client';
import { canInspectForensics, canLabelDecisions } from '@/lib/rbac';

type DecisionWithAgent = DecisionRecord & {
  verifiedAgent?: Partial<VerifiedAgentInfo> | null;
  agentAssisted?: boolean;
};

function isVerifiedAgentObject(value: unknown): value is Partial<VerifiedAgentInfo> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readSafeAgentField(value: unknown, fallback = 'unknown'): string {
  return typeof value === 'string' && value.trim().length > 0 ? value : fallback;
}

const COVERAGE_GAP_LABELS = new Map<string, string>([
  ['worker_unavailable', 'Dedicated Worker unavailable — cross-realm diff skipped (−0.15 confidence)'],
  ['ios_motion_gated', 'iOS DeviceMotion permission gated (0.0 penalty — honest baseline safe)'],
  ['webrtc_disabled', 'WebRTC disabled by browser/policy (−0.05 confidence)'],
  ['script_blocked', 'Client probe script blocked or stripped (−0.35 confidence)'],
  ['ingress_ja4_missing', 'Go TLS Ingress JA4 header missing (−0.25 confidence)'],
  ['redis_down', 'Redis hot state unavailable — velocity checks degraded (−0.20 confidence)'],
  ['pow_timed_out', 'Web Worker PoW timed out before completion (−0.10 confidence)'],
]);

const SIGNAL_LAYER_MAP: Readonly<Record<string, string>> = {
  NET_: 'L1 Network & TLS',
  BRW_: 'L2 Browser & Anti-Detect',
  BEH_: 'L3 Behavioral',
  DEC_: 'L3 Active Deception',
  POW_: 'L4 PoW & Binding',
  SCRIPT_: 'L4 PoW & Binding',
  VEL_: 'L5 Velocity',
  GTG_: 'L5 Global Threat Graph',
};

function getLayerLabel(signalId: string): string {
  for (const [prefix, label] of Object.entries(SIGNAL_LAYER_MAP)) {
    if (signalId.startsWith(prefix)) return label;
  }
  return 'Other Layer';
}

function getVerdictBadgeClass(verdict: DecisionRecord['verdict']): string {
  switch (verdict) {
    case 'allow':
      return 'fd-badge--success';
    case 'challenge':
      return 'fd-badge--warning';
    case 'quarantine_crm':
      return 'fd-badge--info';
    case 'shadowban':
    case 'tarpit':
      return 'fd-badge--danger';
  }
}

export function ForensicsInspector() {
  const { api, subject, activeTenant } = useAdmin();
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<DecisionRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ForensicsDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [labeling, setLabeling] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);
  const searchSeqRef = useRef(0);
  const selectedIdRef = useRef<string | null>(null);

  useEffect(() => {
    selectedIdRef.current = selectedId;
  }, [selectedId]);

  const scopeTenantId =
    subject.role === 'agency_owner' || subject.role === 'agency_engineer'
      ? undefined
      : activeTenant?.id;

  const canInspect = canInspectForensics(subject, scopeTenantId ?? activeTenant?.id);

  const runSearch = useCallback(
    async (searchText: string) => {
      const seq = ++searchSeqRef.current;
      if (!canInspect) {
        setLoading(false);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const list = await api.searchForensics(searchText, scopeTenantId);
        if (seq !== searchSeqRef.current) return;
        setResults(list);
        if (list.length > 0) {
          setSelectedId((prev) =>
            prev && list.some((d) => d.decisionId === prev) ? prev : list[0].decisionId
          );
        } else {
          setSelectedId(null);
          setDetail(null);
        }
      } catch (err) {
        if (seq !== searchSeqRef.current) return;
        setError(err instanceof Error ? err.message : 'Forensics search failed.');
      } finally {
        if (seq === searchSeqRef.current) setLoading(false);
      }
    },
    [api, canInspect, scopeTenantId]
  );

  useEffect(() => {
    void runSearch('');
  }, [runSearch]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    setFeedbackMsg(null);
    api
      .getForensicsDetail(selectedId, scopeTenantId)
      .then((res) => {
        if (!cancelled) setDetail(res);
      })
      .catch((err) => {
        if (!cancelled) {
          setDetail(null);
          setError(err instanceof Error ? err.message : 'Failed to load decision detail.');
        }
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [api, selectedId, scopeTenantId]);

  const handleLabel = async (label: HumanLabel) => {
    if (!detail) return;
    if (!canLabelDecisions(subject, detail.decision.tenantId)) return;
    const targetDecisionId = detail.decision.decisionId;
    const targetTenantId = detail.decision.tenantId;
    setLabeling(true);
    setError(null);
    setFeedbackMsg(null);
    try {
      const res = await api.submitHumanLabel(targetDecisionId, targetTenantId, label);
      setDetail((prev) =>
        prev && prev.decision.decisionId === res.decision.decisionId
          ? { ...prev, decision: res.decision }
          : prev
      );
      setResults((prev) =>
        prev.map((d) => (d.decisionId === res.decision.decisionId ? res.decision : d))
      );
      if (selectedIdRef.current === res.decision.decisionId) {
        setFeedbackMsg(
          label === 'confirmed_human'
            ? 'Marked Human and queued allow override for this device.'
            : 'Confirmed Fraud, queued ban override, and flagged for Threat Graph review.'
        );
      }
    } catch (err) {
      if (selectedIdRef.current === targetDecisionId) {
        setError(err instanceof Error ? err.message : 'Failed to submit label.');
      }
    } finally {
      setLabeling(false);
    }
  };

  if (!canInspect) {
    return (
      <section className="fd-card fd-restricted">
        <Lock size={24} />
        <h2>Forensics Access Denied</h2>
        <p className="fd-muted">You are not authorized to inspect decisions for this tenant.</p>
      </section>
    );
  }

  const canLabelSelected = detail?.decision
    ? canLabelDecisions(subject, detail.decision.tenantId)
    : false;
  const safeCoverageGaps = Array.isArray(detail?.decision?.coverageGaps)
    ? detail.decision.coverageGaps
    : [];
  const safeExecutedNodeIds = Array.isArray(detail?.decision?.executedNodeIds)
    ? detail.decision.executedNodeIds
    : [];
  const safeSignals = Array.isArray(detail?.signals) ? detail.signals : [];
  const decisionWithAgent = detail?.decision as DecisionWithAgent | undefined;
  const verifiedAgent = isVerifiedAgentObject(decisionWithAgent?.verifiedAgent)
    ? decisionWithAgent.verifiedAgent
    : null;
  const agentAssisted = decisionWithAgent?.agentAssisted === true;

  return (
    <div className="fd-page">
      <div className="fd-page__header">
        <div>
          <h1 className="fd-page__title">Decision & Device Forensics Inspector</h1>
          <p className="fd-page__subtitle">
            Search any <code className="fd-mono">fd_dec_*</code>,{' '}
            <code className="fd-mono">fd_did_*</code>, or <code className="fd-mono">fd_cls_*</code>{' '}
            ID. All telemetry is Zero-PII and rendered strictly as plain text.
          </p>
        </div>
      </div>

      <form
        className="fd-card fd-search-bar"
        onSubmit={(e) => {
          e.preventDefault();
          void runSearch(query);
        }}
      >
        <Search size={18} className="fd-muted" />
        <input
          type="search"
          className="fd-input fd-search-bar__input"
          aria-label="Search decisionId, deviceId, or clusterId"
          placeholder="Paste fd_dec_*, fd_did_*, fd_cls_*, or reason code…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <button type="submit" className="fd-btn fd-btn--primary">
          Inspect
        </button>
        <button
          type="button"
          className="fd-btn fd-btn--secondary"
          onClick={() => {
            setQuery('');
            void runSearch('');
          }}
        >
          <RefreshCw size={15} />
          Reset
        </button>
      </form>

      {error && (
        <div role="alert" className="fd-banner fd-banner--error">
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      {feedbackMsg && (
        <div role="status" className="fd-banner fd-banner--success">
          <CheckCircle2 size={16} />
          <span>{feedbackMsg}</span>
        </div>
      )}

      <div className="fd-forensics-layout">
        <aside className="fd-card fd-forensics-list" aria-label="Matching decisions">
          <h2 className="fd-panel-title">Matching Decisions ({results.length})</h2>
          {loading ? (
            <p className="fd-muted">Searching decisions…</p>
          ) : results.length === 0 ? (
            <p className="fd-muted">No matching Zero-PII decision records found.</p>
          ) : (
            <div className="fd-stack-sm">
              {results.map((item) => (
                <button
                  key={item.decisionId}
                  type="button"
                  className={`fd-decision-item${
                    selectedId === item.decisionId ? ' fd-decision-item--active' : ''
                  }`}
                  onClick={() => setSelectedId(item.decisionId)}
                >
                  <div className="fd-decision-item__top">
                    <span className={`fd-badge ${getVerdictBadgeClass(item.verdict)}`}>
                      {item.verdict}
                    </span>
                    <strong className="fd-mono">risk {item.riskScore}</strong>
                  </div>
                  <code className="fd-mono fd-truncate">{item.decisionId}</code>
                  <span className="fd-muted fd-text-sm fd-truncate">
                    {item.deviceId} · {item.geoRegion || item.geoCc} · {item.utmMedium || 'direct'}
                  </span>
                  {(() => {
                    const rowAgent = item as DecisionWithAgent;
                    const hasVerified = isVerifiedAgentObject(rowAgent.verifiedAgent);
                    if (!hasVerified && rowAgent.agentAssisted !== true) return null;
                    return (
                      <div className="fd-pill-row">
                        {hasVerified && (
                          <span className="fd-badge fd-badge--info">
                            {readSafeAgentField(rowAgent.verifiedAgent?.name)}
                          </span>
                        )}
                        {rowAgent.agentAssisted === true && (
                          <span className="fd-badge fd-badge--warning">Agent-Assisted</span>
                        )}
                      </div>
                    );
                  })()}
                </button>
              ))}
            </div>
          )}
        </aside>

        <section className="fd-forensics-detail">
          <ErrorBoundary
            title="Forensics Inspector recovered from malformed telemetry"
            onReset={() => setDetail(null)}
          >
          {detailLoading ? (
            <div className="fd-card fd-loading-state">Loading forensic breakdown…</div>
          ) : !detail || !detail.decision ? (
            <div className="fd-card fd-empty-state">
              Select a decision record to inspect 5-layer signals, coverage gaps, and DAG trace.
            </div>
          ) : (
            <>
              <div className="fd-card">
                <div className="fd-section-header">
                  <div>
                    <div className="fd-pill-row fd-mb-xs">
                      <span className={`fd-badge ${getVerdictBadgeClass(detail.decision.verdict)}`}>
                        {detail.decision.verdict}
                      </span>
                      <span className="fd-badge fd-badge--neutral">
                        Label: {detail.decision.humanLabel}
                      </span>
                      <span className="fd-badge fd-badge--neutral">
                        Pixel: {detail.decision.allowPixel ? 'ALLOWED' : 'BLOCKED'}
                      </span>
                      {verifiedAgent && (
                        <span
                          className={`fd-badge ${
                            verifiedAgent.verified === true ? 'fd-badge--info' : 'fd-badge--neutral'
                          }`}
                          data-testid="verified-agent-badge"
                        >
                          <Bot size={12} />
                          {`${verifiedAgent.verified === true ? 'Verified Agent' : 'Unverified Agent'}: ${readSafeAgentField(
                            verifiedAgent.name
                          )} · ${readSafeAgentField(verifiedAgent.category)} · ${readSafeAgentField(
                            verifiedAgent.method
                          )}`}
                        </span>
                      )}
                      {agentAssisted && (
                        <span
                          className="fd-badge fd-badge--warning"
                          data-testid="agent-assisted-badge"
                        >
                          Agent-Assisted
                        </span>
                      )}
                    </div>
                    <h2 className="fd-mono fd-break-all">{detail.decision.decisionId}</h2>
                    <p className="fd-muted fd-text-sm fd-mono">
                      did: {detail.decision.deviceId} · cls: {detail.decision.clusterId}
                    </p>
                  </div>

                  {canLabelSelected ? (
                    <div className="fd-btn-row" data-testid="forensics-label-actions">
                      <button
                        type="button"
                        className="fd-btn fd-btn--success"
                        disabled={labeling}
                        onClick={() => void handleLabel('confirmed_human')}
                      >
                        <ThumbsUp size={15} />
                        Mark Human
                      </button>
                      <button
                        type="button"
                        className="fd-btn fd-btn--danger"
                        disabled={labeling}
                        onClick={() => void handleLabel('confirmed_fraud')}
                      >
                        <ThumbsDown size={15} />
                        Confirm Fraud
                      </button>
                    </div>
                  ) : (
                    <span className="fd-badge fd-badge--neutral" data-testid="forensics-readonly-badge">
                      <EyeOff size={13} />
                      Read-only ({subject.role})
                    </span>
                  )}
                </div>

                <div className="fd-meta-grid">
                  <div>
                    <span className="fd-meta-label">Risk Score</span>
                    <strong className="fd-mono">{detail.decision.riskScore} / 100</strong>
                  </div>
                  <div>
                    <span className="fd-meta-label">Confidence</span>
                    <strong className="fd-mono">
                      {Number.isFinite(detail.decision.confidence)
                        ? `${Math.round(detail.decision.confidence * 100)}%`
                        : '—'}
                    </strong>
                  </div>
                  <div>
                    <span className="fd-meta-label">TCP / TLS RTT</span>
                    <strong className="fd-mono">
                      {Number.isFinite(detail.decision.tcpRttUs)
                        ? `${Math.round(detail.decision.tcpRttUs / 1000)} ms`
                        : '—'}{' '}
                      /{' '}
                      {Number.isFinite(detail.decision.tlsRttUs)
                        ? `${Math.round(detail.decision.tlsRttUs / 1000)} ms`
                        : '—'}
                    </strong>
                  </div>
                  <div>
                    <span className="fd-meta-label">ASN / Type</span>
                    <strong className="fd-mono">
                      AS{detail.decision.asn} ({detail.decision.asnType})
                    </strong>
                  </div>
                  <div>
                    <span className="fd-meta-label">JA4 Fingerprint</span>
                    <strong className="fd-mono fd-break-all">{detail.ja4Observed || '—'}</strong>
                  </div>
                  <div>
                    <span className="fd-meta-label">Worker vs Main</span>
                    <strong>{detail.workerDiffSummary}</strong>
                  </div>
                </div>
              </div>

              {/* Explicit coverageGaps[] panel — ALWAYS shown, never hidden */}
              <div className="fd-card" data-testid="coverage-gaps-panel">
                <div className="fd-section-header">
                  <div className="fd-section-header__title">
                    {safeCoverageGaps.length > 0 ? (
                      <ShieldAlert size={18} className="fd-text-warning" />
                    ) : (
                      <ShieldCheck size={18} className="fd-text-success" />
                    )}
                    <h3>Coverage Gaps ({safeCoverageGaps.length})</h3>
                  </div>
                </div>
                {safeCoverageGaps.length === 0 ? (
                  <p className="fd-muted">
                    No coverage gaps recorded — all expected probes completed cleanly.
                  </p>
                ) : (
                  <ul className="fd-gap-list">
                    {safeCoverageGaps.map((gap) => (
                      <li key={gap} className="fd-gap-item">
                        <code className="fd-mono fd-badge fd-badge--warning">{gap}</code>
                        <span>{COVERAGE_GAP_LABELS.get(gap) ?? 'Probe unavailable during evaluation.'}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="fd-card">
                <div className="fd-section-header">
                  <h3>Executed DAG Path</h3>
                  <span className="fd-mono fd-muted">{detail.decision.flowVersionId}</span>
                </div>
                <div className="fd-dag-pills">
                  {safeExecutedNodeIds.map((nodeId, idx) => (
                    <React.Fragment key={`${nodeId}-${idx}`}>
                      <span className="fd-dag-pill fd-mono">{nodeId}</span>
                      {idx < safeExecutedNodeIds.length - 1 && (
                        <span className="fd-muted" aria-hidden="true">→</span>
                      )}
                    </React.Fragment>
                  ))}
                </div>
              </div>

              <div className="fd-card">
                <div className="fd-section-header">
                  <h3>5-Layer Signal Breakdown</h3>
                  <span className="fd-muted">{detail.subnetPrefixLabel}</span>
                </div>
                <div className="fd-table-wrap">
                  <table className="fd-table">
                    <thead>
                      <tr>
                        <th>Layer</th>
                        <th>Signal ID</th>
                        <th>Triggered</th>
                        <th>Score Delta</th>
                        <th>Evidence (Plain Text)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {safeSignals.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="fd-table__empty">
                            No signal events recorded for this decision.
                          </td>
                        </tr>
                      ) : (
                        safeSignals.map((sig, idx) => (
                          <tr key={`${sig.signalId}-${idx}`}>
                            <td>{getLayerLabel(sig.signalId)}</td>
                            <td>
                              <code className="fd-mono">{sig.signalId}</code>
                            </td>
                            <td>
                              <span
                                className={`fd-badge ${
                                  sig.triggered ? 'fd-badge--danger' : 'fd-badge--neutral'
                                }`}
                              >
                                {sig.triggered ? 'TRIGGERED' : 'ok'}
                              </span>
                            </td>
                            <td className="fd-mono">
                              {sig.scoreDelta > 0 ? `+${sig.scoreDelta}` : sig.scoreDelta}
                            </td>
                            <td>
                              <code className="fd-mono fd-text-sm fd-break-all">
                                {sig.metaJson}
                              </code>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
          </ErrorBoundary>
        </section>
      </div>
    </div>
  );
}

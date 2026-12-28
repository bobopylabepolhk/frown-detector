import type {
  DecisionQueryFilter,
  DecisionRecord,
  HourlyRoiBucket,
  HumanLabel,
  SignalEventRecord,
  TelemetryStore,
} from '@frown-detector/shared-types';

export interface ClickHouseHttpOptions {
  baseUrl: string; // e.g., http://clickhouse:8123
  database?: string;
  username?: string;
  password?: string;
  timeoutMs?: number;
}

function escapeChString(v: string): string {
  return v.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function decisionToChRow(d: DecisionRecord): Record<string, unknown> {
  return {
    ts: d.ts.replace('T', ' ').replace('Z', ''),
    agency_id: d.agencyId,
    tenant_id: d.tenantId,
    project_id: d.projectId,
    decision_id: d.decisionId,
    device_id: d.deviceId,
    cluster_id: d.clusterId,
    trigger_type: d.triggerType,
    flow_version_id: d.flowVersionId,
    is_shadow_eval: d.isShadowEval ? 1 : 0,
    verdict: d.verdict,
    allow_pixel: d.allowPixel ? 1 : 0,
    risk_score: d.riskScore,
    confidence: d.confidence,
    reason_codes: d.reasonCodes,
    coverage_gaps: d.coverageGaps,
    executed_node_ids: d.executedNodeIds,
    asn: d.asn,
    asn_type: d.asnType,
    geo_cc: d.geoCc,
    geo_region: d.geoRegion,
    ja4_family: d.ja4Family,
    tcp_rtt_us: d.tcpRttUs,
    tls_rtt_us: d.tlsRttUs,
    utm_source: d.utmSource,
    utm_medium: d.utmMedium,
    utm_campaign_hash: d.utmCampaignHash.slice(0, 16),
    placement_hash: d.placementHash.slice(0, 16),
    phone_hmac_short: d.phoneHmacShort.slice(0, 16),
    est_saved_rub: d.estSavedRub,
    latency_ms: d.latencyMs,
    human_label: d.humanLabel,
  };
}

function chRowToDecision(r: Record<string, unknown>): DecisionRecord {
  return {
    ts: String(r.ts).includes('T') ? String(r.ts) : `${String(r.ts).replace(' ', 'T')}Z`,
    agencyId: String(r.agency_id),
    tenantId: String(r.tenant_id),
    projectId: String(r.project_id),
    decisionId: String(r.decision_id),
    deviceId: String(r.device_id),
    clusterId: String(r.cluster_id),
    triggerType: r.trigger_type as DecisionRecord['triggerType'],
    flowVersionId: String(r.flow_version_id),
    isShadowEval: Number(r.is_shadow_eval) === 1,
    verdict: r.verdict as DecisionRecord['verdict'],
    allowPixel: Number(r.allow_pixel) === 1,
    riskScore: Number(r.risk_score),
    confidence: Number(r.confidence),
    reasonCodes: Array.isArray(r.reason_codes) ? (r.reason_codes as string[]) : [],
    coverageGaps: Array.isArray(r.coverage_gaps) ? (r.coverage_gaps as string[]) : [],
    executedNodeIds: Array.isArray(r.executed_node_ids) ? (r.executed_node_ids as string[]) : [],
    asn: Number(r.asn ?? 0),
    asnType: (r.asn_type as DecisionRecord['asnType']) ?? 'unknown',
    geoCc: String(r.geo_cc ?? ''),
    geoRegion: String(r.geo_region ?? ''),
    ja4Family: String(r.ja4_family ?? ''),
    tcpRttUs: Number(r.tcp_rtt_us ?? 0),
    tlsRttUs: Number(r.tls_rtt_us ?? 0),
    utmSource: String(r.utm_source ?? ''),
    utmMedium: String(r.utm_medium ?? ''),
    utmCampaignHash: String(r.utm_campaign_hash ?? '').replace(/\0+$/, ''),
    placementHash: String(r.placement_hash ?? '').replace(/\0+$/, ''),
    phoneHmacShort: String(r.phone_hmac_short ?? '').replace(/\0+$/, ''),
    estSavedRub: Number(r.est_saved_rub ?? 0),
    latencyMs: Number(r.latency_ms ?? 0),
    humanLabel: (r.human_label as HumanLabel) ?? 'unlabeled',
  };
}

export class ClickHouseTelemetryStore implements TelemetryStore {
  private readonly baseUrl: string;
  private readonly database: string;
  private readonly headers: Record<string, string>;
  private readonly timeoutMs: number;

  constructor(opts: ClickHouseHttpOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, '');
    this.database = opts.database ?? 'default';
    this.timeoutMs = opts.timeoutMs ?? 5_000;
    this.headers = { 'Content-Type': 'text/plain; charset=utf-8' };
    if (opts.username) {
      this.headers['X-ClickHouse-User'] = opts.username;
    }
    if (opts.password) {
      this.headers['X-ClickHouse-Key'] = opts.password;
    }
  }

  private async query(sql: string, body?: string): Promise<string> {
    const url = `${this.baseUrl}/?database=${encodeURIComponent(this.database)}&query=${encodeURIComponent(sql)}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: this.headers,
        body: body ?? '',
        signal: controller.signal,
      });
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`ClickHouse HTTP ${res.status}: ${text.slice(0, 300)}`);
      }
      return res.text();
    } finally {
      clearTimeout(timer);
    }
  }

  async insertDecision(record: DecisionRecord): Promise<void> {
    await this.insertDecisions([record]);
  }

  async insertDecisions(records: DecisionRecord[]): Promise<void> {
    if (records.length === 0) return;
    const payload = records.map((r) => JSON.stringify(decisionToChRow(r))).join('\n');
    await this.query('INSERT INTO fd_decisions FORMAT JSONEachRow', payload);
  }

  async insertSignalEvents(events: SignalEventRecord[]): Promise<void> {
    if (events.length === 0) return;
    const payload = events
      .map((e) =>
        JSON.stringify({
          ts: e.ts.replace('T', ' ').replace('Z', ''),
          tenant_id: e.tenantId,
          project_id: e.projectId,
          decision_id: e.decisionId,
          signal_id: e.signalId,
          triggered: e.triggered ? 1 : 0,
          score_delta: e.scoreDelta,
          meta_json: e.metaJson,
        })
      )
      .join('\n');
    await this.query('INSERT INTO fd_signal_events FORMAT JSONEachRow', payload);
  }

  async getDecisionById(decisionId: string, tenantId?: string): Promise<DecisionRecord | null> {
    const rows = await this.queryDecisions({
      decisionId,
      tenantId,
      includeShadow: true,
      limit: 1,
    });
    return rows[0] ?? null;
  }

  async queryDecisions(filter: DecisionQueryFilter): Promise<DecisionRecord[]> {
    const clauses: string[] = [];
    if (!filter.includeShadow) clauses.push('is_shadow_eval = 0');
    if (filter.tenantId) clauses.push(`tenant_id = '${escapeChString(filter.tenantId)}'`);
    if (filter.projectId) clauses.push(`project_id = '${escapeChString(filter.projectId)}'`);
    if (filter.decisionId) clauses.push(`decision_id = '${escapeChString(filter.decisionId)}'`);
    if (filter.deviceId) clauses.push(`device_id = '${escapeChString(filter.deviceId)}'`);
    if (filter.clusterId) clauses.push(`cluster_id = '${escapeChString(filter.clusterId)}'`);
    if (filter.verdict) clauses.push(`verdict = '${escapeChString(filter.verdict)}'`);
    if (filter.fromIso) clauses.push(`ts >= parseDateTime64BestEffort('${escapeChString(filter.fromIso)}', 3, 'UTC')`);
    if (filter.toIso) clauses.push(`ts <= parseDateTime64BestEffort('${escapeChString(filter.toIso)}', 3, 'UTC')`);
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(1000, filter.limit ?? 200));
    const text = await this.query(
      `SELECT * FROM fd_decisions ${where} ORDER BY ts DESC LIMIT ${limit} FORMAT JSONEachRow`
    );
    return text
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((line) => chRowToDecision(JSON.parse(line) as Record<string, unknown>));
  }

  async getSignalEvents(decisionId: string, tenantId?: string): Promise<SignalEventRecord[]> {
    const clauses = [`decision_id = '${escapeChString(decisionId)}'`];
    if (tenantId) clauses.push(`tenant_id = '${escapeChString(tenantId)}'`);
    const text = await this.query(
      `SELECT * FROM fd_signal_events WHERE ${clauses.join(' AND ')} ORDER BY ts ASC FORMAT JSONEachRow`
    );
    return text
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((line) => {
        const r = JSON.parse(line) as Record<string, unknown>;
        return {
          ts: String(r.ts).includes('T') ? String(r.ts) : `${String(r.ts).replace(' ', 'T')}Z`,
          tenantId: String(r.tenant_id),
          projectId: String(r.project_id),
          decisionId: String(r.decision_id),
          signalId: String(r.signal_id),
          triggered: Number(r.triggered) === 1,
          scoreDelta: Number(r.score_delta),
          metaJson: String(r.meta_json ?? '{}'),
        };
      });
  }

  async updateHumanLabel(
    decisionId: string,
    tenantId: string,
    label: HumanLabel
  ): Promise<boolean> {
    await this.query(
      `ALTER TABLE fd_decisions UPDATE human_label = '${escapeChString(label)}' WHERE decision_id = '${escapeChString(decisionId)}' AND tenant_id = '${escapeChString(tenantId)}'`
    );
    return true;
  }

  async getHourlyRoi(filter: {
    tenantId?: string;
    projectId?: string;
    fromIso?: string;
    toIso?: string;
  }): Promise<HourlyRoiBucket[]> {
    const clauses: string[] = [];
    if (filter.tenantId) clauses.push(`tenant_id = '${escapeChString(filter.tenantId)}'`);
    if (filter.projectId) clauses.push(`project_id = '${escapeChString(filter.projectId)}'`);
    if (filter.fromIso) clauses.push(`hour >= parseDateTimeBestEffort('${escapeChString(filter.fromIso)}')`);
    if (filter.toIso) clauses.push(`hour <= parseDateTimeBestEffort('${escapeChString(filter.toIso)}')`);
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const text = await this.query(
      `SELECT tenant_id, project_id, hour, verdict, utm_medium,
              sum(events) AS events, sum(saved_rub) AS saved_rub,
              sum(pixels_allowed) AS pixels_allowed, sum(pixels_blocked) AS pixels_blocked
       FROM mv_tenant_hourly_roi
       ${where}
       GROUP BY tenant_id, project_id, hour, verdict, utm_medium
       ORDER BY hour ASC
       FORMAT JSONEachRow`
    );
    return text
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((line) => {
        const r = JSON.parse(line) as Record<string, unknown>;
        return {
          tenantId: String(r.tenant_id),
          projectId: String(r.project_id),
          hour: String(r.hour).includes('T') ? String(r.hour) : `${String(r.hour).replace(' ', 'T')}Z`,
          verdict: r.verdict as HourlyRoiBucket['verdict'],
          utmMedium: String(r.utm_medium ?? ''),
          events: Number(r.events ?? 0),
          savedRub: Number(r.saved_rub ?? 0),
          pixelsAllowed: Number(r.pixels_allowed ?? 0),
          pixelsBlocked: Number(r.pixels_blocked ?? 0),
        };
      });
  }
}

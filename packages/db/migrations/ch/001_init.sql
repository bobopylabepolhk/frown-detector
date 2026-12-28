-- Frown Detector — ClickHouse Zero-PII Telemetry & Analytics DDL
-- Aligned with .ctx/02-architecture-and-stack.md §5.3

CREATE TABLE IF NOT EXISTS fd_decisions (
  ts                  DateTime64(3, 'UTC'),
  event_date          Date MATERIALIZED toDate(ts),
  agency_id           UUID,
  tenant_id           UUID,
  project_id          UUID,
  decision_id         String,                     -- fd_dec_*
  device_id           String,                     -- fd_did_*
  cluster_id          String,                     -- fd_cls_*
  trigger_type        LowCardinality(String),     -- page_load | form_submit | cta_click | quiz_step | webhook_inbound | api_check
  flow_version_id     UUID,
  is_shadow_eval      UInt8 DEFAULT 0,            -- 1 = Shadow-Mode dry-run record
  verdict             LowCardinality(String),     -- allow | challenge | quarantine_crm | shadowban | tarpit
  allow_pixel         UInt8,
  risk_score          UInt8,                      -- 0..100
  confidence          Float32,                    -- 0..1 (penalized by coverage_gaps)
  reason_codes        Array(LowCardinality(String)),
  coverage_gaps       Array(LowCardinality(String)),
  executed_node_ids   Array(String),
  asn                 UInt32,
  asn_type            LowCardinality(String),
  geo_cc              LowCardinality(String),
  geo_region          LowCardinality(String),
  ja4_family          LowCardinality(String),
  tcp_rtt_us          UInt32,
  tls_rtt_us          UInt32,
  utm_source          LowCardinality(String),     -- e.g., yandex, vk, tg
  utm_medium          LowCardinality(String),     -- e.g., cpc, rsya
  utm_campaign_hash   FixedString(16),
  placement_hash      FixedString(16),            -- e.g., hashed RSYA site ID
  phone_hmac_short    FixedString(16),            -- Prefix of HMAC(tenant_pepper, phone), '' if none
  est_saved_rub       Float32,                    -- Populated when blocked/shadowbanned
  latency_ms          UInt16,
  human_label         LowCardinality(String) DEFAULT 'unlabeled' -- unlabeled | confirmed_human | confirmed_fraud
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(event_date)
ORDER BY (tenant_id, project_id, ts, decision_id)
TTL event_date + INTERVAL 90 DAY DELETE;

CREATE TABLE IF NOT EXISTS fd_signal_events (
  ts            DateTime64(3, 'UTC'),
  event_date    Date MATERIALIZED toDate(ts),
  tenant_id     UUID,
  project_id    UUID,
  decision_id   String,
  signal_id     LowCardinality(String),           -- e.g., NET_RTT_DELTA, BRW_WORKER_DIFF
  triggered     UInt8,
  score_delta   Int16,
  meta_json     String                            -- Strictly non-PII diagnostic metrics
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(event_date)
ORDER BY (tenant_id, project_id, signal_id, ts)
TTL event_date + INTERVAL 30 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_tenant_hourly_roi
ENGINE = SummingMergeTree()
ORDER BY (tenant_id, project_id, hour, verdict, utm_medium)
AS SELECT
  tenant_id,
  project_id,
  toStartOfHour(ts) AS hour,
  verdict,
  utm_medium,
  count() AS events,
  sum(est_saved_rub) AS saved_rub,
  countIf(is_shadow_eval = 0 AND allow_pixel = 1) AS pixels_allowed,
  countIf(is_shadow_eval = 0 AND allow_pixel = 0) AS pixels_blocked
FROM fd_decisions
WHERE is_shadow_eval = 0
GROUP BY tenant_id, project_id, hour, verdict, utm_medium;

-- Frown Detector — PostgreSQL Control Plane DDL (Strict Zero-PII)
-- Aligned with .ctx/02-architecture-and-stack.md §5.1

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS agencies (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name            TEXT NOT NULL,
  brand_domain    TEXT,
  brand_logo_url  TEXT,
  theme_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tenants (
  id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  agency_id               UUID NOT NULL REFERENCES agencies(id),
  name                    TEXT NOT NULL,
  slug                    TEXT NOT NULL UNIQUE,
  global_threat_opt_in    BOOLEAN NOT NULL DEFAULT false,
  tenant_hmac_pepper_ref  TEXT NOT NULL,          -- KMS/Vault secret reference, rotated quarterly
  status                  TEXT NOT NULL CHECK (status IN ('active','suspended','archived')) DEFAULT 'active',
  created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email           TEXT NOT NULL UNIQUE,
  password_hash   TEXT NOT NULL,                  -- Argon2id
  full_name       TEXT NOT NULL,
  is_superadmin   BOOLEAN NOT NULL DEFAULT false,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tenant_memberships (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  agency_id        UUID NOT NULL REFERENCES agencies(id) ON DELETE CASCADE,
  tenant_id        UUID REFERENCES tenants(id) ON DELETE CASCADE, -- NULL = agency-wide access
  role             TEXT NOT NULL CHECK (role IN (
                     'agency_owner','agency_engineer','agency_marketer',
                     'client_admin','client_viewer'
                   )),
  can_edit_flows   BOOLEAN NOT NULL DEFAULT false, -- Optional grant for client_admin
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (user_id, agency_id, tenant_id)
);

CREATE TABLE IF NOT EXISTS projects (
  id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name                    TEXT NOT NULL,
  slug                    TEXT NOT NULL UNIQUE,
  allowed_origins         TEXT[] NOT NULL DEFAULT '{}',
  cname_host              TEXT UNIQUE,            -- e.g., fd.client-domain.ru
  fail_mode               TEXT NOT NULL CHECK (fail_mode IN ('fail_open','fail_closed')) DEFAULT 'fail_closed',
  avg_cpa_rub             NUMERIC(12,2) NOT NULL DEFAULT 0, -- Used for ROI saved-budget estimates
  active_flow_version_id  UUID,
  shadow_flow_version_id  UUID,
  created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS api_keys (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  key_type        TEXT NOT NULL CHECK (key_type IN ('publishable','secret')),
  env             TEXT NOT NULL CHECK (env IN ('live','test')),
  key_prefix      TEXT NOT NULL,                  -- e.g., fd_sec_live_9a2f...
  key_hash        TEXT NOT NULL UNIQUE,           -- SHA-256 of full key (never plaintext)
  label           TEXT NOT NULL,
  last_used_at    TIMESTAMPTZ,
  revoked_at      TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS flow_blueprints (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  agency_id       UUID REFERENCES agencies(id),   -- NULL = system built-in blueprint
  name            TEXT NOT NULL,
  category        TEXT NOT NULL,                  -- 'tilda_lead' | 'b2b_nextjs' | 'messenger' | 'quiz_pii'
  description     TEXT NOT NULL,
  graph_json      JSONB NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS flows (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name            TEXT NOT NULL,
  blueprint_id    UUID REFERENCES flow_blueprints(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS flow_versions (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  flow_id         UUID NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
  version         INTEGER NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('draft','shadow','published','archived')) DEFAULT 'draft',
  graph_json      JSONB NOT NULL,
  compiled_hash   TEXT NOT NULL,
  created_by      UUID REFERENCES users(id),
  published_at    TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (flow_id, version)
);

CREATE TABLE IF NOT EXISTS device_overrides (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  project_id      UUID REFERENCES projects(id) ON DELETE CASCADE,
  target_type     TEXT NOT NULL CHECK (target_type IN ('device_id','cluster_id','ip_subnet_hmac')),
  target_value    TEXT NOT NULL,                  -- fd_did_*, fd_cls_*, or subnet HMAC
  action          TEXT NOT NULL CHECK (action IN ('allow','block','challenge')),
  reason          TEXT,
  source_dec_id   TEXT,                           -- Linked fd_dec_* from Forensics Inspector
  expires_at      TIMESTAMPTZ,
  created_by      UUID REFERENCES users(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, target_type, target_value)
);

CREATE TABLE IF NOT EXISTS webhook_endpoints (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id          UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  direction           TEXT NOT NULL CHECK (direction IN ('inbound','outbound')),
  name                TEXT NOT NULL,
  target_url          TEXT,                       -- Outbound CRM/TG endpoint
  inbound_source      TEXT,                       -- 'tilda' | 'marquiz' | 'bitrix' | 'custom'
  signing_secret_ref  TEXT NOT NULL,
  field_mapping_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
  enabled             BOOLEAN NOT NULL DEFAULT true,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS stepup_configs (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  provider            TEXT NOT NULL CHECK (provider IN ('smartcaptcha','flashcall_zvonok','flashcall_ucaller','sms_ru','telegram_bot')),
  credentials_ref     TEXT NOT NULL,              -- Encrypted vault reference
  config_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
  enabled             BOOLEAN NOT NULL DEFAULT true,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

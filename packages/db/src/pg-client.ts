import pg from 'pg';
import type {
  AgencyRecord,
  ApiKeyRecord,
  ControlPlaneStore,
  DeviceOverrideRecord,
  FlowBlueprintRecord,
  FlowRecord,
  FlowVersionRecord,
  OverrideTargetType,
  ProjectRecord,
  StepUpConfigRecord,
  TenantMembershipRecord,
  TenantRecord,
  UserRecord,
  WebhookEndpointRecord,
} from '@frown-detector/shared-types';

const { Pool } = pg;

function toIso(v: Date | string | null | undefined): string | null {
  if (!v) return null;
  return v instanceof Date ? v.toISOString() : String(v);
}

function rowToAgency(r: Record<string, unknown>): AgencyRecord {
  return {
    id: String(r.id),
    name: String(r.name),
    brandDomain: r.brand_domain ? String(r.brand_domain) : null,
    brandLogoUrl: r.brand_logo_url ? String(r.brand_logo_url) : null,
    themeJson: (r.theme_json as Record<string, unknown>) ?? {},
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

function rowToTenant(r: Record<string, unknown>): TenantRecord {
  return {
    id: String(r.id),
    agencyId: String(r.agency_id),
    name: String(r.name),
    slug: String(r.slug),
    globalThreatOptIn: Boolean(r.global_threat_opt_in),
    tenantHmacPepperRef: String(r.tenant_hmac_pepper_ref),
    status: r.status as TenantRecord['status'],
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

function rowToUser(r: Record<string, unknown>): UserRecord {
  return {
    id: String(r.id),
    email: String(r.email),
    passwordHash: String(r.password_hash),
    fullName: String(r.full_name),
    isSuperadmin: Boolean(r.is_superadmin),
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

function rowToMembership(r: Record<string, unknown>): TenantMembershipRecord {
  return {
    id: String(r.id),
    userId: String(r.user_id),
    agencyId: String(r.agency_id),
    tenantId: r.tenant_id ? String(r.tenant_id) : null,
    role: r.role as TenantMembershipRecord['role'],
    canEditFlows: Boolean(r.can_edit_flows),
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

function rowToProject(r: Record<string, unknown>): ProjectRecord {
  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    name: String(r.name),
    slug: String(r.slug),
    allowedOrigins: Array.isArray(r.allowed_origins) ? (r.allowed_origins as string[]) : [],
    cnameHost: r.cname_host ? String(r.cname_host) : null,
    failMode: r.fail_mode as ProjectRecord['failMode'],
    avgCpaRub: Number(r.avg_cpa_rub ?? 0),
    activeFlowVersionId: r.active_flow_version_id ? String(r.active_flow_version_id) : null,
    shadowFlowVersionId: r.shadow_flow_version_id ? String(r.shadow_flow_version_id) : null,
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

function rowToApiKey(r: Record<string, unknown>): ApiKeyRecord {
  return {
    id: String(r.id),
    projectId: String(r.project_id),
    keyType: r.key_type as ApiKeyRecord['keyType'],
    env: r.env as ApiKeyRecord['env'],
    keyPrefix: String(r.key_prefix),
    keyHash: String(r.key_hash),
    label: String(r.label),
    lastUsedAt: toIso(r.last_used_at as Date | string | null),
    revokedAt: toIso(r.revoked_at as Date | string | null),
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

function rowToBlueprint(r: Record<string, unknown>): FlowBlueprintRecord {
  return {
    id: String(r.id),
    agencyId: r.agency_id ? String(r.agency_id) : null,
    name: String(r.name),
    category: r.category as FlowBlueprintRecord['category'],
    description: String(r.description),
    graphJson: r.graph_json as FlowBlueprintRecord['graphJson'],
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

function rowToFlow(r: Record<string, unknown>): FlowRecord {
  return {
    id: String(r.id),
    projectId: String(r.project_id),
    name: String(r.name),
    blueprintId: r.blueprint_id ? String(r.blueprint_id) : null,
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

function rowToFlowVersion(r: Record<string, unknown>): FlowVersionRecord {
  return {
    id: String(r.id),
    flowId: String(r.flow_id),
    version: Number(r.version),
    status: r.status as FlowVersionRecord['status'],
    graphJson: r.graph_json as FlowVersionRecord['graphJson'],
    compiledHash: String(r.compiled_hash),
    createdBy: r.created_by ? String(r.created_by) : null,
    publishedAt: toIso(r.published_at as Date | string | null),
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

function rowToOverride(r: Record<string, unknown>): DeviceOverrideRecord {
  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    projectId: r.project_id ? String(r.project_id) : null,
    targetType: r.target_type as DeviceOverrideRecord['targetType'],
    targetValue: String(r.target_value),
    action: r.action as DeviceOverrideRecord['action'],
    reason: r.reason ? String(r.reason) : null,
    sourceDecId: r.source_dec_id ? String(r.source_dec_id) : null,
    expiresAt: toIso(r.expires_at as Date | string | null),
    createdBy: r.created_by ? String(r.created_by) : null,
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

function rowToWebhook(r: Record<string, unknown>): WebhookEndpointRecord {
  return {
    id: String(r.id),
    projectId: String(r.project_id),
    direction: r.direction as WebhookEndpointRecord['direction'],
    name: String(r.name),
    targetUrl: r.target_url ? String(r.target_url) : null,
    inboundSource: r.inbound_source ? (String(r.inbound_source) as WebhookEndpointRecord['inboundSource']) : null,
    signingSecretRef: String(r.signing_secret_ref),
    fieldMappingJson: (r.field_mapping_json as Record<string, unknown>) ?? {},
    enabled: Boolean(r.enabled),
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

function rowToStepUpConfig(r: Record<string, unknown>): StepUpConfigRecord {
  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    provider: r.provider as StepUpConfigRecord['provider'],
    credentialsRef: String(r.credentials_ref),
    configJson: (r.config_json as Record<string, unknown>) ?? {},
    enabled: Boolean(r.enabled),
    createdAt: toIso(r.created_at as Date | string) ?? new Date().toISOString(),
  };
}

export class PgControlPlaneStore implements ControlPlaneStore {
  private readonly pool: pg.Pool;

  constructor(connectionStringOrPool: string | pg.Pool) {
    this.pool =
      typeof connectionStringOrPool === 'string'
        ? new Pool({ connectionString: connectionStringOrPool })
        : connectionStringOrPool;
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  async getAgency(id: string): Promise<AgencyRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM agencies WHERE id = $1', [id]);
    return rows[0] ? rowToAgency(rows[0]) : null;
  }

  async upsertAgency(a: AgencyRecord): Promise<AgencyRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO agencies (id, name, brand_domain, brand_logo_url, theme_json, created_at)
       VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         brand_domain = EXCLUDED.brand_domain,
         brand_logo_url = EXCLUDED.brand_logo_url,
         theme_json = EXCLUDED.theme_json
       RETURNING *`,
      [a.id, a.name, a.brandDomain, a.brandLogoUrl, JSON.stringify(a.themeJson), a.createdAt]
    );
    return rowToAgency(rows[0] as Record<string, unknown>);
  }

  async listAgencies(): Promise<AgencyRecord[]> {
    const { rows } = await this.pool.query('SELECT * FROM agencies ORDER BY created_at DESC');
    return rows.map((r) => rowToAgency(r as Record<string, unknown>));
  }

  async getTenant(id: string): Promise<TenantRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM tenants WHERE id = $1', [id]);
    return rows[0] ? rowToTenant(rows[0]) : null;
  }

  async getTenantBySlug(slug: string): Promise<TenantRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM tenants WHERE slug = $1', [slug]);
    return rows[0] ? rowToTenant(rows[0]) : null;
  }

  async listTenants(agencyId?: string): Promise<TenantRecord[]> {
    const { rows } = agencyId
      ? await this.pool.query('SELECT * FROM tenants WHERE agency_id = $1 ORDER BY created_at DESC', [agencyId])
      : await this.pool.query('SELECT * FROM tenants ORDER BY created_at DESC');
    return rows.map((r) => rowToTenant(r as Record<string, unknown>));
  }

  async upsertTenant(t: TenantRecord): Promise<TenantRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO tenants (id, agency_id, name, slug, global_threat_opt_in, tenant_hmac_pepper_ref, status, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         slug = EXCLUDED.slug,
         global_threat_opt_in = EXCLUDED.global_threat_opt_in,
         tenant_hmac_pepper_ref = EXCLUDED.tenant_hmac_pepper_ref,
         status = EXCLUDED.status
       RETURNING *`,
      [t.id, t.agencyId, t.name, t.slug, t.globalThreatOptIn, t.tenantHmacPepperRef, t.status, t.createdAt]
    );
    return rowToTenant(rows[0] as Record<string, unknown>);
  }

  async getUserByEmail(email: string): Promise<UserRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM users WHERE lower(email) = lower($1)', [email]);
    return rows[0] ? rowToUser(rows[0]) : null;
  }

  async getUser(id: string): Promise<UserRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM users WHERE id = $1', [id]);
    return rows[0] ? rowToUser(rows[0]) : null;
  }

  async upsertUser(u: UserRecord): Promise<UserRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO users (id, email, password_hash, full_name, is_superadmin, created_at)
       VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (id) DO UPDATE SET
         email = EXCLUDED.email,
         password_hash = EXCLUDED.password_hash,
         full_name = EXCLUDED.full_name,
         is_superadmin = EXCLUDED.is_superadmin
       RETURNING *`,
      [u.id, u.email, u.passwordHash, u.fullName, u.isSuperadmin, u.createdAt]
    );
    return rowToUser(rows[0] as Record<string, unknown>);
  }

  async listMembershipsForUser(userId: string): Promise<TenantMembershipRecord[]> {
    const { rows } = await this.pool.query('SELECT * FROM tenant_memberships WHERE user_id = $1', [userId]);
    return rows.map((r) => rowToMembership(r as Record<string, unknown>));
  }

  async upsertMembership(m: TenantMembershipRecord): Promise<TenantMembershipRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO tenant_memberships (id, user_id, agency_id, tenant_id, role, can_edit_flows, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       ON CONFLICT (id) DO UPDATE SET
         role = EXCLUDED.role,
         can_edit_flows = EXCLUDED.can_edit_flows
       RETURNING *`,
      [m.id, m.userId, m.agencyId, m.tenantId, m.role, m.canEditFlows, m.createdAt]
    );
    return rowToMembership(rows[0] as Record<string, unknown>);
  }

  async getProject(id: string): Promise<ProjectRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM projects WHERE id = $1', [id]);
    return rows[0] ? rowToProject(rows[0]) : null;
  }

  async getProjectBySlug(slug: string): Promise<ProjectRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM projects WHERE slug = $1', [slug]);
    return rows[0] ? rowToProject(rows[0]) : null;
  }

  async listProjects(tenantId?: string): Promise<ProjectRecord[]> {
    const { rows } = tenantId
      ? await this.pool.query('SELECT * FROM projects WHERE tenant_id = $1 ORDER BY created_at DESC', [tenantId])
      : await this.pool.query('SELECT * FROM projects ORDER BY created_at DESC');
    return rows.map((r) => rowToProject(r as Record<string, unknown>));
  }

  async upsertProject(p: ProjectRecord): Promise<ProjectRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO projects (
         id, tenant_id, name, slug, allowed_origins, cname_host, fail_mode,
         avg_cpa_rub, active_flow_version_id, shadow_flow_version_id, created_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         slug = EXCLUDED.slug,
         allowed_origins = EXCLUDED.allowed_origins,
         cname_host = EXCLUDED.cname_host,
         fail_mode = EXCLUDED.fail_mode,
         avg_cpa_rub = EXCLUDED.avg_cpa_rub,
         active_flow_version_id = EXCLUDED.active_flow_version_id,
         shadow_flow_version_id = EXCLUDED.shadow_flow_version_id
       RETURNING *`,
      [
        p.id,
        p.tenantId,
        p.name,
        p.slug,
        p.allowedOrigins,
        p.cnameHost,
        p.failMode,
        p.avgCpaRub,
        p.activeFlowVersionId,
        p.shadowFlowVersionId,
        p.createdAt,
      ]
    );
    return rowToProject(rows[0] as Record<string, unknown>);
  }

  async getApiKeyByHash(keyHash: string): Promise<ApiKeyRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM api_keys WHERE key_hash = $1', [keyHash]);
    return rows[0] ? rowToApiKey(rows[0]) : null;
  }

  async listApiKeys(projectId: string): Promise<ApiKeyRecord[]> {
    const { rows } = await this.pool.query(
      'SELECT * FROM api_keys WHERE project_id = $1 ORDER BY created_at DESC',
      [projectId]
    );
    return rows.map((r) => rowToApiKey(r as Record<string, unknown>));
  }

  async upsertApiKey(k: ApiKeyRecord): Promise<ApiKeyRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO api_keys (id, project_id, key_type, env, key_prefix, key_hash, label, last_used_at, revoked_at, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
       ON CONFLICT (id) DO UPDATE SET
         label = EXCLUDED.label,
         last_used_at = EXCLUDED.last_used_at,
         revoked_at = EXCLUDED.revoked_at
       RETURNING *`,
      [k.id, k.projectId, k.keyType, k.env, k.keyPrefix, k.keyHash, k.label, k.lastUsedAt, k.revokedAt, k.createdAt]
    );
    return rowToApiKey(rows[0] as Record<string, unknown>);
  }

  async revokeApiKey(id: string, revokedAtIso: string): Promise<ApiKeyRecord | null> {
    const { rows } = await this.pool.query(
      'UPDATE api_keys SET revoked_at = $2 WHERE id = $1 RETURNING *',
      [id, revokedAtIso]
    );
    return rows[0] ? rowToApiKey(rows[0]) : null;
  }

  async touchApiKeyLastUsed(id: string, atIso: string): Promise<void> {
    await this.pool.query('UPDATE api_keys SET last_used_at = $2 WHERE id = $1', [id, atIso]);
  }

  async listFlowBlueprints(agencyId?: string): Promise<FlowBlueprintRecord[]> {
    const { rows } = agencyId
      ? await this.pool.query(
          'SELECT * FROM flow_blueprints WHERE agency_id IS NULL OR agency_id = $1 ORDER BY created_at DESC',
          [agencyId]
        )
      : await this.pool.query('SELECT * FROM flow_blueprints ORDER BY created_at DESC');
    return rows.map((r) => rowToBlueprint(r as Record<string, unknown>));
  }

  async getFlowBlueprint(id: string): Promise<FlowBlueprintRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM flow_blueprints WHERE id = $1', [id]);
    return rows[0] ? rowToBlueprint(rows[0]) : null;
  }

  async upsertFlowBlueprint(b: FlowBlueprintRecord): Promise<FlowBlueprintRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO flow_blueprints (id, agency_id, name, category, description, graph_json, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         category = EXCLUDED.category,
         description = EXCLUDED.description,
         graph_json = EXCLUDED.graph_json
       RETURNING *`,
      [b.id, b.agencyId, b.name, b.category, b.description, JSON.stringify(b.graphJson), b.createdAt]
    );
    return rowToBlueprint(rows[0] as Record<string, unknown>);
  }

  async getFlow(id: string): Promise<FlowRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM flows WHERE id = $1', [id]);
    return rows[0] ? rowToFlow(rows[0]) : null;
  }

  async listFlows(projectId: string): Promise<FlowRecord[]> {
    const { rows } = await this.pool.query(
      'SELECT * FROM flows WHERE project_id = $1 ORDER BY created_at DESC',
      [projectId]
    );
    return rows.map((r) => rowToFlow(r as Record<string, unknown>));
  }

  async upsertFlow(f: FlowRecord): Promise<FlowRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO flows (id, project_id, name, blueprint_id, created_at)
       VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         blueprint_id = EXCLUDED.blueprint_id
       RETURNING *`,
      [f.id, f.projectId, f.name, f.blueprintId, f.createdAt]
    );
    return rowToFlow(rows[0] as Record<string, unknown>);
  }

  async getFlowVersion(id: string): Promise<FlowVersionRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM flow_versions WHERE id = $1', [id]);
    return rows[0] ? rowToFlowVersion(rows[0]) : null;
  }

  async listFlowVersions(flowId: string): Promise<FlowVersionRecord[]> {
    const { rows } = await this.pool.query(
      'SELECT * FROM flow_versions WHERE flow_id = $1 ORDER BY version DESC',
      [flowId]
    );
    return rows.map((r) => rowToFlowVersion(r as Record<string, unknown>));
  }

  async upsertFlowVersion(v: FlowVersionRecord): Promise<FlowVersionRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO flow_versions (
         id, flow_id, version, status, graph_json, compiled_hash, created_by, published_at, created_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
       ON CONFLICT (id) DO UPDATE SET
         status = EXCLUDED.status,
         graph_json = EXCLUDED.graph_json,
         compiled_hash = EXCLUDED.compiled_hash,
         published_at = EXCLUDED.published_at
       RETURNING *`,
      [
        v.id,
        v.flowId,
        v.version,
        v.status,
        JSON.stringify(v.graphJson),
        v.compiledHash,
        v.createdBy,
        v.publishedAt,
        v.createdAt,
      ]
    );
    return rowToFlowVersion(rows[0] as Record<string, unknown>);
  }

  async findDeviceOverride(
    tenantId: string,
    targetType: OverrideTargetType,
    targetValue: string,
    projectId?: string
  ): Promise<DeviceOverrideRecord | null> {
    const { rows } = await this.pool.query(
      `SELECT * FROM device_overrides
       WHERE tenant_id = $1
         AND target_type = $2
         AND target_value = $3
         AND (expires_at IS NULL OR expires_at > now())
         AND ($4::uuid IS NULL OR project_id = $4 OR project_id IS NULL)
       ORDER BY (project_id IS NOT NULL) DESC
       LIMIT 1`,
      [tenantId, targetType, targetValue, projectId ?? null]
    );
    return rows[0] ? rowToOverride(rows[0]) : null;
  }

  async listDeviceOverrides(tenantId: string, projectId?: string): Promise<DeviceOverrideRecord[]> {
    const { rows } = projectId
      ? await this.pool.query(
          'SELECT * FROM device_overrides WHERE tenant_id = $1 AND (project_id = $2 OR project_id IS NULL) ORDER BY created_at DESC',
          [tenantId, projectId]
        )
      : await this.pool.query(
          'SELECT * FROM device_overrides WHERE tenant_id = $1 ORDER BY created_at DESC',
          [tenantId]
        );
    return rows.map((r) => rowToOverride(r as Record<string, unknown>));
  }

  async upsertDeviceOverride(o: DeviceOverrideRecord): Promise<DeviceOverrideRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO device_overrides (
         id, tenant_id, project_id, target_type, target_value, action,
         reason, source_dec_id, expires_at, created_by, created_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
       ON CONFLICT (tenant_id, target_type, target_value) DO UPDATE SET
         project_id = EXCLUDED.project_id,
         action = EXCLUDED.action,
         reason = EXCLUDED.reason,
         source_dec_id = EXCLUDED.source_dec_id,
         expires_at = EXCLUDED.expires_at,
         created_by = EXCLUDED.created_by
       RETURNING *`,
      [
        o.id,
        o.tenantId,
        o.projectId,
        o.targetType,
        o.targetValue,
        o.action,
        o.reason,
        o.sourceDecId,
        o.expiresAt,
        o.createdBy,
        o.createdAt,
      ]
    );
    return rowToOverride(rows[0] as Record<string, unknown>);
  }

  async deleteDeviceOverride(id: string): Promise<boolean> {
    const res = await this.pool.query('DELETE FROM device_overrides WHERE id = $1', [id]);
    return (res.rowCount ?? 0) > 0;
  }

  async getWebhookEndpoint(id: string): Promise<WebhookEndpointRecord | null> {
    const { rows } = await this.pool.query('SELECT * FROM webhook_endpoints WHERE id = $1', [id]);
    return rows[0] ? rowToWebhook(rows[0]) : null;
  }

  async listWebhookEndpoints(projectId: string): Promise<WebhookEndpointRecord[]> {
    const { rows } = await this.pool.query(
      'SELECT * FROM webhook_endpoints WHERE project_id = $1 ORDER BY created_at DESC',
      [projectId]
    );
    return rows.map((r) => rowToWebhook(r as Record<string, unknown>));
  }

  async upsertWebhookEndpoint(w: WebhookEndpointRecord): Promise<WebhookEndpointRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO webhook_endpoints (
         id, project_id, direction, name, target_url, inbound_source,
         signing_secret_ref, field_mapping_json, enabled, created_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         target_url = EXCLUDED.target_url,
         inbound_source = EXCLUDED.inbound_source,
         signing_secret_ref = EXCLUDED.signing_secret_ref,
         field_mapping_json = EXCLUDED.field_mapping_json,
         enabled = EXCLUDED.enabled
       RETURNING *`,
      [
        w.id,
        w.projectId,
        w.direction,
        w.name,
        w.targetUrl,
        w.inboundSource,
        w.signingSecretRef,
        JSON.stringify(w.fieldMappingJson),
        w.enabled,
        w.createdAt,
      ]
    );
    return rowToWebhook(rows[0] as Record<string, unknown>);
  }

  async listStepUpConfigs(tenantId: string): Promise<StepUpConfigRecord[]> {
    const { rows } = await this.pool.query(
      'SELECT * FROM stepup_configs WHERE tenant_id = $1 ORDER BY created_at DESC',
      [tenantId]
    );
    return rows.map((r) => rowToStepUpConfig(r as Record<string, unknown>));
  }

  async upsertStepUpConfig(c: StepUpConfigRecord): Promise<StepUpConfigRecord> {
    const { rows } = await this.pool.query(
      `INSERT INTO stepup_configs (id, tenant_id, provider, credentials_ref, config_json, enabled, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       ON CONFLICT (id) DO UPDATE SET
         credentials_ref = EXCLUDED.credentials_ref,
         config_json = EXCLUDED.config_json,
         enabled = EXCLUDED.enabled
       RETURNING *`,
      [c.id, c.tenantId, c.provider, c.credentialsRef, JSON.stringify(c.configJson), c.enabled, c.createdAt]
    );
    return rowToStepUpConfig(rows[0] as Record<string, unknown>);
  }
}

import { randomUUID } from 'node:crypto';
import type { FastifyInstance, FastifyReply } from 'fastify';
import { z } from 'zod';
import {
  ApiKeyEnvSchema,
  ApiKeyTypeSchema,
  BlueprintCategorySchema,
  FailModeSchema,
  FlowGraphDocumentSchema,
  FrownVerdictSchema,
  HumanLabelSchema,
  InboundSourceSchema,
  OverrideActionSchema,
  OverrideTargetTypeSchema,
  StepUpConfigProviderSchema,
  TenantRoleSchema,
  TenantStatusSchema,
  WebhookDirectionSchema,
  type ControlPlaneStore,
  type HotStateStore,
  type TelemetryStore,
} from '@frown-detector/shared-types';
import { generateApiKey, hmacSha256Hex } from '@frown-detector/shared-types/crypto';
import {
  cloneBlueprintToFlow,
  computeCompiledHash,
  type ExtendedFlowEngine,
} from '@frown-detector/flow-engine';
import type { CollectorConfig } from '../config.js';
import type { AuditLogger } from '../logger.js';
import {
  assertNoRawSecretsInUserResponse,
  createAdminAuthPreHandler,
  getAccessibleAgencyIds,
  getAdminAuth,
  hasAgencyAccess,
  hasTenantAccess,
  membershipGrantsCapability,
  signAdminToken,
  verifyPassword,
  type AdminAuthContext,
  type AdminCapability,
} from '../rbac.js';
import { isSafeOutboundWebhookUrl } from '../helpers.js';

export interface AdminRoutesDeps {
  config: CollectorConfig;
  controlPlane: ControlPlaneStore;
  hotState: HotStateStore;
  telemetry: TelemetryStore;
  flowEngine: ExtendedFlowEngine;
  audit: AuditLogger;
  now?: () => number;
}

const LoginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

const CreateTenantSchema = z.object({
  agencyId: z.string().min(1),
  name: z.string().min(1).max(200),
  slug: z.string().min(2).max(100).regex(/^[a-z0-9-]+$/),
  globalThreatOptIn: z.boolean().default(false),
  tenantHmacPepperRef: z.string().min(1).default('default'),
});

const UpdateTenantSchema = z.object({
  name: z.string().min(1).max(200).optional(),
  status: TenantStatusSchema.optional(),
  globalThreatOptIn: z.boolean().optional(),
});

const CreateProjectSchema = z.object({
  name: z.string().min(1).max(200),
  slug: z.string().min(2).max(100).regex(/^[a-z0-9-]+$/),
  allowedOrigins: z.array(z.string()).default([]),
  cnameHost: z.string().nullable().default(null),
  failMode: FailModeSchema.default('fail_closed'),
  avgCpaRub: z.number().min(0).default(0),
});

const UpdateProjectSchema = z.object({
  name: z.string().min(1).max(200).optional(),
  allowedOrigins: z.array(z.string()).optional(),
  cnameHost: z.string().nullable().optional(),
  failMode: FailModeSchema.optional(),
  avgCpaRub: z.number().min(0).optional(),
});

const CreateApiKeySchema = z.object({
  keyType: ApiKeyTypeSchema,
  env: ApiKeyEnvSchema,
  label: z.string().min(1).max(120),
});

const CreateBlueprintSchema = z.object({
  agencyId: z.string().nullable().optional(),
  name: z.string().min(1).max(200),
  category: BlueprintCategorySchema,
  description: z.string().max(1000).default(''),
  graphJson: FlowGraphDocumentSchema,
});

const CreateFlowSchema = z.object({
  name: z.string().min(1).max(200),
  blueprintId: z.string().nullable().optional(),
});

const CreateFlowVersionSchema = z.object({
  graphJson: FlowGraphDocumentSchema,
});

const RollbackFlowSchema = z.object({
  versionId: z.string().min(1),
});

const LabelDecisionSchema = z.object({
  label: HumanLabelSchema.refine((v) => v !== 'unlabeled', {
    message: 'Label must be confirmed_human or confirmed_fraud',
  }),
  createOverride: z.boolean().default(true),
  targetType: OverrideTargetTypeSchema.default('device_id'),
  targetValue: z.string().min(1).max(200).optional(),
  reason: z.string().max(500).optional(),
  expiresAt: z.string().nullable().optional(),
});

const CreateOverrideSchema = z.object({
  projectId: z.string().nullable().optional(),
  targetType: OverrideTargetTypeSchema,
  targetValue: z.string().min(1).max(200),
  action: OverrideActionSchema,
  reason: z.string().max(500).nullable().optional(),
  sourceDecId: z.string().nullable().optional(),
  expiresAt: z.string().nullable().optional(),
});

const UpsertWebhookSchema = z.object({
  direction: WebhookDirectionSchema,
  name: z.string().min(1).max(200),
  targetUrl: z
    .string()
    .url()
    .refine(isSafeOutboundWebhookUrl, {
      message: 'Webhook targetUrl must be a public HTTP(S) URL',
    })
    .nullable()
    .optional(),
  inboundSource: InboundSourceSchema.nullable().optional(),
  signingSecretRef: z.string().min(1),
  fieldMappingJson: z.record(z.unknown()).default({}),
  enabled: z.boolean().default(true),
});

const UpsertStepUpSchema = z.object({
  provider: StepUpConfigProviderSchema,
  credentialsRef: z.string().min(1),
  configJson: z.record(z.unknown()).default({}),
  enabled: z.boolean().default(true),
});

const CreateMembershipSchema = z.object({
  userId: z.string().min(1),
  role: TenantRoleSchema,
  canEditFlows: z.boolean().default(false),
});

export function registerAdminRoutes(
  app: FastifyInstance,
  deps: AdminRoutesDeps
): void {
  const { config, controlPlane, hotState, telemetry, flowEngine, audit } = deps;
  const nowFn = deps.now ?? Date.now;

  const adminAuth = createAdminAuthPreHandler(
    config.adminJwtSecret,
    controlPlane,
    audit,
    nowFn
  );

  async function requireTenantCap(
    auth: AdminAuthContext,
    tenantId: string,
    cap: AdminCapability,
    reply: FastifyReply
  ) {
    const tenant = await controlPlane.getTenant(tenantId);
    if (!tenant) {
      await reply.code(404).send({ error: 'TENANT_NOT_FOUND' });
      return null;
    }
    if (!hasTenantAccess(auth, { tenantId: tenant.id, agencyId: tenant.agencyId }, cap)) {
      audit.emit('ADMIN_RBAC_DENIED', {
        actorUserId: auth.user.id,
        tenantId: tenant.id,
        meta: { capability: cap },
      });
      await reply.code(403).send({ error: 'FORBIDDEN' });
      return null;
    }
    return tenant;
  }

  async function requireProjectCap(
    auth: AdminAuthContext,
    projectId: string,
    cap: AdminCapability,
    reply: FastifyReply
  ) {
    const project = await controlPlane.getProject(projectId);
    if (!project) {
      await reply.code(404).send({ error: 'PROJECT_NOT_FOUND' });
      return null;
    }
    const tenant = await requireTenantCap(auth, project.tenantId, cap, reply);
    if (!tenant) return null;
    return { project, tenant };
  }

  // -------------------------------------------------------------------------
  // Auth
  // -------------------------------------------------------------------------
  app.post('/v1/admin/auth/login', async (request, reply) => {
    const parsed = LoginSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'INVALID_CREDENTIALS_PAYLOAD' });
    }
    const user = await controlPlane.getUserByEmail(parsed.data.email);
    if (!user || !verifyPassword(parsed.data.password, user.passwordHash)) {
      audit.emit('ADMIN_AUTH_FAILED', { meta: { reason: 'bad_credentials' } });
      return reply.code(401).send({ error: 'INVALID_CREDENTIALS' });
    }

    const nowSec = Math.floor(nowFn() / 1000);
    const token = signAdminToken(config.adminJwtSecret, {
      sub: user.id,
      email: user.email,
      fullName: user.fullName,
      isSuperadmin: user.isSuperadmin,
      iat: nowSec,
      exp: nowSec + config.adminSessionTtlSec,
    });
    const memberships = await controlPlane.listMembershipsForUser(user.id);

    return {
      token,
      user: assertNoRawSecretsInUserResponse(user),
      memberships,
    };
  });

  app.get('/v1/admin/auth/me', { preHandler: [adminAuth] }, async (request) => {
    const auth = getAdminAuth(request)!;
    return {
      user: assertNoRawSecretsInUserResponse(auth.user),
      memberships: auth.memberships,
    };
  });

  // -------------------------------------------------------------------------
  // Agency Portfolio Summary
  // -------------------------------------------------------------------------
  app.get('/v1/admin/portfolio', { preHandler: [adminAuth] }, async (request, reply) => {
    const auth = getAdminAuth(request)!;
    const agencies = await controlPlane.listAgencies();
    const accessibleAgencyIds = getAccessibleAgencyIds(
      auth,
      agencies.map((a) => a.id),
      'view_portfolio'
    );
    if (accessibleAgencyIds.length === 0) {
      return reply.code(403).send({ error: 'FORBIDDEN' });
    }

    let totalTenants = 0;
    let totalProjects = 0;
    let totalEvents = 0;
    let blockedEvents = 0;
    let savedRub = 0;
    const tenantSummaries = [];

    for (const agencyId of accessibleAgencyIds) {
      const tenants = await controlPlane.listTenants(agencyId);
      totalTenants += tenants.length;
      for (const tenant of tenants) {
        const projects = await controlPlane.listProjects(tenant.id);
        totalProjects += projects.length;
        const roi = await telemetry.getHourlyRoi({ tenantId: tenant.id });
        let tEvents = 0;
        let tBlocked = 0;
        let tSaved = 0;
        for (const bucket of roi) {
          tEvents += bucket.events;
          tSaved += bucket.savedRub;
          if (bucket.verdict === 'shadowban' || bucket.verdict === 'tarpit') {
            tBlocked += bucket.events;
          }
        }
        totalEvents += tEvents;
        blockedEvents += tBlocked;
        savedRub += tSaved;
        tenantSummaries.push({
          tenantId: tenant.id,
          agencyId: tenant.agencyId,
          name: tenant.name,
          slug: tenant.slug,
          status: tenant.status,
          projectsCount: projects.length,
          events: tEvents,
          blockedEvents: tBlocked,
          savedRub: tSaved,
        });
      }
    }

    return {
      totalTenants,
      totalProjects,
      totalEvents,
      blockedEvents,
      savedRub,
      tenants: tenantSummaries,
    };
  });

  // -------------------------------------------------------------------------
  // Tenants CRUD & Global Threat Graph opt-in toggle
  // -------------------------------------------------------------------------
  app.get('/v1/admin/tenants', { preHandler: [adminAuth] }, async (request) => {
    const auth = getAdminAuth(request)!;
    const allTenants = await controlPlane.listTenants();
    const visible = allTenants.filter((t) =>
      hasTenantAccess(auth, { tenantId: t.id, agencyId: t.agencyId }, 'view_roi_dashboard')
    );
    return { tenants: visible };
  });

  app.post('/v1/admin/tenants', { preHandler: [adminAuth] }, async (request, reply) => {
    const auth = getAdminAuth(request)!;
    const parsed = CreateTenantSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
    }
    if (!hasAgencyAccess(auth, parsed.data.agencyId, 'manage_agency_tenants')) {
      audit.emit('ADMIN_RBAC_DENIED', {
        actorUserId: auth.user.id,
        meta: { capability: 'manage_agency_tenants', agencyId: parsed.data.agencyId },
      });
      return reply.code(403).send({ error: 'FORBIDDEN' });
    }
    const tenant = await controlPlane.upsertTenant({
      id: randomUUID(),
      agencyId: parsed.data.agencyId,
      name: parsed.data.name,
      slug: parsed.data.slug,
      globalThreatOptIn: parsed.data.globalThreatOptIn,
      tenantHmacPepperRef: parsed.data.tenantHmacPepperRef,
      status: 'active',
      createdAt: new Date(nowFn()).toISOString(),
    });
    return reply.code(201).send(tenant);
  });

  app.get<{ Params: { tenantId: string } }>(
    '/v1/admin/tenants/:tenantId',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'view_roi_dashboard',
        reply
      );
      if (!tenant) return;
      return tenant;
    }
  );

  app.patch<{ Params: { tenantId: string } }>(
    '/v1/admin/tenants/:tenantId',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const parsed = UpdateTenantSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      const needsAgencyManage =
        parsed.data.name !== undefined || parsed.data.status !== undefined;
      const cap: AdminCapability = needsAgencyManage
        ? 'manage_agency_tenants'
        : 'toggle_global_threat';

      const tenant = await requireTenantCap(auth, request.params.tenantId, cap, reply);
      if (!tenant) return;

      if (
        parsed.data.globalThreatOptIn !== undefined &&
        !hasTenantAccess(
          auth,
          { tenantId: tenant.id, agencyId: tenant.agencyId },
          'toggle_global_threat'
        )
      ) {
        return reply.code(403).send({ error: 'FORBIDDEN' });
      }

      const updated = await controlPlane.upsertTenant({
        ...tenant,
        ...(parsed.data.name !== undefined ? { name: parsed.data.name } : {}),
        ...(parsed.data.status !== undefined ? { status: parsed.data.status } : {}),
        ...(parsed.data.globalThreatOptIn !== undefined
          ? { globalThreatOptIn: parsed.data.globalThreatOptIn }
          : {}),
      });

      if (parsed.data.globalThreatOptIn !== undefined) {
        audit.emit('GLOBAL_THREAT_TOGGLED', {
          actorUserId: auth.user.id,
          tenantId: tenant.id,
          meta: { globalThreatOptIn: parsed.data.globalThreatOptIn },
        });
      }
      return updated;
    }
  );

  app.patch<{ Params: { tenantId: string } }>(
    '/v1/admin/tenants/:tenantId/global-threat',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const parsed = z.object({ optIn: z.boolean() }).safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'toggle_global_threat',
        reply
      );
      if (!tenant) return;

      const updated = await controlPlane.upsertTenant({
        ...tenant,
        globalThreatOptIn: parsed.data.optIn,
      });
      audit.emit('GLOBAL_THREAT_TOGGLED', {
        actorUserId: auth.user.id,
        tenantId: tenant.id,
        meta: { globalThreatOptIn: parsed.data.optIn },
      });
      return updated;
    }
  );

  // -------------------------------------------------------------------------
  // Client ROI Dashboard
  // -------------------------------------------------------------------------
  app.get<{
    Params: { tenantId: string };
    Querystring: { projectId?: string; fromIso?: string; toIso?: string };
  }>(
    '/v1/admin/tenants/:tenantId/roi',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'view_roi_dashboard',
        reply
      );
      if (!tenant) return;

      const { projectId, fromIso, toIso } = request.query;
      if (projectId) {
        const proj = await controlPlane.getProject(projectId);
        if (!proj || proj.tenantId !== tenant.id) {
          return reply.code(403).send({ error: 'FORBIDDEN' });
        }
      }

      const buckets = await telemetry.getHourlyRoi({
        tenantId: tenant.id,
        projectId,
        fromIso,
        toIso,
      });
      const recent = await telemetry.queryDecisions({
        tenantId: tenant.id,
        projectId,
        fromIso,
        toIso,
        includeShadow: false,
        limit: 500,
      });

      const byVerdict: Record<string, number> = {};
      const byUtmMedium: Record<string, { events: number; savedRub: number }> = {};
      let savedRub = 0;
      let pixelsAllowed = 0;
      let pixelsBlocked = 0;
      let totalEvents = 0;

      for (const b of buckets) {
        totalEvents += b.events;
        savedRub += b.savedRub;
        pixelsAllowed += b.pixelsAllowed;
        pixelsBlocked += b.pixelsBlocked;
        byVerdict[b.verdict] = (byVerdict[b.verdict] ?? 0) + b.events;
        const med = b.utmMedium || 'direct';
        if (!byUtmMedium[med]) byUtmMedium[med] = { events: 0, savedRub: 0 };
        byUtmMedium[med].events += b.events;
        byUtmMedium[med].savedRub += b.savedRub;
      }

      const reasonCounts: Record<string, number> = {};
      for (const d of recent) {
        for (const r of d.reasonCodes) {
          reasonCounts[r] = (reasonCounts[r] ?? 0) + 1;
        }
      }
      const topReasons = Object.entries(reasonCounts)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 10)
        .map(([code, count]) => ({ code, count }));

      return {
        tenantId: tenant.id,
        totalEvents,
        savedRub,
        pixelsAllowed,
        pixelsBlocked,
        byVerdict,
        byUtmMedium,
        topReasons,
        buckets,
      };
    }
  );

  // -------------------------------------------------------------------------
  // Projects CRUD
  // -------------------------------------------------------------------------
  app.get<{ Params: { tenantId: string } }>(
    '/v1/admin/tenants/:tenantId/projects',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'view_roi_dashboard',
        reply
      );
      if (!tenant) return;
      const projects = await controlPlane.listProjects(tenant.id);
      return { projects };
    }
  );

  app.post<{ Params: { tenantId: string } }>(
    '/v1/admin/tenants/:tenantId/projects',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'manage_agency_tenants',
        reply
      );
      if (!tenant) return;
      const parsed = CreateProjectSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      const project = await controlPlane.upsertProject({
        id: randomUUID(),
        tenantId: tenant.id,
        name: parsed.data.name,
        slug: parsed.data.slug,
        allowedOrigins: parsed.data.allowedOrigins,
        cnameHost: parsed.data.cnameHost,
        failMode: parsed.data.failMode,
        avgCpaRub: parsed.data.avgCpaRub,
        activeFlowVersionId: null,
        shadowFlowVersionId: null,
        createdAt: new Date(nowFn()).toISOString(),
      });
      return reply.code(201).send(project);
    }
  );

  app.get<{ Params: { projectId: string } }>(
    '/v1/admin/projects/:projectId',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const ctx = await requireProjectCap(
        auth,
        request.params.projectId,
        'view_roi_dashboard',
        reply
      );
      if (!ctx) return;
      return ctx.project;
    }
  );

  app.patch<{ Params: { projectId: string } }>(
    '/v1/admin/projects/:projectId',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const ctx = await requireProjectCap(
        auth,
        request.params.projectId,
        'manage_keys_webhooks_stepups',
        reply
      );
      if (!ctx) return;
      const parsed = UpdateProjectSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      return controlPlane.upsertProject({
        ...ctx.project,
        ...parsed.data,
      });
    }
  );

  // -------------------------------------------------------------------------
  // API Keys (Create / List / Revoke) — Plaintext returned ONCE
  // -------------------------------------------------------------------------
  app.get<{ Params: { projectId: string } }>(
    '/v1/admin/projects/:projectId/keys',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const ctx = await requireProjectCap(
        auth,
        request.params.projectId,
        'manage_keys_webhooks_stepups',
        reply
      );
      if (!ctx) return;
      const keys = await controlPlane.listApiKeys(ctx.project.id);
      return {
        keys: keys.map(({ keyHash: _h, ...safe }) => {
          void _h;
          return safe;
        }),
      };
    }
  );

  app.post<{ Params: { projectId: string } }>(
    '/v1/admin/projects/:projectId/keys',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const ctx = await requireProjectCap(
        auth,
        request.params.projectId,
        'manage_keys_webhooks_stepups',
        reply
      );
      if (!ctx) return;
      const parsed = CreateApiKeySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      const generated = generateApiKey(parsed.data.keyType, parsed.data.env);
      const record = await controlPlane.upsertApiKey({
        id: randomUUID(),
        projectId: ctx.project.id,
        keyType: parsed.data.keyType,
        env: parsed.data.env,
        keyPrefix: generated.prefix,
        keyHash: generated.hash,
        label: parsed.data.label,
        lastUsedAt: null,
        revokedAt: null,
        createdAt: new Date(nowFn()).toISOString(),
      });
      audit.emit('API_KEY_CREATED', {
        actorUserId: auth.user.id,
        tenantId: ctx.tenant.id,
        projectId: ctx.project.id,
        meta: { keyId: record.id, keyPrefix: record.keyPrefix, env: record.env },
      });
      const { keyHash: _h, ...safe } = record;
      void _h;
      return reply.code(201).send({
        key: safe,
        plaintext: generated.plaintext, // Returned ONCE on creation
      });
    }
  );

  app.post<{ Params: { projectId: string; keyId: string } }>(
    '/v1/admin/projects/:projectId/keys/:keyId/revoke',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const ctx = await requireProjectCap(
        auth,
        request.params.projectId,
        'manage_keys_webhooks_stepups',
        reply
      );
      if (!ctx) return;
      const keys = await controlPlane.listApiKeys(ctx.project.id);
      if (!keys.some((k) => k.id === request.params.keyId)) {
        return reply.code(404).send({ error: 'API_KEY_NOT_FOUND' });
      }
      const revoked = await controlPlane.revokeApiKey(
        request.params.keyId,
        new Date(nowFn()).toISOString()
      );
      audit.emit('API_KEY_REVOKED', {
        actorUserId: auth.user.id,
        tenantId: ctx.tenant.id,
        projectId: ctx.project.id,
        meta: { keyId: request.params.keyId },
      });
      if (!revoked) return reply.code(404).send({ error: 'API_KEY_NOT_FOUND' });
      const { keyHash: _h, ...safe } = revoked;
      void _h;
      return safe;
    }
  );

  // -------------------------------------------------------------------------
  // Flow Blueprints & Clone
  // -------------------------------------------------------------------------
  app.get('/v1/admin/blueprints', { preHandler: [adminAuth] }, async (request, reply) => {
    const auth = getAdminAuth(request)!;
    const agencies = await controlPlane.listAgencies();
    const canViewAny =
      auth.user.isSuperadmin ||
      auth.memberships.some(
        (m) =>
          m.role === 'agency_owner' ||
          m.role === 'agency_engineer' ||
          m.role === 'agency_marketer' ||
          (m.role === 'client_admin' && m.canEditFlows)
      );
    if (!canViewAny) {
      return reply.code(403).send({ error: 'FORBIDDEN' });
    }
    const allowedAgencyIds = new Set<string>();
    for (const m of auth.memberships) {
      if (membershipGrantsCapability(m, 'view_blueprints')) {
        allowedAgencyIds.add(m.agencyId);
      }
    }
    const validAgencyIds = new Set(agencies.map((a) => a.id));
    const all = await controlPlane.listFlowBlueprints();
    const visible = all.filter(
      (bp) =>
        bp.agencyId === null ||
        auth.user.isSuperadmin ||
        (validAgencyIds.has(bp.agencyId) && allowedAgencyIds.has(bp.agencyId))
    );
    return { blueprints: visible };
  });

  app.post('/v1/admin/blueprints', { preHandler: [adminAuth] }, async (request, reply) => {
    const auth = getAdminAuth(request)!;
    const parsed = CreateBlueprintSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
    }
    const agencyId = parsed.data.agencyId ?? null;
    if (agencyId && !hasAgencyAccess(auth, agencyId, 'manage_blueprints')) {
      return reply.code(403).send({ error: 'FORBIDDEN' });
    }
    if (!agencyId && !auth.user.isSuperadmin) {
      return reply.code(403).send({ error: 'FORBIDDEN' });
    }
    const validation = flowEngine.validate(parsed.data.graphJson);
    if (!validation.valid) {
      return reply.code(400).send({ error: 'INVALID_FLOW_GRAPH', issues: validation.issues });
    }
    const bp = await controlPlane.upsertFlowBlueprint({
      id: randomUUID(),
      agencyId,
      name: parsed.data.name,
      category: parsed.data.category,
      description: parsed.data.description,
      graphJson: parsed.data.graphJson,
      createdAt: new Date(nowFn()).toISOString(),
    });
    return reply.code(201).send(bp);
  });

  app.post<{ Params: { projectId: string; blueprintId: string } }>(
    '/v1/admin/projects/:projectId/blueprints/:blueprintId/clone',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const ctx = await requireProjectCap(
        auth,
        request.params.projectId,
        'edit_draft_shadow_flows',
        reply
      );
      if (!ctx) return;
      const bp = await controlPlane.getFlowBlueprint(request.params.blueprintId);
      if (!bp) {
        return reply.code(404).send({ error: 'BLUEPRINT_NOT_FOUND' });
      }
      if (bp.agencyId !== null && bp.agencyId !== ctx.tenant.agencyId) {
        return reply.code(403).send({ error: 'FORBIDDEN' });
      }
      const flowId = randomUUID();
      const nowIso = new Date(nowFn()).toISOString();
      const clonedGraph = cloneBlueprintToFlow(bp.graphJson, {
        flowId,
        name: bp.name,
        version: 1,
      });
      const flow = await controlPlane.upsertFlow({
        id: flowId,
        projectId: ctx.project.id,
        name: bp.name,
        blueprintId: bp.id,
        createdAt: nowIso,
      });
      const version = await controlPlane.upsertFlowVersion({
        id: randomUUID(),
        flowId: flow.id,
        version: 1,
        status: 'draft',
        graphJson: clonedGraph,
        compiledHash: computeCompiledHash(clonedGraph),
        createdBy: auth.user.id,
        publishedAt: null,
        createdAt: nowIso,
      });
      return reply.code(201).send({ flow, version });
    }
  );

  // -------------------------------------------------------------------------
  // Flows & Versions (CRUD / Draft / Shadow / Publish / Rollback)
  // -------------------------------------------------------------------------
  app.get<{ Params: { projectId: string } }>(
    '/v1/admin/projects/:projectId/flows',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const ctx = await requireProjectCap(
        auth,
        request.params.projectId,
        'view_roi_dashboard',
        reply
      );
      if (!ctx) return;
      const flows = await controlPlane.listFlows(ctx.project.id);
      return { flows };
    }
  );

  app.post<{ Params: { projectId: string } }>(
    '/v1/admin/projects/:projectId/flows',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const ctx = await requireProjectCap(
        auth,
        request.params.projectId,
        'edit_draft_shadow_flows',
        reply
      );
      if (!ctx) return;
      const parsed = CreateFlowSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      const flow = await controlPlane.upsertFlow({
        id: randomUUID(),
        projectId: ctx.project.id,
        name: parsed.data.name,
        blueprintId: parsed.data.blueprintId ?? null,
        createdAt: new Date(nowFn()).toISOString(),
      });
      return reply.code(201).send(flow);
    }
  );

  app.get<{ Params: { flowId: string } }>(
    '/v1/admin/flows/:flowId/versions',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const flow = await controlPlane.getFlow(request.params.flowId);
      if (!flow) return reply.code(404).send({ error: 'FLOW_NOT_FOUND' });
      const ctx = await requireProjectCap(auth, flow.projectId, 'view_roi_dashboard', reply);
      if (!ctx) return;
      const versions = await controlPlane.listFlowVersions(flow.id);
      return { versions };
    }
  );

  app.post<{ Params: { flowId: string } }>(
    '/v1/admin/flows/:flowId/versions',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const flow = await controlPlane.getFlow(request.params.flowId);
      if (!flow) return reply.code(404).send({ error: 'FLOW_NOT_FOUND' });
      const ctx = await requireProjectCap(auth, flow.projectId, 'edit_draft_shadow_flows', reply);
      if (!ctx) return;
      const parsed = CreateFlowVersionSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      const stepUps = await controlPlane.listStepUpConfigs(ctx.tenant.id);
      const enabledProviders = stepUps.filter((s) => s.enabled).map((s) => s.provider);
      const validation = flowEngine.validate(parsed.data.graphJson, { enabledProviders });

      const existing = await controlPlane.listFlowVersions(flow.id);
      const nextNum = existing.reduce((max, v) => Math.max(max, v.version), 0) + 1;
      const version = await controlPlane.upsertFlowVersion({
        id: randomUUID(),
        flowId: flow.id,
        version: nextNum,
        status: 'draft',
        graphJson: { ...parsed.data.graphJson, flowId: flow.id, version: nextNum },
        compiledHash: computeCompiledHash({
          ...parsed.data.graphJson,
          flowId: flow.id,
          version: nextNum,
        }),
        createdBy: auth.user.id,
        publishedAt: null,
        createdAt: new Date(nowFn()).toISOString(),
      });
      return reply.code(201).send({ version, validation });
    }
  );

  app.post<{ Params: { flowId: string; versionId: string } }>(
    '/v1/admin/flows/:flowId/versions/:versionId/shadow',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const flow = await controlPlane.getFlow(request.params.flowId);
      if (!flow) return reply.code(404).send({ error: 'FLOW_NOT_FOUND' });
      const ctx = await requireProjectCap(auth, flow.projectId, 'edit_draft_shadow_flows', reply);
      if (!ctx) return;
      const fv = await controlPlane.getFlowVersion(request.params.versionId);
      if (!fv || fv.flowId !== flow.id) {
        return reply.code(404).send({ error: 'FLOW_VERSION_NOT_FOUND' });
      }
      const stepUps = await controlPlane.listStepUpConfigs(ctx.tenant.id);
      const enabledProviders = stepUps.filter((s) => s.enabled).map((s) => s.provider);
      const validation = flowEngine.validate(fv.graphJson, { enabledProviders });
      if (!validation.valid) {
        return reply.code(400).send({ error: 'INVALID_FLOW_GRAPH', issues: validation.issues });
      }
      const updatedFv = await controlPlane.upsertFlowVersion({ ...fv, status: 'shadow' });
      const updatedProj = await controlPlane.upsertProject({
        ...ctx.project,
        shadowFlowVersionId: updatedFv.id,
      });
      audit.emit('FLOW_SHADOW_SET', {
        actorUserId: auth.user.id,
        tenantId: ctx.tenant.id,
        projectId: ctx.project.id,
        meta: { flowId: flow.id, versionId: updatedFv.id, version: updatedFv.version },
      });
      return { version: updatedFv, project: updatedProj };
    }
  );

  app.post<{ Params: { flowId: string; versionId: string } }>(
    '/v1/admin/flows/:flowId/versions/:versionId/publish',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const flow = await controlPlane.getFlow(request.params.flowId);
      if (!flow) return reply.code(404).send({ error: 'FLOW_NOT_FOUND' });
      const ctx = await requireProjectCap(auth, flow.projectId, 'publish_flows', reply);
      if (!ctx) return;
      const fv = await controlPlane.getFlowVersion(request.params.versionId);
      if (!fv || fv.flowId !== flow.id) {
        return reply.code(404).send({ error: 'FLOW_VERSION_NOT_FOUND' });
      }
      const stepUps = await controlPlane.listStepUpConfigs(ctx.tenant.id);
      const enabledProviders = stepUps.filter((s) => s.enabled).map((s) => s.provider);
      const validation = flowEngine.validate(fv.graphJson, { enabledProviders });
      if (!validation.valid) {
        return reply.code(400).send({ error: 'INVALID_FLOW_GRAPH', issues: validation.issues });
      }
      const nowIso = new Date(nowFn()).toISOString();
      const updatedFv = await controlPlane.upsertFlowVersion({
        ...fv,
        status: 'published',
        publishedAt: nowIso,
      });
      const updatedProj = await controlPlane.upsertProject({
        ...ctx.project,
        activeFlowVersionId: updatedFv.id,
        ...(ctx.project.shadowFlowVersionId === updatedFv.id
          ? { shadowFlowVersionId: null }
          : {}),
      });
      audit.emit('FLOW_PUBLISHED', {
        actorUserId: auth.user.id,
        tenantId: ctx.tenant.id,
        projectId: ctx.project.id,
        meta: { flowId: flow.id, versionId: updatedFv.id, version: updatedFv.version },
      });
      return { version: updatedFv, project: updatedProj };
    }
  );

  app.post<{ Params: { flowId: string } }>(
    '/v1/admin/flows/:flowId/rollback',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const flow = await controlPlane.getFlow(request.params.flowId);
      if (!flow) return reply.code(404).send({ error: 'FLOW_NOT_FOUND' });
      const ctx = await requireProjectCap(auth, flow.projectId, 'publish_flows', reply);
      if (!ctx) return;
      const parsed = RollbackFlowSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      const target = await controlPlane.getFlowVersion(parsed.data.versionId);
      if (!target || target.flowId !== flow.id) {
        return reply.code(404).send({ error: 'FLOW_VERSION_NOT_FOUND' });
      }
      const stepUps = await controlPlane.listStepUpConfigs(ctx.tenant.id);
      const enabledProviders = stepUps.filter((s) => s.enabled).map((s) => s.provider);
      const validation = flowEngine.validate(target.graphJson, { enabledProviders });
      if (!validation.valid) {
        return reply.code(400).send({ error: 'INVALID_FLOW_GRAPH', issues: validation.issues });
      }
      if (
        !target.publishedAt &&
        target.status !== 'published' &&
        target.status !== 'archived'
      ) {
        return reply.code(400).send({ error: 'FLOW_VERSION_NOT_PUBLISHED' });
      }
      const updatedProj = await controlPlane.upsertProject({
        ...ctx.project,
        activeFlowVersionId: target.id,
      });
      audit.emit('FLOW_ROLLBACK', {
        actorUserId: auth.user.id,
        tenantId: ctx.tenant.id,
        projectId: ctx.project.id,
        meta: { flowId: flow.id, versionId: target.id, version: target.version },
      });
      return { project: updatedProj, activeVersion: target };
    }
  );

  // -------------------------------------------------------------------------
  // Forensics Inspector & Human/Fraud Labeling + Device Overrides + GTG
  // -------------------------------------------------------------------------
  app.get<{
    Params: { tenantId: string };
    Querystring: {
      decisionId?: string;
      deviceId?: string;
      clusterId?: string;
      projectId?: string;
      verdict?: string;
      includeShadow?: string;
      limit?: string;
    };
  }>(
    '/v1/admin/tenants/:tenantId/forensics',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'view_forensics',
        reply
      );
      if (!tenant) return;

      const q = request.query;
      const verdictParsed = q.verdict ? FrownVerdictSchema.safeParse(q.verdict) : null;
      const limit = q.limit ? Math.min(Math.max(Number.parseInt(q.limit, 10) || 50, 1), 200) : 50;

      const decisions = await telemetry.queryDecisions({
        tenantId: tenant.id, // Strict tenant scoping — prevents cross-tenant IDOR
        projectId: q.projectId,
        decisionId: q.decisionId,
        deviceId: q.deviceId,
        clusterId: q.clusterId,
        verdict: verdictParsed?.success ? verdictParsed.data : undefined,
        includeShadow: q.includeShadow === 'true',
        limit,
      });

      return { decisions };
    }
  );

  app.get<{ Params: { tenantId: string; decisionId: string } }>(
    '/v1/admin/tenants/:tenantId/forensics/:decisionId',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'view_forensics',
        reply
      );
      if (!tenant) return;

      const decision = await telemetry.getDecisionById(request.params.decisionId, tenant.id);
      if (!decision) {
        return reply.code(404).send({ error: 'DECISION_NOT_FOUND' });
      }
      const signals = await telemetry.getSignalEvents(decision.decisionId, tenant.id);
      return { decision, signals };
    }
  );

  app.post<{ Params: { tenantId: string; decisionId: string } }>(
    '/v1/admin/tenants/:tenantId/forensics/:decisionId/label',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'label_and_override',
        reply
      );
      if (!tenant) return;
      const parsed = LabelDecisionSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      const decision = await telemetry.getDecisionById(request.params.decisionId, tenant.id);
      if (!decision) {
        return reply.code(404).send({ error: 'DECISION_NOT_FOUND' });
      }

      await telemetry.updateHumanLabel(decision.decisionId, tenant.id, parsed.data.label);

      let override = null;
      if (parsed.data.createOverride) {
        let targetValue: string | undefined;
        if (parsed.data.targetType === 'cluster_id') {
          targetValue = decision.clusterId;
        } else if (parsed.data.targetType === 'device_id') {
          targetValue = decision.deviceId;
        } else {
          // DecisionRecord does not store ipSubnetHmac — never substitute deviceId
          const explicit = parsed.data.targetValue?.trim();
          if (explicit && !explicit.startsWith('fd_did_')) {
            targetValue = explicit;
          }
        }
        if (targetValue) {
          const action = parsed.data.label === 'confirmed_human' ? 'allow' : 'block';
          override = await controlPlane.upsertDeviceOverride({
            id: randomUUID(),
            tenantId: tenant.id,
            projectId: decision.projectId,
            targetType: parsed.data.targetType,
            targetValue,
            action,
            reason:
              parsed.data.reason ??
              (parsed.data.label === 'confirmed_human' ? 'Marked Human in Forensics' : 'Confirmed Fraud in Forensics'),
            sourceDecId: decision.decisionId,
            expiresAt: parsed.data.expiresAt ?? null,
            createdBy: auth.user.id,
            createdAt: new Date(nowFn()).toISOString(),
          });
          try {
            await hotState.setCachedOverride(
              tenant.id,
              `${parsed.data.targetType}:${targetValue}`,
              action
            );
          } catch {
            // Non-fatal
          }
        }
      }

      // Opt-in anonymized Global Threat Graph feedback
      let gtgUpdated = false;
      if (tenant.globalThreatOptIn && decision.clusterId) {
        const globalClusterHmac = hmacSha256Hex(
          config.globalPepper,
          `cls:${decision.clusterId}`
        );
        const fraudDelta = parsed.data.label === 'confirmed_fraud' ? 35 : -25;
        try {
          await hotState.updateGlobalClusterReputation(
            globalClusterHmac,
            fraudDelta,
            tenant.id
          );
          gtgUpdated = true;
        } catch {
          // Non-fatal
        }
      }

      audit.emit('DEVICE_LABEL_RECORDED', {
        actorUserId: auth.user.id,
        tenantId: tenant.id,
        projectId: decision.projectId,
        decisionId: decision.decisionId,
        meta: {
          label: parsed.data.label,
          overrideCreated: Boolean(override),
          gtgUpdated,
        },
      });

      return {
        ok: true,
        decisionId: decision.decisionId,
        label: parsed.data.label,
        override,
        gtgUpdated,
      };
    }
  );

  // -------------------------------------------------------------------------
  // Device Overrides CRUD
  // -------------------------------------------------------------------------
  app.get<{ Params: { tenantId: string }; Querystring: { projectId?: string } }>(
    '/v1/admin/tenants/:tenantId/overrides',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'view_forensics',
        reply
      );
      if (!tenant) return;
      const overrides = await controlPlane.listDeviceOverrides(
        tenant.id,
        request.query.projectId
      );
      return { overrides };
    }
  );

  app.post<{ Params: { tenantId: string } }>(
    '/v1/admin/tenants/:tenantId/overrides',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'label_and_override',
        reply
      );
      if (!tenant) return;
      const parsed = CreateOverrideSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      if (parsed.data.projectId) {
        const proj = await controlPlane.getProject(parsed.data.projectId);
        if (!proj || proj.tenantId !== tenant.id) {
          return reply.code(403).send({ error: 'FORBIDDEN' });
        }
      }
      const record = await controlPlane.upsertDeviceOverride({
        id: randomUUID(),
        tenantId: tenant.id,
        projectId: parsed.data.projectId ?? null,
        targetType: parsed.data.targetType,
        targetValue: parsed.data.targetValue,
        action: parsed.data.action,
        reason: parsed.data.reason ?? null,
        sourceDecId: parsed.data.sourceDecId ?? null,
        expiresAt: parsed.data.expiresAt ?? null,
        createdBy: auth.user.id,
        createdAt: new Date(nowFn()).toISOString(),
      });
      try {
        await hotState.setCachedOverride(
          tenant.id,
          `${record.targetType}:${record.targetValue}`,
          record.action
        );
      } catch {
        // Non-fatal
      }
      return reply.code(201).send(record);
    }
  );

  app.delete<{ Params: { tenantId: string; overrideId: string } }>(
    '/v1/admin/tenants/:tenantId/overrides/:overrideId',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'label_and_override',
        reply
      );
      if (!tenant) return;
      const list = await controlPlane.listDeviceOverrides(tenant.id);
      const target = list.find((o) => o.id === request.params.overrideId);
      if (!target) {
        return reply.code(404).send({ error: 'OVERRIDE_NOT_FOUND' });
      }
      await controlPlane.deleteDeviceOverride(target.id);
      try {
        await hotState.deleteCachedOverride(
          tenant.id,
          `${target.targetType}:${target.targetValue}`
        );
      } catch {
        // Non-fatal
      }
      return { ok: true, deletedId: target.id };
    }
  );

  // -------------------------------------------------------------------------
  // Webhook Endpoints Config
  // -------------------------------------------------------------------------
  app.get<{ Params: { projectId: string } }>(
    '/v1/admin/projects/:projectId/webhooks',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const ctx = await requireProjectCap(
        auth,
        request.params.projectId,
        'manage_keys_webhooks_stepups',
        reply
      );
      if (!ctx) return;
      const webhooks = await controlPlane.listWebhookEndpoints(ctx.project.id);
      return { webhooks };
    }
  );

  app.post<{ Params: { projectId: string } }>(
    '/v1/admin/projects/:projectId/webhooks',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const ctx = await requireProjectCap(
        auth,
        request.params.projectId,
        'manage_keys_webhooks_stepups',
        reply
      );
      if (!ctx) return;
      const parsed = UpsertWebhookSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      const record = await controlPlane.upsertWebhookEndpoint({
        id: randomUUID(),
        projectId: ctx.project.id,
        direction: parsed.data.direction,
        name: parsed.data.name,
        targetUrl: parsed.data.targetUrl ?? null,
        inboundSource: parsed.data.inboundSource ?? null,
        signingSecretRef: parsed.data.signingSecretRef,
        fieldMappingJson: parsed.data.fieldMappingJson,
        enabled: parsed.data.enabled,
        createdAt: new Date(nowFn()).toISOString(),
      });
      return reply.code(201).send(record);
    }
  );

  app.patch<{ Params: { projectId: string; webhookId: string } }>(
    '/v1/admin/projects/:projectId/webhooks/:webhookId',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const ctx = await requireProjectCap(
        auth,
        request.params.projectId,
        'manage_keys_webhooks_stepups',
        reply
      );
      if (!ctx) return;
      const existing = await controlPlane.getWebhookEndpoint(request.params.webhookId);
      if (!existing || existing.projectId !== ctx.project.id) {
        return reply.code(404).send({ error: 'WEBHOOK_NOT_FOUND' });
      }
      const parsed = UpsertWebhookSchema.partial().safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      return controlPlane.upsertWebhookEndpoint({
        ...existing,
        ...parsed.data,
      });
    }
  );

  // -------------------------------------------------------------------------
  // Step-Up Provider Configs
  // -------------------------------------------------------------------------
  app.get<{ Params: { tenantId: string } }>(
    '/v1/admin/tenants/:tenantId/stepups',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'manage_keys_webhooks_stepups',
        reply
      );
      if (!tenant) return;
      const configs = await controlPlane.listStepUpConfigs(tenant.id);
      return { configs };
    }
  );

  app.post<{ Params: { tenantId: string } }>(
    '/v1/admin/tenants/:tenantId/stepups',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'manage_keys_webhooks_stepups',
        reply
      );
      if (!tenant) return;
      const parsed = UpsertStepUpSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      const record = await controlPlane.upsertStepUpConfig({
        id: randomUUID(),
        tenantId: tenant.id,
        provider: parsed.data.provider,
        credentialsRef: parsed.data.credentialsRef,
        configJson: parsed.data.configJson,
        enabled: parsed.data.enabled,
        createdAt: new Date(nowFn()).toISOString(),
      });
      return reply.code(201).send(record);
    }
  );

  app.patch<{ Params: { tenantId: string; configId: string } }>(
    '/v1/admin/tenants/:tenantId/stepups/:configId',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'manage_keys_webhooks_stepups',
        reply
      );
      if (!tenant) return;
      const list = await controlPlane.listStepUpConfigs(tenant.id);
      const existing = list.find((c) => c.id === request.params.configId);
      if (!existing) {
        return reply.code(404).send({ error: 'STEPUP_CONFIG_NOT_FOUND' });
      }
      const parsed = UpsertStepUpSchema.partial().safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      return controlPlane.upsertStepUpConfig({
        ...existing,
        ...parsed.data,
      });
    }
  );

  // -------------------------------------------------------------------------
  // Client Users / Memberships Management
  // -------------------------------------------------------------------------
  app.post<{ Params: { tenantId: string } }>(
    '/v1/admin/tenants/:tenantId/memberships',
    { preHandler: [adminAuth] },
    async (request, reply) => {
      const auth = getAdminAuth(request)!;
      const tenant = await requireTenantCap(
        auth,
        request.params.tenantId,
        'manage_client_users',
        reply
      );
      if (!tenant) return;
      const parsed = CreateMembershipSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: 'INVALID_PAYLOAD' });
      }
      // client_admin may only assign client_admin/client_viewer inside own tenant
      const isAgencyOwner = hasAgencyAccess(auth, tenant.agencyId, 'manage_agency_tenants');
      if (
        !isAgencyOwner &&
        parsed.data.role !== 'client_admin' &&
        parsed.data.role !== 'client_viewer'
      ) {
        return reply.code(403).send({ error: 'FORBIDDEN' });
      }
      const membership = await controlPlane.upsertMembership({
        id: randomUUID(),
        userId: parsed.data.userId,
        agencyId: tenant.agencyId,
        tenantId: tenant.id,
        role: parsed.data.role,
        canEditFlows: isAgencyOwner ? parsed.data.canEditFlows : false,
        createdAt: new Date(nowFn()).toISOString(),
      });
      return reply.code(201).send(membership);
    }
  );
}

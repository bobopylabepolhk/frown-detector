import { afterEach, describe, expect, it } from 'vitest';
import {
  cloneBlueprintToFlow,
  computeCompiledHash,
  TILDA_LEAD_SHIELD_BLUEPRINT,
} from '@frown-detector/flow-engine';
import {
  createTestFixture,
  seedUserAndToken,
  TEST_ADMIN_SECRET,
  type TestFixture,
} from './test-helpers.js';

describe('RBAC Privilege Escalation, Cross-Tenant IDOR & Admin Validation', () => {
  let fx: TestFixture;

  afterEach(async () => {
    await fx?.app?.close();
  });

  async function seedMultiTenantWorld(fixture: TestFixture) {
    const nowIso = new Date(fixture.nowMs()).toISOString();

    const tenantA2 = await fixture.controlPlane.upsertTenant({
      id: 'tenant-a2',
      agencyId: fixture.agencyA.id,
      name: 'Client A2',
      slug: 'client-a2',
      globalThreatOptIn: false,
      tenantHmacPepperRef: 'default',
      status: 'active',
      createdAt: nowIso,
    });
    const projectA2 = await fixture.controlPlane.upsertProject({
      id: 'project-a2',
      tenantId: tenantA2.id,
      name: 'Landing A2',
      slug: 'landing-a2',
      allowedOrigins: ['https://client-a2.ru'],
      cnameHost: null,
      failMode: 'fail_closed',
      avgCpaRub: 1800,
      activeFlowVersionId: null,
      shadowFlowVersionId: null,
      createdAt: nowIso,
    });

    const agencyB = await fixture.controlPlane.upsertAgency({
      id: 'agency-b',
      name: 'Agency Beta',
      brandDomain: 'beta.frown-test.ru',
      brandLogoUrl: null,
      themeJson: {},
      createdAt: nowIso,
    });
    const tenantB1 = await fixture.controlPlane.upsertTenant({
      id: 'tenant-b1',
      agencyId: agencyB.id,
      name: 'Client B1',
      slug: 'client-b1',
      globalThreatOptIn: true,
      tenantHmacPepperRef: 'default',
      status: 'active',
      createdAt: nowIso,
    });

    // Seed a decision on Tenant A1 and Tenant A2
    await fixture.telemetry.insertDecision({
      ts: nowIso,
      agencyId: fixture.agencyA.id,
      tenantId: fixture.tenantA1.id,
      projectId: fixture.projectA1.id,
      decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8A1',
      deviceId: 'fd_did_AAAAAAAAAAAAAAAAAAAAAA',
      clusterId: 'fd_cls_1111111111111111',
      triggerType: 'form_submit',
      flowVersionId: 'fv-1',
      isShadowEval: false,
      verdict: 'quarantine_crm',
      allowPixel: false,
      riskScore: 62,
      confidence: 0.9,
      reasonCodes: ['NET_RTT_PROXY_DELTA'],
      coverageGaps: [],
      executedNodeIds: ['trig'],
      asn: 25159,
      asnType: 'residential',
      geoCc: 'RU',
      geoRegion: 'RU-MOW',
      ja4Family: 't13d1516h2',
      tcpRttUs: 10000,
      tlsRttUs: 150000,
      utmSource: 'yandex',
      utmMedium: 'rsya',
      utmCampaignHash: '0123456789abcdef',
      placementHash: '0123456789abcdef',
      phoneHmacShort: '0123456789abcdef',
      estSavedRub: 0,
      latencyMs: 5,
      humanLabel: 'unlabeled',
    });

    await fixture.telemetry.insertDecision({
      ts: nowIso,
      agencyId: fixture.agencyA.id,
      tenantId: tenantA2.id,
      projectId: projectA2.id,
      decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8A2',
      deviceId: 'fd_did_BBBBBBBBBBBBBBBBBBBBBB',
      clusterId: 'fd_cls_2222222222222222',
      triggerType: 'form_submit',
      flowVersionId: 'fv-2',
      isShadowEval: false,
      verdict: 'shadowban',
      allowPixel: false,
      riskScore: 90,
      confidence: 0.95,
      reasonCodes: ['DEC_HONEYPOT_FILLED'],
      coverageGaps: [],
      executedNodeIds: ['trig'],
      asn: 12345,
      asnType: 'datacenter',
      geoCc: 'RU',
      geoRegion: 'RU-SPE',
      ja4Family: 't13d1516h2',
      tcpRttUs: 5000,
      tlsRttUs: 6000,
      utmSource: 'yandex',
      utmMedium: 'cpc',
      utmCampaignHash: 'fedcba9876543210',
      placementHash: 'fedcba9876543210',
      phoneHmacShort: 'fedcba9876543210',
      estSavedRub: 1800,
      latencyMs: 4,
      humanLabel: 'unlabeled',
    });

    // Seed a flow on projectA1
    const flow = await fixture.controlPlane.upsertFlow({
      id: 'flow-a1',
      projectId: fixture.projectA1.id,
      name: 'Flow A1',
      blueprintId: null,
      createdAt: nowIso,
    });
    const validGraph = cloneBlueprintToFlow(TILDA_LEAD_SHIELD_BLUEPRINT, {
      flowId: flow.id,
      name: 'Flow A1',
      version: 1,
    });
    const v1 = await fixture.controlPlane.upsertFlowVersion({
      id: 'fv-a1-1',
      flowId: flow.id,
      version: 1,
      status: 'draft',
      graphJson: validGraph,
      compiledHash: computeCompiledHash(validGraph),
      createdBy: null,
      publishedAt: null,
      createdAt: nowIso,
    });

    const roles = {
      owner: await seedUserAndToken(fixture.controlPlane, TEST_ADMIN_SECRET, {
        id: 'u-owner', email: 'owner@agency-a.ru', agencyId: fixture.agencyA.id, tenantId: null, role: 'agency_owner',
      }),
      engineer: await seedUserAndToken(fixture.controlPlane, TEST_ADMIN_SECRET, {
        id: 'u-eng', email: 'eng@agency-a.ru', agencyId: fixture.agencyA.id, tenantId: null, role: 'agency_engineer',
      }),
      marketer: await seedUserAndToken(fixture.controlPlane, TEST_ADMIN_SECRET, {
        id: 'u-mkt', email: 'mkt@agency-a.ru', agencyId: fixture.agencyA.id, tenantId: null, role: 'agency_marketer',
      }),
      clientAdmin: await seedUserAndToken(fixture.controlPlane, TEST_ADMIN_SECRET, {
        id: 'u-ca', email: 'ca@a1.ru', agencyId: fixture.agencyA.id, tenantId: fixture.tenantA1.id, role: 'client_admin', canEditFlows: false,
      }),
      clientAdminFlows: await seedUserAndToken(fixture.controlPlane, TEST_ADMIN_SECRET, {
        id: 'u-caf', email: 'caf@a1.ru', agencyId: fixture.agencyA.id, tenantId: fixture.tenantA1.id, role: 'client_admin', canEditFlows: true,
      }),
      clientViewer: await seedUserAndToken(fixture.controlPlane, TEST_ADMIN_SECRET, {
        id: 'u-cv', email: 'cv@a1.ru', agencyId: fixture.agencyA.id, tenantId: fixture.tenantA1.id, role: 'client_viewer',
      }),
      expired: await seedUserAndToken(fixture.controlPlane, TEST_ADMIN_SECRET, {
        id: 'u-exp', email: 'exp@a1.ru', agencyId: fixture.agencyA.id, tenantId: fixture.tenantA1.id, role: 'agency_owner', expOffsetSec: -60,
      }),
    };

    return { tenantA2, projectA2, agencyB, tenantB1, flow, v1, roles, validGraph };
  }

  it('R-01: enforces missing, expired, and tampered admin bearer tokens (401)', async () => {
    fx = await createTestFixture();
    const { roles } = await seedMultiTenantWorld(fx);

    const noAuth = await fx.app.inject({ method: 'GET', url: '/v1/admin/auth/me' });
    expect(noAuth.statusCode).toBe(401);

    const expired = await fx.app.inject({
      method: 'GET',
      url: '/v1/admin/auth/me',
      headers: { authorization: `Bearer ${roles.expired.token}` },
    });
    expect(expired.statusCode).toBe(401);

    const tampered = await fx.app.inject({
      method: 'GET',
      url: '/v1/admin/auth/me',
      headers: { authorization: `Bearer ${roles.owner.token}x` },
    });
    expect(tampered.statusCode).toBe(401);
  });

  it('R-02: full 5-role capability matrix across tenant creation, blueprints, flows, keys, GTG, labeling', async () => {
    fx = await createTestFixture();
    const { roles, flow, v1, validGraph } = await seedMultiTenantWorld(fx);
    const hdr = (tok: string) => ({ authorization: `Bearer ${tok}` });

    // POST /v1/admin/tenants — ONLY agency_owner
    for (const [name, tok, expected] of [
      ['owner', roles.owner.token, 201],
      ['engineer', roles.engineer.token, 403],
      ['marketer', roles.marketer.token, 403],
      ['clientAdmin', roles.clientAdmin.token, 403],
      ['clientAdminFlows', roles.clientAdminFlows.token, 403],
      ['clientViewer', roles.clientViewer.token, 403],
    ] as const) {
      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/admin/tenants',
        headers: hdr(tok),
        payload: { agencyId: fx.agencyA.id, name: `New ${name}`, slug: `new-${name.toLowerCase()}` },
      });
      expect(res.statusCode, `POST /tenants as ${name}`).toBe(expected);
    }

    // POST /v1/admin/flows/:flowId/versions/:versionId/publish
    for (const [name, tok, expected] of [
      ['owner', roles.owner.token, 200],
      ['engineer', roles.engineer.token, 200],
      ['marketer', roles.marketer.token, 403],
      ['clientAdmin (canEditFlows=false)', roles.clientAdmin.token, 403],
      ['clientAdmin (canEditFlows=true)', roles.clientAdminFlows.token, 200],
      ['clientViewer', roles.clientViewer.token, 403],
    ] as const) {
      const res = await fx.app.inject({
        method: 'POST',
        url: `/v1/admin/flows/${flow.id}/versions/${v1.id}/publish`,
        headers: hdr(tok),
      });
      expect(res.statusCode, `publish flow as ${name}`).toBe(expected);
    }

    // POST rollback by clientAdmin (canEditFlows=false) and clientViewer -> 403
    for (const tok of [roles.clientAdmin.token, roles.clientViewer.token, roles.marketer.token]) {
      const rb = await fx.app.inject({
        method: 'POST',
        url: `/v1/admin/flows/${flow.id}/rollback`,
        headers: hdr(tok),
        payload: { versionId: v1.id },
      });
      expect(rb.statusCode).toBe(403);
    }

    // client_viewer mutations -> ALL 403
    const viewerLabel = await fx.app.inject({
      method: 'POST',
      url: `/v1/admin/tenants/${fx.tenantA1.id}/forensics/fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8A1/label`,
      headers: hdr(roles.clientViewer.token),
      payload: { label: 'confirmed_human' },
    });
    expect(viewerLabel.statusCode).toBe(403);

    const viewerKey = await fx.app.inject({
      method: 'POST',
      url: `/v1/admin/projects/${fx.projectA1.id}/keys`,
      headers: hdr(roles.clientViewer.token),
      payload: { keyType: 'secret', env: 'live', label: 'bad' },
    });
    expect(viewerKey.statusCode).toBe(403);

    const viewerGtg = await fx.app.inject({
      method: 'PATCH',
      url: `/v1/admin/tenants/${fx.tenantA1.id}/global-threat`,
      headers: hdr(roles.clientViewer.token),
      payload: { optIn: true },
    });
    expect(viewerGtg.statusCode).toBe(403);

    // agency_marketer can draft/shadow, CANNOT publish, create keys, or toggle GTG
    const mktDraft = await fx.app.inject({
      method: 'POST',
      url: `/v1/admin/flows/${flow.id}/versions`,
      headers: hdr(roles.marketer.token),
      payload: { graphJson: validGraph },
    });
    expect(mktDraft.statusCode).toBe(201);
    const mktKey = await fx.app.inject({
      method: 'POST',
      url: `/v1/admin/projects/${fx.projectA1.id}/keys`,
      headers: hdr(roles.marketer.token),
      payload: { keyType: 'publishable', env: 'test', label: 'x' },
    });
    expect(mktKey.statusCode).toBe(403);
    const mktGtg = await fx.app.inject({
      method: 'PATCH',
      url: `/v1/admin/tenants/${fx.tenantA1.id}/global-threat`,
      headers: hdr(roles.marketer.token),
      payload: { optIn: true },
    });
    expect(mktGtg.statusCode).toBe(403);
  });

  it('R-03: cross-tenant and cross-agency IDOR are blocked (403/404)', async () => {
    fx = await createTestFixture();
    const { tenantA2, projectA2, tenantB1, roles } = await seedMultiTenantWorld(fx);
    const caHdr = { authorization: `Bearer ${roles.clientAdmin.token}` };
    const ownHdr = { authorization: `Bearer ${roles.owner.token}` };

    // Client A1 reading Client A2's forensics, ROI, keys, overrides
    expect(
      (await fx.app.inject({ method: 'GET', url: `/v1/admin/tenants/${tenantA2.id}/forensics`, headers: caHdr })).statusCode
    ).toBe(403);
    expect(
      (await fx.app.inject({ method: 'GET', url: `/v1/admin/tenants/${fx.tenantA1.id}/forensics/fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8A2`, headers: caHdr })).statusCode
    ).toBe(404);
    expect(
      (await fx.app.inject({ method: 'GET', url: `/v1/admin/tenants/${tenantA2.id}/roi`, headers: caHdr })).statusCode
    ).toBe(403);
    expect(
      (await fx.app.inject({ method: 'GET', url: `/v1/admin/projects/${projectA2.id}/keys`, headers: caHdr })).statusCode
    ).toBe(403);
    expect(
      (await fx.app.inject({
        method: 'POST',
        url: `/v1/admin/tenants/${tenantA2.id}/overrides`,
        headers: caHdr,
        payload: { targetType: 'device_id', targetValue: 'fd_did_XXXXXXXXXXXXXXXXXXXXXX', action: 'allow' },
      })).statusCode
    ).toBe(403);

    // Agency A owner reading Agency B tenant
    expect(
      (await fx.app.inject({ method: 'GET', url: `/v1/admin/tenants/${tenantB1.id}/roi`, headers: ownHdr })).statusCode
    ).toBe(403);
    const portfolio = await fx.app.inject({ method: 'GET', url: '/v1/admin/portfolio', headers: ownHdr });
    expect(portfolio.statusCode).toBe(200);
    expect(portfolio.json().tenants.some((t: { tenantId: string }) => t.tenantId === tenantB1.id)).toBe(false);
  });

  it('R-04: mass assignment (isSuperadmin, tenantId) and privilege escalation via memberships are blocked', async () => {
    fx = await createTestFixture();
    const { tenantA2, roles } = await seedMultiTenantWorld(fx);
    const caHdr = { authorization: `Bearer ${roles.clientAdmin.token}` };

    // client_admin trying to grant agency_owner role
    const esc = await fx.app.inject({
      method: 'POST',
      url: `/v1/admin/tenants/${fx.tenantA1.id}/memberships`,
      headers: caHdr,
      payload: { userId: roles.clientViewer.user.id, role: 'agency_owner', canEditFlows: true },
    });
    expect(esc.statusCode).toBe(403);

    // client_admin trying to grant canEditFlows=true to self
    const selfFlow = await fx.app.inject({
      method: 'POST',
      url: `/v1/admin/tenants/${fx.tenantA1.id}/memberships`,
      headers: caHdr,
      payload: { userId: roles.clientAdmin.user.id, role: 'client_admin', canEditFlows: true, isSuperadmin: true },
    });
    expect(selfFlow.statusCode).toBe(201);
    expect(selfFlow.json().canEditFlows).toBe(false);

    // Mass assignment tenantId override in overrides creation
    const massOvr = await fx.app.inject({
      method: 'POST',
      url: `/v1/admin/tenants/${fx.tenantA1.id}/overrides`,
      headers: caHdr,
      payload: {
        tenantId: tenantA2.id,
        targetType: 'device_id',
        targetValue: 'fd_did_ZZZZZZZZZZZZZZZZZZZZZZ',
        action: 'allow',
        isSuperadmin: true,
      },
    });
    expect(massOvr.statusCode).toBe(201);
    expect(massOvr.json().tenantId).toBe(fx.tenantA1.id);
    expect(massOvr.json().isSuperadmin).toBeUndefined();
  });

  it('R-05 [BUG]: labeling with targetType=ip_subnet_hmac must NOT store decision.deviceId as subnet HMAC', async () => {
    fx = await createTestFixture();
    const { roles } = await seedMultiTenantWorld(fx);
    const res = await fx.app.inject({
      method: 'POST',
      url: `/v1/admin/tenants/${fx.tenantA1.id}/forensics/fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8A1/label`,
      headers: { authorization: `Bearer ${roles.owner.token}` },
      payload: {
        label: 'confirmed_fraud',
        createOverride: true,
        targetType: 'ip_subnet_hmac',
      },
    });
    expect(res.statusCode).toBe(200);
    // admin.ts must NOT substitute decision.deviceId as ip_subnet_hmac (returns override: null)
    const targetValue = res.json().override?.targetValue;
    if (targetValue !== undefined) {
      expect(targetValue).not.toMatch(/^fd_did_/);
    } else {
      expect(res.json().override).toBeNull();
    }
  });

  it('R-06 [BUG]: flow rollback must NOT activate an invalid/cyclic draft flow version', async () => {
    fx = await createTestFixture();
    const { roles, flow } = await seedMultiTenantWorld(fx);

    const cyclicGraph = {
      schemaVersion: '1.0' as const,
      flowId: flow.id,
      version: 2,
      name: 'Cyclic Draft',
      entryNodeId: 'n1',
      maxSteps: 10,
      nodes: [
        { id: 'n1', type: 'on_form_submit' as const, label: 'Start', position: { x: 0, y: 0 }, config: {} },
        { id: 'n2', type: 'risk_score_branch' as const, label: 'Loop', position: { x: 100, y: 0 }, config: { branches: [] } },
      ],
      edges: [
        { id: 'e1', source: 'n1', sourceHandle: 'next', target: 'n2' },
        { id: 'e2', source: 'n2', sourceHandle: 'else', target: 'n1' },
      ],
    };

    const draftRes = await fx.app.inject({
      method: 'POST',
      url: `/v1/admin/flows/${flow.id}/versions`,
      headers: { authorization: `Bearer ${roles.owner.token}` },
      payload: { graphJson: cyclicGraph },
    });
    expect(draftRes.statusCode).toBe(201);
    const badVersionId = draftRes.json().version.id;
    expect(draftRes.json().validation.valid).toBe(false);

    // Publish properly rejects invalid graph
    const pubBad = await fx.app.inject({
      method: 'POST',
      url: `/v1/admin/flows/${flow.id}/versions/${badVersionId}/publish`,
      headers: { authorization: `Bearer ${roles.owner.token}` },
    });
    expect(pubBad.statusCode).toBe(400);

    // Rollback bypasses validation and activates the cyclic draft!
    const rbBad = await fx.app.inject({
      method: 'POST',
      url: `/v1/admin/flows/${flow.id}/rollback`,
      headers: { authorization: `Bearer ${roles.owner.token}` },
      payload: { versionId: badVersionId },
    });
    expect(rbBad.statusCode).toBe(400);
  });

  it('R-07 [SECURITY]: webhook endpoint targetUrl must reject SSRF internal/metadata URLs', async () => {
    fx = await createTestFixture();
    const { roles } = await seedMultiTenantWorld(fx);
    const ssrfUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://127.0.0.1:4000/v1/admin/portfolio',
      'http://localhost:6379/',
      'file:///etc/passwd',
    ];
    for (const targetUrl of ssrfUrls) {
      const res = await fx.app.inject({
        method: 'POST',
        url: `/v1/admin/projects/${fx.projectA1.id}/webhooks`,
        headers: { authorization: `Bearer ${roles.clientAdmin.token}` },
        payload: {
          direction: 'outbound',
          name: 'SSRF Probe',
          targetUrl,
          signingSecretRef: 'vault:outbound_a',
        },
      });
      expect(res.statusCode, `Expected SSRF URL rejected: ${targetUrl}`).toBe(400);
    }
  });
});

import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { TenantRole } from '@frown-detector/shared-types';
import {
  ALL_ROLES,
  canAccessView,
  canCreateOrCloneBlueprints,
  canEditFlows,
  canInspectForensics,
  canLabelDecisions,
  canManageAgencyBrandingAndTenants,
  canManageClientUsers,
  canPublishFlows,
  canRollbackFlow,
  canRotateKeysAndWebhooks,
  canSaveShadowOrDraft,
  canToggleGlobalThreatGraph,
  canViewBlueprints,
  canViewPortfolioOverview,
  canViewRoiDashboard,
  getAccessibleTenantIds,
  getNavigationItems,
  type PermissionSubject,
} from '@/lib/rbac';
import {
  createMockAdminApi,
  type AdminApiClient,
  type SessionContext,
} from '@/lib/api-client';
import { AdminProvider, useAdmin } from '@/components/AdminContext';
import { AdminShell } from '@/components/AdminShell';
import { PortfolioOverview } from '@/components/PortfolioOverview';
import { FlowBuilderStudio } from '@/components/FlowBuilderStudio';
import { ForensicsInspector } from '@/components/ForensicsInspector';
import { IntegrationsHub } from '@/components/IntegrationsHub';

async function makeSessionForRole(
  role: TenantRole,
  overrides: Partial<SessionContext> = {}
): Promise<SessionContext> {
  const base = await createMockAdminApi().getSessionContext();
  return {
    ...base,
    role,
    canEditFlows: overrides.canEditFlows ?? false,
    tenantId:
      overrides.tenantId !== undefined
        ? overrides.tenantId
        : role === 'client_admin' || role === 'client_viewer'
        ? 'tnt_clinic_msk'
        : null,
    assignedTenantIds: overrides.assignedTenantIds ?? ['tnt_clinic_msk'],
    ...overrides,
  };
}

function makeLiveModeWrapper(base: AdminApiClient): AdminApiClient {
  return {
    ...base,
    mode: 'live',
  };
}

describe('RBAC Matrix & Pure Permission Helpers', () => {
  it('enforces full 5-role capability matrix for in-scope tenant', () => {
    const cases: Array<{
      name: string;
      subject: PermissionSubject;
      target: string;
      expectBranding: boolean;
      expectPortfolio: boolean;
      expectViewBp: boolean;
      expectCloneBp: boolean;
      expectEditFlow: boolean;
      expectPublishFlow: boolean;
      expectRoi: boolean;
      expectForensics: boolean;
      expectLabel: boolean;
      expectKeys: boolean;
      expectGtg: boolean;
      expectUsers: boolean;
    }> = [
      {
        name: 'agency_owner',
        subject: { role: 'agency_owner' },
        target: 'tnt_auto_spb',
        expectBranding: true,
        expectPortfolio: true,
        expectViewBp: true,
        expectCloneBp: true,
        expectEditFlow: true,
        expectPublishFlow: true,
        expectRoi: true,
        expectForensics: true,
        expectLabel: true,
        expectKeys: true,
        expectGtg: true,
        expectUsers: true,
      },
      {
        name: 'agency_engineer',
        subject: { role: 'agency_engineer' },
        target: 'tnt_auto_spb',
        expectBranding: false,
        expectPortfolio: true,
        expectViewBp: true,
        expectCloneBp: true,
        expectEditFlow: true,
        expectPublishFlow: true,
        expectRoi: true,
        expectForensics: true,
        expectLabel: true,
        expectKeys: true,
        expectGtg: true,
        expectUsers: false,
      },
      {
        name: 'agency_marketer (assigned)',
        subject: { role: 'agency_marketer', assignedTenantIds: ['tnt_clinic_msk'] },
        target: 'tnt_clinic_msk',
        expectBranding: false,
        expectPortfolio: true,
        expectViewBp: true,
        expectCloneBp: false,
        expectEditFlow: true,
        expectPublishFlow: false,
        expectRoi: true,
        expectForensics: true,
        expectLabel: true,
        expectKeys: false,
        expectGtg: false,
        expectUsers: false,
      },
      {
        name: 'client_admin (canEditFlows=false)',
        subject: { role: 'client_admin', tenantId: 'tnt_clinic_msk', canEditFlows: false },
        target: 'tnt_clinic_msk',
        expectBranding: false,
        expectPortfolio: false,
        expectViewBp: false,
        expectCloneBp: false,
        expectEditFlow: false,
        expectPublishFlow: false,
        expectRoi: true,
        expectForensics: true,
        expectLabel: true,
        expectKeys: true,
        expectGtg: true,
        expectUsers: true,
      },
      {
        name: 'client_admin (canEditFlows=true)',
        subject: { role: 'client_admin', tenantId: 'tnt_clinic_msk', canEditFlows: true },
        target: 'tnt_clinic_msk',
        expectBranding: false,
        expectPortfolio: false,
        expectViewBp: false,
        expectCloneBp: false,
        expectEditFlow: true,
        expectPublishFlow: true,
        expectRoi: true,
        expectForensics: true,
        expectLabel: true,
        expectKeys: true,
        expectGtg: true,
        expectUsers: true,
      },
      {
        name: 'client_viewer',
        subject: { role: 'client_viewer', tenantId: 'tnt_clinic_msk', canEditFlows: true },
        target: 'tnt_clinic_msk',
        expectBranding: false,
        expectPortfolio: false,
        expectViewBp: false,
        expectCloneBp: false,
        expectEditFlow: false,
        expectPublishFlow: false,
        expectRoi: true,
        expectForensics: true,
        expectLabel: false,
        expectKeys: false,
        expectGtg: false,
        expectUsers: false,
      },
    ];

    for (const c of cases) {
      expect(canManageAgencyBrandingAndTenants(c.subject), `${c.name}: branding`).toBe(c.expectBranding);
      expect(canViewPortfolioOverview(c.subject), `${c.name}: portfolio`).toBe(c.expectPortfolio);
      expect(canViewBlueprints(c.subject), `${c.name}: viewBp`).toBe(c.expectViewBp);
      expect(canCreateOrCloneBlueprints(c.subject), `${c.name}: cloneBp`).toBe(c.expectCloneBp);
      expect(canEditFlows(c.subject, c.target), `${c.name}: editFlow`).toBe(c.expectEditFlow);
      expect(canSaveShadowOrDraft(c.subject, c.target), `${c.name}: draft`).toBe(c.expectEditFlow);
      expect(canPublishFlows(c.subject, c.target), `${c.name}: publishFlow`).toBe(c.expectPublishFlow);
      expect(canRollbackFlow(c.subject, c.target), `${c.name}: rollback`).toBe(c.expectPublishFlow);
      expect(canViewRoiDashboard(c.subject, c.target), `${c.name}: roi`).toBe(c.expectRoi);
      expect(canInspectForensics(c.subject, c.target), `${c.name}: forensics`).toBe(c.expectForensics);
      expect(canLabelDecisions(c.subject, c.target), `${c.name}: label`).toBe(c.expectLabel);
      expect(canRotateKeysAndWebhooks(c.subject, c.target), `${c.name}: keys`).toBe(c.expectKeys);
      expect(canToggleGlobalThreatGraph(c.subject, c.target), `${c.name}: gtg`).toBe(c.expectGtg);
      expect(canManageClientUsers(c.subject, c.target), `${c.name}: users`).toBe(c.expectUsers);
    }
  });

  it('denies cross-tenant scope for client_admin, client_viewer, and unassigned agency_marketer', () => {
    const foreign = 'tnt_auto_spb';
    const subjects: PermissionSubject[] = [
      { role: 'client_admin', tenantId: 'tnt_clinic_msk', canEditFlows: true },
      { role: 'client_viewer', tenantId: 'tnt_clinic_msk' },
      { role: 'agency_marketer', assignedTenantIds: ['tnt_clinic_msk'] },
    ];
    for (const s of subjects) {
      expect(canViewRoiDashboard(s, foreign)).toBe(false);
      expect(canInspectForensics(s, foreign)).toBe(false);
      expect(canLabelDecisions(s, foreign)).toBe(false);
      expect(canRotateKeysAndWebhooks(s, foreign)).toBe(false);
      expect(canToggleGlobalThreatGraph(s, foreign)).toBe(false);
      expect(canEditFlows(s, foreign)).toBe(false);
      expect(canPublishFlows(s, foreign)).toBe(false);
    }
  });

  it('SECURITY: fails closed when targetTenantId is null, undefined, or empty string for tenant-scoped roles', () => {
    const scopedNoTenant: PermissionSubject[] = [
      { role: 'client_admin', tenantId: null, canEditFlows: true },
      { role: 'client_viewer', tenantId: null },
      { role: 'agency_marketer', assignedTenantIds: [] },
    ];
    for (const s of scopedNoTenant) {
      expect(canViewRoiDashboard(s, null), `${s.role} null`).toBe(false);
      expect(canInspectForensics(s, undefined), `${s.role} undefined`).toBe(false);
      expect(canLabelDecisions(s, ''), `${s.role} empty`).toBe(false);
      expect(canRotateKeysAndWebhooks(s, undefined), `${s.role} keys undefined`).toBe(false);
      expect(canEditFlows(s, null), `${s.role} editFlows null`).toBe(false);
      expect(canPublishFlows(s, null), `${s.role} publishFlows null`).toBe(false);
    }
  });

  it('hides Flow Builder view from unassigned agency_marketer with zero assigned tenants', () => {
    const unassignedMarketer: PermissionSubject = {
      role: 'agency_marketer',
      assignedTenantIds: [],
    };
    expect(canAccessView(unassignedMarketer, 'flows', null)).toBe(false);
  });

  it('scopes getAccessibleTenantIds strictly per role', () => {
    const tenants = [
      { id: 'tnt_a' },
      { id: 'tnt_b' },
      { id: 'tnt_c' },
    ];
    expect(getAccessibleTenantIds({ role: 'agency_owner' }, tenants)).toHaveLength(3);
    expect(getAccessibleTenantIds({ role: 'agency_engineer' }, tenants)).toHaveLength(3);
    expect(
      getAccessibleTenantIds({ role: 'agency_marketer', assignedTenantIds: ['tnt_b'] }, tenants)
    ).toEqual([{ id: 'tnt_b' }]);
    expect(
      getAccessibleTenantIds({ role: 'client_admin', tenantId: 'tnt_c' }, tenants)
    ).toEqual([{ id: 'tnt_c' }]);
    expect(
      getAccessibleTenantIds({ role: 'client_viewer', tenantId: null }, tenants)
    ).toEqual([]);
  });

  it('getNavigationItems matches RBAC matrix for all 5 roles', () => {
    expect(getNavigationItems({ role: 'agency_owner' }, 'tnt_a').map((i) => i.id)).toEqual([
      'portfolio',
      'roi',
      'flows',
      'forensics',
      'integrations',
    ]);
    expect(
      getNavigationItems(
        { role: 'agency_marketer', assignedTenantIds: ['tnt_a'] },
        'tnt_a'
      ).map((i) => i.id)
    ).toEqual(['portfolio', 'roi', 'flows', 'forensics']);
    expect(
      getNavigationItems(
        { role: 'client_admin', tenantId: 'tnt_a', canEditFlows: false },
        'tnt_a'
      ).map((i) => i.id)
    ).toEqual(['roi', 'forensics', 'integrations']);
    expect(
      getNavigationItems(
        { role: 'client_admin', tenantId: 'tnt_a', canEditFlows: true },
        'tnt_a'
      ).map((i) => i.id)
    ).toEqual(['roi', 'flows', 'forensics', 'integrations']);
    expect(
      getNavigationItems({ role: 'client_viewer', tenantId: 'tnt_a' }, 'tnt_a').map((i) => i.id)
    ).toEqual(['roi', 'forensics']);
    expect(ALL_ROLES).toHaveLength(5);
  });
});

describe('AdminContext & AdminShell RBAC Safety', () => {
  it('SECURITY: live mode disables RBAC preview switcher and makes setPreviewRole/setPreviewCanEditFlows no-ops', async () => {
    const base = createMockAdminApi();
    const liveApi = makeLiveModeWrapper(base);
    const session = await makeSessionForRole('client_viewer', { canEditFlows: false });

    function Probe() {
      const { subject, setPreviewRole, setPreviewCanEditFlows } = useAdmin();
      return (
        <div>
          <span data-testid="eff-role">{subject.role}</span>
          <span data-testid="eff-edit">{String(subject.canEditFlows)}</span>
          <button type="button" onClick={() => setPreviewRole('agency_owner')}>
            Escalate Role
          </button>
          <button type="button" onClick={() => setPreviewCanEditFlows(true)}>
            Escalate Edit
          </button>
        </div>
      );
    }

    render(
      <AdminProvider apiClient={liveApi} initialSession={session}>
        <AdminShell>
          <Probe />
        </AdminShell>
      </AdminProvider>
    );

    expect(screen.queryByLabelText('Preview RBAC role')).not.toBeInTheDocument();
    fireEvent.click(screen.getByText('Escalate Role'));
    fireEvent.click(screen.getByText('Escalate Edit'));
    expect(screen.getByTestId('eff-role')).toHaveTextContent('client_viewer');
    expect(screen.getByTestId('eff-edit')).toHaveTextContent('false');
  });

  it('SECURITY: client_admin with null tenantId must NOT silently inherit session.tenants[0]', async () => {
    const base = createMockAdminApi();
    const session = await makeSessionForRole('client_admin', {
      tenantId: null,
      canEditFlows: false,
    });

    function Probe() {
      const { accessibleTenants, activeTenant, subject } = useAdmin();
      return (
        <div>
          <span data-testid="subj-tid">{String(subject.tenantId)}</span>
          <span data-testid="acc-count">{accessibleTenants.length}</span>
          <span data-testid="active-tid">{String(activeTenant?.id ?? null)}</span>
        </div>
      );
    }

    render(
      <AdminProvider apiClient={makeLiveModeWrapper(base)} initialSession={session}>
        <Probe />
      </AdminProvider>
    );

    expect(screen.getByTestId('subj-tid')).toHaveTextContent('null');
    expect(screen.getByTestId('acc-count')).toHaveTextContent('0');
    expect(screen.getByTestId('active-tid')).toHaveTextContent('null');
  });

  it('prevents cross-tenant switcher leaks when client_admin attempts to select a foreign tenant', async () => {
    const base = createMockAdminApi();
    const session = await makeSessionForRole('client_admin', {
      tenantId: 'tnt_clinic_msk',
    });

    function Probe() {
      const { accessibleTenants, activeTenant, setActiveTenantId } = useAdmin();
      return (
        <div>
          <span data-testid="acc-ids">{accessibleTenants.map((t) => t.id).join(',')}</span>
          <span data-testid="active-tid">{activeTenant?.id ?? 'none'}</span>
          <button type="button" onClick={() => setActiveTenantId('tnt_auto_spb')}>
            Switch Foreign
          </button>
        </div>
      );
    }

    render(
      <AdminProvider apiClient={base} initialSession={session}>
        <Probe />
      </AdminProvider>
    );

    expect(screen.getByTestId('acc-ids')).toHaveTextContent('tnt_clinic_msk');
    fireEvent.click(screen.getByText('Switch Foreign'));
    expect(screen.getByTestId('active-tid')).toHaveTextContent('tnt_clinic_msk');
  });
});

describe('Direct View Route Bypass Tests', () => {
  it('PortfolioOverview blocks client_viewer and client_admin without calling API', async () => {
    const base = createMockAdminApi();
    const spy = vi.spyOn(base, 'getPortfolioOverview');

    for (const role of ['client_viewer', 'client_admin'] as const) {
      const session = await makeSessionForRole(role);
      const { unmount } = render(
        <AdminProvider apiClient={base} initialSession={session}>
          <PortfolioOverview />
        </AdminProvider>
      );
      expect(await screen.findByTestId('portfolio-restricted')).toBeInTheDocument();
      unmount();
    }
    expect(spy).not.toHaveBeenCalled();
  });

  it('FlowBuilderStudio blocks client_viewer and client_admin(canEditFlows=false) with zero mutations', async () => {
    const base = createMockAdminApi();
    const saveSpy = vi.spyOn(base, 'saveFlowVersion');
    const rollbackSpy = vi.spyOn(base, 'rollbackFlowVersion');
    const listSpy = vi.spyOn(base, 'listFlowVersions');

    for (const cfg of [
      { role: 'client_viewer' as const, canEditFlows: false },
      { role: 'client_admin' as const, canEditFlows: false },
    ]) {
      const session = await makeSessionForRole(cfg.role, { canEditFlows: cfg.canEditFlows });
      const { unmount } = render(
        <AdminProvider apiClient={base} initialSession={session}>
          <FlowBuilderStudio />
        </AdminProvider>
      );
      expect(await screen.findByTestId('flows-restricted')).toBeInTheDocument();
      unmount();
    }
    expect(listSpy).not.toHaveBeenCalled();
    expect(saveSpy).not.toHaveBeenCalled();
    expect(rollbackSpy).not.toHaveBeenCalled();
  });

  it('FlowBuilderStudio restricts agency_marketer from Publish Live & Rollback buttons', async () => {
    const base = createMockAdminApi();
    const session = await makeSessionForRole('agency_marketer', {
      assignedTenantIds: ['tnt_clinic_msk'],
    });

    render(
      <AdminProvider apiClient={base} initialSession={session}>
        <FlowBuilderStudio />
      </AdminProvider>
    );

    expect(await screen.findByRole('button', { name: /Save Draft/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Run Shadow Mode/i })).toBeInTheDocument();
    expect(screen.queryByTestId('flow-publish-btn')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Rollback to version/i })).not.toBeInTheDocument();
  });

  it('RBAC BUG: agency_marketer must NOT be allowed to clone blueprints in FlowBuilderStudio (Spec 06 §1)', async () => {
    const base = createMockAdminApi();
    const session = await makeSessionForRole('agency_marketer', {
      assignedTenantIds: ['tnt_clinic_msk'],
    });

    render(
      <AdminProvider apiClient={base} initialSession={session}>
        <FlowBuilderStudio />
      </AdminProvider>
    );

    const bpButton = await screen.findByRole('button', { name: /Blueprints/i });
    fireEvent.click(bpButton);

    const cloneButtons = screen.getAllByRole('button', { name: /Clone/i });
    expect(cloneButtons.length).toBeGreaterThan(0);
    // Spec 06 §1 & TESTING_PLAN.md §1: agency_marketer can VIEW blueprints, NOT clone them.
    for (const btn of cloneButtons) {
      expect(btn).toBeDisabled();
    }
  });

  it('FlowBuilderStudio allows client_admin(canEditFlows=true) to publish live', async () => {
    const base = createMockAdminApi();
    const session = await makeSessionForRole('client_admin', {
      tenantId: 'tnt_clinic_msk',
      canEditFlows: true,
    });

    render(
      <AdminProvider apiClient={base} initialSession={session}>
        <FlowBuilderStudio />
      </AdminProvider>
    );

    expect(await screen.findByTestId('flow-publish-btn')).toBeInTheDocument();
  });

  it('ForensicsInspector renders read-only badge and hides label buttons for client_viewer', async () => {
    const base = createMockAdminApi();
    const labelSpy = vi.spyOn(base, 'submitHumanLabel');
    const session = await makeSessionForRole('client_viewer', {
      tenantId: 'tnt_clinic_msk',
    });

    render(
      <AdminProvider apiClient={base} initialSession={session}>
        <ForensicsInspector />
      </AdminProvider>
    );

    expect(await screen.findByTestId('forensics-readonly-badge')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Mark Human/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Confirm Fraud/i })).not.toBeInTheDocument();
    expect(labelSpy).not.toHaveBeenCalled();
  });

  it('IntegrationsHub blocks agency_marketer and client_viewer from keys & Global Threat Graph', async () => {
    const base = createMockAdminApi();
    const getSpy = vi.spyOn(base, 'getIntegrationsSummary');
    const rotateSpy = vi.spyOn(base, 'rotateApiKey');
    const gtgSpy = vi.spyOn(base, 'toggleGlobalThreatGraph');

    for (const role of ['agency_marketer', 'client_viewer'] as const) {
      const session = await makeSessionForRole(role, {
        tenantId: 'tnt_clinic_msk',
        assignedTenantIds: ['tnt_clinic_msk'],
      });
      const { unmount } = render(
        <AdminProvider apiClient={base} initialSession={session}>
          <IntegrationsHub />
        </AdminProvider>
      );
      expect(await screen.findByTestId('integrations-restricted')).toBeInTheDocument();
      unmount();
    }

    await waitFor(() => {
      expect(getSpy).not.toHaveBeenCalled();
      expect(rotateSpy).not.toHaveBeenCalled();
      expect(gtgSpy).not.toHaveBeenCalled();
    });
  });

  it('IntegrationsHub allows client_admin to rotate own tenant keys and toggle Global Threat Graph', async () => {
    const base = createMockAdminApi();
    const rotateSpy = vi.spyOn(base, 'rotateApiKey');
    const gtgSpy = vi.spyOn(base, 'toggleGlobalThreatGraph');
    const session = await makeSessionForRole('client_admin', {
      tenantId: 'tnt_clinic_msk',
      canEditFlows: false,
    });

    render(
      <AdminProvider apiClient={base} initialSession={session}>
        <IntegrationsHub />
      </AdminProvider>
    );

    const gtgSwitch = await screen.findByRole('switch', { name: /Toggle Global Threat Graph/i });
    fireEvent.click(gtgSwitch);
    await waitFor(() => {
      expect(gtgSpy).toHaveBeenCalledWith('tnt_clinic_msk', false);
    });

    fireEvent.click(screen.getByRole('button', { name: /Rotate fd_pub_live_\*/i }));
    await waitFor(() => {
      expect(rotateSpy).toHaveBeenCalledWith('tnt_clinic_msk', 'publishable', 'live');
    });
  });
});

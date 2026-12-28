import type { TenantRole } from '@frown-detector/shared-types';

// ---------------------------------------------------------------------------
// RBAC Matrix & Permission Helpers (Spec 06 §1)
// ---------------------------------------------------------------------------

export type AdminViewId = 'portfolio' | 'roi' | 'flows' | 'forensics' | 'integrations';

export interface PermissionSubject {
  role: TenantRole;
  /** Controlled by tenant_memberships.can_edit_flows (default false). */
  canEditFlows?: boolean;
  /** Primary tenant for client_admin / client_viewer scopes. */
  tenantId?: string | null;
  /** Assigned tenants for agency_marketer scope. */
  assignedTenantIds?: string[];
}

export interface AdminNavItem {
  id: AdminViewId;
  href: string;
  label: string;
  shortLabel: string;
  description: string;
}

export const ALL_ROLES: ReadonlyArray<TenantRole> = [
  'agency_owner',
  'agency_engineer',
  'agency_marketer',
  'client_admin',
  'client_viewer',
];

export const ROLE_LABELS: Readonly<Record<TenantRole, string>> = {
  agency_owner: 'Agency Owner',
  agency_engineer: 'Agency Engineer',
  agency_marketer: 'Agency Marketer',
  client_admin: 'Client Admin',
  client_viewer: 'Client Viewer',
};

export const ROLE_DESCRIPTIONS: Readonly<Record<TenantRole, string>> = {
  agency_owner: 'Full access across agency branding, all tenants, flows, forensics, keys, and users.',
  agency_engineer: 'Edit/publish flows, clone blueprints, inspect forensics, manage keys and Threat Graph.',
  agency_marketer: 'Assigned clients only: ROI, forensics, labeling, and Draft/Shadow flow editing.',
  client_admin: 'Own tenant ROI, forensics, labeling, keys, Threat Graph, and optional flow editing.',
  client_viewer: 'Read-only access to own tenant ROI dashboard and decision forensics.',
};

const ALL_NAV_ITEMS: ReadonlyArray<AdminNavItem> = [
  {
    id: 'portfolio',
    href: '/',
    label: 'Portfolio Overview',
    shortLabel: 'Portfolio',
    description: 'Cross-client traffic health, fraud blocked, Shadow-Mode diffs, and RU ISP 16 KB probes.',
  },
  {
    id: 'roi',
    href: '/roi',
    label: 'Client ROI',
    shortLabel: 'ROI',
    description: 'Executive saved-budget dashboard, verdict mix, reason codes, and RSYA vs Search.',
  },
  {
    id: 'flows',
    href: '/flows',
    label: 'Flow Builder',
    shortLabel: 'Flows',
    description: 'Visual @xyflow/react policy DAG studio, blueprints, validation, and Shadow/Live control.',
  },
  {
    id: 'forensics',
    href: '/forensics',
    label: 'Forensics',
    shortLabel: 'Forensics',
    description: 'Inspect fd_dec_*, fd_did_*, fd_cls_* with 5-layer signals and coverageGaps[].',
  },
  {
    id: 'integrations',
    href: '/integrations',
    label: 'Integrations & Keys',
    shortLabel: 'Integrations',
    description: '.env keys, Tilda/Marquiz drop-in snippets, first-party CNAME DNS, and Global Threat Graph.',
  },
];

function isTenantInScope(subject: PermissionSubject, targetTenantId?: string | null): boolean {
  if (subject.role === 'agency_owner' || subject.role === 'agency_engineer') {
    return true;
  }
  if (!targetTenantId) {
    return false;
  }
  if (subject.role === 'agency_marketer') {
    return (subject.assignedTenantIds ?? []).includes(targetTenantId);
  }
  return Boolean(subject.tenantId) && subject.tenantId === targetTenantId;
}

export function canManageAgencyBrandingAndTenants(subject: PermissionSubject): boolean {
  return subject.role === 'agency_owner';
}

export function canViewPortfolioOverview(subject: PermissionSubject): boolean {
  return (
    subject.role === 'agency_owner' ||
    subject.role === 'agency_engineer' ||
    subject.role === 'agency_marketer'
  );
}

export function canCreateOrCloneBlueprints(subject: PermissionSubject): boolean {
  return subject.role === 'agency_owner' || subject.role === 'agency_engineer';
}

export function canViewBlueprints(subject: PermissionSubject): boolean {
  return (
    subject.role === 'agency_owner' ||
    subject.role === 'agency_engineer' ||
    subject.role === 'agency_marketer'
  );
}

/**
 * Can open and modify flow drafts / shadow configurations.
 * client_admin is gated by explicit tenant_memberships.can_edit_flows (default false).
 */
export function canEditFlows(subject: PermissionSubject, targetTenantId?: string | null): boolean {
  if (!isTenantInScope(subject, targetTenantId)) return false;
  switch (subject.role) {
    case 'agency_owner':
    case 'agency_engineer':
    case 'agency_marketer':
      return true;
    case 'client_admin':
      return subject.canEditFlows === true;
    case 'client_viewer':
      return false;
  }
}

/**
 * Can save a flow version as Draft or Shadow-Mode dry run.
 */
export function canSaveShadowOrDraft(
  subject: PermissionSubject,
  targetTenantId?: string | null
): boolean {
  return canEditFlows(subject, targetTenantId);
}

/**
 * Can publish live or rollback a published flow version.
 * agency_marketer is strictly limited to Draft/Shadow (Spec 06 §1).
 */
export function canPublishFlows(
  subject: PermissionSubject,
  targetTenantId?: string | null
): boolean {
  if (!isTenantInScope(subject, targetTenantId)) return false;
  switch (subject.role) {
    case 'agency_owner':
    case 'agency_engineer':
      return true;
    case 'client_admin':
      return subject.canEditFlows === true;
    case 'agency_marketer':
    case 'client_viewer':
      return false;
  }
}

export function canRollbackFlow(
  subject: PermissionSubject,
  targetTenantId?: string | null
): boolean {
  return canPublishFlows(subject, targetTenantId);
}

export function canViewRoiDashboard(
  subject: PermissionSubject,
  targetTenantId?: string | null
): boolean {
  return isTenantInScope(subject, targetTenantId);
}

export function canInspectForensics(
  subject: PermissionSubject,
  targetTenantId?: string | null
): boolean {
  return isTenantInScope(subject, targetTenantId);
}

/**
 * Mark Human / Confirm Fraud labeling & override creation.
 * Allowed for all roles except client_viewer (within tenant scope).
 */
export function canLabelDecisions(
  subject: PermissionSubject,
  targetTenantId?: string | null
): boolean {
  if (subject.role === 'client_viewer') return false;
  return isTenantInScope(subject, targetTenantId);
}

export function canRotateKeysAndWebhooks(
  subject: PermissionSubject,
  targetTenantId?: string | null
): boolean {
  if (!isTenantInScope(subject, targetTenantId)) return false;
  return (
    subject.role === 'agency_owner' ||
    subject.role === 'agency_engineer' ||
    subject.role === 'client_admin'
  );
}

export function canToggleGlobalThreatGraph(
  subject: PermissionSubject,
  targetTenantId?: string | null
): boolean {
  return canRotateKeysAndWebhooks(subject, targetTenantId);
}

export function canManageClientUsers(
  subject: PermissionSubject,
  targetTenantId?: string | null
): boolean {
  if (!isTenantInScope(subject, targetTenantId)) return false;
  return subject.role === 'agency_owner' || subject.role === 'client_admin';
}

export function canAccessView(
  subject: PermissionSubject,
  viewId: AdminViewId,
  targetTenantId?: string | null
): boolean {
  switch (viewId) {
    case 'portfolio':
      return canViewPortfolioOverview(subject);
    case 'roi':
      return canViewRoiDashboard(subject, targetTenantId);
    case 'flows':
      if (subject.role === 'agency_owner' || subject.role === 'agency_engineer') {
        return true;
      }
      if (subject.role === 'agency_marketer') {
        return (
          (subject.assignedTenantIds ?? []).length > 0 &&
          canEditFlows(subject, targetTenantId)
        );
      }
      return canEditFlows(subject, targetTenantId);
    case 'forensics':
      return canInspectForensics(subject, targetTenantId);
    case 'integrations':
      return canRotateKeysAndWebhooks(subject, targetTenantId);
  }
}

export function getNavigationItems(
  subject: PermissionSubject,
  targetTenantId?: string | null
): AdminNavItem[] {
  return ALL_NAV_ITEMS.filter((item) => canAccessView(subject, item.id, targetTenantId));
}

export function getAccessibleTenantIds<T extends { id: string }>(
  subject: PermissionSubject,
  tenants: ReadonlyArray<T>
): T[] {
  if (subject.role === 'agency_owner' || subject.role === 'agency_engineer') {
    return [...tenants];
  }
  if (subject.role === 'agency_marketer') {
    const allowed = new Set(subject.assignedTenantIds ?? []);
    return tenants.filter((t) => allowed.has(t.id));
  }
  if (!subject.tenantId) return [];
  return tenants.filter((t) => t.id === subject.tenantId);
}

export function getFlowLifecyclePermissionLabel(
  subject: PermissionSubject,
  targetTenantId?: string | null
): string {
  if (canPublishFlows(subject, targetTenantId)) return 'Draft / Shadow / Publish';
  if (canSaveShadowOrDraft(subject, targetTenantId)) return 'Draft / Shadow Only';
  if (canViewBlueprints(subject)) return 'View Only';
  return 'Restricted';
}

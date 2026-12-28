'use client';

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import type { TenantRole } from '@frown-detector/shared-types';
import {
  createAdminApiClient,
  createMockAdminApi,
  type AdminApiClient,
  type AgencyBrand,
  type SessionContext,
  type TenantOption,
} from '@/lib/api-client';
import {
  getAccessibleTenantIds,
  type PermissionSubject,
} from '@/lib/rbac';
import {
  sanitizeBrandColor,
  sanitizeBrandDomain,
  sanitizeBrandName,
  sanitizeLogoUrl,
} from '@/lib/theme';

interface AdminContextValue {
  api: AdminApiClient;
  loading: boolean;
  error: string | null;
  session: SessionContext | null;
  subject: PermissionSubject;
  agency: AgencyBrand;
  accessibleTenants: TenantOption[];
  activeTenant: TenantOption | null;
  setActiveTenantId: (tenantId: string) => void;
  /** Preview-only RBAC override helpers (only active when api.mode === 'mock'). */
  setPreviewRole: (role: TenantRole) => void;
  setPreviewCanEditFlows: (canEdit: boolean) => void;
  retrySession: () => void;
}

const DEFAULT_BRAND: AgencyBrand = {
  id: 'agy_default',
  name: 'Frown Detector Agency',
  brandDomain: 'admin.local',
  brandLogoUrl: null,
  accentColor: '#0f62fe',
};

const AdminContext = createContext<AdminContextValue | null>(null);

export interface AdminProviderProps {
  children: ReactNode;
  apiClient?: AdminApiClient;
  initialSession?: SessionContext;
}

export function AdminProvider({ children, apiClient, initialSession }: AdminProviderProps) {
  const api = useMemo<AdminApiClient>(() => {
    if (apiClient) return apiClient;
    if (process.env.NEXT_PUBLIC_FD_API_URL) {
      return createAdminApiClient({ baseUrl: process.env.NEXT_PUBLIC_FD_API_URL });
    }
    return createMockAdminApi();
  }, [apiClient]);

  const [session, setSession] = useState<SessionContext | null>(initialSession ?? null);
  const [loading, setLoading] = useState<boolean>(!initialSession);
  const [error, setError] = useState<string | null>(null);
  const [previewRole, setPreviewRoleState] = useState<TenantRole | null>(null);
  const [previewCanEdit, setPreviewCanEditState] = useState<boolean | null>(null);
  const [activeTenantId, setActiveTenantId] = useState<string | null>(
    initialSession?.tenants[0]?.id ?? null
  );

  const loadSession = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const ctx = await api.getSessionContext();
      setSession(ctx);
      setActiveTenantId((prev) => prev ?? ctx.tenants[0]?.id ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load admin session.');
    } finally {
      setLoading(false);
    }
  }, [api]);

  useEffect(() => {
    if (!initialSession) {
      void loadSession();
    }
  }, [initialSession, loadSession]);

  const effectiveRole: TenantRole =
    api.mode === 'mock' && previewRole ? previewRole : session?.role ?? 'client_viewer';

  const effectiveCanEditFlows: boolean =
    api.mode === 'mock' && previewCanEdit !== null
      ? previewCanEdit
      : session?.canEditFlows ?? false;

  const subject = useMemo<PermissionSubject>(
    () => ({
      role: effectiveRole,
      canEditFlows: effectiveCanEditFlows,
      tenantId:
        api.mode === 'mock' &&
        previewRole &&
        (effectiveRole === 'client_admin' || effectiveRole === 'client_viewer')
          ? session?.tenantId ?? session?.tenants[0]?.id ?? null
          : session?.tenantId ?? null,
      assignedTenantIds: session?.assignedTenantIds ?? [],
    }),
    [api.mode, previewRole, effectiveRole, effectiveCanEditFlows, session]
  );

  const accessibleTenants = useMemo(
    () => getAccessibleTenantIds(subject, session?.tenants ?? []),
    [subject, session]
  );

  const activeTenant = useMemo(() => {
    if (accessibleTenants.length === 0) return null;
    return accessibleTenants.find((t) => t.id === activeTenantId) ?? accessibleTenants[0];
  }, [accessibleTenants, activeTenantId]);

  const agency = useMemo<AgencyBrand>(() => {
    const raw = session?.agency ?? DEFAULT_BRAND;
    return {
      ...raw,
      name: sanitizeBrandName(raw.name),
      brandDomain: sanitizeBrandDomain(raw.brandDomain),
      brandLogoUrl: sanitizeLogoUrl(raw.brandLogoUrl),
      accentColor: sanitizeBrandColor(raw.accentColor),
    };
  }, [session]);

  const setPreviewRole = useCallback(
    (role: TenantRole) => {
      if (api.mode !== 'mock') return;
      setPreviewRoleState(role);
      if (role === 'client_admin') {
        setPreviewCanEditState(false); // default false per Spec 06 §1
      } else if (role === 'agency_owner' || role === 'agency_engineer') {
        setPreviewCanEditState(true);
      } else if (role === 'client_viewer') {
        setPreviewCanEditState(false);
      }
    },
    [api.mode]
  );

  const setPreviewCanEditFlows = useCallback(
    (canEdit: boolean) => {
      if (api.mode !== 'mock') return;
      setPreviewCanEditState(canEdit);
    },
    [api.mode]
  );

  const value = useMemo<AdminContextValue>(
    () => ({
      api,
      loading,
      error,
      session,
      subject,
      agency,
      accessibleTenants,
      activeTenant,
      setActiveTenantId,
      setPreviewRole,
      setPreviewCanEditFlows,
      retrySession: () => {
        void loadSession();
      },
    }),
    [
      api,
      loading,
      error,
      session,
      subject,
      agency,
      accessibleTenants,
      activeTenant,
      setPreviewRole,
      setPreviewCanEditFlows,
      loadSession,
    ]
  );

  return <AdminContext.Provider value={value}>{children}</AdminContext.Provider>;
}

export function useAdmin(): AdminContextValue {
  const ctx = useContext(AdminContext);
  if (!ctx) {
    throw new Error('useAdmin must be used inside AdminProvider.');
  }
  return ctx;
}

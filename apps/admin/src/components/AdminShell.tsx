'use client';

import React, { type CSSProperties, type ReactNode } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  Activity,
  BarChart3,
  GitBranch,
  KeyRound,
  SearchCode,
  Shield,
  ShieldAlert,
  RefreshCw,
} from 'lucide-react';
import type { TenantRole } from '@frown-detector/shared-types';
import { useAdmin } from './AdminContext';
import {
  ALL_ROLES,
  ROLE_LABELS,
  getFlowLifecyclePermissionLabel,
  getNavigationItems,
  type AdminViewId,
} from '@/lib/rbac';
import { hexToRgba } from '@/lib/theme';

const VIEW_ICONS: Readonly<Record<AdminViewId, typeof Shield>> = {
  portfolio: Activity,
  roi: BarChart3,
  flows: GitBranch,
  forensics: SearchCode,
  integrations: KeyRound,
};

export interface AdminShellProps {
  children: ReactNode;
}

export function AdminShell({ children }: AdminShellProps) {
  const pathname = usePathname() || '/';
  const {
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
    retrySession,
  } = useAdmin();

  const navItems = getNavigationItems(subject, activeTenant?.id);

  const shellStyle = {
    '--fd-accent': agency.accentColor,
    '--fd-accent-soft': hexToRgba(agency.accentColor, 0.12),
  } as CSSProperties;

  return (
    <div className="fd-shell" style={shellStyle}>
      <aside className="fd-sidebar" aria-label="Primary navigation">
        <div className="fd-brand">
          <div className="fd-brand__logo" aria-hidden="true">
            {agency.brandLogoUrl ? (
              // eslint-disable-next-line @next/next/no-img-element
              <img src={agency.brandLogoUrl} alt="" className="fd-brand__img" />
            ) : (
              <Shield size={20} />
            )}
          </div>
          <div className="fd-brand__text">
            <span className="fd-brand__name">{agency.name}</span>
            <span className="fd-brand__domain">{agency.brandDomain}</span>
          </div>
        </div>

        <nav className="fd-nav">
          {navItems.map((item) => {
            const Icon = VIEW_ICONS[item.id];
            const active =
              item.href === '/' ? pathname === '/' : pathname.startsWith(item.href);
            return (
              <Link
                key={item.id}
                href={item.href}
                className={`fd-nav__link${active ? ' fd-nav__link--active' : ''}`}
                aria-current={active ? 'page' : undefined}
              >
                <Icon size={17} />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="fd-sidebar__footer">
          <div className="fd-badge fd-badge--neutral">
            <span className="fd-dot" data-status={api.mode === 'live' ? 'healthy' : 'info'} />
            <span>{api.mode === 'live' ? 'Live Collector API' : 'Zero-PII Preview Mode'}</span>
          </div>
          <p className="fd-sidebar__note">
            152-FZ Zero-PII · No foreign fonts or CDNs
          </p>
        </div>
      </aside>

      <div className="fd-main">
        <header className="fd-topbar">
          <div className="fd-topbar__left">
            <label className="fd-control-group">
              <span className="fd-control-label">Client Tenant</span>
              <select
                className="fd-select"
                aria-label="Select client tenant"
                value={activeTenant?.id ?? ''}
                onChange={(e) => setActiveTenantId(e.target.value)}
                disabled={accessibleTenants.length === 0}
              >
                {accessibleTenants.length === 0 ? (
                  <option value="">No accessible tenants</option>
                ) : (
                  accessibleTenants.map((tenant) => (
                    <option key={tenant.id} value={tenant.id}>
                      {tenant.name} ({tenant.slug})
                    </option>
                  ))
                )}
              </select>
            </label>
          </div>

          <div className="fd-topbar__right">
            {api.mode === 'mock' && (
              <div className="fd-rbac-preview" title="Switch role in standalone mock preview mode">
                <label className="fd-control-group fd-control-group--inline">
                  <span className="fd-control-label">RBAC Preview:</span>
                  <select
                    className="fd-select fd-select--compact"
                    aria-label="Preview RBAC role"
                    value={subject.role}
                    onChange={(e) => setPreviewRole(e.target.value as TenantRole)}
                  >
                    {ALL_ROLES.map((role) => (
                      <option key={role} value={role}>
                        {ROLE_LABELS[role]}
                      </option>
                    ))}
                  </select>
                </label>

                {subject.role === 'client_admin' && (
                  <label className="fd-checkbox-inline">
                    <input
                      type="checkbox"
                      checked={Boolean(subject.canEditFlows)}
                      onChange={(e) => setPreviewCanEditFlows(e.target.checked)}
                    />
                    <span>can_edit_flows</span>
                  </label>
                )}
              </div>
            )}

            <div className="fd-role-pill" data-role={subject.role}>
              <span className="fd-role-pill__role">{ROLE_LABELS[subject.role]}</span>
              <span className="fd-role-pill__cap">
                {getFlowLifecyclePermissionLabel(subject, activeTenant?.id)}
              </span>
            </div>

            {session && (
              <div className="fd-user-chip" title={session.email}>
                <span className="fd-user-chip__avatar" aria-hidden="true">
                  {session.fullName.slice(0, 1).toUpperCase()}
                </span>
                <span className="fd-user-chip__name">{session.fullName}</span>
              </div>
            )}
          </div>
        </header>

        <main className="fd-content">
          {loading ? (
            <div className="fd-card fd-loading-state">Loading workspace context…</div>
          ) : error ? (
            <div role="alert" className="fd-card fd-error-state">
              <div className="fd-error-state__header">
                <ShieldAlert size={20} />
                <h3>Unable to load admin session</h3>
              </div>
              <p className="fd-muted">{error}</p>
              <button
                type="button"
                className="fd-btn fd-btn--secondary"
                onClick={retrySession}
              >
                <RefreshCw size={15} />
                Retry Connection
              </button>
            </div>
          ) : (
            children
          )}
        </main>
      </div>
    </div>
  );
}

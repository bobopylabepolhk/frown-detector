import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type {
  ControlPlaneStore,
  TenantMembershipRecord,
  TenantRole,
  UserRecord,
} from '@frown-detector/shared-types';
import {
  constantTimeEqualStrings,
  hmacSha256Base64Url,
  verifyHmacSignature,
} from '@frown-detector/shared-types/crypto';
import type { AuditLogger } from './logger.js';

// ---------------------------------------------------------------------------
// Password Hashing (Node built-in scrypt — zero extra deps)
// Format: scrypt:<salt_hex>:<derived_key_hex>
// ---------------------------------------------------------------------------

const SCRYPT_KEY_LEN = 64;

export function hashPassword(password: string): string {
  const salt = randomBytes(16);
  const derived = scryptSync(password, salt, SCRYPT_KEY_LEN);
  return `scrypt:${salt.toString('hex')}:${derived.toString('hex')}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  if (!password || !storedHash) return false;
  const parts = storedHash.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, saltHex, hashHex] = parts;
  if (!saltHex || !hashHex) return false;
  try {
    const salt = Buffer.from(saltHex, 'hex');
    const expected = Buffer.from(hashHex, 'hex');
    if (salt.length === 0 || expected.length === 0) return false;
    const actual = scryptSync(password, salt, expected.length);
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Signed HMAC Admin Session Tokens (fdad1.<payload>.<sig>)
// ---------------------------------------------------------------------------

export interface AdminTokenPayload {
  sub: string;
  email: string;
  fullName: string;
  isSuperadmin: boolean;
  iat: number;
  exp: number;
}

const ADMIN_TOKEN_PREFIX = 'fdad1';

export function signAdminToken(secret: string, payload: AdminTokenPayload): string {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = hmacSha256Base64Url(secret, `${ADMIN_TOKEN_PREFIX}.${body}`);
  return `${ADMIN_TOKEN_PREFIX}.${body}.${sig}`;
}

export function verifyAdminToken(
  secret: string,
  token: string,
  nowMs = Date.now()
): AdminTokenPayload | null {
  if (!secret || !token) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== ADMIN_TOKEN_PREFIX) return null;
  const [, body, sig] = parts;
  if (!body || !sig) return null;
  if (!verifyHmacSignature(secret, `${ADMIN_TOKEN_PREFIX}.${body}`, sig, 'base64url')) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as AdminTokenPayload;
    if (
      typeof parsed.sub !== 'string' ||
      !parsed.sub ||
      typeof parsed.exp !== 'number' ||
      parsed.exp * 1000 < nowMs
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export interface AdminAuthContext {
  user: UserRecord;
  memberships: TenantMembershipRecord[];
  token: AdminTokenPayload;
}

const adminAuthStore = new WeakMap<FastifyRequest, AdminAuthContext>();

export function getAdminAuth(request: FastifyRequest): AdminAuthContext | undefined {
  return adminAuthStore.get(request);
}

function extractAdminToken(request: FastifyRequest): string | null {
  const auth = request.headers.authorization;
  if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer ')) {
    const t = auth.slice(7).trim();
    if (t) return t;
  }
  const cookieHeader = (request as FastifyRequest & { cookies?: Record<string, string | undefined> }).cookies?.fd_admin_token;
  if (typeof cookieHeader === 'string' && cookieHeader.trim().length > 0) {
    return cookieHeader.trim();
  }
  return null;
}

export function createAdminAuthPreHandler(
  secret: string,
  controlPlane: ControlPlaneStore,
  audit: AuditLogger,
  nowFn: () => number = Date.now
) {
  return async function adminAuthPreHandler(
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<void> {
    const raw = extractAdminToken(request);
    if (!raw) {
      audit.emit('ADMIN_AUTH_FAILED', { meta: { reason: 'missing_token' } });
      await reply.code(401).send({ error: 'UNAUTHORIZED' });
      return;
    }
    const payload = verifyAdminToken(secret, raw, nowFn());
    if (!payload) {
      audit.emit('ADMIN_AUTH_FAILED', { meta: { reason: 'invalid_or_expired_token' } });
      await reply.code(401).send({ error: 'INVALID_OR_EXPIRED_TOKEN' });
      return;
    }
    const user = await controlPlane.getUser(payload.sub);
    if (!user) {
      audit.emit('ADMIN_AUTH_FAILED', { meta: { reason: 'user_not_found' } });
      await reply.code(401).send({ error: 'UNAUTHORIZED' });
      return;
    }
    const memberships = await controlPlane.listMembershipsForUser(user.id);
    adminAuthStore.set(request, { user, memberships, token: payload });
  };
}

// ---------------------------------------------------------------------------
// Strict RBAC Matrix (Spec 06 §1) + Tenant Isolation (Anti-IDOR)
// ---------------------------------------------------------------------------

export type AdminCapability =
  | 'manage_agency_tenants'
  | 'manage_blueprints'
  | 'view_blueprints'
  | 'edit_draft_shadow_flows'
  | 'publish_flows'
  | 'view_roi_dashboard'
  | 'view_forensics'
  | 'label_and_override'
  | 'manage_keys_webhooks_stepups'
  | 'toggle_global_threat'
  | 'manage_client_users'
  | 'view_portfolio';

const ROLE_BASE_CAPABILITIES: Readonly<Record<TenantRole, ReadonlySet<AdminCapability>>> = {
  agency_owner: new Set<AdminCapability>([
    'manage_agency_tenants',
    'manage_blueprints',
    'view_blueprints',
    'edit_draft_shadow_flows',
    'publish_flows',
    'view_roi_dashboard',
    'view_forensics',
    'label_and_override',
    'manage_keys_webhooks_stepups',
    'toggle_global_threat',
    'manage_client_users',
    'view_portfolio',
  ]),
  agency_engineer: new Set<AdminCapability>([
    'manage_blueprints',
    'view_blueprints',
    'edit_draft_shadow_flows',
    'publish_flows',
    'view_roi_dashboard',
    'view_forensics',
    'label_and_override',
    'manage_keys_webhooks_stepups',
    'toggle_global_threat',
    'view_portfolio',
  ]),
  agency_marketer: new Set<AdminCapability>([
    'view_blueprints',
    'edit_draft_shadow_flows', // Shadow / Draft ONLY — cannot publish_flows
    'view_roi_dashboard',
    'view_forensics',
    'label_and_override',
    'view_portfolio',
  ]),
  client_admin: new Set<AdminCapability>([
    'view_roi_dashboard',
    'view_forensics',
    'label_and_override',
    'manage_keys_webhooks_stepups',
    'toggle_global_threat',
    'manage_client_users',
  ]),
  client_viewer: new Set<AdminCapability>([
    'view_roi_dashboard',
    'view_forensics',
  ]),
};

export function membershipGrantsCapability(
  membership: TenantMembershipRecord,
  capability: AdminCapability
): boolean {
  if (ROLE_BASE_CAPABILITIES[membership.role].has(capability)) {
    return true;
  }
  // Optional client_admin grant for flow editing & publishing
  if (
    membership.role === 'client_admin' &&
    membership.canEditFlows === true &&
    (capability === 'edit_draft_shadow_flows' ||
      capability === 'publish_flows' ||
      capability === 'view_blueprints')
  ) {
    return true;
  }
  return false;
}

/**
 * Checks whether the authenticated user has `capability` on a specific tenant.
 * Strictly prevents cross-tenant and cross-agency IDOR.
 */
export function hasTenantAccess(
  auth: AdminAuthContext,
  target: { tenantId: string; agencyId: string },
  capability: AdminCapability
): boolean {
  if (auth.user.isSuperadmin) return true;

  for (const m of auth.memberships) {
    if (m.agencyId !== target.agencyId) continue;
    const scopeMatches = m.tenantId === null || m.tenantId === target.tenantId;
    if (!scopeMatches) continue;
    if (membershipGrantsCapability(m, capability)) return true;
  }
  return false;
}

/**
 * Checks whether the authenticated user has an agency-level capability
 * (e.g., creating tenants, viewing agency portfolio, managing agency blueprints).
 */
export function hasAgencyAccess(
  auth: AdminAuthContext,
  agencyId: string,
  capability: AdminCapability
): boolean {
  if (auth.user.isSuperadmin) return true;

  for (const m of auth.memberships) {
    if (m.agencyId !== agencyId) continue;
    if (m.tenantId !== null) continue; // tenant-only roles never grant agency-wide ops
    if (membershipGrantsCapability(m, capability)) return true;
  }
  return false;
}

export function getAccessibleAgencyIds(
  auth: AdminAuthContext,
  allAgencyIds: string[],
  capability: AdminCapability
): string[] {
  if (auth.user.isSuperadmin) return [...allAgencyIds];
  const allowed = new Set<string>();
  for (const m of auth.memberships) {
    if (m.tenantId !== null) continue;
    if (membershipGrantsCapability(m, capability)) {
      allowed.add(m.agencyId);
    }
  }
  return allAgencyIds.filter((id) => allowed.has(id));
}

export function safeSecretEqual(a: string, b: string): boolean {
  if (!a || !b) return false;
  return constantTimeEqualStrings(a, b);
}

export function assertNoRawSecretsInUserResponse(user: UserRecord): Omit<UserRecord, 'passwordHash'> {
  const { passwordHash: _ignored, ...safe } = user;
  void _ignored;
  return safe;
}

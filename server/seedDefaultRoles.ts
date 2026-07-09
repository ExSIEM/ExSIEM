import { db } from './db';
import { roles } from '../shared/schema';
import { sql } from 'drizzle-orm';
import { createChildLogger } from './logger';

const log = createChildLogger('seed-roles');

// Swap the legacy GLOBAL unique on roles.name for a per-tenant composite. Runs
// idempotently (like coldTierQuery.ensureFacadeColumns) so the fix applies without
// a separate migration step. Safe: under the old global constraint no two rows
// could share a name at all, so no duplicate (name, tenant_id) pair can exist.
let _rolesConstraintMigrated = false;
async function ensurePerTenantRoleUnique(): Promise<void> {
  if (_rolesConstraintMigrated) return;
  try {
    await db.execute(sql`ALTER TABLE roles DROP CONSTRAINT IF EXISTS roles_name_unique`);
    await db.execute(sql`CREATE UNIQUE INDEX IF NOT EXISTS roles_name_tenant_uniq ON roles (name, tenant_id)`);
    _rolesConstraintMigrated = true;
  } catch (err: any) {
    log.warn(`roles per-tenant unique migration skipped: ${err?.message ?? String(err)}`);
  }
}

// Built-in RBAC roles. Kept in sync with fullIntegrationSeeder's demo set so a
// fresh production install and the demo seeder converge on the same role model.
// role NAME is unique PER TENANT (see ensurePerTenantRoleUnique), so every tenant
// gets its own admin/analyst/viewer; onConflictDoNothing makes repeated calls
// idempotent without clobbering a tenant's customized permissions.
export function defaultRolesFor(tenantId: string) {
  return [
    {
      name: 'admin',
      displayName: 'Administrator',
      description: 'Full access to all resources and settings',
      permissions: [
        'users:*', 'tenants:*', 'roles:*', 'settings:*', 'logs:*',
        'alerts:*', 'offenses:*', 'iocs:*', 'rules:*', 'playbooks:*',
        'reports:*', 'integrations:*', 'ai:*',
      ],
      isSystemRole: true,
      tenantId,
    },
    {
      name: 'analyst',
      displayName: 'Analyst',
      description: 'Triage, investigate, and respond — no admin / billing',
      permissions: [
        'logs:read', 'logs:search', 'alerts:*', 'offenses:*', 'iocs:*',
        'rules:read', 'rules:create', 'playbooks:read', 'playbooks:execute',
        'reports:read', 'reports:create', 'ai:use',
      ],
      isSystemRole: true,
      tenantId,
    },
    {
      name: 'viewer',
      displayName: 'Viewer',
      description: 'Read-only access to dashboards and reports',
      permissions: ['logs:read', 'alerts:read', 'offenses:read', 'iocs:read', 'reports:read'],
      isSystemRole: true,
      tenantId,
    },
  ];
}

// Seed the built-in admin/analyst/viewer roles for a tenant. Idempotent:
// onConflictDoNothing means re-running (or first-login bootstrap firing more
// than once) never errors or duplicates. Called on first-admin registration so
// `/api/roles` is populated on a fresh install instead of returning [].
export async function seedDefaultRoles(tenantId: string): Promise<number> {
  await ensurePerTenantRoleUnique();
  const rows = defaultRolesFor(tenantId);
  await db.insert(roles).values(rows).onConflictDoNothing();
  log.info(`Ensured ${rows.length} default roles for tenant ${tenantId}`);
  return rows.length;
}

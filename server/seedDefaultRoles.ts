import { db } from './db';
import { roles } from '../shared/schema';
import { createChildLogger } from './logger';

const log = createChildLogger('seed-roles');

// Built-in RBAC roles. Kept in sync with fullIntegrationSeeder's demo set so a
// fresh production install and the demo seeder converge on the same role model.
// NOTE: roles.name is globally UNIQUE, so these are seeded once (for the first
// tenant); onConflictDoNothing makes repeated calls / multi-tenant calls safe.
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
  const rows = defaultRolesFor(tenantId);
  await db.insert(roles).values(rows).onConflictDoNothing();
  log.info(`Ensured ${rows.length} default roles for tenant ${tenantId}`);
  return rows.length;
}

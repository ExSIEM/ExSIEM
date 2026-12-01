# ExSIEM User Management & Tenant Isolation Guide

## Overview

ExSIEM implements a comprehensive user management system with strict tenant isolation for multi-tenant MSSP environments. This guide covers user management APIs, role-based access control, and tenant isolation mechanisms.

## Table of Contents

- [User Management APIs](#user-management-apis)
- [Single sign-on: Microsoft, Google, Okta](#single-sign-on-microsoft-google-okta)
- [SCIM Provisioning (Okta / Entra ID)](#scim-provisioning-okta--entra-id)
- [Role-Based Access Control](#role-based-access-control)
- [Tenant Isolation Architecture](#tenant-isolation-architecture)
- [Admin Operations](#admin-operations)
- [Security Considerations](#security-considerations)
- [Implementation Examples](#implementation-examples)
- [Best Practices](#best-practices)

## User Management APIs

### User Data Model

```typescript
interface User {
  id: string;              // UUID
  email: string;           // Unique email address
  firstName: string;       // User's first name
  lastName: string;        // User's last name
  role: 'viewer' | 'analyst' | 'content_developer' | 'admin' | 'superadmin'; // User role (lowest → highest privilege)
  tenantId: string;        // Tenant isolation
  createdAt: Date;         // Creation timestamp
  updatedAt: Date;         // Last update timestamp
  lastLogin?: Date;        // Last login timestamp
  mfaEnabled: boolean;     // MFA status
  isActive: boolean;       // Account status
}

interface CreateUserRequest {
  email: string;
  firstName: string;
  lastName: string;
  roleId: string;
}

interface UpdateUserRequest {
  firstName?: string;
  lastName?: string;
  roleId?: string;
  isActive?: boolean;
}
```

### Get All Users

Retrieve all users within the authenticated user's tenant.

```http
GET /api/users
Authorization: Session (admin role required)
```

**Implementation Details:**
- **Authorization**: Admin role required
- **Tenant Isolation**: Automatically filtered by tenant
- **Rate Limiting**: 500 requests per 15 minutes per IP/user (general API limiter)

**Response:**
```json
[
  {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "email": "analyst@company.com",
    "firstName": "Jane",
    "lastName": "Smith",
    "role": "analyst",
    "tenantId": "123e4567-e89b-12d3-a456-426614174000",
    "createdAt": "2025-01-15T10:30:00Z",
    "lastLogin": "2025-01-15T09:15:00Z",
    "mfaEnabled": true,
    "isActive": true
  }
]
```

**Error Responses:**
```json
// Unauthorized (401)
{
  "message": "Unauthorized"
}

// Forbidden - Not admin (403)
{
  "message": "Admin access required"
}

// Server Error (500)
{
  "message": "Failed to fetch users"
}
```

### Create User

Create a new user within the authenticated admin's tenant.

```http
POST /api/users
Authorization: Session (admin role required)
Content-Type: application/json
```

**Request Body:**
```json
{
  "email": "newuser@company.com",
  "firstName": "John",
  "lastName": "Doe",
  "roleId": "role-uuid-here"
}
```

**Validation Rules:**
- `email`: Valid email format, unique within tenant
- `firstName`: 1-100 characters, letters/spaces/apostrophes/hyphens only
- `lastName`: 1-100 characters, letters/spaces/apostrophes/hyphens only
- `roleId`: Valid UUID referencing existing role

**Response (201 Created):**
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440001",
  "email": "newuser@company.com",
  "firstName": "John",
  "lastName": "Doe",
  "role": "analyst",
  "tenantId": "123e4567-e89b-12d3-a456-426614174000",
  "createdAt": "2025-01-15T10:30:00Z",
  "mfaEnabled": false,
  "isActive": true
}
```

**Implementation Example:**
```typescript
const createUser = async (userData: CreateUserRequest): Promise<User> => {
  // Validate input
  const validatedData = insertUserSchema.parse({
    ...userData,
    tenantId: getCurrentTenantId(), // Auto-assigned
    isActive: true,
    mfaEnabled: false
  });
  
  // Check email uniqueness within tenant
  const existingUser = await storage.getUserByEmail(
    validatedData.email, 
    validatedData.tenantId
  );
  
  if (existingUser) {
    throw new ValidationError('Email already exists in this organization');
  }
  
  // Create user
  const user = await storage.createUser(validatedData);
  
  // Audit log
  await auditLog(SecurityEvents.USER_CREATED, {
    userId: user.id,
    email: user.email,
    role: user.role
  });
  
  return user;
};
```

### Update User

Update an existing user within the tenant.

```http
PATCH /api/users/{userId}
Authorization: Session (admin role required)
Content-Type: application/json
```

**Request Body (partial updates allowed):**
```json
{
  "firstName": "UpdatedFirst",
  "lastName": "UpdatedLast",
  "roleId": "new-role-uuid",
  "isActive": false
}
```

**Security Restrictions:**
- Admins cannot demote themselves from admin role
- Admins cannot deactivate themselves
- All updates are tenant-isolated

**Response (200 OK):**
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440001",
  "email": "user@company.com",
  "firstName": "UpdatedFirst",
  "lastName": "UpdatedLast",
  "role": "analyst",
  "tenantId": "123e4567-e89b-12d3-a456-426614174000",
  "updatedAt": "2025-01-15T10:35:00Z"
}
```

**Implementation with Security Checks:**
```typescript
const updateUser = async (
  userId: string, 
  updateData: UpdateUserRequest,
  currentUserId: string
): Promise<User> => {
  // Prevent self-demotion
  if (userId === currentUserId && updateData.roleId) {
    const currentUser = await storage.getUser(currentUserId);
    const newRole = await storage.getRole(updateData.roleId);
    
    if (currentUser?.role === 'admin' && newRole?.name !== 'admin') {
      throw new SecurityError('Cannot change your own admin role');
    }
  }
  
  // Prevent self-deactivation
  if (userId === currentUserId && updateData.isActive === false) {
    throw new SecurityError('Cannot deactivate your own account');
  }
  
  const updatedUser = await storage.updateUser(userId, updateData);
  
  await auditLog(SecurityEvents.USER_UPDATED, {
    userId,
    changes: Object.keys(updateData),
    updatedBy: currentUserId
  });
  
  return updatedUser;
};
```

### Delete User

Delete a user with advanced security controls for lockdown scenarios.

```http
DELETE /api/users/{userId}
Authorization: Session (admin role required)
X-Confirm-Lockdown-Deletion: true  // Required for self-deletion in lockdown mode
```

**Security Features:**
- **Standard Operation**: Admins cannot delete themselves
- **Lockdown Mode**: Admin self-deletion allowed with confirmation
- **Audit Trail**: All deletions logged with context

**Response (204 No Content):**
```
(Empty body)
```

**Lockdown Mode Response (400 Bad Request):**
```json
{
  "message": "Self-deletion in lockdown mode requires confirmation header",
  "requiresConfirmation": true,
  "warning": "This action will delete your admin account and complete the system lockdown"
}
```

**Advanced Implementation:**
```typescript
const deleteUser = async (
  userId: string, 
  currentUserId: string,
  confirmLockdown: boolean = false
): Promise<void> => {
  // Check system lockdown status
  const systemSec = await storage.getSystemSecurity(tenantId);
  const isLockdownMode = systemSec?.isLocked && systemSec?.allowSelfDeletion;
  
  // Standard self-deletion prevention
  if (userId === currentUserId && !isLockdownMode) {
    throw new SecurityError('Cannot delete your own account');
  }
  
  // Lockdown mode self-deletion with confirmation
  if (userId === currentUserId && isLockdownMode) {
    if (!confirmLockdown) {
      throw new LockdownConfirmationRequired(
        'Self-deletion in lockdown mode requires confirmation'
      );
    }
    
    // Log final lockdown action
    await auditLog(SecurityEvents.SYSTEM_LOCKDOWN, {
      action: 'admin_self_deletion',
      userId,
      lockdownFinal: true
    });
  }
  
  await storage.deleteUser(userId);
  
  await auditLog(SecurityEvents.USER_DELETED, {
    userId,
    deletedBy: currentUserId,
    lockdownContext: isLockdownMode
  });
};
```

## Single sign-on: Microsoft, Google, Okta

**Sign-in & Access → SSO** connects an identity provider by name. Pick it, follow the
numbered steps (they show the redirect URI to register before anything is saved), paste
what the provider's console gives you, **Test connection**, then **Save and turn on**. The
login page then shows "Sign in with Microsoft" (or Google, Okta, SSO) above the password form.

| Provider | You paste | What ExSIEM derives and enforces |
|---|---|---|
| Microsoft Entra ID | Directory (tenant) ID, Application (client) ID, client secret value | Issuer `https://login.microsoftonline.com/<directory>/v2.0`. The shared `common` / `organizations` / `consumers` endpoints are refused — they accept any Microsoft account. Add the optional **`xms_edov`** claim (Token configuration): Entra never sends `email_verified`, and without `xms_edov` a person who already has an ExSIEM account cannot be matched to it by e-mail. Group roles use the group's Object ID. |
| Google Workspace | Client ID, client secret, your Workspace domain(s) | Issuer `https://accounts.google.com`. A domain is required, and a sign-in must carry Google's `hd` (hosted domain) claim for an allowed domain — a personal Google account created on a work address is refused. Google sends no groups. |
| Okta | Okta domain, client ID, client secret | Issuer `https://<domain>` (the org authorization server). Group roles use group names once the app's Groups claim filter is set. |
| Other OpenID Connect | Issuer URL, client ID, client secret | Auth0, Keycloak, OneLogin, JumpCloud, Ping, Duo, … |
| SAML 2.0 | Sign-in URL, signing certificate | ExSIEM's entity ID and ACS URL are shown in the steps. |

**Who can sign in.** *Allowed email domains* limit sign-in to your organisation. *Create an
account the first time someone signs in* provisions new people at the role you choose — never
admin; groups can map to roles up to admin. With it off, only existing ExSIEM accounts can use
SSO.

One organisation has one OIDC connector and one SAML connector; choosing another OIDC
provider replaces the current one and keeps its redirect URI. Settings live in the database
per tenant (`/api/sso-configs`); the `SAML_*` / `OIDC_*` environment configuration is still
honoured as a fallback for a tenant that has none.

The redirect URI uses `PUBLIC_BASE_URL` when it is set, otherwise the address you are using
when you connect the provider. Providers only redirect to https (or to the machine itself), so
connect it from ExSIEM's https address.

## On-premises Active Directory / LDAP

For a directory that is not in the cloud. (Entra ID, Google and Okta use the connectors above.) Open **Sign-in & Access → Single sign-on → On-premises Active Directory / LDAP**. As a superadmin:

1. Enter the **directory server** and turn on **Use LDAPS** (port 636). Without LDAPS the service account's password crosses the network in clear text.
2. Enter **where to look for people** (base DN, e.g. `DC=corp,DC=example,DC=com`) and a read-only **service account** (bind DN) with its password. ExSIEM never writes to the directory.
3. Optionally open **Groups and attribute names** and name the groups whose members become admins or analysts. The Active Directory attribute names are filled in.
4. **Test connection**, then **Save**. It takes effect at once; the password is stored encrypted and never shown again. Leave the password blank when editing to keep it — unless you change the server, port or service account, which asks for it again.
5. **Sync people now** imports the directory's people into the selected tenant. A sync never lowers a superadmin.

The connection applies to the whole server, so only a superadmin can change it or sync. A server set up with the `LDAP_*` variables keeps working: the card says so, and saving on the page takes over ([CONFIGURATION.md](CONFIGURATION.md#ldap-on-premises-directory)).

## SCIM Provisioning (Okta / Entra ID)

ExSIEM serves a SCIM 2.0 (RFC 7643 / RFC 7644) endpoint so an identity provider can create, update and deactivate user accounts instead of an admin doing it by hand. It is **off by default**. A superadmin turns it on with the switch on the SCIM card under **Sign-in & Access → Single sign-on**; it takes effect at once, with no restart. (`SCIM_ENABLED=true` in the server's `.env` also turns it on, and the page then shows it as pinned on: [CONFIGURATION.md](CONFIGURATION.md#scim-provisioning).)

### What the IdP gets, and what it does not

| | |
|---|---|
| Base URL | `https://<host>/scim/v2` |
| Authentication | `Authorization: Bearer <token>` — a SCIM token minted by a tenant admin (below). No session, no cookie and no API key is ever accepted on `/scim/v2`; a revoked or unknown token is `401` with a SCIM error body. |
| Tenant | Always the token's tenant. It is never read from the request; a user in any other tenant is a `404` on every read and write. |
| Resources | `Users` only (no Groups). `ServiceProviderConfig`, `ResourceTypes` and `Schemas` are served for discovery; all of them need the bearer. |
| Filters | `userName eq "…"` (case-insensitive) and `externalId eq "…"`. Anything else is `400 invalidFilter`. `startIndex` / `count` pagination, `count` ≤ 200. |
| Role ceiling | Every token carries `maxRole` (default `analyst`, never above `admin`). A role the IdP sends above it is **clamped down** to the ceiling and audited; `superadmin` is refused outright; superadmins are invisible to the surface; and a token cannot modify an existing user whose role is above its ceiling (`403`). |
| Deactivate | `DELETE /Users/:id` and `active: false` both **deactivate** (`isActive=false`). The row is never deleted — audit history and every reference to the user survive — and every live session of that user is revoked immediately, so the next request from an open browser tab is a `401`. `active: true` reactivates. |
| Passwords | None. A provisioned account has no password; the user signs in through SSO, or an admin issues a reset. SCIM never sets or returns credentials, MFA secrets or backup codes. |
| Limits | 64 KB request bodies; `SCIM_RATE_LIMIT_PER_MIN` requests per minute per token (default 300, and 5× that per source address). |

#### Supported attributes

| SCIM attribute | ExSIEM | Notes |
|---|---|---|
| `userName` | `email` — the login identity | Required; must be an email address. Globally unique on the instance: a `409 uniqueness` means the address already exists somewhere. Case is stored as sent and matched case-insensitively. |
| `name.givenName` / `name.familyName` | `firstName` / `lastName` | |
| `active` | `isActive` | Booleans, and Entra's `"True"` / `"False"` strings, both accepted. |
| `externalId` | `scimExternalId` | The IdP's own id for the user; filterable. |
| `roles[].value` | `role` | `viewer`, `analyst`, `content_developer` or `admin`, clamped to the token's ceiling. Omitted → `viewer` on create, unchanged on update. A role set through SCIM clears any custom `roleId` so the text role governs. |
| `emails`, `displayName`, `title`, `phoneNumbers`, `addresses`, the enterprise extension | — | Accepted and ignored. `emails` is ignored **on purpose**: `userName` is the login identity, and an IdP mapping must not be able to change it through a second attribute. |

`PATCH` follows RFC 7644 §3.5.2: `replace` / `add` with a `path` (`active`, `userName`, `externalId`, `name.givenName`, `name.familyName`, `roles`) or with a whole-object `value` and no path; `remove` clears `externalId` or a name part. Operation names are case-insensitive (Entra's `Replace` works). `PUT` replaces the attributes above; a `PUT` that carries no `roles` leaves the role alone.

An account the IdP creates, or takes over by writing to it, is marked SCIM-managed (`users.scim_managed`). An existing locally-created user with the same `userName` is linked, not duplicated — provided its role is within the token's ceiling.

### Mint a token

On **Sign-in & Access → SSO**, *Create and deactivate accounts automatically (SCIM)* shows the
base URL and mints a token (shown once). Or, as a tenant admin, from a browser session (an API
key is refused with `403`):

```bash
curl -sS -X POST https://<host>/api/scim/tokens \
  -H "Content-Type: application/json" -b cookies.txt \
  -d '{"name":"Okta production","maxRole":"analyst"}'
# → { "id": "…", "name": "Okta production", "maxRole": "analyst",
#     "tokenPrefix": "exsiem_scim_ab12cd34…",
#     "token": "exsiem_scim_…64 hex…",          ← shown ONCE; only its SHA-256 is stored
#     "baseUrl": "https://<host>/scim/v2" }
```

`GET /api/scim/tokens` lists the tenant's tokens masked (prefix, ceiling, last use, revoked); `DELETE /api/scim/tokens/:id` revokes one — the IdP gets `401` from its next call on. Choose `maxRole` as the highest role you want the IdP to be able to hand out: `admin` is allowed, and means a mistaken or compromised IdP mapping can create tenant admins.

### Okta

1. Open the ExSIEM app integration (the SAML 2.0 / OIDC app your users sign in with, or **Applications → Create App Integration**), and on **General → App Settings** enable **Enable SCIM provisioning**.
2. **Provisioning → Integration**: SCIM connector base URL `https://<host>/scim/v2`; Unique identifier field for users `userName`; Supported provisioning actions: *Push New Users* and *Push Profile Updates* on, *Push Groups* off (no Groups resource); Authentication Mode **HTTP Header**, Authorization = the token. *Test Connector Configuration* — Okta calls `GET /Users?filter=userName eq "…"` and `GET /ServiceProviderConfig`.
3. **Provisioning → To App**: enable *Create Users*, *Update User Attributes* and *Deactivate Users*.
4. **Attribute Mappings**: `userName` ← `user.email` (or `user.login` where the login is the email), `givenName` / `familyName` as usual. To set the ExSIEM role from Okta, map a custom attribute to `roles` with an expression such as `[{value: "analyst", primary: true}]`; leave `roles` unmapped and every user lands as `viewer`.
5. **Assignments**: assign the users or groups to provision. Unassigning or deactivating a user in Okta deactivates it in ExSIEM and ends its sessions; re-assigning reactivates the same account.

### Microsoft Entra ID

1. **Enterprise applications → New application → Create your own application** (non-gallery, "Integrate any other application"), then **Provisioning → Get started → Provisioning Mode: Automatic**.
2. **Admin Credentials**: Tenant URL `https://<host>/scim/v2`, Secret Token = the token. *Test Connection* — Entra calls `GET /Users?filter=userName eq "…"`.
3. **Mappings → Provision Microsoft Entra ID Users**: keep `userName` ← `userPrincipalName` only if the UPN is the user's email; otherwise map `userName` ← `mail`. Keep `active` ← `Switch([IsSoftDeleted], , "False", "True", "True", "False")`, `externalId` ← `objectId`, and `name.givenName` / `name.familyName`. `emails[type eq "work"].value` may stay mapped — it is ignored. To set the role, add a mapping to `roles[primary eq "True"].value` with a constant or an app-role expression. Remove mappings to attributes not listed above, or Entra reports `invalidPath` for every user.
4. **Settings**: Scope *Sync only assigned users and groups*; **Provisioning Status: On**. Assign users under *Users and groups*.
5. An Entra soft delete sends `active: false` (a `PATCH` with `Replace`); a later hard delete sends `DELETE`. Both deactivate; neither removes the row.

### Audit

Token creation and revocation, and every SCIM create, update and deactivation, land in the durable security audit trail (`GET /api/security/audit-events`; event types `scim_token_created`, `scim_token_revoked`, `scim_user_created`, `scim_user_updated`, `scim_user_deactivated`) with the token id and the target user as the resource. Failed bearer attempts are logged and rate-limited but not written to the table, so a flood of bad tokens cannot fill it.

## Role-Based Access Control

### Role System

ExSIEM implements a hierarchical role-based access control system (`server/rbac.ts`):

#### Role Hierarchy (lowest → highest privilege)
1. **Viewer**: Read-only; cannot mutate anything
2. **Analyst**: Read + investigate + triage (acknowledge/resolve alerts, work cases); cannot modify detection content or system config
3. **Content Developer**: Analyst + create/edit correlation rules, playbooks, MITRE mappings, IOC feeds
4. **Admin**: Content developer + user management, system config, storage, billing
5. **Superadmin**: Admin + cross-tenant operations; bypasses all role checks

#### Role Definitions
```typescript
type Role = 'viewer' | 'analyst' | 'content_developer' | 'admin' | 'superadmin';

interface CustomRole {          // tenant-defined roles, /api/roles
  id: string;
  name: string;                 // 'admin' and 'superadmin' are reserved
  displayName: string;
  permissions: Permission[];
  tenantId: string;
}

interface Permission {
  id: string;
  resource: string;     // 'users', 'agents', 'dashboards', etc.
  action: string;       // 'create', 'read', 'update', 'delete'
  scope: string;        // 'own', 'tenant', 'all'
}
```

#### Permission Matrix

| Resource | Viewer | Analyst | Content Dev | Admin | Superadmin |
|----------|--------|---------|-------------|-------|------------|
| Users | Read (self) | Read (self) | Read (self) | CRUD | CRUD (all tenants) |
| Agents | Read | Read | CRUD | CRUD | CRUD |
| Detection rules / Playbooks | Read | Read | CRUD | CRUD | CRUD |
| Alerts / Offenses / Cases | Read | Triage & update | Triage & update | CRUD | CRUD |
| AI Models | Read | Read | Read | CRUD | CRUD |
| Dashboards | Read | CRUD (own) | CRUD (own) | CRUD | CRUD |
| System Security / Storage | None | None | None | CRUD | CRUD |
| Threat Intelligence | Read | CRUD | CRUD | CRUD | CRUD |
| Logs | Read | Read + search | Read + search | CRUD | CRUD |
| Reports | Read | CRUD | CRUD | CRUD | CRUD |
| Tenants / Cluster | None | None | None | Own tenant | CRUD |

Unknown or missing roles fail safe to **viewer**.

### Role Validation Middleware

```typescript
const requireRole = (requiredRole: string | string[]) => {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const user = await storage.getUser(req.user.claims.sub);
      
      if (!user) {
        return res.status(401).json({ message: 'User not found' });
      }
      
      const allowedRoles = Array.isArray(requiredRole) ? requiredRole : [requiredRole];
      
      if (!allowedRoles.includes(user.role)) {
        return res.status(403).json({ 
          message: 'Insufficient permissions',
          required: allowedRoles,
          current: user.role
        });
      }
      
      (req as any).userRole = user.role;
      next();
    } catch (error) {
      res.status(500).json({ message: 'Authorization error' });
    }
  };
};

// Usage examples
app.get('/api/users', requireRole('admin'), getUsersHandler);              // superadmin always passes
app.get('/api/rules', requireRole('content_developer', 'admin'), handler); // detection content
app.get('/api/dashboards', requireRole('analyst', 'admin'), getDashboardsHandler);
```

## Tenant Isolation Architecture

### Multi-Tenant Data Separation

ExSIEM ensures complete data isolation between tenants:

#### Tenant Model
```typescript
interface Tenant {
  id: string;              // Unique tenant identifier
  name: string;            // Organization name
  contactEmail: string;    // Primary contact
  domain?: string;         // Optional domain restriction
  settings: TenantSettings; // Tenant-specific configuration
  isActive: boolean;       // Tenant status
  createdAt: Date;
  updatedAt: Date;
}

interface TenantSettings {
  alertThreshold: 'low' | 'medium' | 'high' | 'critical';
  retentionDays: number;
  maxUsers: number;
  features: string[];      // Enabled feature flags
  aiModels: string[];      // Allowed AI models
}
```

### Tenant Isolation Middleware

```typescript
const enforceTenantIsolation = async (
  req: Request, 
  res: Response, 
  next: NextFunction
) => {
  try {
    // Verify authentication
    if (!req.user?.claims?.sub) {
      return res.status(401).json({ message: 'Authentication required' });
    }

    // Get user and tenant context
    const userId = req.user.claims.sub;
    const user = await storage.getUser(userId);
    
    if (!user || !user.tenantId) {
      return res.status(403).json({ message: 'Invalid user or tenant' });
    }

    // Verify tenant is active
    const tenant = await storage.getTenantById(user.tenantId);
    if (!tenant || !tenant.isActive) {
      return res.status(403).json({ message: 'Tenant is inactive' });
    }

    // Attach tenant context to request
    (req as any).tenantId = user.tenantId;
    (req as any).tenant = tenant;
    (req as any).userRole = user.role;
    
    next();
  } catch (error) {
    console.error('Tenant isolation error:', error);
    res.status(500).json({ message: 'Authorization error' });
  }
};
```

### Data Access Patterns

#### Tenant-Aware Query Examples
```typescript
// Users - Always scoped to tenant
const getTenantUsers = async (tenantId: string): Promise<User[]> => {
  return db.select()
    .from(users)
    .where(eq(users.tenantId, tenantId))
    .orderBy(users.createdAt);
};

// Logs - Strict tenant isolation
const getTenantLogs = async (
  tenantId: string, 
  limit: number = 100
): Promise<Log[]> => {
  return db.select()
    .from(logs)
    .where(eq(logs.tenantId, tenantId))
    .orderBy(desc(logs.timestamp))
    .limit(limit);
};

// Dashboards - User and tenant isolation
const getUserDashboards = async (
  userId: string, 
  tenantId: string
): Promise<Dashboard[]> => {
  return db.select()
    .from(dashboards)
    .where(
      and(
        eq(dashboards.tenantId, tenantId),
        or(
          eq(dashboards.userId, userId),
          eq(dashboards.isPublic, true)
        )
      )
    );
};
```

#### Bulk Operations with Tenant Safety
```typescript
const bulkUpdateWithTenantCheck = async (
  ids: string[],
  updateData: Partial<Record>,
  tenantId: string
): Promise<void> => {
  // Verify all records belong to tenant
  const records = await db.select({ id: table.id })
    .from(table)
    .where(
      and(
        inArray(table.id, ids),
        eq(table.tenantId, tenantId)
      )
    );
  
  if (records.length !== ids.length) {
    throw new SecurityError('Some records do not belong to tenant');
  }
  
  // Perform bulk update
  await db.update(table)
    .set(updateData)
    .where(
      and(
        inArray(table.id, ids),
        eq(table.tenantId, tenantId)
      )
    );
};
```

## Admin Operations

### User Management Dashboard

#### Get User Statistics
```http
GET /api/users/stats
Authorization: Session (admin role required)
```

**Response:**
```json
{
  "totalUsers": 15,
  "activeUsers": 12,
  "adminUsers": 2,
  "analystUsers": 10,
  "mfaEnabledUsers": 8,
  "lastLoginSummary": {
    "today": 5,
    "thisWeek": 10,
    "thisMonth": 12
  }
}
```

#### Bulk User Operations
```http
POST /api/users/bulk-action
Authorization: Session (admin role required)
Content-Type: application/json
```

**Request Body:**
```json
{
  "action": "deactivate",
  "userIds": ["user-id-1", "user-id-2"],
  "reason": "Security audit cleanup"
}
```

**Supported Actions:**
- `activate` / `deactivate`
- `enable_mfa` / `disable_mfa`
- `reset_password`
- `delete` (with confirmation)

### Tenant Management

#### Get Tenant Configuration
```http
GET /api/tenants/{tenantId}
Authorization: Session (admin role required)
```

**Response:**
```json
{
  "id": "123e4567-e89b-12d3-a456-426614174000",
  "name": "Acme Corporation",
  "contactEmail": "security@acme.com",
  "settings": {
    "alertThreshold": "high",
    "retentionDays": 90,
    "maxUsers": 50,
    "features": ["ai_analysis", "threat_intel", "custom_dashboards"],
    "aiModels": ["gpt-4", "claude-3"]
  },
  "isActive": true,
  "userCount": 15,
  "storageUsed": "2.3GB",
  "createdAt": "2025-01-01T00:00:00Z"
}
```

#### Update Tenant Settings
```http
PATCH /api/tenants/{tenantId}
Authorization: Session (admin role required)
Content-Type: application/json
```

**Request Body:**
```json
{
  "settings": {
    "alertThreshold": "critical",
    "retentionDays": 180,
    "maxUsers": 100
  }
}
```

## Security Considerations

### Data Protection
1. **Encryption**: All sensitive data encrypted at rest
2. **Transport Security**: TLS 1.3 for all communications
3. **Access Logging**: All user operations logged
4. **Data Minimization**: Only necessary data stored

### Privacy Controls
1. **Data Isolation**: Complete separation between tenants
2. **Access Controls**: Role-based permissions enforced
3. **Audit Trails**: Comprehensive logging of all actions
4. **Data Retention**: Configurable retention policies

### Compliance Features
1. **GDPR**: Data export, deletion, and consent management
2. **SOC 2**: Security controls and monitoring
3. **ISO 27001**: Information security management
4. **PCI DSS**: Payment data protection (if applicable)

## Implementation Examples

### Frontend User Management Component

```typescript
import React from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Button } from '@/components/ui/button';
import { Table } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';

export const UserManagementTable: React.FC = () => {
  const queryClient = useQueryClient();
  
  const { data: users, isLoading } = useQuery({
    queryKey: ['users'],
    queryFn: async () => {
      const response = await fetch('/api/users', {
        credentials: 'include'
      });
      if (!response.ok) throw new Error('Failed to fetch users');
      return response.json();
    }
  });
  
  const deleteUserMutation = useMutation({
    mutationFn: async (userId: string) => {
      const response = await fetch(`/api/users/${userId}`, {
        method: 'DELETE',
        credentials: 'include'
      });
      if (!response.ok) throw new Error('Failed to delete user');
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] });
    }
  });
  
  const handleDeleteUser = async (userId: string, userName: string) => {
    if (confirm(`Are you sure you want to delete ${userName}?`)) {
      await deleteUserMutation.mutateAsync(userId);
    }
  };
  
  if (isLoading) return <div>Loading users...</div>;
  
  return (
    <Table>
      <thead>
        <tr>
          <th>Name</th>
          <th>Email</th>
          <th>Role</th>
          <th>Status</th>
          <th>Last Login</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        {users?.map((user: User) => (
          <tr key={user.id} data-testid={`user-row-${user.id}`}>
            <td>{user.firstName} {user.lastName}</td>
            <td>{user.email}</td>
            <td>
              <Badge variant={user.role === 'admin' ? 'default' : 'secondary'}>
                {user.role}
              </Badge>
            </td>
            <td>
              <Badge variant={user.isActive ? 'success' : 'destructive'}>
                {user.isActive ? 'Active' : 'Inactive'}
              </Badge>
            </td>
            <td>{user.lastLogin ? new Date(user.lastLogin).toLocaleDateString() : 'Never'}</td>
            <td>
              <Button
                variant="destructive"
                size="sm"
                onClick={() => handleDeleteUser(user.id, `${user.firstName} ${user.lastName}`)}
                data-testid={`delete-user-${user.id}`}
              >
                Delete
              </Button>
            </td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
};
```

### Backend Tenant Isolation Example

```typescript
// Storage interface with tenant isolation
export class TenantIsolatedStorage implements IStorage {
  private db: Database;
  
  constructor(database: Database) {
    this.db = database;
  }
  
  async getUsers(tenantId: string): Promise<User[]> {
    return this.db.select()
      .from(users)
      .where(eq(users.tenantId, tenantId))
      .orderBy(users.createdAt);
  }
  
  async createUser(userData: CreateUserData): Promise<User> {
    // Always include tenant isolation
    const userWithTenant = {
      ...userData,
      id: crypto.randomUUID(),
      tenantId: userData.tenantId, // Must be provided
      createdAt: new Date(),
      updatedAt: new Date()
    };
    
    const [newUser] = await this.db.insert(users)
      .values(userWithTenant)
      .returning();
    
    return newUser;
  }
  
  async updateUser(
    userId: string, 
    updateData: Partial<User>, 
    tenantId: string
  ): Promise<User> {
    // Verify tenant ownership before update
    const [updatedUser] = await this.db.update(users)
      .set({
        ...updateData,
        updatedAt: new Date()
      })
      .where(
        and(
          eq(users.id, userId),
          eq(users.tenantId, tenantId)
        )
      )
      .returning();
    
    if (!updatedUser) {
      throw new NotFoundError('User not found or access denied');
    }
    
    return updatedUser;
  }
}
```

## Best Practices

### 1. User Management
- **Principle of Least Privilege**: Assign minimum necessary permissions
- **Regular Access Reviews**: Audit user permissions quarterly
- **Strong Password Policies**: Enforce complex passwords and MFA
- **Session Management**: Implement timeout and concurrent session limits

### 2. Tenant Isolation
- **Always Validate**: Never trust client-provided tenant IDs
- **Database Level**: Enforce isolation at the database query level
- **Cross-Tenant Checks**: Verify all data belongs to the requesting tenant
- **Audit Everything**: Log all cross-tenant access attempts
- **Prefer the hierarchy to grants for a SOC over its customers**: place customer tenants under the SOC's tenant (Tenants → Tenant Overview) instead of granting each analyst each customer; keep tenant grants (Users → Tenant Access) for the named exceptions. A grant is always view and triage only; the hierarchy gives the parent's users their own role unless a link says *triage* ([AUTHENTICATION_GUIDE.md → What a parent tenant can do in its children](AUTHENTICATION_GUIDE.md#what-a-parent-tenant-can-do-in-its-children))

### 3. Role Management
- **Clear Hierarchy**: Maintain simple, understandable role structure
- **Granular Permissions**: Use fine-grained permissions where needed
- **Role Transitions**: Audit all role changes and elevation attempts
- **Temporary Access**: Implement time-limited elevated permissions

### 4. Security Monitoring
- **Failed Attempts**: Monitor and alert on authentication failures
- **Privilege Escalation**: Track and investigate role changes
- **Unusual Access**: Detect and alert on anomalous access patterns
- **Data Export**: Monitor large data exports and downloads

---

This user management and tenant isolation guide provides the foundation for secure multi-tenant MSSP operations in ExSIEM. Always implement defense in depth and follow the principle of least privilege for maximum security.
# ExSIEM Authentication & Security Guide

## Overview

ExSIEM implements a robust multi-layer security architecture designed for enterprise-grade cybersecurity platforms. This guide provides detailed implementation guidance for authentication, authorization, and security features.

## Table of Contents

- [Authentication Methods](#authentication-methods)
- [Security Architecture](#security-architecture)
- [Rate Limiting](#rate-limiting)
- [Tenant Isolation](#tenant-isolation)
- [System Lockdown](#system-lockdown)
- [Audit Logging](#audit-logging)
- [Implementation Examples](#implementation-examples)
- [Security Best Practices](#security-best-practices)

## Authentication Methods

### 1. Session-Based Authentication (Web Interface)

ExSIEM uses secure session-based authentication for web interface access.

#### Session Configuration
- **Storage**: PostgreSQL with `connect-pg-simple`
- **Duration**: Configurable (default: 24 hours)
- **Security**: HttpOnly, Secure, SameSite cookies
- **Session ID**: Cryptographically secure random generation

#### Implementation Details
```typescript
// Session middleware configuration
app.use(session({
  store: new (ConnectPgSimple(session))({
    pool: db,
    tableName: 'user_sessions'
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: process.env.NODE_ENV === 'production',
    httpOnly: true,
    maxAge: 24 * 60 * 60 * 1000, // 24 hours
    sameSite: 'strict'
  }
}));
```

#### Authentication Flow
1. **Login Request**: POST `/api/login`
2. **Credential Validation**: Against user database with bcrypt
3. **Session Creation**: Secure session established
4. **MFA Challenge**: If enabled for user
5. **Session Cookie**: HttpOnly cookie sent to client

#### Example Login Implementation
```typescript
// Client-side login
const login = async (email: string, password: string) => {
  const response = await fetch('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ email, password })
  });
  
  if (!response.ok) {
    throw new Error('Authentication failed');
  }
  
  return response.json();
};

// Session validation
const getCurrentUser = async () => {
  const response = await fetch('/api/auth/user', {
    credentials: 'include'
  });
  
  if (response.status === 401) {
    // Redirect to login
    window.location.href = '/login';
    return null;
  }
  
  return response.json();
};
```

### 2. API Key Authentication (Agents)

Secure API key authentication for automated agents and log collectors.

#### API Key Format
- **Prefix**: `exs_` (ExSIEM identifier)
- **Length**: 64 characters (cryptographically secure)
- **Encoding**: Base64 with URL-safe characters
- **Storage**: Hashed in database (bcrypt)

#### API Key Generation
```typescript
const generateApiKey = (): string => {
  const randomBytes = crypto.randomBytes(48);
  const base64Key = randomBytes.toString('base64url');
  return `exs_${base64Key}`;
};

const hashApiKey = async (apiKey: string): Promise<string> => {
  const saltRounds = 12;
  return bcrypt.hash(apiKey, saltRounds);
};
```

#### Agent Authentication Middleware
```typescript
const authenticateAgent = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader?.startsWith('Bearer ')) {
      return res.status(401).json({ message: 'Missing or invalid API key' });
    }

    const apiKey = authHeader.substring(7);
    const agent = await storage.getAgentByApiKey(apiKey);
    
    if (!agent || agent.status !== 'active') {
      return res.status(401).json({ message: 'Invalid or revoked API key' });
    }

    // Update last seen timestamp
    await storage.updateAgentLastSeen(agent.id, req.ip);
    
    // Attach agent to request
    (req as any).agent = agent;
    next();
  } catch (error) {
    res.status(500).json({ message: 'Authentication error' });
  }
};
```

#### Example Agent Implementation
```typescript
// Agent log submission
class SecurityAgent {
  private apiKey: string;
  private baseURL: string;

  constructor(baseURL: string, apiKey: string) {
    this.baseURL = baseURL;
    this.apiKey = apiKey;
  }

  async submitLogs(logs: LogEntry[]): Promise<SubmissionResult> {
    const response = await fetch(`${this.baseURL}/api/agents/logs`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${this.apiKey}`,
        'User-Agent': 'ExSIEM-Agent/1.0'
      },
      body: JSON.stringify(logs)
    });

    if (!response.ok) {
      const error = await response.json();
      throw new SecurityAgentError(`Log submission failed: ${error.message}`);
    }

    return response.json();
  }

  async testConnection(): Promise<boolean> {
    try {
      const response = await fetch(`${this.baseURL}/api/agents/heartbeat`, {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${this.apiKey}`
        }
      });
      return response.ok;
    } catch {
      return false;
    }
  }
}
```

### 3. Passkeys (WebAuthn)

A passkey is a key pair the user's device holds and never releases. ExSIEM
stores only the public half, so `webauthn_credentials` is not a credential store
the way a password-hash table is: nothing in it can be replayed, and a full dump
of it authenticates nobody.

The property worth having in a SOC console is that **a passkey cannot be
phished**. The browser signs only for the origin it is actually on, so a
pixel-perfect copy of the login page on another domain gets no signature at all
— unlike a password or a TOTP code, both of which a user will happily type into
the wrong site.

#### Setting it up

1. **Pin the relying-party id first.** Set `WEBAUTHN_RP_ID` (or
   `PUBLIC_BASE_URL`) before anyone registers a passkey. A credential is created
   for one rpId and does not travel to another: a passkey registered while the
   server answers on an IP stops working the day you move to a hostname.
   `GET /api/auth/passkeys/support` reports which source is in effect, and the
   management panel warns when the rpId is being inferred from the request.
2. **Each user adds their own**, from the MFA page. The ceremony is
   authenticated and the new credential is bound to the caller's own id, never
   to a user named in the request.
3. **Sign in** with "Sign in with a passkey" on the login page. No e-mail is
   typed and none is sent.

#### How a passkey login is decided

- **The relying-party id comes from configuration, never from the request.** A
  caller who can set the `Host` header would otherwise register or verify a
  credential scoped to a domain they control, which is exactly the property the
  browser's origin check exists to provide.
- **The challenge is server-side and single-use.** It lives in the session,
  carries a five-minute expiry, and is consumed by the ATTEMPT rather than by
  its success — so a failed ceremony cannot be ground against until something
  verifies.
- **User verification is required.** A passwordless login has no second factor
  behind it, so the authenticator must prove a human presented a PIN or a
  biometric, not merely that a key was present.
- **A signature counter that goes backwards is a cloned authenticator** and the
  login is refused, with a `signature_counter_regression` event written to the
  security audit trail — an incident an analyst can search for, not a generic
  failed login. Many platform authenticators (Touch ID, Windows Hello, iCloud
  Keychain) always report `0`; that is not a regression and is not treated as
  one.
- **Login is DISCOVERABLE**, so the options endpoint takes no username and
  returns no `allowCredentials` list. One that answered per e-mail would be an
  oracle for which addresses have an account and how many keys each has.
- **Every refusal looks the same.** Unknown credential, bad signature, wrong
  origin, unverified user and deactivated account all return the identical
  status and body.
- **A user-verified passkey satisfies the tenant MFA requirement.** It is
  already multi-factor — the authenticator plus the PIN or biometric that
  unlocked it — and phishing-resistant, so demanding a TOTP code on top would
  add a weaker, phishable factor to a stronger one.
- The session it mints is the ordinary native session, with the same absolute
  expiry and the same session-audit row, so concurrency caps and revocation
  apply exactly as they do to a password login.

#### Losing a device

Passkeys marked *synced* (iCloud Keychain, Google Password Manager) exist on the
user's other devices already. One marked *this device only* does not: if it was
the only credential, the user signs in with their password and registers a new
one. An administrator can remove a departed user's credentials by deactivating
the account, which refuses the passkey login like any other.

### 4. Per-tenant SSO (SAML 2.0 and OIDC)

One ExSIEM install can serve several organisations, each signing in against
**their own** identity provider. The tenant is taken from the stored
configuration, never from the request — a login cannot name the tenant it wants
to land in.

The process-wide `SAML_*` / `OIDC_*` environment configuration still works and
is unchanged. It is the right choice for a single-organisation install; a
stored configuration is what an MSSP needs, and the two coexist.

#### Setting one up

1. **Store the configuration.** Settings → SSO, or `POST /api/sso-configs`. It
   belongs to one tenant and carries the IdP's entry point and certificate
   (SAML) or issuer URL, client id and client secret (OIDC). Secrets are
   encrypted at rest with `FIELD_ENCRYPTION_KEY`.
2. **Hand the IdP your SP metadata.** `GET /api/auth/sso/<configId>/metadata`
   returns entity id, ACS URL and SP certificate for that configuration. Each
   configuration has its **own** ACS URL — `/api/auth/sso/<configId>/callback` —
   and that is what makes the tenant binding enforceable.
3. **Set the policy.** Per configuration: an e-mail domain allowlist, whether
   JIT provisioning may create accounts, the default role for a new account, a
   group→role map, and whether an existing local account may be auto-linked.
4. **Enable it.** A disabled configuration is invisible to the login page and
   refuses its callback.

#### How a login is bound to its tenant

- The assertion must name **this** configuration's ACS in its `Destination`. An
  assertion minted for another tenant's configuration is refused at the callback
  even though it is validly signed by a certificate ExSIEM trusts — the
  configuration check runs *before* the single-use claim, so a refused
  cross-tenant presentation does not burn the assertion id for its rightful
  callback.
- Once a `(configuration, NameID)` link exists, the login binds **by subject**.
  The asserted e-mail is not consulted again, so an IdP that later changes
  someone's address does not strand or duplicate their account.
- A role asserted by the IdP is mapped through the configuration's group→role
  map and clamped to what the configuration permits. `superadmin` is
  cross-tenant and is never reachable through SSO.
- An e-mail auto-link is a policy decision, not a default: it is refused for an
  account whose existing role is above the configuration's ceiling, and always
  refused for `superadmin`.
- A SAML assertion is **single-use fleet-wide**. An IdP-initiated (unsolicited)
  assertion carries no `InResponseTo` and so bypasses the SP's request cache; the
  assertion id is claimed atomically in the shared store, so replaying one —
  against the same worker or a different one — is refused.
- Every SSO login writes a `session_audit` and a `login_events` row, the same as
  a local login.

#### The login page

`POST /api/auth/sso/discover` answers which providers an e-mail's **domain**
offers, before anyone is signed in. It answers from the domain alone and is
deliberately not an oracle for whether an account exists: an unknown domain, a
domain with no SSO, and a domain whose SSO is disabled all receive the identical
empty answer.

### 5. SCIM Bearer Tokens (identity-provider provisioning)

`/scim/v2` — the SCIM 2.0 provisioning surface Okta or Entra ID call to create, update and deactivate users — accepts exactly one credential: a SCIM token (`Authorization: Bearer exsiem_scim_…`) minted by a tenant admin at `POST /api/scim/tokens`. Sessions, cookies and API keys are never accepted there, and the surface answers only while SCIM is turned on — by a superadmin on the Single sign-on page, or with `SCIM_ENABLED=true`.

A SCIM token is deliberately not an API key: it authenticates as nobody, is bound to one tenant, reaches only the SCIM user endpoints, and carries a **provisionable ceiling** (`maxRole`, never above `admin`) above which it can neither create nor promote a user — the same idea as the SSO JIT-provisioning ceiling, applied to a machine credential. Only the SHA-256 of the token is stored; lookup is by hash with a constant-time comparison, and a revoked or unknown token is a `401` with a SCIM error body. Deactivating a user through SCIM revokes that user's sessions exactly as the admin `PATCH /api/users/:id` does. Setup and the attribute contract: [USER_MANAGEMENT_GUIDE.md → SCIM Provisioning](USER_MANAGEMENT_GUIDE.md#scim-provisioning-okta--entra-id).

## Security Architecture

### Multi-Layer Security Framework

1. **Network Layer**: HTTPS/TLS 1.3, HSTS headers
2. **Application Layer**: Input validation, output encoding
3. **Authentication Layer**: Multi-factor authentication support
4. **Authorization Layer**: Role-based access control (RBAC)
5. **Data Layer**: Encryption at rest, tenant isolation
6. **Audit Layer**: Comprehensive logging and monitoring

### Security Headers Implementation
```typescript
// Helmet.js configuration
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:", "https:"],
      connectSrc: ["'self'"]
    }
  },
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  }
}));

// Custom security headers
app.use((req, res, next) => {
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});
```

### Input Validation and Sanitization
```typescript
// Zod schema validation
import { z } from 'zod';

const userSchema = z.object({
  email: z.string().email().max(255),
  firstName: z.string().min(1).max(100).regex(/^[a-zA-Z\s'-]+$/),
  lastName: z.string().min(1).max(100).regex(/^[a-zA-Z\s'-]+$/),
  roleId: z.string().uuid()
});

// Request validation middleware
const validateRequest = (schema: z.ZodSchema) => {
  return (req: Request, res: Response, next: NextFunction) => {
    try {
      const validated = schema.parse(req.body);
      req.body = validated;
      next();
    } catch (error) {
      if (error instanceof z.ZodError) {
        return res.status(400).json({
          message: 'Validation failed',
          errors: error.errors
        });
      }
      next(error);
    }
  };
};
```

## Rate Limiting

### Comprehensive Rate Limiting Strategy

ExSIEM implements multiple rate limiting layers:

#### 1. Authentication Rate Limiting
```typescript
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // Limit each IP to 5 requests per windowMs
  message: { error: 'Too many authentication attempts, please try again later' },
  standardHeaders: true,
  legacyHeaders: false,
  // Custom key generator for user context
  keyGenerator: (req: Request) => {
    const ip = req.ip;
    const user = (req as any).user?.claims?.sub;
    return user ? `auth:${user}:${ip}` : `auth:${ip}`;
  }
});
```

#### 2. API Rate Limiting
```typescript
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 500, // Limit each IP+user to 500 requests per windowMs
  message: { error: 'API rate limit exceeded' },
  standardHeaders: true,
  legacyHeaders: false
});
```

#### 3. AI Search Rate Limiting
```typescript
const aiSearchLimiter = rateLimit({
  windowMs: 5 * 60 * 1000, // 5 minutes
  max: 10, // Limit AI searches for cost control
  message: { error: 'AI search rate limit exceeded' },
  standardHeaders: true,
  legacyHeaders: false
});
```

#### 4. File Upload Rate Limiting
```typescript
const uploadLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 20, // Limit file uploads
  message: { error: 'File upload rate limit exceeded' },
  standardHeaders: true,
  legacyHeaders: false
});
```

## Tenant Isolation

### What an MSSP tenant grant can do

An MSSP account can be granted access to a customer tenant and switch into it by
sending `X-Selected-Tenant: <customer>`. **That grant is view and triage only.**
While a request is switched, the caller's effective role is clamped to at most
`analyst`, whatever their role is in their own tenant:

| Home role | Effective role in a switched customer tenant |
|---|---|
| `viewer` | `viewer` |
| `analyst` | `analyst` |
| `content_developer` | `analyst` |
| `admin` | `analyst` |
| `superadmin` | `superadmin` (cross-tenant by definition; not clamped) |

So an MSSP administrator can read, search and triage inside a customer tenant,
and cannot administer it — no user management, no backups or exports, no
detection-content changes, no session audit. Their own tenant is unaffected.

The clamp is **derived from the request**, not from middleware order. A role
guard that happens to run before tenant isolation reaches the same verdict as one
that runs after, and a handler must never re-read the caller's stored role to
re-authorize a request — `effectiveRoleFor(req)` in `server/rbac.ts` is the one
answer. Both mistakes were real: `requireAdmin` registered ahead of the clamp
admitted an MSSP admin into a customer tenant, and one handler re-fetched its
user row and served the customer's session audit with a 200.

An API key is confined to the tenant that issued it and cannot switch at all;
the header is ignored on key-authenticated requests.

### What a parent tenant can do in its children

The tenant hierarchy (Tenants → Tenant Overview; `docs/API.md` → *Tenant
hierarchy*) is the other way into a tenant that is not your own. A user whose
HOME tenant is above tenant T — at any depth — may switch into T with the same
`X-Selected-Tenant` header and **no grant row**. Unlike a grant, this is not
always view-only. Each child's link to its parent says what the parent's users
are inside it, and the most restrictive link on the path from the user's home
down to T decides:

| Home role | Every link on the path is `manage` | Any link on the path is `triage` |
|---|---|---|
| `viewer` | `viewer` | `viewer` |
| `analyst` | `analyst` | `analyst` |
| `content_developer` | `content_developer` | `analyst` |
| `admin` | `admin` | `analyst` |

Access flows **down only**. A user can never switch into, or read, their home
tenant's parent, a grandparent, a sibling or an unrelated tenant through the
hierarchy, and the switch is still the header alone (`?tenantId` and a body
`tenantId` naming another tenant stay `403`). A superadmin's explicit tenant
grant keeps working exactly as described above and is the only way to give a
user view access outside their part of the tree.

The verdict follows the same two rules as the grant clamp. It is **derived from
the request** — `effectiveRoleFor(req)` reads the selected tenant and the
caller's home and answers from the parent links, so a role guard registered
before tenant isolation agrees with one registered after it. And it is **current
on every worker**: each worker answers from an in-memory copy of the links, and
every change drops that copy on all cluster workers at once (the same fan-out as
grant revocation), so a link set to `triage` or a parent removed bites on the
next request. A worker that has no fresh copy answers `analyst` until it has
reloaded, never the stale role.

**API keys.** A key minted inside a child would freeze a role that is otherwise
decided per request from the current links, and keep it after the link is set
to `triage` or the tenant is moved. So `POST /api/api-keys` is refused inside a
child reached through the hierarchy, exactly as inside a granted tenant: a key
for a child tenant is created by a user of that tenant. Accounts and SCIM
tokens a parent administrator creates inside a child *with* `manage` belong to
the child and remain after the link changes — the same as if the child's own
administrator had created them.

### API keys cannot outlive the clamp

The clamp above is **per request**. An API key is not, so a key minted while
viewing a granted customer tenant would carry that tenant with the owner's home
role attached to it — an identity no single authorization decision ever granted.
Two rules close that:

* **Issuance is refused inside a granted tenant.** `POST /api/api-keys` answers
  `403` while `X-Selected-Tenant` is in effect. Create the key from your own
  tenant.
* **A key carries the role it was issued under.** `api_keys.issued_role` records
  the request's *effective* role at issuance, and authentication grants
  `min(owner's current role, issued_role)`. A ceiling can only lower a key, never
  raise one, so demoting a user demotes their keys with them.

Keys created before this column existed store `issued_role = NULL`. NULL is not
read as unlimited: a key whose tenant is not its owner's home tenant could only
have come from a switched session, so it is treated as `analyst`. A same-tenant
legacy key keeps its owner's role, which is what it always meant.

### Multi-Tenant Security Architecture

ExSIEM implements strict tenant isolation to ensure data separation:

#### Tenant Isolation Middleware
```typescript
const enforceTenantIsolation = async (req: Request, res: Response, next: NextFunction) => {
  try {
    if (!req.user?.claims?.sub) {
      return res.status(401).json({ message: 'Authentication required' });
    }

    const userId = req.user.claims.sub;
    const user = await storage.getUser(userId);
    
    if (!user || !user.tenantId) {
      return res.status(403).json({ message: 'Invalid user or tenant' });
    }

    // Attach tenant context to request
    (req as any).tenantId = user.tenantId;
    (req as any).userRole = user.role;
    
    next();
  } catch (error) {
    console.error('Tenant isolation error:', error);
    res.status(500).json({ message: 'Authorization error' });
  }
};
```

#### Data Access Patterns
```typescript
// Always include tenant context in queries
const getUserData = async (tenantId: string, userId: string) => {
  return db.query(
    'SELECT * FROM users WHERE id = $1 AND tenant_id = $2',
    [userId, tenantId]
  );
};

// Tenant-aware bulk operations
const getAllUserLogs = async (tenantId: string) => {
  return db.query(
    'SELECT * FROM logs WHERE tenant_id = $1 ORDER BY created_at DESC',
    [tenantId]
  );
};
```

## System Lockdown

### Enterprise Security Lockdown

ExSIEM provides advanced lockdown capabilities for high-security environments:

#### Lockdown Features
- **Complete System Lock**: Disable all non-essential operations
- **Admin Self-Deletion**: Allow admin deletion for final lockdown
- **Maintenance Mode**: Controlled access during maintenance
- **Emergency Unlock**: Emergency access with audit trail

#### Lockdown Implementation
```typescript
const systemLockdownMiddleware = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const tenantId = (req as any).tenantId;
    const systemSec = await storage.getSystemSecurity(tenantId);
    
    if (systemSec?.isLocked) {
      const allowedOps = systemSec.allowedOperations || [];
      const currentPath = req.path;
      
      // Check if current operation is allowed
      const isAllowed = allowedOps.some(op => {
        switch (op) {
          case 'health_check':
            return currentPath.includes('/health') || currentPath.includes('/alive');
          case 'login':
            return currentPath.includes('/login') || currentPath.includes('/auth');
          case 'emergency_unlock':
            return currentPath.includes('/system-security/unlock');
          default:
            return false;
        }
      });
      
      if (!isAllowed) {
        return res.status(423).json({
          message: 'System is locked down',
          lockdownEnabled: true,
          maintenanceMessage: systemSec.maintenanceMessage
        });
      }
    }
    
    next();
  } catch (error) {
    next(error);
  }
};
```

#### Admin Self-Deletion for Final Lockdown
```typescript
const adminSelfDeletion = async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const currentUserId = req.user.claims.sub;
    const tenantId = (req as any).tenantId;
    
    // Verify self-deletion attempt
    if (id !== currentUserId) {
      return res.status(400).json({ message: 'Can only delete own account' });
    }
    
    // Check system security configuration
    const systemSec = await storage.getSystemSecurity(tenantId);
    const isLockdownMode = systemSec?.isLocked && systemSec?.allowSelfDeletion;
    
    if (!isLockdownMode) {
      return res.status(400).json({ message: 'Self-deletion not allowed outside lockdown mode' });
    }
    
    // Require explicit confirmation
    const confirmHeader = req.headers['x-confirm-lockdown-deletion'];
    if (confirmHeader !== 'true') {
      return res.status(400).json({
        message: 'Self-deletion requires confirmation header',
        requiresConfirmation: true,
        warning: 'This action will delete your admin account and complete the system lockdown'
      });
    }
    
    // Perform deletion with audit
    await storage.deleteUser(id);
    auditLog(SecurityEvents.SYSTEM_LOCKDOWN, {
      action: 'admin_self_deletion',
      userId: id,
      lockdownFinal: true
    }, req);
    
    res.status(204).send();
  } catch (error) {
    console.error('Admin self-deletion error:', error);
    res.status(500).json({ message: 'Deletion failed' });
  }
};
```

## Audit Logging

### Comprehensive Security Audit Trail

#### Security Events Tracking
```typescript
enum SecurityEvents {
  LOGIN_SUCCESS = 'login_success',
  LOGIN_FAILURE = 'login_failure',
  USER_CREATED = 'user_created',
  USER_UPDATED = 'user_updated',
  USER_DELETED = 'user_deleted',
  SYSTEM_LOCKDOWN = 'system_lockdown',
  SECURITY_BREACH = 'security_breach',
  API_KEY_GENERATED = 'api_key_generated',
  API_KEY_REVOKED = 'api_key_revoked'
}
```

#### Audit Log Implementation
```typescript
const auditLog = async (
  event: SecurityEvents,
  details: Record<string, any>,
  req: Request
) => {
  const auditEntry = {
    timestamp: new Date().toISOString(),
    event,
    details,
    user: (req as any).user || null,
    ip: req.ip,
    userAgent: req.headers['user-agent'] || null,
    tenantId: (req as any).tenantId || null
  };
  
  // Log to console for immediate visibility
  console.log('[SECURITY AUDIT]', JSON.stringify(auditEntry));
  
  // Store in database for persistence
  await storage.createAuditLog(auditEntry);
  
  // Alert on critical events
  if (event === SecurityEvents.SECURITY_BREACH) {
    await notificationService.sendSecurityAlert(auditEntry);
  }
};
```

## Implementation Examples

### Complete Authentication Flow

#### Frontend Authentication Hook
```typescript
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';

export const useAuth = () => {
  const queryClient = useQueryClient();
  
  const { data: user, isLoading } = useQuery({
    queryKey: ['auth', 'user'],
    queryFn: async () => {
      const response = await fetch('/api/auth/user', {
        credentials: 'include'
      });
      if (!response.ok) {
        if (response.status === 401) {
          return null; // Not authenticated
        }
        throw new Error('Failed to fetch user');
      }
      return response.json();
    },
    retry: false
  });
  
  const loginMutation = useMutation({
    mutationFn: async (credentials: LoginCredentials) => {
      const response = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(credentials)
      });
      
      if (!response.ok) {
        const error = await response.json();
        throw new Error(error.message);
      }
      
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['auth'] });
    }
  });
  
  const logoutMutation = useMutation({
    mutationFn: async () => {
      await fetch('/api/logout', {
        method: 'POST',
        credentials: 'include'
      });
    },
    onSuccess: () => {
      queryClient.clear();
      window.location.href = '/login';
    }
  });
  
  return {
    user,
    isLoading,
    isAuthenticated: !!user,
    login: loginMutation.mutate,
    logout: logoutMutation.mutate,
    isLoggingIn: loginMutation.isPending
  };
};
```

#### Protected Route Component
```typescript
import { useAuth } from '@/hooks/useAuth';
import { LoadingSpinner } from '@/components/ui/loading-spinner';

interface ProtectedRouteProps {
  children: React.ReactNode;
  requiredRole?: 'viewer' | 'analyst' | 'content_developer' | 'admin' | 'superadmin';
}

export const ProtectedRoute: React.FC<ProtectedRouteProps> = ({
  children,
  requiredRole
}) => {
  const { user, isLoading, isAuthenticated } = useAuth();
  
  if (isLoading) {
    return <LoadingSpinner />;
  }
  
  if (!isAuthenticated) {
    window.location.href = '/login';
    return null;
  }
  
  if (requiredRole && user?.role !== requiredRole) {
    return (
      <div className="p-4 text-center">
        <h2>Access Denied</h2>
        <p>You don't have permission to access this page.</p>
      </div>
    );
  }
  
  return <>{children}</>;
};
```

### Agent Management Implementation

#### Agent Creation with Security
```typescript
const createSecureAgent = async (agentData: CreateAgentRequest) => {
  // Generate secure API key
  const apiKey = generateApiKey();
  const hashedApiKey = await hashApiKey(apiKey);
  
  // Create agent record
  const agent = await storage.createAgent({
    ...agentData,
    apiKeyHash: hashedApiKey,
    status: 'active',
    createdAt: new Date()
  });
  
  // Audit log
  await auditLog(SecurityEvents.API_KEY_GENERATED, {
    agentId: agent.id,
    agentName: agent.name
  });
  
  // Return agent data with plain API key (only time it's visible)
  return {
    ...agent,
    apiKey, // Return plain key for user to save
    apiKeyHash: undefined // Don't return hash
  };
};
```

## Security Best Practices

### 1. API Key Management
- **Never log API keys** in plain text
- **Rotate keys regularly** (recommended: 90 days)
- **Use secure storage** for client-side key storage
- **Implement key revocation** immediately upon compromise

### 2. Session Security
- **Short session timeouts** for sensitive operations
- **Regenerate session IDs** after privilege changes
- **Monitor concurrent sessions** per user
- **Implement session invalidation** on security events

### 3. Input Validation
- **Validate all inputs** using Zod schemas
- **Sanitize output** to prevent XSS
- **Use parameterized queries** to prevent SQL injection
- **Implement file type validation** for uploads

### 4. Error Handling
- **Don't expose sensitive information** in error messages
- **Log security-relevant errors** for monitoring
- **Implement consistent error responses** across API
- **Use appropriate HTTP status codes**

### 5. Monitoring and Alerting
- **Monitor authentication failures** for brute force attacks
- **Alert on privilege escalation** attempts
- **Track API usage patterns** for anomaly detection
- **Implement real-time security dashboards**

---

This authentication and security guide provides the foundation for implementing secure integrations with ExSIEM. Always follow the principle of least privilege and implement defense in depth strategies for maximum security.
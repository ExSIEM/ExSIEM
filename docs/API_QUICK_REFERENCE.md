# ExSIEM API quick reference

The by-domain endpoint tables that used to sit in the README, moved here unchanged so the README can stay a front door. For conventions and worked examples see [API.md](API.md); for the generated index of every endpoint, [API_DOCUMENTATION.md](API_DOCUMENTATION.md); for the machine-readable contract, [openapi-spec.yaml](openapi-spec.yaml).

ExSIEM exposes a comprehensive REST API covering every function available in the UI. All responses are JSON. The API is rate-limited and fully audited.

> **Bundled documentation.** The full guide set and a complete, auto-generated
> OpenAPI spec ship with the product and are served (authenticated) at **`/docs`**
> (e.g. `/docs/openapi-spec.yaml`, `/docs/API_DOCUMENTATION.md`). The in-app
> **API Documentation** page links straight to them. The spec is generated from
> the **live route table** — the real Express stack, walked with its mounted
> routers descended and every registrar boot calls replayed, so it describes
> what the server registers rather than what a scan of the source guesses. It
> says at the top which source produced it, and names the two things a stack
> walk cannot see (the `/api/detection-coverage/*` router, which is reached
> through a closure on purpose, and the OIDC login routes, which exist only when
> OIDC SSO is configured). `tests/api-reference-matches-routes.test.ts` fails
> the build if a registered endpoint goes undocumented or a documented endpoint
> does not exist — both of which had happened, in the same published file.
> ```bash
> npx tsx scripts/generate-openapi.ts                                       # → docs/
> curl -s -b cookies.txt http://localhost:5000/api/meta/routes > inv.json   # or from a running server
> npx tsx scripts/generate-openapi.ts inv.json
> ```
> `GET /api/meta/routes` (admin) returns the live route inventory, so the docs
> can never drift from what the server actually serves. `/docs` requires a
> session because a full API map is reconnaissance value on a security product.

### What an error means

- **404 — it is not there.** An id that does not exist, an id that is not an id
  (`/api/scheduled-reports/not-a-uuid`), and another tenant's id all answer 404.
  A request to act on a missing thing — queue an offense's narrative, start an
  investigation, acknowledge a maintenance alert, create a breach assessment for
  an offense — is a 404 too; nothing is created or queued.
- **5xx — the server failed.** A wrong URL is never one. Until 2026-12-26 thirty-two
  routes answered 500 for an id PostgreSQL could not read as a uuid.
- **No error body carries a database statement or driver message**, under any
  status. Where one would have, the body is a generic message and a `requestId`
  to quote; the detail is in the server's log.

`tests/no-route-fails-on-a-bad-id.test.ts` asks every route the server lists
(`GET /api/meta/routes`) for something that does not exist, on every commit.

### Authentication

Every endpoint (except health probes and the initial register/login calls) requires one of:

| Method | How to use |
|--------|-----------|
| **Session cookie** | POST to `/api/auth/login`, then send the returned `connect.sid` cookie on all subsequent requests |
| **API key** | Add `X-API-Key: YOUR_KEY` header. Create keys in **Settings → API Keys**. |

```bash
# Example: session-based auth
TOKEN=$(curl -s -c cookies.txt -X POST https://exsiem.example.com/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"yourpassword"}' | jq -r '.token')

# Example: API key auth (stateless, ideal for automation)
curl -H "X-API-Key: exsiem_xxxxxxxxxxxxxxxx" https://exsiem.example.com/api/offenses
```

---

### API Keys — enterprise key management

Manage programmatic access from **Settings → API Keys** (`/api-keys`). Every key
is a 256-bit secret shown **once** at creation; only a SHA-256 hash + a display
prefix are stored. A key authenticates **as its owner**, so it can never exceed
the owner's role — scopes only restrict it further (least privilege).

| Control | What it does |
|---|---|
| **Scopes** | 38 fine-grained permissions across 10 groups (Logs, Alerts & Cases, Threat Intel, Detection & Response, Analytics, Assets, AI, Compliance, Administration, Full). An empty scope set = inherit the owner's full access; `admin` = everything. Enforced on the data plane (e.g. a `read:logs`-only key gets `403 insufficient_scope` on `/api/siem/alerts`). Every `GET` route is either classified under a scope or on a short, reasoned list of endpoints that answer any authenticated key — CI fails on a route that is neither, so the floor cannot quietly grow holes. |
| **IP allowlist** | Per-key list of IPs/CIDRs (IPv4 + IPv6). A key used from outside its allowlist is rejected `403` even with a valid secret — defends against a leaked key replayed elsewhere. |
| **Expiry** | Optional expiry, enforced at auth; the UI warns when a key is within 7 days of expiring. |
| **Rotation** | Issue a new secret while preserving scopes/policy, with an optional grace window (0–168h) so callers roll over with zero downtime; rotation lineage is recorded. |
| **Usage telemetry** | Per-key request count, last-used time, source IP, and user-agent. |
| **Audit** | Create / update / rotate / revoke and IP-rejection are written to the security audit log with full actor context. |
| **Ownership** | Any user manages their own keys; admins see and manage every key in the tenant. |
| **Tenant** | A key acts in its own tenant only — a superadmin's key included. It never gets the all-tenants view: the user directory, tenant list, tenant health, global table exports and other tenants' settings answer it for its tenant alone, or `403`. |
| **Login factors** | A key never adds or removes its owner's passkeys or MFA factors (`/api/auth/passkeys/register/*`, `DELETE /api/auth/passkeys/:id`, `/api/auth/mfa-*`): `403 interactive_session_required`. Otherwise any key holding a write scope could enrol an attacker's authenticator and log in to the console as its owner. Likewise `POST /api/push/subscribe`: a push subscription receives every high/critical offense in the tenant, so it is registered from a signed-in browser only. |
| **Platform actions** | A superadmin's key reads platform status (every superadmin `GET` — cluster status, update history, disk tiers, tenant grants — answers it), but it never performs a platform action: every superadmin-only write (`POST`/`PUT`/`PATCH`/`DELETE` behind `requireSuperAdmin`), granting or revoking superadmin, and editing, deleting or resetting the password of a superadmin account (`POST /api/users`, `PATCH`/`DELETE /api/users/:id`, `POST /api/users/:id/reset-password`), `PUT /api/users/:id/tenant-grants`, `POST /api/tenants`, `POST /api/backups/secure/:id/restore`, `POST /api/cluster/enrollment-tokens`, `DELETE /api/cluster/nodes/:id`, `POST /api/system/update` and `/api/system/cluster-update`, `POST`/`DELETE /api/license/activate`, `POST /api/logs/archive` and `PUT /api/ai-agent/policy` answer `403 interactive_session_required`. Sign in (native, OIDC or SAML) to do these. Otherwise a leaked key would be full control of the deployment. |

The permission catalog is served at `GET /api/api-keys/scopes` (id, label,
description, group), so tooling and the UI always show the current, complete set.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/api-keys/scopes` | The full permission catalog with descriptions |
| `GET` | `/api/api-keys` | List your keys (admins: all tenant keys), secrets masked |
| `POST` | `/api/api-keys` | Create a key `{"name","scopes":[…],"allowedIps":[…],"expiresAt","rateLimitPerMin","description"}` — returns the secret **once** |
| `GET` | `/api/api-keys/:id` | Get one key (owner or admin) |
| `PATCH` | `/api/api-keys/:id` | Update name/description/scopes/allowedIps/expiry/rate-limit/enabled |
| `POST` | `/api/api-keys/:id/rotate` | Rotate the secret `{"graceHours":0–168}` |
| `DELETE` | `/api/api-keys/:id` | Revoke immediately |

Send the key as `X-API-Key: <key>` or `Authorization: Bearer exsiem_…`. Never put
it in a URL. Store it in a secrets manager and rotate regularly.

> **Scoped keys got stricter in 2.1105.0 — check your integrations.** A GET route
> absent from the read floor used to be simply *allowed*, and 246 of 533 were
> absent: a key scoped to one thing could read ingest connector and SSO
> configuration, detection and suppression rules, data-export destinations,
> federated peer endpoints, dark-web credential intelligence, security-posture
> reports, and the server's own route map. Those namespaces now require the scope
> that covers them, so an integration reading outside its grant will start
> getting `403 insufficient_scope`. Grant the missing scope, or use an unscoped
> key — an unscoped key inherits its owner's role exactly as before, and `admin`
> is unaffected. `read:rules` and `read:search` were advertised in the key UI and
> governed nothing; both now work. `/api/soc/…` and `/api/v1/…` are alias mounts
> of the same router as `/api/…`, so scopes now apply identically at all three
> spellings on both floors — an ingest-only `write:logs` key could previously
> acknowledge alerts at `/api/v1/alerts/:id/acknowledge`. The full model, and the
> enumerated list of endpoints that stay open to any authenticated key, are in
> [docs/API.md](API.md#scopes).

---

### Quick Reference — Most Used Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/auth/login` | Login — returns session cookie |
| `GET` | `/api/auth/user` | Get current authenticated user |
| `GET` | `/api/security-logs` | Search & filter log events |
| `POST` | `/api/siem/logs/ingest` | Ingest a single log event |
| `POST` | `/api/siem/logs/ingest/batch` | Ingest batch of logs (`{"logs":[...]}`) |
| `GET` | `/api/offenses` | List security offenses |
| `GET` | `/api/siem/alerts` | List correlated alerts |
| `POST` | `/api/exql/execute` | Run an ExQL query |
| `POST` | `/api/soar/playbooks/:id/execute` | Execute a SOAR playbook |
| `GET` | `/api/siem/system-health` | System health + resource usage |
| `GET` | `/api/health` | Liveness probe (no auth) |

---

### Authentication & Users

#### Auth (`/api/auth/...`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/auth/setup-status` | Public | Check if admin account has been created yet |
| `POST` | `/api/auth/register` | Public | Create the first admin account — local network (or `EXSIEM_ALLOW_REMOTE_REGISTRATION=true`) and the console-printed bootstrap token are both required |
| `POST` | `/api/auth/login` | Public | Login with `{"email","password"}` |
| `POST` | `/api/auth/mfa-login-verify` | Public | Complete MFA/TOTP second-factor `{"tempToken","totp"}` |
| `GET` | `/api/auth/user` | Session | Get current user profile |
| `GET` | `/api/auth/me` | Session | Alias for `/api/auth/user` |
| `GET` | `/api/user` | Session | Legacy/compat alias for `/api/auth/user` |
| `POST` | `/api/auth/accept-eula` | Session | Record EULA acceptance `{"version"}` |
| `POST` | `/api/auth/eula/accept` | Session | Compat alias for `/api/auth/accept-eula` |
| `POST` | `/api/auth/change-password` | Session | Change own password `{"currentPassword","newPassword"}` |
| `POST` | `/api/auth/logout` | Session | Invalidate session |

> **Endpoint aliases.** `/api/user` and `/api/auth/eula/accept` are compatibility
> aliases (verb-last / legacy forms) that share the same handlers as
> `/api/auth/user` and `/api/auth/accept-eula` — added so older clients and docs
> don't hit a 404.

**Login example:**
```bash
curl -X POST /api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@corp.com","password":"S3cret!"}'
# Returns: {"user":{...},"message":"Login successful"}
```

#### Single sign-on connectors and provisioning

The **Sign-in & Access → SSO** screen drives these. A connector (Microsoft Entra ID,
Google Workspace, Okta, other OIDC, SAML) is one stored OIDC or SAML configuration
per tenant and protocol; the provider rules in `shared/ssoProviders.ts` apply at save
and at sign-in.

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/auth/sso/providers` | Public | The sign-in buttons for this host's tenant: display name and start URL only, never a credential |
| `POST` | `/api/auth/sso/discover` | Public | E-mail-first discovery `{"email"}` → the providers for that domain |
| `GET` | `/api/auth/sso/start?config=<id>` | Public | Start a sign-in through one connector |
| `GET`/`POST` | `/api/auth/sso/<id>/callback` | Public | The redirect URI / ACS URL registered with the provider |
| `GET` | `/api/auth/sso/<id>/metadata` | Public | SAML service-provider metadata for one connector |
| `GET` | `/api/sso-configs` | Admin | This tenant's connectors (secrets masked), any environment fallback, and `publicOrigin` |
| `POST` | `/api/sso-configs/validate` | Admin | Check a configuration without saving it |
| `POST` | `/api/sso-configs/test` | Admin | Fetch the provider's discovery document / sign-in URL and check the settings |
| `POST` | `/api/sso-configs` | Admin | Create a connector; an optional `id` (UUID) fixes its redirect URI before it is saved |
| `PUT`/`PATCH` | `/api/sso-configs/<id>` | Admin | Change a connector (a masked secret left as `***` is kept) |
| `DELETE` | `/api/sso-configs/<id>` | Admin | Remove a connector |
| `POST` | `/api/sso-configs/<id>/test` | Admin | Test a stored connector |
| `GET` | `/api/scim/status` | Admin | Whether SCIM provisioning is on, where that comes from (`database`, or `env` for `SCIM_ENABLED=true`), whether the caller may switch it, and its base URL |
| `PUT` | `/api/scim/status` | Superadmin | Turn SCIM on or off for the install, no restart: `{ "enabled": true }`. `409` while `SCIM_ENABLED=true` pins it on |
| `GET` | `/api/scim/tokens` | Admin | This tenant's SCIM tokens (prefix only) |
| `POST` | `/api/scim/tokens` | Admin | Mint a SCIM token `{"name","maxRole"}` — the token is returned once |
| `DELETE` | `/api/scim/tokens/<id>` | Admin | Revoke a SCIM token |

#### Role-Based Access Control (RBAC)

ExSIEM enforces a four-tier role hierarchy on both the backend (Express middleware) and frontend (React `RoleGuard` component):

| Role | Access level |
|---|---|
| `analyst` | Read, investigate, triage. Can upload evidence/screenshots to cases. |
| `content_developer` | Analyst + create/edit detection rules, playbooks, IOCs, reports. |
| `admin` | Content developer + system config, users, billing, storage, audit logs. |
| `superadmin` | Admin + cross-tenant operations and platform management. |

**Backend enforcement** — `server/rbac.ts`:
- `requireAdmin` — admin and superadmin only
- `requireContentDev` — content_developer, admin, superadmin

**Frontend enforcement** — `RoleGuard` component:
```tsx
<RoleGuard minimum="admin">           {/* full-page access denied for non-admins */}
<AdminOnly>                           {/* renders null when access denied */}
<ContentDevOnly>                      {/* hides UI elements below content_developer */}
```

**The top bar's three offense indicators each open the queue they count.** The top-bar risk light is the **most severe active offense** — one critical in the queue reads HIGH RISK however many lows sit beside it, a high reads ELEVATED, and the light is a link into the queue narrowed to that severity (it used to average severity weights, so one critical among twenty lows read NOMINAL and each new low offense *lowered* the light). The bell counts **active offenses** and opens the active offense queue (it used to say "SIEM alerts" and open the unfiltered alert list). The sidebar's red badge counts **critical active offenses**, polls every minute, and opens the queue filtered to critical (it used to fold high in, never refresh, and open the unfiltered queue).

**Sidebar navigation** is automatically filtered by role — analysts see only the pages their role can open; the `ENGINEERING · PLATFORM` section (users, tenants, billing, audit) disappears entirely for analysts and content developers because every item in it is admin-gated. **Quick actions** on the home page, the dashboard and the phone dashboard follow the same rule — a shortcut is shown only to a role its page admits, so none ends on "Access Restricted" — and Create Offense, Acknowledge Alert and Generate Report open the create dialog, the alerts still awaiting acknowledgement and the board report rather than just the page. Sections are organised by persona, in priority order: the `ANALYST` sections first (triage, hunt & search, intel & exposure — the queue is the first thing on screen, not a dashboard gallery), then `DASHBOARD HUB` (the hub plus every built-in dashboard), then `VULNERABILITIES` (the estate-wide overview first, then the findings table), then `AGENT HUB` (the live per-agent hub and every page about ExSIEM's own agents: enrolment, groups, identity, live query, health and the rules agents evaluate), then `CONTENT DEVELOPMENT` (rule and playbook authoring), then the `ENGINEERING` sections (data, platform), with `GENERAL` utilities last. Each section's pages are listed once, here: the Dashboard Hub, the Agent Hub and the Vulnerability Overview do not repeat them as a tab strip or a gallery of the same buttons. Every sidebar section header is a collapse/expand toggle, remembered per browser. On a first visit the menu opens **already folded to the role's own work** — an analyst sees triage and hunt & search open and everything else as a one-click header, a content developer also sees content development open, an admin sees the whole menu — so the first shift starts on the queue rather than on a 48-item taxonomy; any fold you change is remembered from then on.

#### Users (`/api/users/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/users` | List all users in tenant |
| `POST` | `/api/users` | Create user `{"email","firstName","lastName","role":"analyst\|content_developer\|admin\|superadmin"}` |
| `PATCH` | `/api/users/:id` | Update user profile or role |
| `POST` | `/api/users/:id/reset-password` | Admin reset of user password `{"newPassword"}` |
| `DELETE` | `/api/users/:id` | Delete user |

#### Tenants (`/api/tenants/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/tenants` | List tenants |
| `POST` | `/api/tenants` | Create tenant `{"name","contactEmail","alertThreshold"}` |
| `PATCH` | `/api/tenants/:id` | Update tenant settings |
| `GET` | `/api/tenants/:id` | Get tenant details |
| `GET` | `/api/tenants/health` | Tenant health and ingestion metrics |
| `GET` | `/api/tenant-hierarchy` | The caller's tenant estate (superadmin: every tenant; admin: home tenant and below) |
| `GET` | `/api/tenant-hierarchy/switchable` | Home tenant + every tenant below it, for the switcher |
| `PUT` / `DELETE` | `/api/tenant-hierarchy/:id/parent` | Place a tenant under a parent / make it top-level (superadmin) |
| `PATCH` | `/api/tenant-hierarchy/:id/link` | Change a link's switches (superadmin, or an admin who manages that tenant) |
| `POST` / `DELETE` | `/api/siem/correlation-rules/:id/opt-out` | A child tenant switches an inherited rule off for itself / back on (only where the parent allows it per rule) |
| `GET` | `/api/siem/correlation-rules/:id/opt-outs` | The rule's owner: which child tenants opted out of it, by name |

> **New tenants are usable immediately.** Creating a tenant seeds its built-in
> Administrator / Analyst / Viewer roles (idempotent) plus default detection
> rules, so `/api/roles` and RBAC work for the new tenant without a manual seed
> step.

#### Parent tenant scope

A user whose home tenant is a **parent** in the tenant hierarchy may send `X-Selected-Tenant: <id>` for any tenant below it, with no grant row: their own role there when every link on the way down is `manage`, at most `analyst` when any is `triage`. A parent, a sibling or an unrelated tenant stays `403`, `?tenantId` stays rejected, and API keys never switch. Full rules: [docs/API.md → Tenant hierarchy](API.md#tenant-hierarchy-parent-and-child-tenants).

The same user may instead send `X-Tenant-Scope: aggregated` from their home tenant (no `X-Selected-Tenant`) to READ their own rows plus those of every tenant below whose links have *detection aggregation* on at every hop: `GET /api/offenses` and `/counts`, `/api/siem/alerts` and `/stats/summary`, `/api/cases` and `/stats/summary`, `/api/dashboard/metrics`, `/api/dashboard-stats`, `/api/system-status`, `/api/soc-command-center/overview`, and `POST /api/logs/ai-search` (which becomes a sweep over the set). Every row carries `tenantId` and `tenantName`; `?scopeTenant=<id>` narrows a list to one tenant of the set. A by-id route for a row in the set binds the request to that row's tenant with the access its links give. The header is `403` with a stable `error` code — never silently narrowed — when switched into a child, for an API key, or for a tenant with nothing aggregating to it. `GET /api/tenant-hierarchy/aggregation-scope` says what the set is. Details: [docs/API.md → Detection aggregation](API.md#detection-aggregation-the-aggregated-tenant-view).

#### Superadmin tenant scope

Superadmins operate across tenants. For consistency, both the **log-source
listing** (`GET /api/siem/log-sources`), **single-source read**
(`GET /api/siem/log-sources/:id`), and **log search** (`GET /api/siem/logs`)
span **all tenants** by default for a superadmin; an explicit `?tenantId=<id>`
narrows any of them to one tenant. Regular users are always locked to their own
tenant regardless of query parameters.

---

### Log Ingestion

#### Ingest API (`/api/siem/logs/...`, `/api/logs/...`)

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/siem/logs/ingest` | Ingest a single structured log event |
| `POST` | `/api/siem/logs/ingest/batch` | Ingest batch `{"logs":[...]}` (up to 10 MB) |
| `POST` | `/api/fluentbit/logs/:agentId` | Receive Fluent Bit records (json / json_lines / json_stream, max 10,000 per request); `503` + `Retry-After` if any record was not retained, so the shipper retries |
| `POST` | `/api/bindplane/logs/:agentId` | Receive BindPlane log file upload |
| `POST` | `/api/agents/logs` | Generic agent log push; `503` + `Retry-After` if any event was not retained, so the agent keeps and re-sends the batch (re-sends never duplicate stored rows — see [docs/API.md](API.md#http-bulk-ingestion-fluent-bit-filebeat-vector-custom-scripts)) |
| `GET` | `/api/siem/logs` | List logs (params: `level`, `source`, `startDate`, `endDate`, `limit`, `offset`) |
| `GET` | `/api/security-logs` | Search security logs with filtering |
| `GET` | `/api/logs/management` | Log source management overview |
| `GET` | `/api/logs/analytics` | Volume, category, and source analytics |
| `GET` | `/api/logs/statistics` | Ingestion rate and health statistics of the server's own log files (superadmin — one directory for every tenant) |
| `GET` | `/api/logs/health` | Log pipeline health status (superadmin) |
| `GET` | `/api/logs/disk-usage` | Current log disk usage of the host (superadmin) |
| `GET` | `/api/logs/export` | Export logs as CSV or JSON (params: `format`, `startDate`, `endDate`) |
| `POST` | `/api/logs/archive` | Archive logs older than cutoff to cold storage (superadmin) |
| `POST` | `/api/logs/cleanup` | Delete the server's own log files past retention (superadmin — they hold every tenant's audit and security events; `/api/logs/emergency-cleanup` likewise) |
| `POST` | `/api/logs/verify-integrity` | Verify log integrity hashes (superadmin) |
| `POST` | `/api/logs/ai-search` | Natural language log search `{"query":"failed logins last hour"}` |

**Single log ingest example:**
```bash
curl -X POST /api/siem/logs/ingest \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{
    "source": "firewall-01",
    "message": "Blocked connection from 1.2.3.4 to port 22",
    "level": "warning",
    "category": "network",
    "timestamp": "2026-05-11T12:00:00Z",
    "sourceIp": "1.2.3.4",
    "destPort": 22
  }'
```

**Batch ingest example:**
```bash
curl -X POST /api/siem/logs/ingest/batch \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"logs":[
    {"source":"web-01","message":"GET /admin HTTP/1.1 401","level":"warning"},
    {"source":"web-01","message":"GET /admin HTTP/1.1 401","level":"warning"},
    {"source":"web-01","message":"GET /admin HTTP/1.1 401","level":"warning"}
  ]}'
```

Each entry is the same structured record `/api/siem/logs/ingest` takes, and it is read the
same way, through ExNorm: nested ECS objects (`source.ip`, `source.port`, `user.name`,
`host.name`) and every declared spelling (`src_ip`, `dst_port`, `username`) land in the typed
columns and in the normalized document, the record's own value wins over what the text parser
finds in `message`, and `raw`, when an entry carries one, is the line the parser reads.
The same holds on every receiver — Beats, HEC, OTLP, the agent, the OCSF importer and the
cloud pollers: a record's own fields win their columns, the parser fills what the record left
empty, and a shipper's or poster's own address is only a fallback behind both.

> **Paused / disabled sources.** Ingestion against a disabled log source is
> rejected with **HTTP 503** (`Log source is disabled`). This is expected,
> in-band control flow — it's recorded at `warn` level (service `http`), **not**
> as an application error with a stack trace, so pausing a source doesn't look
> like a crash in the logs. Genuine 5xx faults are still logged at `error`.

#### ExQL — ExSIEM Query Language v3.3 (`/api/exql/...`)

ExQL is ExSIEM's security query language designed to be **easier than SQL, KQL, SPL, or AQL**. You type what you're looking for in plain English — no schema knowledge, no table names, no `SELECT/FROM/WHERE` boilerplate. Queries are pipe-based and compile to parameterized SQL with full tenant isolation.

**Basic structure:**
```
<source> [shortcuts] [time] | pipe1 | pipe2 | ...
```

**Examples:**
```
ssh last 24h | count by user | head 10
lateral user:admin last 7d | count by sourceIp
bruteforce crit: | where sourceIp != "10.0.0.1" | timeline
aws cve:CVE-2021-44228 since:2024-01-01 | count by sourceIp
```

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/exql/execute` | Execute an ExQL query. A body `timeRange` applies only when the query states no window of its own |
| `GET`  | `/api/exql/syntax`  | Full syntax reference, all examples, pipe docs |
| `POST` | `/api/logs/exql`    | Run ExQL in log context (alias) |
| `GET` | `/api/logs/evidence/:id` | The retained raw and normalized documents of one event, fetched when it is opened; `at=<the event's timestamp>` bounds the archive read. Answers `state`: `retained`, `not_retained`, `not_found` or `unavailable` (analyst and up) |

For the full write-up — every source, pipe, operator, stats function, field alias,
and gotcha, with worked examples by use case — see
**[docs/EXQL_REFERENCE.md](EXQL_REFERENCE.md)**. `GET /api/exql/syntax` stays
the authoritative, live grammar; the reference doc defers to it if the two ever
disagree.

---

##### Log Virtual Sources

Type any of these as the **first word** to filter logs by category — no table name needed:

**Protocols & Services**

| Keyword | What it matches |
|---|---|
| `auth` | Login attempts, MFA, PAM, SSO, LDAP auth |
| `ssh` | SSH / SFTP connections and tunneling |
| `rdp` | Remote Desktop Protocol sessions |
| `smb` | SMB / CIFS file share events |
| `ftp` | FTP transfer events |
| `telnet` | Telnet connections (insecure protocol) |
| `dns` | DNS queries, responses, NXDOMAIN |
| `dhcp` | DHCP lease grants and requests |
| `ntp` | NTP synchronization events |
| `ldap` | LDAP / Active Directory queries |
| `kerberos` | Kerberos ticket events (golden/silver ticket) |
| `saml` | SAML / SSO federation events |
| `oauth` | OAuth / OIDC token events |

**Network & Infrastructure**

| Keyword | What it matches |
|---|---|
| `firewall` | Firewall allow/block/drop events |
| `web` or `proxy` | HTTP proxy, Nginx, Apache, Squid |
| `waf` | Web Application Firewall events |
| `vpn` | VPN connection events (OpenVPN, WireGuard, AnyConnect) |
| `netflow` or `flow` | NetFlow / IPFIX / sFlow network flow data |
| `cdn` | CDN events (Cloudflare, Akamai, Fastly) |
| `api` | API gateway events (Kong, Apigee, AWS API GW) |
| `tor` | Tor exit node / onion routing traffic |

**Endpoint & OS**

| Keyword | What it matches |
|---|---|
| `endpoint` or `edr` | EDR events (CrowdStrike, Defender, Carbon Black) |
| `winlog` or `windows` | Windows Event Log (Security, System, Application) |
| `sysmon` | Sysmon process/network/file events |
| `linux` or `syslog` | Linux syslog, auditd, journald, systemd |
| `powershell` | PowerShell execution and script block logs |
| `registry` | Windows Registry modification events |
| `wmi` | WMI execution logs |
| `scheduled_tasks` or `cron` | Task Scheduler / cron job events |
| `osquery` | OSQuery endpoint telemetry |

**Cloud Platforms**

| Keyword | What it matches |
|---|---|
| `cloud` | Any cloud provider event |
| `aws` or `cloudtrail` | AWS CloudTrail, S3, EC2, IAM events |
| `azure` or `azuread` | Azure Activity Log, Entra ID, Defender |
| `gcp` | Google Cloud Platform audit logs |
| `o365` or `office365` | Microsoft 365, Exchange, SharePoint, Teams |
| `gsuite` or `workspace` | Google Workspace, Gmail, Drive |
| `storage` | Cloud storage — S3, Azure Blob, GCS buckets |
| `serverless` | Lambda, Cloud Functions, Azure Functions |
| `secrets` | Secrets managers — Vault, AWS SM, HSM |

**Security Operations**

| Keyword | What it matches |
|---|---|
| `malware` | AV/EDR detections, infection events |
| `intrusion` or `ids` or `ips` | IDS/IPS alerts (Snort, Suricata, Zeek) |
| `phishing` | Phishing/spear-phishing events |
| `dlp` | Data Loss Prevention policy events |
| `vuln` or `vulnerability` | Vulnerability scanner results (Nessus, Qualys, Tenable) |
| `anomalies` or `ueba` | UEBA behavioral anomaly events |
| `honeypot` or `canary` | Honeypot / deception system alerts |
| `pentest` | Penetration testing / red team activity |
| `insider` | Insider threat behavioral indicators |

**Threat Categories** *(match directly by attack type)*

| Keyword | What it matches |
|---|---|
| `threats` | High-severity / high-threat-score events |
| `blocked` or `denied` | Any blocked/denied/dropped events across all sources |
| `failed` or `failures` | Failed actions, error-level events |
| `bruteforce` or `spray` | Brute force and password spray events |
| `lateral` | Lateral movement — pass-the-hash, pivoting |
| `exfil` or `exfiltration` | Data exfiltration and egress anomalies |
| `c2` or `beacon` | Command & control / beaconing traffic |
| `ransomware` | Ransomware indicators — encryption, ransom notes |
| `exploit` | Exploitation attempts — overflow, shellcode |
| `zeroday` or `0day` | Zero-day / unpatched vulnerability exploitation |
| `scanning` or `recon` | Port scanning and reconnaissance (nmap, masscan) |
| `spam` | Spam and bulk mail events |
| `cryptominer` or `miner` | Cryptocurrency miner / cryptojacking |
| `backdoor` or `rat` | Backdoor, RAT, and remote access trojan events |

**Identity & Access**

| Keyword | What it matches |
|---|---|
| `iam` | Identity and access management events |
| `privileged` or `sudo` | Privileged access — sudo, runas, UAC elevation |
| `admin` | Administrator and root account activity |
| `audit` | Audit log events — compliance, change tracking |

**Other Sources**

| Keyword | What it matches |
|---|---|
| `database` or `db` | Database events (MySQL, Postgres, Oracle, MSSQL) |
| `email` | Email server events (SMTP, Exchange, Postfix) |
| `container` or `k8s` | Container / Kubernetes events |
| `application` or `app_logs` | Application server events |
| `compliance` | Compliance events — PCI, HIPAA, GDPR, SOX |
| `mobile` or `mdm` | MDM / mobile device events |
| `ot` or `scada` | OT / ICS / SCADA industrial control systems |
| `devops` | DevOps / CI-CD events (GitHub, Jenkins, GitLab) |
| `chat` | Collaboration events (Slack, Teams, Discord) |
| `backup` | Backup and restore events (Veeam, Commvault) |
| `supply_chain` or `vendor` | Supply chain / third-party vendor events |
| `helpdesk` | Helpdesk / ticketing (ServiceNow, Jira, Zendesk) |

**Structured Data Sources** *(separate tables)*

| Keyword | Table | Notes |
|---|---|---|
| `alerts` | `alerts` | SIEM alert records |
| `offenses` | `offenses` | Offense / case records |
| `blade:anomalies` | `ueba_anomalies` | UEBA behavioral anomalies |
| `blade:profiles` | `ueba_user_profiles` | UEBA user risk profiles |
| `iocs` | `ioc_entries` | IOC / threat intelligence |
| `assets` / `network` | `network_assets` | Asset inventory |
| `rules` / `correlations` | `correlation_rules` | Detection rules |
| `users` | `users` | User accounts (credentials never returned) |
| `playbooks` | `soar_playbooks` | SOAR automation playbooks |
| `agents` | `agents` | Log collection agents |
| `tenants` | `tenants` | Tenant records — analysts see own tenant, superadmins can search all |

---

##### Field Shortcuts

Add these **anywhere** in your query — no colon-free syntax needed:

**IP & Network**
```
ip:1.2.3.4            match sourceIp OR destinationIp (either direction)
src:1.2.3.4           source IP only
dst:1.2.3.4           destination IP only
net:10.0.0.0/24       CIDR range on source or destination
hour:22-6             time of day (wraps midnight); hour:business / hour:off use the tenant's SLA hours
day:weekend           day of the week: day:mon-fri, day:sat,sun, day:weekday, day:business
tz:America/New_York   the clock hour: and day: are read on (default: the tenant's SLA zone, else UTC)
```

**Identity**
```
user:john             filter by user/username (partial match)
host:server01         filter by hostname or source name
agent:agent-name      filter by collecting agent
sensor:sensor-name    filter by sensor or log source
org:finance           filter by department/org unit
```

**Content**
```
domain:evil.com       domain name in source or message
email:user@corp.com   email address in user or message
process:cmd.exe       process name in message
file:malware.exe      filename in message
cmd:whoami            command line string in message
url:/admin            URL or path in message
hash:abc123...        MD5 / SHA256 file hash in message
```

**Threat Intel**
```
cve:CVE-2021-44228    CVE identifier in message
ttp:T1059             MITRE ATT&CK technique ID
technique:T1059       MITRE technique (alias for ttp:)
tactic:TA0003         MITRE tactic ID
mitre:T1059           any MITRE ID — tactic or technique
actor:APT28           threat actor name in message
sig:sigma-rule-id     Sigma rule ID
family:mirai          malware family name
verdict:malicious     verdict/classification field
```

**Network Details**
```
port:443              destination port
proto:tcp             protocol filter
asn:AS15169           ASN number in message
country:CN            country in message
```

**Severity & Status** *(standalone — no value needed)*
```
crit:     severity = critical
high:     severity = high
med:      severity = medium
low:      severity = low
warn:     level = warning
error:    level = error
info:     level = informational
```

**Action Filters** *(standalone)*
```
blocked:   action = block/deny/drop
allowed:   action = allow/permit
denied:    action = deny
failed:    action = fail
success:   action = success
```

**HTTP**
```
status:404            HTTP response status code
method:POST           HTTP request method
```

**Risk & Score**
```
score:>80             threatScore filter (supports > < >= <= =)
os:windows            operating system in message
app:nginx             application name in source field
tag:suspicious        category or message tag
```

**Date Shortcuts**
```
since:2024-01-01      events on or after this date
before:2024-12-31     events before this date
tenant:Acme Corp      switch to tenants source, filter by tenant name (analysts: own tenant only)
```

**Time Ranges**
```
last 1h / last 24h / last 7d / last 30d
last week / last month / last quarter / last year
today / yesterday
this week / this month / this year
```

---

##### Pipes

Pipes transform results after the initial query. Chain as many as you need with `|`.

**Filtering**

| Pipe | Syntax | Description |
|---|---|---|
| `where` | `where field op value` | Filter rows — ops: `=` `!=` `>` `<` `>=` `<=` `contains` `not_contains` `starts_with` `ends_with` `regex` `not_regex` `in` `in_referenceset` `not_in_referenceset` `between X and Y` `is_null` `is_not_null` |
| `search` | `search "keyword"` | Full-text search on message field |
| `dedup` | `dedup field` | Remove duplicate rows by field value |

**Aggregation**

| Pipe | Syntax | Description |
|---|---|---|
| `count` | `count by field` | Count rows grouped by field |
| `top` | `top N field` | Most frequent N values |
| `rare` | `rare N field` | Rarest N values (opposite of top) |
| `stats` | `stats fn(field) by group` | Single aggregate per group |
| `multistats` | `multistats count, avg(score) by source, category` | Multiple aggregates, multiple group keys |
| `eventstats` | `eventstats avg(field) as name by group` | Compute aggregate and append to every row |
| `streamstats` | `streamstats count(field) as name by group` | Running statistic appended to each row |
| `timechart` | `timechart span=1h count [by field]`, `timechart span=1h avg(bytes)` | Time-bucketed count, or sum/avg/min/max of a field |

**Stat functions for `stats` / `multistats`:** `count` `avg` `sum` `min` `max` `distinct` `dc` `stddev` `variance` `range` `median` `p50` `p90` `p95` `p99` `values` `list` `first` `last` `mode` `sumsq`

**Sorting & Limiting**

| Pipe | Syntax | Description |
|---|---|---|
| `sort` | `sort field [asc\|desc]` | Sort by one field |
| `multisort` | `multisort field1 desc, field2 asc` | Sort by multiple fields |
| `head` / `limit` | `head N` | First N rows |
| `tail` | `tail N` | Last N rows |
| `sample` | `sample N` | Random N rows |
| `timeline` | `timeline` | Sort by timestamp descending |

**Field Operations**

| Pipe | Syntax | Description |
|---|---|---|
| `eval` | `eval name=expression` | Compute field — supports `if()` `case()` `cidrmatch()` math, string ops |
| `rename` | `rename old as new` | Rename a column |
| `table` | `table f1,f2,f3` | Keep only specified fields |
| `fields` | `fields f1,f2` or `fields - f1 f2` | Include or exclude fields |
| `fillnull` | `fillnull value=X` | Replace nulls with X |
| `replace` | `replace field pattern="re" with="val"` | Regex replacement in a field |
| `coalesce` | `coalesce f1 f2 f3 as result` | First non-null value across fields |
| `concatv` | `concatv f1 f2 as result sep=" "` | Concatenate field values |
| `split` | `split field delim="," as parts` | Split string into array |
| `len` | `len field as name` | String length of a field |
| `bin` / `bucket` | `bin field span=10 as range` | Bucket numeric field into equal-width bins |

**Extraction & Transform**

| Pipe | Syntax | Description |
|---|---|---|
| `extract` | `extract "regex" from field as name` | Regex capture group → new field |
| `rex` | `rex "(?P<name>pattern)" from field` | Named capture groups (`(?P<name>…)` syntax) |
| `urldecode` | `urldecode field as name` | URL-decode a field |
| `base64decode` | `base64decode field as name` | Base64-decode a field |

**Analytics**

| Pipe | Syntax | Description |
|---|---|---|
| `delta` | `delta field as name` | Difference between consecutive rows |
| `accum` | `accum field as name` | Running total across rows |
| `addtotals` | `addtotals [col=totalName]` | Append a totals row |
| `transpose` | `transpose [header_field=field]` | Pivot rows to columns |
| `mvexpand` | `mvexpand field` | Expand JSON array field to one row per element |
| `risk` | `risk score=0.7 severity=0.3 as risk_score` | Weighted composite risk score |
| `transaction` | `transaction by field [maxspan=5m] [maxevents=100]` | Group consecutive events into sessions |
| `sequence` | `sequence [field=value] [field2=val2]` | Find ordered event patterns |
| `makeresults` | `makeresults count=N` | Generate N test rows |

**Enrichment**

| Pipe | Syntax | Description |
|---|---|---|
| `ioclookup` | `ioclookup field` | Enrich field value against IOC database |
| `lookup` | `lookup iocs\|assets on field [as prefix]` | Join field against iocs or assets table |
| `join` | `join on field [keep f1,f2]` | Enrich rows by matching a common key |
| `enrich` | `enrich` | Enrich IPs/users via BLADE + IOC DB |

**Output**

| Pipe | Syntax | Description |
|---|---|---|
| `format` | `format json\|csv\|table` | Output format hint |
| `timechart` | `timechart span=15m count by source`, `timechart span=1h sum(bytes)` | Time-bucketed chart data: a count, or sum/avg/min/max of a field |

---

##### Eval Expressions

The `eval` pipe supports a full expression language — all the power, none of the complexity:

```bash
# If/else
eval risk = if(threatScore > 80, "critical", if(threatScore > 50, "high", "low"))

# Case statement
eval score = case(level = "critical", 100, level = "high", 75, level = "medium", 50, true(), 10)

# Math
eval combined = (threatScore * 0.7) + (riskScore * 0.3)

# String concatenation (dot operator)
eval label = upper(user) . " [" . source . "]"

# IP range check
eval is_internal = cidrmatch("10.0.0.0/8", sourceIp)

# Time functions
eval age_mins = age_minutes(timestamp)
eval event_date = strftime("%Y-%m-%d", timestamp)
```

**Available functions:** `if()` `case()` `coalesce()` `isnull()` `isnotnull()` · `upper()` `lower()` `trim()` `len()` `substr()` `replace()` `split()` `concat()` · `tonumber()` `tostring()` `typeof()` · `abs()` `round()` `floor()` `ceil()` `sqrt()` `pow()` `log()` `min()` `max()` `mod()` `clamp()` · `cidrmatch()` `ip_to_int()` `is_private_ip()` · `now()` `age()` `age_minutes()` `age_hours()` `age_days()` `strftime()` `dateadd()` `datediff()` · `match()` `like()` · `mvcount()` `mvindex()` `mvjoin()` `mvappend()` `mvdedup()` `mvsort()` · `md5()` `sha256()` `urldecode()` `base64decode()`

---

##### Operators

| Operator | Description |
|---|---|
| `=` `!=` | Exact match / not equal |
| `>` `<` `>=` `<=` | Numeric or date comparison |
| `contains` | Case-insensitive substring match |
| `not_contains` | Does not contain substring |
| `starts_with` | Starts with prefix |
| `ends_with` | Ends with suffix |
| `regex` | Case-insensitive regex match |
| `not_regex` | Does not match regex |
| `in` | Match any in comma-separated list |
| `in_referenceset "Set name"` | Value is a member of one of this tenant's **reference sets** (exact, case-insensitive; read live). Works in the base query (`logs sourceIp in_referenceset "Known scanners" last 24h`) and in `where`. Logs source only; an unknown set name is refused with the names that exist, never an empty result |
| `not_in_referenceset "Set name"` | Value is not in the set (a missing field counts as not in it). Over the ClickHouse / cold tiers both operators run as a residual filter in Node after the page is fetched |
| `between X and Y` | Inclusive range |
| `is_null` | Field is null or missing |
| `is_not_null` | Field has a non-null value |
| `OR` / `AND` | Keyword boolean logic (`ssh OR rdp last 24h`) |

---

##### ExQL Quick Reference by Use Case

**Threat Hunting**
```bash
# Brute force attempts in last hour
bruteforce last 1h | count by sourceIp | head 10

# Lateral movement by admin users
lateral user:admin last 7d | count by sourceIp | sort count desc

# C2 beaconing — high-frequency external connections
c2 last 24h | transaction by sourceIp maxspan=1h | where _tx_count > 50 | head 10

# Tor exit node traffic
tor last 24h | timeline

# Ransomware indicators
ransomware last 7d | count by hostname | sort count desc

# Log4Shell exploitation
cve:CVE-2021-44228 last 30d | count by sourceIp | head 10

# PowerShell encoded command execution
powershell last 24h | where message contains "EncodedCommand" | table timestamp,sourceIp,user,message

# Pass-the-hash lateral movement
lateral last 24h | where message contains "NTLM" | count by user | head 10
```

**Authentication & Identity**
```bash
# Failed logins — brute force candidates
auth failed: last 1h | count by sourceIp | where count > 10 | head 20

# Successful logins after many failures (brute force success)
auth last 24h | sequence [action=fail] [action=fail] [action=success]

# Admin account activity outside business hours
admin last 24h | where message contains "logon" | table timestamp,user,sourceIp,message

# Kerberoasting indicators
kerberos last 24h | where message contains "TGS" | count by user | head 10

# MFA bypass attempts
saml last 24h | where message contains "bypass" OR message contains "step-up" | timeline

# Privileged escalation events
privileged last 24h | count by user | sort count desc | head 20

# Service accounts logging in interactively
auth user:svc_ last 24h | where action = success | table timestamp,user,sourceIp
```

**Network & Firewall**
```bash
# Top blocked source IPs
blocked: last 24h | count by sourceIp | head 20

# Port scanning detection
scanning last 1h | count by sourceIp | sort count desc | head 10

# Suspicious DNS — long subdomain chains (DGA / DNS tunnel)
dns last 24h | where len(message) > 200 | count by sourceIp | head 10

# Outbound traffic to unusual ports
firewall last 6h | where action = allow | where port != 80 | where port != 443 | count by port | sort count desc | head 20

# Internal-to-internal SMB — lateral movement path
smb last 24h | count by sourceIp | head 20

# Large data transfers — exfiltration candidates
exfil last 24h | sort bytes desc | head 20

# RDP from unexpected source
rdp last 24h | where sourceIp != "10.0.0.0/8" | count by sourceIp | head 10
```

**Cloud Security**
```bash
# AWS IAM privilege escalation
aws last 24h | where message contains "iam" | where message contains "Policy" | count by user | head 10

# Azure AD impossible travel
azure last 24h | where message contains "signin" | count by user | head 20

# S3 bucket public access changes
storage last 7d | where message contains "public" | timeline

# GCP service account key creation
gcp last 7d | where message contains "ServiceAccount" | where message contains "create" | table timestamp,user,message

# O365 forwarding rule creation (email exfil setup)
o365 last 30d | where message contains "ForwardingRule" OR message contains "InboxRule" | table timestamp,user,message
```

**Windows & Endpoint**
```bash
# Suspicious scheduled task creation
scheduled_tasks last 24h | where message contains "Create" | table timestamp,sourceIp,user,message

# Registry run key persistence
registry last 24h | where message contains "Run" | where message contains "HKLM" | timeline

# WMI abuse for lateral movement
wmi last 24h | count by sourceIp | sort count desc | head 10

# Sysmon process injection (common technique)
sysmon last 24h | where message contains "CreateRemoteThread" | table timestamp,sourceIp,user,message

# Cobalt Strike named pipe indicators
winlog last 24h | where message contains "postex" OR message contains "metsvc" | timeline

# Living off the land — LOLBins
endpoint last 24h | where message contains "certutil" OR message contains "bitsadmin" | count by user
```

**Vulnerability & Compliance**
```bash
# Critical CVEs in your environment
vuln last 30d | where message contains "critical" | count by sourceIp | head 20

# Log4Shell across all sources
cve:CVE-2021-44228 last 90d | count by sourceIp | sort count desc

# PCI compliance events
compliance last 7d | where message contains "PCI" | count by source | head 10

# Unpatched critical systems
assets | where criticality = high | where operatingSystem contains "Windows Server 2008" | table name,ipAddress,lastSeen
```

**User Behavior Analytics**
```bash
# High-risk users
blade:profiles | where riskLevel = critical | sort riskScore desc | head 10

# Users accessing after-hours
auth last 24h | eval hour = strftime("%H", timestamp) | where hour < "08" OR hour > "18" | count by user | head 10

# Accounts with no MFA
users | where mfaEnabled = false | table email,role,lastLoginAt

# Inactive admin accounts (not logged in for 30+ days)
users | where role = admin | where lastLoginAt < "2024-01-01" | table email,lastLoginAt

# Insider threat — large file access
dlp last 7d | where bytes:>10000000 | count by user | sort count desc | head 10
```

**Incident Response**
```bash
# All activity from a suspect IP
ip:192.168.1.100 last 7d | sort timestamp asc | table timestamp,source,level,action,message

# Session reconstruction for a user
auth user:john.doe last 24h | transaction by user maxspan=1h | sort _tx_count desc

# MITRE ATT&CK coverage — T1059 (command execution)
ttp:T1059 last 30d | count by user | sort count desc

# Kill chain — recon → exploit → lateral
last 24h | sequence [category=recon] [category=exploit] [category=lateral]

# Alert enrichment with IOC lookup
alerts last 24h | ioclookup sourceIp | where ioc_threatLevel = critical | timeline

# Evidence timeline for a specific offense
offense:1042 last 30d | sort timestamp asc | table timestamp,source,user,sourceIp,message
```

**Analytics & Reporting**
```bash
# Threat score distribution by source
logs last 24h | bin threatScore span=10 as score_range | count by score_range | sort score_range asc

# Event volume heatmap by hour
logs last 7d | eval hour = strftime("%H", timestamp) | count by hour | sort hour asc

# Top talkers with IOC enrichment
firewall last 24h | count by sourceIp | head 50 | ioclookup sourceIp

# Composite risk score
blade:profiles | risk riskScore=0.6 anomalyCount=0.4 as composite | sort composite desc | head 10

# Multi-dimensional event breakdown
logs last 24h | multistats count, avg(threatScore), max(threatScore) by source, category | sort count desc | head 20

# Weekly comparison
logs | where timestamp between "2024-01-01" and "2024-01-07" | count by level
```

---

**API request:**
```bash
curl -X POST /api/exql/execute \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"query": "bruteforce last 1h | count by sourceIp | head 20"}'
```

`totalCount` is exact on the hot tier by default. Add `"boundedCount": true` to let
the count stop at `EXQL_CH_TOTAL_CAP` matches (100,000) — the response then carries
`plan.totalCountIsLowerBound` and the number means "at least". The Query screen
sends it; a broad search no longer waits for every match to be counted.

---

### Log Simulator (`/api/log-simulator`)

Synthetic logs through the server's own syslog listener (TCP, loopback) — the
GUI for `./generate_seclogs`. Admin only; `start` also requires being an admin
of the tenant an unmatched syslog sender is filed in (or a superadmin).

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/log-simulator` | Log families, campaigns, limits, the current or last run, and whether you may start one |
| `POST` | `/api/log-simulator/start` | Start a run: `{"mode":"live","eps":20,"durationSec":3600}` or `{"mode":"backfill","days":7,"events":20000,"campaignCount":40}`; optional `families`, `campaigns`, `iocs`, `iocRate`, `seed`. 409 while one runs |
| `POST` | `/api/log-simulator/stop` | Stop the current run |

---

### Certificates (`/api/certificates`)

System → Certificates: the internal CA, the HTTPS certificate, and the
certificate Windows installers are signed with. Superadmin only; no route
returns a private key. See [CONFIGURATION.md → Certificates and installer signing](CONFIGURATION.md#certificates-and-installer-signing).

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/certificates` | The internal CA, the installed HTTPS certificate, any pending signing request, the code-signing certificate and whether signing is active, and suggested hostnames |
| `POST` | `/api/certificates/internal-ca` | Create the internal CA: `{"organisation":"Acme"}`; 409 when one exists unless `"replace":true` |
| `GET` | `/api/certificates/internal-ca.crt` | Download the CA certificate (PEM) for Group Policy, Intune or `Import-Certificate` |
| `POST` | `/api/certificates/https/issue` | Issue an HTTPS certificate from the internal CA for `{"hostnames":[…]}` and install it |
| `POST` | `/api/certificates/https/csr` | Generate a key and signing request for `{"hostnames":[…]}`; the key stays on the server |
| `DELETE` | `/api/certificates/https/csr` | Discard the pending signing request and its key |
| `POST` | `/api/certificates/https/acme` | Get a publicly trusted certificate from Let's Encrypt (or another ACME CA) and install it: `{"hostnames":[…], "agreeTos":true, "email":…, "directory":"letsencrypt"\|"letsencrypt-staging"\|"custom", "directoryUrl":…}`. DNS names only. Renewed automatically while it is the certificate being served. From a self-signed certificate it answers `{"needsConfirmation":true,…}` before anything is ordered |
| `DELETE` | `/api/certificates/https/acme` | Stop renewing; the installed certificate stays until it expires or is replaced |
| `GET` | `/.well-known/acme-challenge/:token` | **Unauthenticated** — the HTTP-01 answer the certificate authority fetches while an order is open; 404 otherwise |
| `POST` | `/api/certificates/https/install` | Install `{"cert":…, "key":…}` — `key` may be omitted for a certificate signed from the pending request. A change of root answers `{"needsConfirmation":true,"warning":…}` until resent with `"confirmRootChange":true` |
| `POST` | `/api/certificates/code-signing/issue` | Issue a code-signing certificate from the internal CA and start signing installers |
| `POST` | `/api/certificates/code-signing/upload` | Use your own: `{"pfxBase64":…, "password":…}` |
| `DELETE` | `/api/certificates/code-signing` | Stop signing installers |

---

### Alerts & Offenses

#### Alerts (`/api/siem/alerts/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/siem/alerts` | List alerts (params: `status`, `severity`, `assignee`, `page`, `limit`) |
| `GET` | `/api/siem/alerts/stats/summary` | Alert count breakdown by severity and status |
| `GET` | `/api/siem/alerts/sla/metrics` | SLA compliance metrics |
| `GET` | `/api/siem/alerts/sla/breaches` | Alerts that have breached SLA thresholds |
| `GET` | `/api/siem/alerts/:id` | Get alert details |
| `PATCH` | `/api/siem/alerts/:id` | Update alert (status, assignee, notes) |
| `POST` | `/api/siem/alerts/:id/acknowledge` | Acknowledge alert |
| `POST` | `/api/siem/alerts/:id/resolve` | Resolve alert `{"resolution":"notes"}` |
| `POST` | `/api/siem/alerts/:id/escalate` | Escalate alert to a full offense |
| `GET` | `/api/siem/alerts/:id/notes` | Get alert notes |
| `POST` | `/api/alerts/bulk/acknowledge` | Bulk acknowledge `{"ids":[...]}` |
| `POST` | `/api/alerts/bulk/close` | Bulk close alerts `{"ids":[...]}` |
| `POST` | `/api/alerts/bulk/escalate` | Bulk escalate alerts to offenses |

#### Offenses (`/api/offenses/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/offenses` | List offenses (params: `status`, `severity`, `assignee`, `page`, `limit`) |
| `POST` | `/api/offenses` | Manually create offense `{"title","severity","description"}` |
| `GET` | `/api/offenses/:id` | Get full offense details |
| `PATCH` | `/api/offenses/:id` | Update offense status, assignee, or priority |
| `GET` | `/api/offenses/:id/logs` | Correlated log events for this offense |
| `GET` | `/api/offenses/:offenseId/notes` | Notes on offense |
| `POST` | `/api/offenses/:offenseId/notes` | Add note `{"content","isInternal"}` |
| `GET` | `/api/offenses/:offenseId/activities` | Full activity timeline |
| `GET` | `/api/offenses/:offenseId/artifacts` | Artifacts (IOCs, files) linked to offense |
| `GET` | `/api/offenses/:offenseId/attachments` | File attachments |
| `POST` | `/api/offenses/:offenseId/ai-summary` | AI-generated offense summary and recommendations (`generatedBy` says model or template) |
| `GET` | `/api/offenses/:id/timeline` | Chronological event timeline |
| `GET` | `/api/offenses/:id/export` | Export offense as PDF or JSON |
| `POST` | `/api/offenses/bulk/close` | Bulk close offenses `{"ids":[...],"reason":"..."}` |
| `POST` | `/api/offenses/bulk/update` | Bulk update status or assignee |

**Get open critical offenses:**
```bash
curl "/api/offenses?status=open&severity=critical&limit=25" \
  -H "X-API-Key: exs_xxx"
```

---

### Indicators of Compromise (IOCs)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/iocs` | List IOCs (params: `type`, `severity`, `search`, `page`, `limit`) |
| `POST` | `/api/iocs` | Create IOC `{"value","type":"ip\|domain\|hash\|url","severity","description"}` |
| `GET` | `/api/iocs/:id` | Get IOC details |
| `PATCH` | `/api/iocs/:id` | Update IOC |
| `DELETE` | `/api/iocs/:id` | Delete IOC |
| `POST` | `/api/iocs/:iocId/enrich-misp` | Enrich IOC via connected MISP instance |
| `POST` | `/api/iocs/bulk/import` | Bulk import IOCs `{"iocs":[...]}` |
| `POST` | `/api/iocs/quick-import` | Quick import from plain text (IPs, domains, SHA256 hashes) |
| `GET` | `/api/iocs/export` | Export IOCs as CSV or STIX 2.1 (param: `format=stix`) |

**Quick import example — paste a list of IPs:**
```bash
curl -X POST /api/iocs/quick-import \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"text":"1.2.3.4\n5.6.7.8\nevil.example.com","severity":"high","source":"threat-intel-feed"}'
```

---

### AI Analyst & Insights

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/insights` | List AI-generated security insights |
| `POST` | `/api/ai-analyst/investigate` | Ask AI to investigate an offense, IOC, or log pattern `{"type","id","question"}` |
| `GET` | `/api/ai-analyst/actions` | List available AI analyst actions |
| `POST` | `/api/ai-agent/runs` | Spawn an autonomous agent on the model assigned to `agent_run` `{"goal","tools","grantedActions","limits","instructions"}`; grants are bounded by your role and verified per call |
| `POST` | `/api/mcp` | ExSIEM as an MCP server (Streamable HTTP, JSON-RPC 2.0): the investigator's actions as tools for an external AI client holding an API key, plus `exsiem_agent_run` and `exsiem_rate_run`; side-effecting tools only with `EXSIEM_MCP_SIDE_EFFECTS=on` and an admin key. `GET`/`DELETE` answer 405 |
| `POST` | `/api/ai/harness/feedback` | Rate an AI decision `{"rating","notes"}` with either `inferenceEventId` or `subjectType` (`agent_run`\|`ai_triage`\|`ai_investigate`) + `subjectId` |
| `GET` | `/api/ai/harness/feedback/by-subject` | The tenant's ratings of given runs or steps `?type=ai_triage&id=<executionId>:<stepIndex>,…` |
| `GET` | `/api/ai-models` | List configured AI model endpoints |
| `POST` | `/api/ai-models` | Add AI model `{"name","provider","baseUrl","apiKey","model"}` |
| `GET` | `/api/ai-models/:id` | Get AI model config |
| `PATCH` | `/api/ai-models/:id` | Update AI model configuration |
| `DELETE` | `/api/ai-models/:id` | Remove AI model |
| `POST` | `/api/ai-models/:id/test` | Test AI model connectivity and response |
| `GET` | `/api/ai-model-status` | Health status of all configured AI models |
| `POST` | `/api/ai/models/install` | Pull a catalogued model into the local AI service `{"tag"}`; answers 202 with a job (superadmin) |
| `GET` | `/api/ai/models/install/:id` | Progress of one install. `done` = downloaded and registered; `downloaded` = not registered, `registrationError` says why |
| `POST` | `/api/ai/models/install/:id/register` | Register a `downloaded` model again without downloading it again (superadmin) |
| `GET` | `/api/ai-cache-stats` | AI response cache hit/miss statistics |
| `GET` | `/api/ai/stats` | Token usage, cost, and request statistics |
| `POST` | `/api/ai/discover-local` | Auto-discover local Ollama models |
| `POST` | `/api/ai/probe-endpoint` | Manually probe an AI endpoint `{"url","apiKey","model"}` |
| `GET` | `/api/ai/network-hierarchy` | AI endpoint routing hierarchy |
| `POST` | `/api/offenses/:offenseId/ai-summary` | AI-generated offense summary |
| `GET` | `/api/logs/ai-search` | Natural language log search |

**Investigate an offense with AI:**
```bash
curl -X POST /api/ai-analyst/investigate \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"query":"What is the likely attack vector and recommended remediation?","offenseId":"off_123"}'
# The server reads `query` (or `question`) and `offenseId`; `type`/`id` are not fields and left the run unscoped.
```

---

### SOAR — Security Orchestration, Automation & Response

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/soar/playbooks` | List all SOAR playbooks |
| `POST` | `/api/soar/playbooks` | Create playbook (JSON workflow definition) |
| `GET` | `/api/soar/playbooks/:id` | Get playbook definition |
| `PATCH` | `/api/soar/playbooks/:id` | Update playbook |
| `DELETE` | `/api/soar/playbooks/:id` | Delete playbook |
| `POST` | `/api/soar/playbooks/:id/execute` | Execute playbook `{"offenseId":"...","context":{}}` |
| `GET` | `/api/soar/playbooks/:id/export` | Export playbook as portable JSON |
| `POST` | `/api/soar/playbooks/import` | Import playbook from JSON |
| `GET` | `/api/soar/templates` | List built-in playbook templates |
| `GET` | `/api/soar/executions` | List playbook execution history |
| `GET` | `/api/soar/executions/:id` | Get step-by-step execution details |
| `GET` | `/api/soar/executions/:id/detail` | The run as the Response screen shows it: each step in order with its outcome, duration, error and returned output, its configuration with secrets masked, what started it, who requested and approved it. Analyst and up |
| `GET` | `/api/soar/response-center` | Runs waiting for approval (what started each, its steps, which act on production, when it lapses, whether the caller may approve), runs in flight, the last 24 hours by outcome, alerts no playbook answered, how each action went. Analyst and up |
| `GET` | `/api/soar/protected-assets` | The tenant's protected assets — hosts, addresses or networks, accounts (analyst and up) |
| `POST` | `/api/soar/protected-assets` | Add a protected asset: `kind` (`host`, `ip`, `user`), `value`, `note` (admin) |
| `DELETE` | `/api/soar/protected-assets/:id` | Remove a protected asset (admin) |
| `POST` | `/api/soar/executions/:id/retry` | Retry a failed run from its failed step (or `fromStepId`); earlier steps that succeeded are not run again (`playbooks:execute`) |
| `POST` | `/api/soar/containments/:id/undo` | Undo a containment now through whatever applied it; `manual: true` marks a disabled account as re-enabled elsewhere (analyst and up) |
| `POST` | `/api/soar/held-actions/:id/decide` | Approve or reject a containment held because its target is protected; the requester cannot approve (analyst and up) |
| `GET` | `/api/soar/metrics` | Playbook performance and success rate metrics |
| `POST` | `/api/soar/check-triggers` | Manually trigger rule-based auto-execution check |

**Execute a playbook against an offense:**
```bash
curl -X POST /api/soar/playbooks/pb_456/execute \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"offenseId":"off_123","context":{"analyst":"john@corp.com","priority":"high"}}'
```

---

### UEBA — User & Entity Behavior Analytics

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ueba/user-profiles` | List all user behavioral profiles |
| `GET` | `/api/ueba/user-profiles/:id` | Get user behavioral baseline and risk score |
| `GET` | `/api/ueba/anomalies` | List detected behavioral anomalies |
| `PATCH` | `/api/ueba/anomalies/:id` | Update anomaly status (investigate, dismiss, escalate) |
| `GET` | `/api/ueba/risk-rules` | List UEBA scoring rules |
| `PATCH` | `/api/ueba/risk-rules/:id` | Update risk rule weight or threshold |
| `POST` | `/api/ueba/analyze` | Trigger on-demand UEBA analysis for a user `{"userId"}` |

---

### Cases — Incident Management

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/cases/stats/summary` | Case statistics (open, in-progress, closed) |
| `GET` | `/api/cases` | List cases (params: `status`, `priority`, `assignee`) |
| `POST` | `/api/cases` | Create case `{"title","description","priority","assigneeId"}` |
| `GET` | `/api/cases/:id` | Get case details |
| `PATCH` | `/api/cases/:id` | Update case status, priority, or assignee |
| `DELETE` | `/api/cases/:id` | Delete case |
| `GET` | `/api/cases/:id/activities` | Case activity timeline |
| `POST` | `/api/cases/:id/activities` | Add comment or activity `{"type","content"}` |
| `GET` | `/api/cases/:id/evidence` | List case evidence |
| `POST` | `/api/cases/:id/evidence` | Upload evidence file (multipart/form-data) |
| `DELETE` | `/api/cases/:id/evidence/:evidenceId` | Remove evidence |
| `POST` | `/api/cases/:id/assign` | Assign case `{"assigneeId"}` |
| `POST` | `/api/cases/:id/link-offense` | Link an offense to this case `{"offenseId"}` |

---

### Threat Intelligence

#### MISP Integration (`/api/misp-configs/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/misp-configs` | List configured MISP servers |
| `POST` | `/api/misp-configs` | Add MISP server `{"name","url","apiKey","enabled"}` |
| `GET` | `/api/misp-configs/:id` | Get MISP configuration |
| `PATCH` | `/api/misp-configs/:id` | Update MISP config |
| `DELETE` | `/api/misp-configs/:id` | Remove MISP server |
| `POST` | `/api/misp-configs/:id/test` | Test MISP connectivity |
| `POST` | `/api/misp-configs/:id/sync` | Pull and sync MISP events |
| `GET` | `/api/misp-configs/:id/browse-events` | Browse MISP events |
| `GET` | `/api/misp-configs/:id/events/:eventId` | Get MISP event detail |
| `POST` | `/api/misp-configs/:id/search-attributes` | Search MISP attributes `{"value","type"}` |
| `POST` | `/api/misp-configs/:id/import-attributes` | Import MISP attributes as ExSIEM IOCs |

#### Threat Intel Feeds (`/api/threat-intel/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-intel/feeds` | List configured threat intel feeds |
| `POST` | `/api/threat-intel/feeds` | Add feed (TAXII, STIX, CSV, JSON) |
| `GET` | `/api/threat-intel/feeds/:id` | Get feed configuration and status |
| `POST` | `/api/threat-intel/poll` | Manually poll a feed for new indicators |

#### Dark Web & Credential Monitoring

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dark-web-mentions` | List dark web mentions of your organization |
| `GET` | `/api/dark-web-mentions/:id` | Get dark web mention details |
| `GET` | `/api/credential-breaches` | List credential breach findings |
| `GET` | `/api/credential-breaches/:id` | Get breach details |
| `GET` | `/api/credential-monitoring/domains` | List monitored domains |

#### Community Threat Network (`/api/community/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/community/config` | Community sharing configuration |
| `POST` | `/api/community/opt-in` | Opt in to anonymized threat sharing |
| `POST` | `/api/community/opt-out` | Opt out of community sharing |
| `GET` | `/api/community/feed` | Community threat intelligence feed |
| `GET` | `/api/community/trending` | Trending threats across the community |
| `GET` | `/api/community/enrichment/:iocValue` | Look up community data on an IOC |
| `GET` | `/api/community/stats` | Sharing and contribution statistics |
| `GET` | `/api/community/contributions` | Your organization's shared indicators |
| `POST` | `/api/community/share` | Share an IOC with the community `{"iocId","anonymize"}` |
| `POST` | `/api/community/sync` | Sync latest community data |

---

### Detection Engineering

#### Detection Rules (`/api/detection-rules/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/detection-rules` | List all detection rules |
| `POST` | `/api/detection-rules` | Create rule `{"name","logic","severity","category"}` |
| `GET` | `/api/detection-rules/:id` | Get rule definition |
| `PATCH` | `/api/detection-rules/:id` | Update rule logic or thresholds |
| `DELETE` | `/api/detection-rules/:id` | Delete rule |

#### Detection as code (`/api/siem/detections/...`)

A git repository of Sigma rules, planned and applied with each rule's own test lines run first ([DETECTION_AS_CODE.md](DETECTION_AS_CODE.md)).

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/siem/detections/plan` | `{"source","files":[{"path","yaml"}],"enableNew"?,"retire"?}` → create / update / unchanged / retire per rule, with test results; changes nothing. Content developer or `manage:rules` |
| `POST` | `/api/siem/detections/apply` | Same body; applies the plan in one transaction, or `422` and nothing changed while any test or file fails |

#### Purple team and detection validation (`/api/purple-team/...`, `/api/detection-validation/...`)

A run injects fabricated attack telemetry into the live pipeline: it raises real alerts, can open offenses and fire playbooks. Starting one needs analyst or above, and an API key needs `manage:rules` (a key with only e.g. `write:logs` gets `403 insufficient_scope`).

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/purple-team/scenarios` | Scenario library (`?tactic=&category=&difficulty=`) |
| `GET` | `/api/purple-team/scenarios/:id` | Scenario detail, including log templates |
| `POST` | `/api/purple-team/run` | Start a simulation `{"scenarioIds":"all"\|[…],"dryRun"?,"delayMs"?}` — analyst+, API key `manage:rules` |
| `GET` | `/api/purple-team/runs` | Recent runs (`?limit=`) |
| `GET` | `/api/purple-team/runs/:id` | One run with per-scenario results |
| `GET` | `/api/purple-team/coverage` | Coverage matrix by MITRE tactic (`?historyLimit=`) |
| `GET` | `/api/detection-validation/history` | Coverage time series and regressions (`?limit=`, max 500) |
| `POST` | `/api/detection-validation/run` | Run one validation cycle now `{"scenarioIds"?:[…]}` — analyst+, API key `manage:rules`; `409` while one is running |

#### Log Gate Rules (`/api/gate-rules/...`)

Gate rules filter/drop logs before they hit the database — used to reduce noise and control storage costs.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/gate-rules` | List log gate rules |
| `POST` | `/api/gate-rules` | Create gate rule `{"name","type":"keep\|drop","pattern","source"?,"category"?,"priority"?}` — `pattern`, `source` and `category` are regular expressions; lower `priority` is checked first |
| `GET` | `/api/gate-rules/:id` | Get gate rule |
| `PUT` | `/api/gate-rules/:id` | Update gate rule (any of the create fields, or `{"isEnabled":false}`) |
| `DELETE` | `/api/gate-rules/:id` | Delete gate rule |
| `GET` | `/api/gate-verdicts` | What the log gate did, by source: stored, kept because a detection rule matches, dropped by reason, with the last dropped lines of each. Admin; the caller's own tenant only |
| `GET` | `/api/log-sources/status` | Is each source working — one verdict per source seen in the last 24 h, with what it received/stored/dropped, its parser and the screen that fixes it; a configured push source the recorder did not see is listed from its own counters with `measured: false`; `since=<ms>` for new arrivals (analyst and up) |
| `POST` | `/api/log-sources/try-line` | Parse one pasted line as ingest would: parser, recognised or not, fields read, rule interest; stores nothing (analyst and up) |
| `GET` | `/api/system/gate-stats` | Gate rule match statistics |

#### Custom Log Parsers (`/api/custom-parsers/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/parsers` | List all parsers (built-in + custom) |
| `GET` | `/api/custom-parsers` | List custom parsers only |
| `POST` | `/api/custom-parsers` | Create parser `{"name","pattern","fields","testInput"}` |
| `GET` | `/api/custom-parsers/stats` | Parser match statistics |
| `GET` | `/api/custom-parsers/:id` | Get parser definition |
| `PATCH` | `/api/custom-parsers/:id` | Update parser |
| `DELETE` | `/api/custom-parsers/:id` | Delete parser |
| `POST` | `/api/custom-parsers/test` | Test parser against sample log `{"parserId","input"}` |

---

#### Content packs — rules and parsers as a signed file

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/content-packs/signing-key` | This server's pack-signing public key (what another server adds to its trusted signers) |
| `GET` | `/api/content-packs/targets` | The tenants the caller may import into: the current one, plus those below it they manage (all, for a superadmin) |
| `GET` | `/api/content-packs/trusted-signers` | Signers this tenant trusts — its own and those trusted for every tenant (`scope`: `tenant` or `platform`) |
| `POST` | `/api/content-packs/trusted-signers` | Trust a signer `{"publicKey":"…","label":"Partner MSSP"}` (admin); add `"scope":"platform"` to trust it for every tenant (superadmin) |
| `DELETE` | `/api/content-packs/trusted-signers/:keyId` | Stop trusting a signer (admin); `?scope=platform` for one trusted for every tenant (superadmin) |
| `POST` | `/api/content-packs/export` | Export this tenant's own rules and parsers as one signed pack `{"name":"…","ruleIds":[…],"parserIds":[…]}` |
| `POST` | `/api/content-packs/preview` | What an import would do — verification, refused items with reasons, per-tenant name conflicts; writes nothing `{"pack":{…},"targets":[…]}` |
| `POST` | `/api/content-packs/import` | Import into one tenant or many `{"pack":{…},"targets":[…],"enable":false,"onConflict":"skip"|"rename"|"replace","acceptUnverified":false}`; `replace` updates the existing item in place and needs a trusted signer |

### Threat Hunting

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-hunts` | List all threat hunts |
| `POST` | `/api/threat-hunts` | Create threat hunt `{"title","hypothesis","scope"}` |
| `GET` | `/api/threat-hunts/:id` | Get threat hunt |
| `POST` | `/api/threat-hunts/:id/queries` | Add hunt query |
| `GET` | `/api/threat-hunts/:id/evidence` | List collected evidence |
| `POST` | `/api/threat-hunts/:id/analyze` | Run AI analysis on hunt findings |
| `POST` | `/api/threat-hunts/:id/conclude` | Mark hunt complete `{"outcome","findings"}` |
| `POST` | `/api/threat-hunts/:id/escalate` | Escalate to case or offense |

---

### MITRE ATT&CK Coverage

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/mitre-coverage` | MITRE ATT&CK technique coverage matrix |
| `GET` | `/api/mitre-coverage/gaps` | Uncovered techniques and recommended rules |
| `GET` | `/api/mitre-coverage/export` | Export coverage map as JSON or CSV |

---

### Network Analysis

#### NetFlow (`/api/netflow/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/netflow/flows` | List flow records (params: `srcIp`, `dstIp`, `protocol`, `startTime`, `endTime`) |
| `GET` | `/api/netflow/stats` | NetFlow ingestion and volume statistics |
| `GET` | `/api/netflow/timeline` | Flow traffic timeline |
| `GET` | `/api/netflow/top-conversations` | Top talker pairs by bytes |
| `GET` | `/api/netflow/collectors` | List NetFlow collectors and their status |
| `DELETE` | `/api/netflow/flows` | Purge flow records older than cutoff |

#### Attack Paths

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/attack-paths` | List predicted attack paths |
| `GET` | `/api/attack-paths/:id` | Get attack path details |

---

### Entity Profiling

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/entity-profiles` | List entity (host/user/IP) profiles |
| `GET` | `/api/entity-profiles/:id` | Get entity profile |
| `GET` | `/api/entity-profiles/:id/sightings` | Entity sighting history |
| `PATCH` | `/api/entity-profiles/:id` | Update entity profile |
| `DELETE` | `/api/entity-profiles/:id` | Remove entity profile |
| `GET` | `/api/entity-profiling-configs` | List entity profiling configs |
| `POST` | `/api/entity-profiling-configs` | Create config |
| `PATCH` | `/api/entity-profiling-configs/:id` | Update config |
| `DELETE` | `/api/entity-profiling-configs/:id` | Remove config |
| `POST` | `/api/entity-profiling/aggregate` | Aggregate data for entity `{"entityId"}` |
| `GET` | `/api/entity-profiling/stats` | Entity profiling statistics |

---

### Deception Technology

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/deception/honeypots` | List deployed honeypots |
| `POST` | `/api/deception/honeypots` | Deploy honeypot `{"name","type","listenPorts","ip"}` |
| `PATCH` | `/api/deception/honeypots/:id` | Update honeypot configuration |
| `DELETE` | `/api/deception/honeypots/:id` | Remove honeypot |
| `GET` | `/api/deception/events` | Honeypot interaction events |
| `GET` | `/api/deception/stats` | Deception statistics and attacker activity |
| `POST` | `/api/deception/test/:id` | Trigger a test interaction against honeypot (admin; API key `admin` scope) |
| `GET` | `/api/offenses/:id/replay` | Replay an offense against the other tenants in the caller's scope (`X-Tenant-Scope: aggregated`, or superadmin): its unusual actions by one account or host, and its public addresses; `?days=` 1–90 |
| `GET` | `/api/containment/impact` | What the logs show depending on an account (`?kind=user&target=`) or host (`?kind=host&host=&ip=`) before it is disabled or isolated; `?days=` 1–90 |
| `GET` | `/api/assurance/ledger` | The ingest ledger: per source over `?hours=` (1–744), lines received, filtered (and why), stored, waiting on disk and lost, with a verdict per source; `refused` lists by sender what syslog turned away before the gate, with the reason; `node` carries the counters for the rest |
| `GET` | `/api/assurance/source-clocks` | Sources whose event times disagree with arrival — ahead, a timezone, steadily behind, or merely late — and the correction for each; `?wrong=1` for faults only |
| `POST` | `/api/assurance/source-clocks/correction` | Apply the correction a source's current reading gives to its event times from now on (`{ source, apply: true }`), or stop (`apply: false`). The amount is the measured one; the time the source gave is kept with each event (admin) |
| `GET` | `/api/correlation-rules/:id/why-not` | Why the rule did or did not fire on the stored event `?eventId=`: the first gate that refused it, with the values involved, or the alert it raised |
| `GET` | `/api/correlation-rules/:id/retro` | What the rule would have done over the past two weeks, replayed automatically when it was created, enabled or changed |
| `GET` | `/api/assurance/alert-seals` | The tenant's chain of alert seals, verified end to end (admin) |
| `GET` | `/api/assurance/alert-seals/:alertId` | Whether the record of what the alert said at creation is intact and signed, and which evidence fields have changed since |
| `GET` | `/api/estate/ai-agents` | AI agents, model servers and tool servers seen in the last `?hours=` (1–168) of logs, per host and user, with the evidence behind each |
| `GET` | `/api/deception/agent-decoys` | List decoy credentials with their format, use counts and the lines to plant (admin) |
| `POST` | `/api/deception/agent-decoys` | Create a decoy credential `{"name","format","plantedIn","alertSeverity"}`; returns the lines to paste into the file (admin) |
| `GET` | `/api/deception/tripwires` | List agent tripwires with their addresses, hit counts and snippets to plant (admin) |
| `POST` | `/api/deception/tripwires` | Create an agent tripwire `{"name","plantedIn","alertSeverity"}`; returns its address and snippets (admin) |
| `GET` | `/api/deception/honey-tokens` | List honey tokens (canary files/credentials) |
| `POST` | `/api/deception/honey-tokens` | Create honey token `{"type","name","location"}` |
| `GET` | `/api/deception/attacker-intel` | Attacker intel gathered from honeypots |

---

### Compliance

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/compliance/frameworks` | List compliance frameworks (SOC2, PCI-DSS, HIPAA, ISO 27001) |
| `POST` | `/api/compliance/frameworks` | Enable a compliance framework |
| `GET` | `/api/compliance/reports` | List generated compliance reports |
| `POST` | `/api/compliance/reports/generate` | Generate compliance report `{"frameworkId","period"}` |

---

### Executive & Risk

#### Executive Risk Reports

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/executive/risk-summary` | Executive risk summary (scores, trends, top threats) |
| `GET` | `/api/executive/report` | Full executive risk report |

#### Breach Assessments

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/breach-assessments` | List breach impact assessments |
| `POST` | `/api/breach-assessments` | Create breach assessment |
| `GET` | `/api/breach-assessments/:id` | Get assessment details and score |
| `PATCH` | `/api/breach-assessments/:id` | Update assessment |
| `POST` | `/api/breach-assessments/:id/recalculate` | Recalculate breach impact score |
| `POST` | `/api/breach-assessments/auto-detect/:offenseId` | Auto-detect breach parameters from offense |

#### Zero Trust Assessment

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/zero-trust/assessment` | Current zero-trust posture score |
| `POST` | `/api/zero-trust/assess` | Run a fresh zero-trust assessment |
| `GET` | `/api/zero-trust/gaps` | Identified security gaps |
| `GET` | `/api/zero-trust/history` | Assessment score history |
| `GET` | `/api/zero-trust/roadmap` | Remediation roadmap |

#### Supply Chain Risk

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/supply-chain/risks` | List supply chain risks |
| `GET` | `/api/supply-chain/risks/:id` | Get risk details |
| `POST` | `/api/supply-chain/scan` | Trigger a supply chain scan |
| `GET` | `/api/supply-chain/scan-history` | Scan history |
| `GET` | `/api/supply-chain/stats` | Supply chain risk statistics |
| `GET` | `/api/supply-chain/allowlist` | Software allowlist |
| `POST` | `/api/supply-chain/allowlist` | Add software to allowlist |
| `DELETE` | `/api/supply-chain/allowlist/:id` | Remove from allowlist |

---

### Reporting

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/report-templates` | List report templates |
| `POST` | `/api/report-templates` | Create report template |
| `GET` | `/api/report-templates/:id` | Get template |
| `PATCH` | `/api/report-templates/:id` | Update template |
| `DELETE` | `/api/report-templates/:id` | Delete template |
| `GET` | `/api/reports` | List generated reports |
| `POST` | `/api/reports/generate` | Generate report `{"templateId","startDate","endDate","format":"pdf\|json\|csv"}` |
| `GET` | `/api/reports/download/:filename` | Download generated report file |
| `GET` | `/api/logs/export` | Export raw logs (CSV / JSON) |

---

### Saved Searches

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/saved-searches` | List saved searches |
| `POST` | `/api/saved-searches` | Save a search `{"name","query","filters"}` |
| `GET` | `/api/saved-searches/:id` | Get saved search |
| `PATCH` | `/api/saved-searches/:id` | Update saved search |
| `DELETE` | `/api/saved-searches/:id` | Delete saved search |
| `POST` | `/api/saved-searches/:id/run` | Execute a saved search |
| `GET` | `/api/saved-searches/:id/history` | Previous run history |

---

### Investigation Notebooks

Notes and ExQL query cells in order; a query cell keeps a snapshot of what it returned when it ran. Analyst and up, tenant-scoped.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/notebooks` | List the tenant's notebooks (`?caseId=` for one case's) |
| `POST` | `/api/notebooks` | Create `{"title","caseId"?,"cells":[{"id","type":"markdown"\|"query","source","timeRange"?}]}`; a result sent by the client is never kept |
| `GET` | `/api/notebooks/:id` | Get a notebook with its cells and snapshots |
| `PUT` | `/api/notebooks/:id` | Save title, case link and cells; a query cell whose text or time range changed loses its snapshot. Send `baseUpdatedAt` (the `updatedAt` you read) and a notebook changed since is refused with `409` instead of overwritten; without it the last write wins |
| `DELETE` | `/api/notebooks/:id` | Delete a notebook |
| `POST` | `/api/notebooks/:id/cells` | Append one cell `{"type":"markdown"\|"query","source","timeRange"?}` at the end, atomically (Log Search's *Add to notebook*); the server names it, never with a result; `409` at 200 cells |
| `POST` | `/api/notebooks/:id/cells/:cellId/run` | Run one query cell through search's limiter, in-flight cap and preflight; stores columns, the first 50 rows, the total and when, or the refusal |
| `GET` | `/api/notebooks/:id/export.md` | The notebook as Markdown, for a case file |

---

### Notification Channels

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/notification-channels` | List all configured notification channels |
| `POST` | `/api/notification-channels` | Create channel `{"type":"slack\|teams\|discord\|pagerduty\|webhook\|email","name","config":{...}}` |
| `PATCH` | `/api/notification-channels/:id` | Update channel configuration |
| `DELETE` | `/api/notification-channels/:id` | Delete channel |
| `POST` | `/api/notification-channels/:id/test` | Send a test notification through the channel |

Configure in **Settings → Notification Channels**. All outbound webhook targets enforce SSRF protection.

---

### Integrations & Webhooks

#### Integrations (`/api/integrations/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/integrations` | List configured integrations |
| `POST` | `/api/integrations` | Create integration (Slack, Teams, PagerDuty, Jira, etc.) |
| `GET` | `/api/integrations/:id` | Get integration |
| `PATCH` | `/api/integrations/:id` | Update integration settings |
| `DELETE` | `/api/integrations/:id` | Delete integration |
| `POST` | `/api/integrations/:id/test` | Send test notification |
| `POST` | `/api/integrations/:id/toggle` | Enable or disable integration |
| `POST` | `/api/integrations/broadcast` | Broadcast alert to all enabled integrations |
| `GET` | `/api/integrations/providers/available` | List available integration providers |

#### Webhooks (`/api/webhooks/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/webhooks` | List outbound webhooks |
| `POST` | `/api/webhooks` | Create webhook `{"name","url","secret","events":["offense.created",...]}` |
| `GET` | `/api/webhooks/:id` | Get webhook |
| `PATCH` | `/api/webhooks/:id` | Update webhook |
| `DELETE` | `/api/webhooks/:id` | Delete webhook |
| `GET` | `/api/webhooks/:id/logs` | Webhook delivery logs (success/failure history) |

**Create a webhook for offense alerts:**
```bash
curl -X POST /api/webhooks \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "PagerDuty escalation",
    "url": "https://events.pagerduty.com/v2/enqueue",
    "secret": "whsec_xxxxx",
    "events": ["offense.created", "offense.severity_changed"]
  }'
```

---

### API Keys & Access Control

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/api-keys` | List API keys |
| `POST` | `/api/api-keys` | Create API key `{"name","expiresIn":30,"permissions":["read","write"]}` |
| `DELETE` | `/api/api-keys/:id` | Revoke API key |
| `GET` | `/api/ip-access-rules` | List IP allow/blocklist rules |
| `POST` | `/api/ip-access-rules` | Add rule `{"cidr":"10.0.0.0/8","action":"allow","description"}` |
| `PATCH` | `/api/ip-access-rules/:id` | Update rule |
| `DELETE` | `/api/ip-access-rules/:id` | Delete rule |

**Create API key example:**
```bash
curl -X POST /api/api-keys \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"name":"ci-pipeline","expiresIn":90}'
# Returns: {"key":"exs_newkeyvalue...","id":"..."}  — save the key, it is only shown once
```

---

### Agents & Log Shippers

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/agents` | List registered agents |
| `POST` | `/api/agents` | Register agent `{"name","type":"fluentbit\|bindplane\|generic"}` |
| `GET` | `/api/agents/:id` | Get agent details and last-seen status |
| `POST` | `/api/agents/:id/revoke` | Revoke agent token |
| `POST` | `/api/agents/logs` | Generic agent log push |
| `POST` | `/api/fluentbit/logs/:agentId` | FluentBit log stream endpoint |
| `POST` | `/api/bindplane/logs/:agentId` | BindPlane log upload endpoint |

**Native ExSIEM agent** (`agent/exsiem-agent.js` — zero-dependency Node.js; see [agent/README.md](../agent/README.md) for full config reference):

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/agents/register` | Agent self-registration (Bearer token) |
| `POST` | `/api/agents/heartbeat` | Agent heartbeat with system metrics |
| `POST` | `/api/agents/inventory` | Push asset inventory (packages, ports, users, patches, firewall) — triggers automatic CVE correlation |
| `GET` | `/api/agents/config` | Agent pulls its remote config (FIM paths, SCA policies, intervals) |
| `GET` | `/api/agents/:id/installer?os=` | Generate a ready-to-run installer (deb, rpm, Windows PowerShell, macOS) |

### Vulnerability Detection (`/api/vulnerabilities`)

Agent package inventory is correlated against the [OSV.dev](https://osv.dev) feed (Ubuntu, Debian, Alpine, Rocky Linux, AlmaLinux, openSUSE). Findings carry CVE IDs, CVSS v3 scores, severity, and fixed-in versions, with automatic active→resolved transitions when a patched inventory arrives. Packages are matched by their source package (dpkg source, source RPM, apk origin) and full version including epoch, the form the advisories are written in, so findings name the source package (glibc, not libc6). An OSV outage or a scan that reads more than 1,000 new advisories records what it confirmed and resolves nothing until a complete scan.

Windows hosts report the security updates the Windows Update Agent says are missing; each KB is mapped to the CVEs it fixes and their CVSS scores through Microsoft's monthly security-release feed (MSRC, public, no key), so a Windows finding carries CVE ids, a score and the update as its fix like a Linux one. A host months behind is offered only the latest cumulative update, and that update's finding carries every CVE fixed since the host's own build, not only its own month's — the agent reports the full build for it ([agent/README.md](../agent/README.md#windows-missing-security-updates-kb--cve-through-msrc)). `MSRC_LOOKBACK_MONTHS` (default 6) bounds how far back the mapping looks and `MSRC_CVRF_BASE_URL` points it at a mirror; `EXSIEM_OFFLINE=true` skips Microsoft's own (a configured mirror is still read). A server on WSUS with nothing approved, or a host whose search failed, is assessed from its build (`WIN-OS-BEHIND`). Reference: [docs/CONFIGURATION.md](CONFIGURATION.md).

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/vulnerabilities?severity=&hostname=&status=` | List findings + summary counts (status defaults to `active`) |
| `POST` | `/api/assets/:id/vuln-scan` | Re-scan an asset's stored inventory on demand |

**FluentBit output configuration:**
```ini
[OUTPUT]
    Name          http
    Match         *
    Host          exsiem.example.com
    Port          443
    URI           /api/fluentbit/logs/AGENT_ID
    Header        X-API-Key exs_yourkey
    Format        json
    tls           On
```

---

### Cluster & Fleet

#### Cluster Management (`/api/cluster/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/cluster/status` | Cluster rollup — mode, node totals, fleet EPS, manager address (superadmin; alias `/api/system/cluster-status`) |
| `GET` | `/api/cluster/nodes` | List all cluster nodes |
| `POST` | `/api/cluster/nodes/register` | Register a new ingest or manager node |
| `POST` | `/api/cluster/nodes/heartbeat` | Node heartbeat (called by nodes automatically) |
| `DELETE` | `/api/cluster/nodes/:id` | Remove node from cluster |
| `POST` | `/api/cluster/logs/forward` | Forward logs from ingest node to manager |
| `GET` | `/api/cluster/ai-pool` | AI endpoint pool load balancer status |

#### Fleet Monitoring (`/api/fleet/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/fleet/overview` | Fleet-wide health overview |
| `GET` | `/api/fleet/nodes/:nodeId/history` | Node health metric history |
| `GET` | `/api/fleet/eps-trend` | Events-per-second trend across fleet |
| `GET` | `/api/fleet/alerts` | Fleet-wide alerts and anomalies |
| `GET` | `/api/fleet/storage` | Fleet storage usage |
| `POST` | `/api/fleet/nodes/:nodeId/ping` | Ping a specific fleet node |

---

### Storage Management

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/storage/config` | Current warm/cold storage configuration |
| `POST` | `/api/storage/config` | Update storage tiering config |
| `POST` | `/api/storage/test` | Test storage backend connection |
| `GET` | `/api/storage/usage` | Storage usage by tier (hot/warm/cold) |
| `GET` | `/api/storage/buckets` | List configured S3/GCS/Azure buckets |
| `GET` | `/api/storage/buckets/:id` | Get bucket details |
| `POST` | `/api/storage/buckets` | Add bucket `{"name","storageBackend":"local\|gcs\|s3\|azure_blob\|minio","bucketName","basePath","role",…}`. Local: `bucketName` defaults to `name`, a blank `basePath` to a directory of its own under `COLD_STORAGE_PATH/tenants/<tenant>`; a `basePath` outside that area (another tenant's, a symlink out, `..`) or one the service cannot write is a `400` with the reason |
| `PATCH` | `/api/storage/buckets/:id` | Update bucket configuration |
| `DELETE` | `/api/storage/buckets/:id` | Remove bucket |
| `POST` | `/api/storage/buckets/:id/test` | Test bucket connectivity and permissions (local: writes, reads back and removes a probe file in its directory) |
| `GET` | `/api/storage-info` | Storage info summary for backups |

#### Retention Policies (`/api/retention-policies/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/retention-policies` | List retention policies |
| `POST` | `/api/retention-policies` | Create policy `{"name","retentionDays":90,"tables":[...]}` |
| `GET` | `/api/retention-policies/default` | Get the default retention policy |
| `GET` | `/api/retention-policies/tenant/:tenantId` | Get tenant-specific policy |
| `GET` | `/api/retention-policies/:id` | Get policy |
| `PATCH` | `/api/retention-policies/:id` | Update policy |
| `DELETE` | `/api/retention-policies/:id` | Delete policy |

#### Backup & Export

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/backups` | List backups |
| `POST` | `/api/backups` | Trigger manual backup |
| `GET` | `/api/backups/:id/download` | Download backup archive |
| `GET` | `/api/exports/:tableName` | Export table as CSV (e.g. `/api/exports/security_logs`) |
| `GET` | `/api/config-backup/git` | Configuration-backup-to-Git settings (never the token) and environment |
| `PUT` | `/api/config-backup/git` | Save the repository, branch, folder, credentials and schedule (admin) |
| `DELETE` | `/api/config-backup/git` | Remove the settings, the stored token and the run history |
| `POST` | `/api/config-backup/git/test` | Check the repository answers with the credentials; writes nothing |
| `GET` | `/api/config-backup/git/preview` | What a backup would write: object counts, secrets left out |
| `POST` | `/api/config-backup/git/run` | Back the tenant's configuration up to Git now (`422` if the push failed, `409` if one is running) |
| `GET` | `/api/config-backup/git/runs` | Run history |

**Secure (passphrase) backups are encrypted as a whole.** The archive on disk is a small cleartext envelope (format, version, backup id, KDF parameters, salt, IV) plus one AES-256-GCM ciphertext covering every record — offenses, alerts, IOCs, rules, login and audit events, users — with the credential columns additionally field-encrypted and the body HMAC'd inside it. A wrong passphrase fails before anything is decrypted; a single modified byte fails authentication with no output. Earlier backups (formats 2.x/3.0) encrypted only six credential columns and left the operational records readable: they still verify and restore, and every verify or restore of one now warns that it is *plaintext-bearing* — re-take them. Details in [docs/CONFIGURATION.md](CONFIGURATION.md#backups).

---

### Enterprise Operations

#### Enterprise API (`/api/enterprise/...`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/enterprise/ai/stats` | User | AI usage across tenant |
| `GET` | `/api/enterprise/ai/health` | User | AI model health status |
| `GET` | `/api/enterprise/ai/budget` | User | Current AI token budget usage |
| `POST` | `/api/enterprise/ai/budget` | User | Set AI budget limits |
| `GET` | `/api/enterprise/ai/budgets` | Admin | All tenant AI budgets |
| `GET` | `/api/enterprise/observability` | User | Full observability dashboard data |
| `GET` | `/api/enterprise/cache/stats` | User | Cache hit/miss statistics |
| `POST` | `/api/enterprise/cache/clear` | Admin | Clear all in-memory caches |
| `GET` | `/api/enterprise/database/status` | Admin | DB connection pool and query stats |
| `GET` | `/api/enterprise/queue/stats` | User | Job queue depths and throughput |
| `POST` | `/api/enterprise/queue/enqueue` | Admin | Manually enqueue a background job |
| `GET` | `/api/enterprise/queue/dead-letter` | Admin | Dead-letter (failed) jobs |
| `POST` | `/api/enterprise/queue/dead-letter/retry` | Admin | Retry dead-letter jobs |
| `GET` | `/api/enterprise/ai-resource` | User | AI resource allocation status |
| `POST` | `/api/enterprise/ai-resource/mode` | User | Set AI resource mode (balanced/performance/economy) |
| `GET` | `/api/enterprise/ai-resource/alerts` | User | AI resource usage alerts |

#### SOC Gamification (`/api/soc-metrics/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/soc-metrics/me` | My SOC performance metrics and score |
| `GET` | `/api/soc-metrics/analyst/:userId` | Analyst performance profile |
| `GET` | `/api/soc-metrics/leaderboard` | SOC analyst leaderboard |
| `GET` | `/api/soc-metrics/team-summary` | Team performance summary |
| `GET` | `/api/soc-metrics/achievements` | All available achievements |
| `GET` | `/api/soc-metrics/achievements/earned` | My earned achievements |
| `POST` | `/api/soc-metrics/record` | Claim a verified action explicitly (the product credits the six auto-credited actions by itself) |

---

### System & Health

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/health` | Public | Liveness probe — returns `{"status":"ok"}` |
| `GET` | `/api/readiness` | Public | Readiness probe — checks DB connectivity |
| `GET` | `/api/liveness` | Public | Liveness probe (alias) |
| `GET` | `/api/siem/system-health` | User | Full system health: CPU, RAM, disk, EPS |
| `GET` | `/api/siem/system/performance` | User | System performance metrics |
| `GET` | `/api/system-status` | User | System status overview — `aiModelsActive` is models switched on, `aiModelsReady` those also reachable, `aiModelsUnreachable` the rest with the reason |
| `GET` | `/api/metrics` | User | Prometheus-compatible metrics endpoint |
| `GET` | `/api/system/hardware` | User | Hardware detection results |
| `GET` | `/api/system/gate-stats` | User | Log gate rule match statistics |
| `GET` | `/api/system/version` | User | Current ExSIEM version info |
| `GET` | `/api/system/update` | Admin | Check for available updates |
| `GET` | `/api/system/update-status` | Admin | Current update status |
| `POST` | `/api/system/update` | Admin | Apply available update |
| `GET` | `/api/system/update/history` | Superadmin | The raw update log — platform installer output, not a tenant's |
| `GET` | `/api/system/update/stream` | Superadmin | SSE stream of live update progress |
| `POST` | `/api/system/cluster-update` | Admin | Trigger cluster-wide update |

**Monitoring/Prometheus scrape config:**
```yaml
scrape_configs:
  - job_name: exsiem
    static_configs:
      - targets: ['exsiem.example.com:443']
    scheme: https
    authorization:
      credentials: exs_yourkey
    metrics_path: /api/metrics
```

---

### Mobile API (`/api/mobile/...`)

All mobile endpoints require session auth and are optimized for low-bandwidth responses.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/mobile/dashboard` | Mobile dashboard summary |
| `GET` | `/api/mobile/offenses` | Offense list (trimmed for mobile) |
| `GET` | `/api/mobile/offenses/:id` | Offense detail |
| `PATCH` | `/api/mobile/offenses/:id/status` | Update offense status |
| `GET` | `/api/mobile/alerts` | Alert list |
| `PATCH` | `/api/mobile/alerts/:id/acknowledge` | Acknowledge alert |
| `GET` | `/api/mobile/ueba-anomalies` | UEBA anomalies |
| `GET` | `/api/mobile/playbooks` | Playbook list |
| `POST` | `/api/mobile/playbooks/:id/execute` | Execute playbook from mobile |
| `GET` | `/api/mobile/quick-stats` | Quick stats widget data |
| `POST` | `/api/mobile/device-register` | Register a native app's push token `{"deviceToken","platform":"ios\|android"}`. An iOS token is paged over APNs when the server holds an Apple push key (`APNS_*`, see [CONFIGURATION](CONFIGURATION.md)); without one, and for Android (no FCM sender), it is stored and the response says it is not paged. The Mobile App's alerts are Web Push and need neither |

---

### Federated Search (`/api/federated/...`)

Search across multiple ExSIEM instances from one query.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/federated/instances` | List connected ExSIEM instances |
| `POST` | `/api/federated/instances` | Add instance `{"name","url","apiKey"}` |
| `PATCH` | `/api/federated/instances/:id` | Update instance |
| `DELETE` | `/api/federated/instances/:id` | Remove instance |
| `POST` | `/api/federated/instances/:id/ping` | Ping instance for connectivity check. An API key needs the `admin` scope for every write under `/api/federated/instances` |
| `POST` | `/api/federated/search` | Execute federated search `{"query","instances":["all"\|id]}` |
| `GET` | `/api/federated/search/history` | Federated search history |

---

### Performance & Dashboards

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/performance/dashboard` | Performance overview |
| `GET` | `/api/performance/api` | API endpoint latency percentiles |
| `GET` | `/api/performance/system` | System resource metrics |
| `GET` | `/api/performance/alerts` | Performance degradation alerts |
| `GET` | `/api/performance/regressions` | Detected performance regressions |
| `GET` | `/api/performance/analytics` | Performance analytics and trends |
| `GET` | `/api/dashboard-stats` | Main dashboard statistics and heatmap |
| `GET` | `/api/dashboard/metrics` | Dashboard metric widgets |
| `GET` | `/api/custom-dashboards` | List custom dashboards |
| `POST` | `/api/custom-dashboards` | Create dashboard |
| `GET` | `/api/custom-dashboards/:id` | Get dashboard layout |
| `PATCH` | `/api/custom-dashboards/:id` | Update dashboard |
| `DELETE` | `/api/custom-dashboards/:id` | Delete dashboard |
| `POST` | `/api/custom-dashboards/ai-generate` | AI-generate dashboard from natural language description |
| `POST` | `/api/ai/drafts/detection_rule` | Body `{ description }` → `{ draft, explanation, issues, warnings }`: a draft detection rule for the page's form. Stores nothing. Role: content developer |
| `POST` | `/api/ai/drafts/suppression_rule` | Body `{ description }` → `{ draft, explanation, issues, warnings }`: a draft suppression rule (always warns that it hides alerts) for the page's form. Stores nothing. Role: content developer |
| `POST` | `/api/ai/drafts/sigma_rule` | Body `{ description }` → `{ draft, explanation, issues, warnings }`: a draft Sigma rule as YAML, checked by the importer's parser for the page's form. Stores nothing. Role: content developer |
| `POST` | `/api/ai/drafts/threat_rule` | Body `{ description }` → `{ draft, explanation, issues, warnings }`: a draft file-scan (YARA-subset) rule for the page's form. Stores nothing. Role: content developer |
| `POST` | `/api/ai/drafts/pipeline_rule` | Body `{ description }` → `{ draft, explanation, issues, warnings }`: a draft log pipeline rule (a drop or sample rule with nothing to match is returned as an issue) for the page's form. Stores nothing. Role: content developer |
| `POST` | `/api/ai/drafts/agent_detection_rule` | Body `{ description }` → `{ draft, explanation, issues, warnings }`: a draft agent detection rule for the page's form. Stores nothing. Role: content developer |
| `POST` | `/api/ai/drafts/scheduled_report` | Body `{ description }` → `{ draft, explanation, issues, warnings }`: a draft scheduled report (recipients are only addresses in the description) for the page's form. Stores nothing. Role: analyst |
| `POST` | `/api/ai/drafts/saved_search` | Body `{ description }` → `{ draft, explanation, issues, warnings }`: a draft saved search, written by the plain-English search translator for the page's form. Stores nothing. Role: analyst |
| `POST` | `/api/custom-dashboards/:id/ai-regenerate` | Rebuild a dashboard's widgets from a plain-English instruction — keyword templates, no model call; an instruction that says add / include / show adds widgets, anything else replaces the layout, and the response says `generatedBy: "keyword-template"` |
| `POST` | `/api/custom-dashboards/:dashboardId/share` | Create share link |

---

### Push Notifications

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/push/vapid-public-key` | Public | VAPID public key for web push setup |
| `POST` | `/api/push/subscribe` | User | Subscribe to web push notifications |
| `DELETE` | `/api/push/unsubscribe` | User | Unsubscribe |
| `GET` | `/api/push/status` | User | Current push subscription status |

---

### Support & Registration

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/support/status` | User | Registration status, install ID, and support tier |
| `POST` | `/api/support/register` | User | Register installation `{"companyName"}` |

---

### Common Query Parameters

Most list endpoints support these standard parameters:

| Parameter | Type | Description |
|-----------|------|-------------|
| `page` | integer | Page number (default: 1) |
| `limit` | integer | Items per page (default: 25, max: 500) |
| `offset` | integer | Offset for manual pagination |
| `search` | string | Full-text search |
| `startDate` | ISO 8601 | Filter from date |
| `endDate` | ISO 8601 | Filter to date |
| `severity` | string | `critical`, `high`, `medium`, `low`, `info` |
| `status` | string | Entity-specific status values |
| `sortBy` | string | Field to sort by |
| `sortOrder` | string | `asc` or `desc` |

### Standard Response Format

```json
{
  "data": [...],
  "pagination": {
    "page": 1,
    "limit": 25,
    "total": 842,
    "pages": 34
  }
}
```

Error responses:
```json
{
  "error": "Unauthorized",
  "message": "Invalid API key",
  "statusCode": 401
}
```

### Rate Limits

| Tier | Limit |
|------|-------|
| Standard API (`apiLimiter`) | 100 requests / 15 minutes per IP |
| Auth endpoints (`authLimiter`) | 5 requests / 15 minutes per IP |
| AI search (`aiSearchLimiter`) | 10 requests / 5 minutes per IP |
| File upload (`uploadLimiter`) | 20 uploads / hour per IP |
| Batch ingest payload | 10 MB max per request |
| Loopback / localhost | Exempt from all rate limits (CI, monitoring) |

### System Health, AI cost controls & TLS (admin)

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/maintenance-alerts` | Open + recently-resolved platform maintenance alerts |
| `POST` | `/api/maintenance-alerts/:id/ack` | Acknowledge an alert (superadmin — one alert table for the whole deployment) |
| `POST` | `/api/maintenance-alerts/run` | Run the health probes on demand (test notifications) (superadmin) |
| `GET` | `/api/maintenance-alerts/config` | List checks with their enabled state |
| `GET` | `/api/maintenance-alerts/capacity-fleet` | Every node's newest hour of capacity figures, what each needs, and what the fleet should do — more nodes, bigger nodes, or the database (admin) |
| `PUT` | `/api/maintenance-alerts/config/:key` | Enable/disable (mute) a check (superadmin — muting it mutes it for every tenant) |
| `GET` | `/api/system/tls-certificate` | Current installed certificate info (superadmin — platform-wide nginx cert, not a tenant resource) |
| `POST` | `/api/system/tls-certificate/validate` | Validate a pasted cert + key (key-match, expiry, SANs) (superadmin) |
| `POST` | `/api/system/tls-certificate/install` | Install the validated cert + key and reload nginx (superadmin) |
| `GET` | `/api/siem/ai-token-budget` | Monthly AI token limit + month-to-date usage |
| `PUT` | `/api/siem/ai-token-budget` | Set the monthly token limit (`0` = unlimited) |
| `POST` | `/api/siem/ai-task-assignments/:taskType/test` | Test the model assigned to a task (latency + model used) |
| `POST` | `/api/ai-models/:id/test` | Test a model's connection (cloud API or local runtime) |
| `POST` | `/api/logs/identify` | Identify a log's format/vendor (rule-based or AI fallback) |

---

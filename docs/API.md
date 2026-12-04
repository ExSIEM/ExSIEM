# ExSIEM API Reference

The curated reference for the ExSIEM REST API: platform conventions, authentication, and the endpoints you will use day-to-day, with request/response examples taken from the implementation.

Four API documents ship with ExSIEM — use the right one for the job:

| Document | Use it for |
|---|---|
| **API.md** (this file) | Conventions, auth, and worked examples for every major API domain |
| [API_QUICK_REFERENCE.md](API_QUICK_REFERENCE.md) | Endpoint tables by domain, one line per endpoint — the fastest way to find a route |
| [API_DOCUMENTATION.md](API_DOCUMENTATION.md) | Auto-generated exhaustive index of **every** endpoint the server serves (1,072 at v2.868.0), grouped by path prefix |
| [openapi-spec.yaml](openapi-spec.yaml) | Machine-readable OpenAPI 3.0 spec (import into Postman, Insomnia, code generators) |

The generated pair is produced by `scripts/generate-openapi.ts` from the live route table (`GET /api/meta/routes`, admin), so it cannot drift from the server. If an endpoint is absent here, check there.

All endpoints are prefixed with the base URL of your ExSIEM instance (e.g. `https://your-exsiem.example.com`). All request and response bodies are JSON unless noted (file uploads use `multipart/form-data`; some ingest endpoints accept NDJSON or plain text).

---

## Table of Contents

**Getting started**
[Conventions](#conventions) (auth methods, roles, tenancy, errors, rate limits) · [Authentication](#authentication) · [API Keys](#api-keys)

**Ingest & search**
[Log Ingestion](#log-ingestion) (incl. cloud & connector collectors) · [Search & ExQL](#search--exql) (incl. saved searches, federated search) · [The /api/siem/* Namespace](#the-apisiem-namespace) (log sources, logs, alerts, correlation rules, compliance, integrations, SLA) · [Security Logs](#security-logs) · [NetFlow](#netflow)

**Triage & response**
[Dashboard](#dashboard) · [Offenses](#offenses) · [Cases](#cases) · [SOAR & Active Response](#soar--active-response) · [Autonomous Investigation](#autonomous-investigation) · [SOC Analyst Metrics](#soc-analyst-metrics)

**Detection engineering**
[Detection Rules & Content](#detection-rules--content) (detection rules, Sigma feeds, threat-scan rules, gate rules, pipeline rules, custom parsers, validation, coverage & rule testing)

**Intelligence & analytics**
[AI Models](#ai-models) · [Threat Intelligence](#threat-intelligence) · [UEBA](#ueba-user-and-entity-behavior-analytics) · [Entity Profiling](#entity-profiling) · [Threat Hunting](#threat-hunting) · [Deception](#deception-honeypots--honey-tokens) · [Zero Trust](#zero-trust) · [Supply Chain](#supply-chain) · [Purple Team & MITRE Coverage](#purple-team--mitre-coverage) · [Breach Exposure](#breach-exposure) · [Attack Chains & Paths](#attack-chains--attack-paths)

**Fleet & endpoints**
[Endpoint Agents & Fleet](#endpoint-agents--fleet) (agent auth, machine & operator endpoints, installers, groups, EDR collectors) · [Agent Identity Service](#agent-identity-service-ais)

**Reporting & governance**
[Reports](#reports) · [Security & Access Control](#security--access-control) (IP rules, SSO configs, SCIM provisioning tokens, audit log) · [Webhooks & Notifications](#webhooks--notifications) · [Reference Sets & Network Inventory](#reference-sets--network-inventory)

**Platform administration**
[Data Export](#data-export) · [Storage, Retention & Backups](#storage-retention--backups) · [Cluster / HA](#cluster--ha) · [Multi-Tenant Management](#multi-tenant-management) (incl. the parent/child tenant hierarchy) · [Users, Roles & LDAP](#user-management-roles--ldap) · [GeoIP & Reputation](#geoip-enrichment--reputation) · [Executive Risk & ROI](#executive-risk--roi) · [License, Community & Support](#license-community--support) · [System & Observability](#system--observability) · [Mobile & Push](#mobile-api--push) · [WebSocket API](#websocket-api)

---

## Conventions

### Authentication methods

| Method | Credential | Best for |
|---|---|---|
| **Session cookie** | `connect.sid` cookie set by `POST /api/auth/login` (httpOnly, SameSite=Lax, rolling TTL) | Browser UI, interactive scripts |
| **API key** | `X-API-Key: exsiem_<64 hex>` header (also accepted as `Authorization: Bearer` on most session routes) | Integrations, automation, CI |
| **Endpoint-agent key** | `Authorization: Bearer exs_<64 hex>` (returned once by `POST /api/agents`; rotated by installer download) | The `/api/agents/*` machine endpoints only |
| **Per-source ingest token** | `X-Api-Key` / `X-Webhook-Token` / `Bearer` (minted at source creation, re-issued by `rotate-token`) | That source's `/api/siem/log-sources/:id/ingest` + `/webhook` |

API keys are 256-bit secrets in the form `exsiem_<64 hex chars>`, shown once at creation, stored server-side as a SHA-256 hash, and governed by scopes, per-key IP allowlists, per-minute rate limits, and expiry (see [API Keys](#api-keys)).

### Roles (RBAC)

Every session/key acts as a user with one of five roles, lowest → highest privilege:

| Role | Can |
|---|---|
| `viewer` | Read-only; cannot mutate anything |
| `analyst` | Read + investigate + triage (acknowledge/resolve alerts, work cases) |
| `content_developer` | Analyst + create/edit correlation rules, playbooks, MITRE mappings, IOC feeds |
| `admin` | Content developer + user management, system config, storage, billing |
| `superadmin` | Admin + cross-tenant operations |

`superadmin` bypasses all role checks. Role-gated endpoints reply `403` with `{"message": "Access denied. Required role: … Your role: …"}`. Endpoints marked **Admin** below require `admin` or `superadmin`.

### Tenant isolation

Every query, API response, and WebSocket message is scoped to the caller's tenant. `superadmin` may pass `?tenantId=<uuid>` on many list endpoints to scope to a specific tenant; all other roles are pinned to their own tenant and cross-tenant access attempts are rejected by the `enforceTenantIsolation` middleware.

Two things let a non-superadmin session work in another tenant, both through the `X-Selected-Tenant: <tenantId>` header and nothing else (`?tenantId` and a body `tenantId` naming another tenant stay `403`): a **tenant below their home tenant** in the [tenant hierarchy](#tenant-hierarchy-parent-and-child-tenants) — with their own role when every link on the way down allows `manage`, at most `analyst` when any says `triage` — and a tenant their account holds a **grant** for (always at most `analyst`). Neither ever reaches a parent, a sibling or an unrelated tenant, and an API key never switches at all. A third mode, for reads only: `X-Tenant-Scope: aggregated` from a parent tenant's home reads its own rows plus those of every tenant below whose links aggregate at every hop — the [aggregated tenant view](#detection-aggregation-the-aggregated-tenant-view).

### Error responses

Errors use JSON with a human-readable `message` (most endpoints) or `error` key (a minority, mostly ingest/auth guards); check both when handling errors generically:

```json
{ "message": "Offense not found" }
{ "error": "insufficient_scope", "message": "This API key does not hold a write scope that covers this resource." }
```

| HTTP status | Meaning |
|---|---|
| `400` | Bad request — invalid or failed-validation input |
| `401` | Not authenticated — no/invalid session, key, or token |
| `403` | Forbidden — insufficient role, missing key scope, IP not allowed, or cross-tenant access |
| `404` | Resource not found (or not in your tenant) |
| `409` | Conflict — duplicate resource |
| `413` | Payload too large |
| `429` | Rate limited |
| `500` | Internal server error |

### Rate limits

| Endpoint group | Limit | Key |
|---|---|---|
| Auth (`/api/auth/login`, `register`, `mfa-login-verify`, `change-password`) | **5 / 15 min** | per IP |
| General API (`/api/*`) | **500 / 15 min** | per IP + user |
| AI search | **10 / 5 min** | per IP/user |
| File uploads | **20 / hour** | per IP/user |
| API-key requests | per-key `rateLimitPerMin` (configurable per key) | per key |

Responses carry the standard draft rate-limit headers `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` (not the legacy `X-RateLimit-*` names). Requests from a genuinely local client (loopback peer with no `X-Forwarded-For`) are exempt, as is the passive `GET /api/auth/user` auth check.

### Pagination & filtering

List endpoints accept `limit` (and where noted `offset`/`page`) query parameters; defaults vary per endpoint and are listed with each. Time-range filters take ISO-8601 timestamps (`from`/`to` or `startTime`/`endTime` per endpoint).

### Path aliases

Several route groups answer under more than one prefix. The **SOC-operations group** (`/api/response/*`, `/api/stats/*`, `/api/iocs/bulk|quick-import|export`, `/api/offenses/bulk/*`, `/api/offenses/:id/export`, `/api/enrich/*`, `/api/entities/:type/:value/dossier`, `/api/backups/secure/*`, `/api/logs/ingest/batch`, `/api/log-sources/health`) is also mounted at **`/api/v1/…`** and **`/api/soc/…`** — all three spellings are live and identical. Individual aliases (e.g. `/api/alerts` → `/api/siem/alerts`) are noted where they occur.

---

## Authentication

ExSIEM supports native email/password login (with optional TOTP MFA), SAML 2.0, and OIDC SSO. Interactive callers get a session cookie; machine callers use [API keys](#api-keys) or agent tokens.

### Bootstrap & login

```
GET /api/auth/setup-status        (alias: GET /api/setup/status)
```
Public. Returns `{ "firstInstall": true }` when no users exist yet. Callers from a **public (non-local) IP always get `{ "firstInstall": false }`** so scanners can't fingerprint unregistered installs (override with `EXSIEM_ALLOW_REMOTE_REGISTRATION=true`).

```
POST /api/auth/register
```
Public, rate-limited. Creates the **first admin account only** (returns `403` once any user exists).

**Request:** `{ "email": "...", "password": "...", "firstName": "...", "lastName": "..." }`

```
POST /api/auth/login
```
Public, rate-limited (5/15 min/IP). Sets the `connect.sid` session cookie on success.

**Request:** `{ "email": "admin@example.com", "password": "..." }`

**Response (no MFA):** `200 { "success": true, "user": { "id", "email", "role" } }`
**Response (MFA enabled):** `200 { "mfaRequired": true }` — the pending state lives in the session cookie (valid 5 minutes); finish with `mfa-login-verify`.

Repeated failures lock the account; locked accounts are rejected until unlocked (see `POST /api/security/lockouts/:userId/unlock`).

```
POST /api/auth/mfa-login-verify
```
Public, rate-limited. Completes an MFA login using the pending session from `login`. **Request:** `{ "code": "123456" }` (backup codes accepted in place of TOTP codes). Returns `401` if there is no pending login or it is older than 5 minutes.

```
GET /api/auth/user                 (alias: GET /api/auth/me)
```
Returns the current authenticated user, or `401`. Exempt from rate limiting.

```
POST /api/auth/logout
```
Destroys the session. (A redirect-based `GET /api/logout` also exists when OIDC SSO is configured.)

```
POST /api/auth/change-password
```
Authenticated + rate-limited. **Request:** `{ "currentPassword": "...", "newPassword": "..." }`. Honors account lockout.

```
POST /api/auth/accept-eula         (alias: POST /api/auth/eula/accept)
```
Records EULA acceptance for the current user.

### MFA (TOTP)

Setup flow: `mfa-generate` → scan QR → `mfa-enable` with a valid code.

```
POST /api/auth/mfa-generate        (aliases: /api/auth/mfa/generate, /api/auth/mfa/setup, /api/auth/mfa/totp/setup)
```
Generates a TOTP secret + `otpauth://` provisioning URL for the current user. Refuses (`400`) if MFA is already enabled — disable first (prevents silent re-binding of the second factor from a stolen session).

```
POST /api/auth/mfa-enable          (aliases: /api/auth/mfa/enable, /api/auth/mfa/verify)
```
**Request:** `{ "code": "123456" }` — verifies the 6-digit code against the generated secret and turns MFA on. Returns backup codes.

```
POST /api/auth/mfa-backup-codes    (alias: /api/auth/mfa/backup-codes)
```
Regenerates backup codes (requires a valid current TOTP code).

```
POST /api/auth/mfa-disable         (aliases: /api/auth/mfa/disable)
```
Disables MFA — requires a valid current TOTP code.

```
POST /api/auth/mfa-enterprise-setup (alias: /api/auth/mfa/enterprise-setup)
```
Admin-driven MFA enrollment for enterprise rollouts.

### SSO (SAML / OIDC)

```
GET /api/auth/sso/providers
```
Public (the login page needs it). Returns the safe subset of SSO config — protocol, display name, login URL — for the tenant resolved from the `?tenant=<hint>` query (a tenant identifier) or the request hostname: `{ "providers": [...] }`, or `{ "providers": [], "degraded": true }` if discovery fails.

```
GET  /api/auth/saml                — redirect to the IdP (SP-initiated login)
POST /api/auth/saml/callback       — IdP assertion callback (regenerates the session; redirects to /)
GET  /api/auth/saml/metadata       — SP metadata XML (404 when SAML is not configured)
GET  /api/auth/saml/status         — lightweight enabled/disabled probe
GET  /api/auth/saml/config         — read SAML config (admin)
POST /api/auth/saml/config         — set SAML config (admin)
```

OIDC login/callback endpoints are mounted when OIDC is configured (`GET /api/login`, `GET /api/callback`). See [AUTHENTICATION_GUIDE.md](AUTHENTICATION_GUIDE.md) for IdP-side setup.

### Sessions

```
GET    /api/security/sessions       — list active sessions for the current user
DELETE /api/security/sessions/:id   — revoke one session
DELETE /api/security/sessions       — revoke all sessions except the current one
```

Revoked sessions receive a `session_revoked` WebSocket frame and are terminated server-side.

---

## API Keys

API keys authenticate machine callers via the `X-API-Key` header. A key acts **as its owner** (same role, same tenant) further restricted by its scopes, IP allowlist, per-minute rate limit, and expiry.

```
GET /api/api-keys
```
List keys for the current tenant (prefix, scopes, usage — never the secret).

```
POST /api/api-keys
```
Create a key. The full secret (`exsiem_<64 hex>`) is returned **only once**; store it immediately.

**Request:**
```json
{
  "name": "Fluent Bit Agent",
  "scopes": ["write:logs"],
  "allowedIps": ["10.0.0.0/8"],
  "rateLimitPerMin": 600,
  "expiresAt": "2027-01-01T00:00:00Z"
}
```

**Response:** `{ "id": "...", "name": "...", "key": "exsiem_…", "keyPrefix": "exsiem_ab12cd…" }`

```
DELETE /api/api-keys/:id
```
Revoke a key.

### Scopes

Unknown scope ids are silently dropped at creation; the catalog is served at `GET /api/api-keys/scopes` (the UI permission picker reads it verbatim). A key with **no scopes** is legacy-unrestricted (bounded by its owner's role); `admin` passes everything its owner may call. A key with explicit scopes is checked on two floors, and they are not equally strict:

- **Reads** (`GET`/`HEAD`): a classified namespace requires a scope from the table below; a short, enumerated list of routes (liveness, the caller's own session state) answers any key — see *How a read is classified* below.
- **Writes** (`POST`/`PUT`/`PATCH`/`DELETE`): a path a scope rule names requires one of that rule's scopes. A write path **no** rule names is not denied: by default it accepts a key holding any write-ish scope (`write:*`, `manage:*`, `respond:*`, `use:*`, …), and with `EXSIEM_APIKEY_STRICT_WRITE_FLOOR` on it needs a `manage:*` scope ([CONFIGURATION.md → API key write floor](CONFIGURATION.md#api-key-write-floor)).

Some routes also refuse every API key outright, whatever its scopes (key management, the tenant hierarchy, login factors, push subscriptions).



| Group | Scopes |
|---|---|
| Logs & Search | `read:logs`, `write:logs` (ingest), `read:search` (ExQL/saved searches), `manage:search` |
| Alerts & Cases | `read:alerts`, `write:alerts`, `read:offenses`, `write:offenses`, `read:cases`, `write:cases` |
| Threat Intelligence | `read:ioc`, `write:ioc`, `read:threat-intel`, `manage:threat-intel` |
| Detection & Response | `read:rules`, `manage:rules`, `read:soar`, `manage:soar`, `respond:actions` |
| Analytics | `read:ueba`, `manage:ueba`, `read:analytics`, `manage:reports` |
| Assets & Network | `read:assets`, `write:assets`, `read:vulnerabilities`, `read:agents` |
| AI | `read:ai`, `use:ai`, `manage:ai` |
| Compliance | `read:compliance`, `manage:compliance` |
| Administration | `read:users`, `manage:users`, `read:config`, `manage:config`, `read:audit`, `manage:tenants`, `export:data` |
| Full access | `admin` — everything the key's owner may call |

#### How a read is classified (2.1105.0)

Every `GET /api/...` route falls into one of two states, and the state is checked
in CI rather than maintained by memory:

- **Classified** — the route's namespace appears in the read floor and requires
  a scope from the table above. A key without it gets `403 insufficient_scope`.
- **Deliberately unclassified** — a short, enumerated set (liveness probes, the
  pre-login surface, and endpoints returning only the caller's own session
  state: `/api/auth/user`, `/api/notifications`, `/api/push/status`, …). These
  answer any authenticated key.

There is no third state. `tests/read-scope-inventory.test.ts` walks every
registered GET route and fails the build on one that is neither — and refuses to
let a route join the unclassified list without a written reason.

**This tightened in 2.1105.0.** A route absent from the read floor was simply
*allowed*, and 246 of 533 GET routes were absent: a key scoped to one thing could
read ingest connector and SSO configuration, detection and suppression rules,
data-export destinations, federated peer endpoints, dark-web credential
intelligence, security-posture reports, and the server's own route map. If an
integration of yours reads outside its scopes it will now get `403` — grant the
scope the table above names, or use an unscoped key (which inherits the owner's
role, unchanged; `admin` is unaffected).

Two scopes were advertised in the key-creation UI and governed nothing:
`read:rules` ("View correlation, detection, Sigma, and suppression/gate rules")
mapped no path at all, and a key holding exactly `read:search` was refused
`/api/search`, the one thing it names. Both now work.

`/api/v1/...` and `/api/soc/...` are alias mounts of the same router as
`/api/...`; scope rules apply identically at all three spellings, on the write
floor as well as the read floor. The aliases used to be hand-listed rule by rule
— so `/api/soc/offenses/:id/export` answered any key while
`/api/offenses/:id/export` required `read:offenses`, and an ingest-only
`write:logs` key could `POST /api/v1/alerts/:id/acknowledge`.

Notes:
- Log ingestion specifically requires `write:logs` — a key scoped only to e.g. `use:ai` cannot ingest.
- A query sent over `POST` is a read. Every POST that answers with log rows — `/api/logs/search`, `/api/logs/ai-search`, `/api/log-search`, `/api/siem/logs/search`, `/api/siem/search`, `/api/exql/execute`, `/api/logs/exql`, `/api/siem/ai-log-search`, `/api/saved-searches/:id/run`, `/api/hunts/:id/run`, `/api/federated/search` — takes `read:search`, `read:logs` or `manage:search`, and `write:logs` does **not** reach it: an ingest key pushes logs, it does not read them back. Saved searches, learned queries (`/api/exql/learned`), hunts and threat hunts — including `POST /api/threat-hunts/:id/queries`, which runs a query and stores its rows — are `manage:search`. `POST /api/logs/reparse` (rewrites stored logs in place) is `manage:config`.
- A scope rule covers its namespace and the paths beneath it, never a namespace that merely starts with the same letters: `/api/config` (`manage:config`) does not cover `/api/config-backup`, and `/api/ai` does not cover `/api/ai-agent` or `/api/ais`. So the configuration backup to Git (`/api/config-backup/*`) takes `export:data`, not `manage:config`; the AI agent's policy and revocations (`/api/ai-agent/policy`, `/api/ai-agent/revocations`) take `manage:ai` (starting a run, `POST /api/ai-agent/runs`, stays `use:ai`); and the agent identity service's management routes (`/api/ais/*`) take `manage:ai` or `manage:config` — with or without `EXSIEM_APIKEY_STRICT_WRITE_FLOOR`.
- Starting a purple-team simulation (`POST /api/purple-team/run`) or a detection-validation run (`POST /api/detection-validation/run`) takes `manage:rules`. Both inject fabricated attack telemetry into the live pipeline, where it raises alerts, opens offenses and can fire playbooks; previously neither namespace had a write rule, so a key holding any write scope — an ingest key scoped only `write:logs` — could start one. The key's owner must also be analyst or above.
- Platform and trust administration writes take `admin`: `/api/api-keys`, `/api/cluster/*`, `/api/onboarding/invite`, `/api/federated/instances/*` (including `/ping`), `/api/tenant-hierarchy/*`, `/api/demo/seed` and `/purge`, `/api/integration/full-seed`, `/api/_debug/*` and `/api/deception/test/:id`. Fleet enrollment tokens (`POST`/`DELETE /api/agent-enrollment-tokens`) and `PUT /api/deployment-shape` take `manage:config`. These were unmapped, so an admin-owned key holding only e.g. `write:logs` could seed or purge demo data, register a federated peer or mint enrollment tokens. `/api/api-keys` and `/api/tenant-hierarchy` refuse API keys at the route as well, so no key — `admin` included — manages keys.
- A write (`POST`/`PUT`/`PATCH`/`DELETE`) to a path that no scope rule names is **not** default-deny: it accepts a key holding any write-ish scope, unless `EXSIEM_APIKEY_STRICT_WRITE_FLOOR` is on, in which case it needs a `manage:*` scope ([CONFIGURATION.md → API key write floor](CONFIGURATION.md#api-key-write-floor)).
- `export:data` gates full backups and per-table exports (the most concentrated exfiltration capability) — nothing else implies it; grant sparingly.
- `read:agents` gates the endpoint-agent fleet — `GET /api/agents`, `/api/agents/summary`, `/api/agents/:id`, `/api/agent-groups`, `/api/agent-detection-rules`, `/api/agent-version` and `/api/fleet/*`. These were previously unmapped, so any explicitly-scoped key inherited its owner's fleet view. Grant it deliberately: the fleet surface includes per-host OS and agent versions, heartbeat liveness, cloud metadata, and `certificateFingerprint` / `authMethod` — i.e. which hosts are unpatched, which are silent, and which are not mTLS-pinned. `manage:config` also satisfies it. `GET /api/agents/:id/installer` is **not** covered — it mints an enrollment credential and remains `manage:config` only.
- `GET /api/security-brief` requires `read:analytics` or `manage:reports`. It was previously unmapped and reachable by any scoped key; it is both a tenant telemetry summary and an AI model invocation.
- Scope violations return `403 {"error": "insufficient_scope", ...}`; per-key rate-limit violations return `429`.

---

## Log Ingestion

ExSIEM ingests logs over syslog (UDP/TCP port 5514, no API), HTTP, per-source webhook endpoints, file upload, OTLP, and the endpoint agent. See [LOG_INGESTION_GUIDE.md](LOG_INGESTION_GUIDE.md) for shipper configs.

### HTTP Bulk Ingestion (Fluent Bit, Filebeat, Vector, custom scripts)

```
POST /api/logs/ingest
```

**Authentication:** `X-API-Key: <key>` with the `write:logs` scope (the recommended path — IP-restricted, read-only, or over-limit keys are rejected here exactly as everywhere else), or `Authorization: Bearer <log-source token>` for legacy log-shipper tokens.

> Note the three distinct machine credentials: **platform API keys** (`exsiem_…`, work here and across the API), **per-log-source ingest tokens** (work on that source's `/api/siem/log-sources/:id/ingest`/`webhook` endpoints), and **endpoint-agent keys** (`exs_…`, returned once by `POST /api/agents` and work only on the `/api/agents/*` machine endpoints — not here).

**Content-Type:** `application/json` (an array of records, one record, or a `{ "logs": [...] }` / `{ "events": [...] }` / `{ "records": [...] }` envelope), NDJSON (`application/x-ndjson`, `application/nd-json` or `application/ndjson` — one JSON record per line, each normalized as its own record; a line that is not valid JSON is kept as a raw text record and counted in `malformedLines`), or `text/plain` (raw syslog lines).

**JSON array format:**
```json
[
  {
    "message": "SSH login failed for root from 10.0.0.1",
    "level": "warn",
    "source": "ubuntu-server-01",
    "timestamp": "2026-08-08T12:00:00Z",
    "category": "auth"
  }
]
```

ECS-shaped events (Filebeat) and bare syslog text are also accepted and normalized.

**Response:** `{ "accepted": 100, "rejected": 0, "batchId": "uuid", "total": 100, "policyDropped": 0, "backpressureDropped": 0, "retryAdvised": false }` — logs are enqueued in the batch writer and flushed to the store within 10–100 ms. `policyDropped` events were judged noise (never re-send); `backpressureDropped` events were not held (re-send them; `retryAdvised` is true when there are any).

**Re-sending is safe.** On every machine-ingest route (this one, HEC, OTLP, Beats, Fluent Bit, the agent) a stored row's id is derived from the event — tenant, receiver, source, the sender's own event time, message and record — so a re-sent batch lands on the rows its first attempt stored instead of adding copies, while identical events inside one request stay separate rows. An event that carries no time of its own is stamped on arrival, so its re-send is a new row. A refused event is also never held back as a "duplicate" of itself: the gate's dedup window opens only for events that were actually retained.

**On an ingest node** (`EXSIEM_MODE=ingest`, events forwarded to the manager) the status code is the durability promise, and the body says what happened to the batch on this node — `forwarded: true` plus `accepted` / `buffered` / `spooled` / `dropped` (summing to `total`) and `durable`:

| Status | Meaning |
|---|---|
| `200` | Forwarded to the manager (`accepted` = `total`, `durable: true`). |
| `202` `durable: true` | Manager unreachable; held on the durable ingest spool and delivered when it returns. |
| `202` `durable: false` | Manager unreachable; held in this node's memory only (`INGEST_SPOOL_ENABLED` off) — at risk if the node restarts first. |
| `503` + `Retry-After: 30` | Loss (`dropped` > 0: buffer full and the spool off, full or failing) or nothing held at all (`EXSIEM_MANAGER_URL` unset). `retryable: true` / `retryAdvised: true`: re-send the batch. |

A shipper treats any 2xx as an acknowledgement, so a batch the node has lost is never answered with one.

### Per-Source Ingest & Webhook Endpoints

Each log source created in Settings → Log Sources gets its own ingest URL authenticated by a per-source token (stored hashed, verified constant-time):

```
POST /api/siem/log-sources/:id/ingest    — general-purpose (JSON object/array, NDJSON, or text/plain)
POST /api/siem/log-sources/:id/webhook   — webhook-shaped payloads
```

**Auth:** `X-Api-Key`, `X-Webhook-Token`, or `Authorization: Bearer <source-token>` (the webhook route also accepts `?token=`).

**Limits:** max **5000 entries per batch** (`400`/`413` above that); messages truncated at 64 KB; numeric timestamps between 1e9 and 1e12 are treated as epoch seconds. Disabled sources return `503`.

**Response:** `{ "processed": 4998, "dropped": 2, "filtered": 0, "total": 5000, "batchId": "batch-..." }`

### File Upload

```
POST /api/files/upload
```

`multipart/form-data` with `file` (CSV, TXT, JSON, NDJSON, syslog; max 50 MB) and optional `tenantId`. Rate-limited to 20 uploads/hour. **Response:** `{ "id", "filename", "size", "status": "processing" }`.

### Agent-Based Ingestion

```
POST /api/agents/logs                — endpoint agent bulk ingest (agent token; max 10,000 entries — see Endpoint Agents). 201 only when every event was retained or judged (policyDropped); any event the writer could not retain → 503 + Retry-After with backpressureDropped, and the agent keeps and re-sends the batch
POST /api/fluentbit/logs/:agentId    — Fluent Bit http output (json / json_lines / json_stream, any Content-Type; X-API-Key: the tenant's forwarder secret; max 10,000 records, 413 above). Every record is gated and stored as a security log; the 201 answer carries recordsReceived, accepted, policyDropped, backpressureDropped and `analysis` (the best-effort upload analysis: completed | failed). Any record not retained → 503 + Retry-After, and Fluent Bit retries the batch
POST /api/bindplane/logs/:agentId    — BindPlane agent configs
```

### Splunk HEC Compatibility

A Splunk HTTP Event Collector-compatible receiver, so anything that speaks HEC can ship to ExSIEM unchanged. Mounted at Splunk's canonical paths and under `/api/hec` (for proxies that strip `/api`):

```
POST /services/collector/event        (also /api/hec/services/collector/event)
POST /services/collector/raw          (also /api/hec/services/collector/raw)
POST /services/collector              (= /event)
GET  /services/collector/health       (also /health/1.0)
```

Authenticate the Splunk way: `Authorization: Splunk <token>` (Bearer also accepted). The token is an ExSIEM **API key with `write:logs`** (recommended) or a legacy log-source token — endpoint-agent `exs_…` keys are not accepted. Responses use Splunk's `{ "text": "...", "code": n }` envelope.

- **Busy, not invalid.** If ExSIEM cannot read its credential store, the answer is `503` `{"code": 9}` with `Retry-After` — never `401` "Invalid token", which would tell the sender to stop. A batch with any event the writer could not retain is also `503` code 9; a policy (noise) drop is still `200` code 0.
- **Framing is all or nothing.** A `/event` body is read as JSON only when the whole body is well-framed (one value, an array, or whitespace-separated objects). Anything else — a truncated final object, garbage between objects — is ingested line by line as text, so nothing the sender sent is silently discarded.
- **`host` is the emitter.** The envelope `host` is stored as host identity (`host.name`, or `host.ip` when it is an address); the event's source address comes from the event and its `fields` (IPv4 or IPv6), never from `host`.

### Cloud & Connector Collectors

Server-side pollers/connectors that pull logs from external platforms. Reads need analyst+, writes need **admin**; connector URLs are SSRF-guarded and credentials are encrypted at rest and masked on read.

**Working with masked credentials.** Every read returns stored secrets as a placeholder (`***`, or `***hidden***` on some surfaces) — never the value. On an **update** the placeholder means *unchanged*: post it back, or omit the field, and the stored credential survives. On a **create** it is refused with a `400` naming the field, because there is nothing stored to keep and the placeholder would otherwise be saved as the credential — leaving a collector that reads as configured and fails every call. So cloning a connector means supplying its secret again; the same applies to secret-shaped keys inside `extraConfig`, `headers` and `authentication`.

```
GET|POST /api/azure-collectors                — Azure Monitor/Entra log collectors (GET|PATCH|DELETE /:id, POST /:id/test)
GET|POST /api/cloudtrail-collectors           — AWS CloudTrail collectors (GET|PUT|DELETE /:id, POST /:id/test, POST /:id/poll, POST /test)
GET|POST /api/firewall-connectors             — firewall integrations for log pull + IP blocking (GET|PATCH|DELETE /:id, POST /test, POST /block)
GET|POST /api/file-watch-sources              — server-side file/directory tail sources (GET|PATCH|DELETE /:id)
POST     /api/file-watch-sources/validate     — dry-run a config: which files the glob resolves to now, plus errors/warnings — nothing is saved (admin)
GET      /api/file-watch-stats                — file-watch runtime stats (admin only — node-wide, see Platform-scope telemetry)
```

**File-watch sources and the ingest gate.** A tailed file is operator-curated input, so its lines skip the gate's *security-score* heuristic (which exists to thin firehose sources) — an nginx `200`, a JSON app event or a plain `INFO` line lands instead of being discarded as `low-score:0`. Everything explicit still applies: tenant keep/drop rules always, and — when volume reduction is switched on (`LOG_GATE_REDUCTION=on`; off by default, when the gate stores every accepted event) — built-in noise patterns (health-check chatter), dedup and the hard per-source EPS block. Each source row reports **`eventsRead`** (stored) *and* **`eventsDropped`** (read from disk, then discarded by one of those policies), so "enabled, 1 file tracked, 0 events, no error" can no longer mean "the gate ate everything". Changing `startAt` forgets the source's saved offsets, so switching `end` → `beginning` really backfills; truncation is detected by content as well as by size, so a `copytruncate` that regrows the file past the old offset before the next poll no longer resumes mid-line inside new content. The content check compares the file's first 256 bytes to what they were at the last reset, so a rewrite that begins with the *same* 256 bytes (a fixed banner line, identical leading records) is still invisible to it — prefer logrotate's default rename/`create` mode over `copytruncate` where you can.

---

## Search & ExQL

ExQL is ExSIEM's pipe-based query language (`logs | search "failed password" | stats count by sourceIp | sort -count`). The authoritative grammar is served in-app:

```
GET /api/exql/syntax
```
Returns the full versioned syntax reference — pipes, operators, stats functions, shortcuts, examples (cached 1 h client-side).

```
POST /api/exql/execute        (alias: POST /api/logs/exql)
```
Execute an ExQL query. AI-search rate limit applies (10/5 min). Any authenticated role may query.

**Request:** `{ "query": "firewall action=block last 1h | count by sourceIp", "timeRange"?: "7d", "limit"?: 1–10000, "offset"? }`. If the query carries no time expression or `head` pipe, the server injects them from `timeRange`/`limit`.

**Reference-set membership:** `<field> in_referenceset "Set name"` / `<field> not_in_referenceset "Set name"` (base query or `| where`) test a field against one of the tenant's [reference sets](#reference-sets--network-inventory) — exact, case-insensitive, read live, `logs` source only. On the Postgres tier it compiles to a tenant-scoped parameterised subquery; over the ClickHouse / cold tiers it is applied as a residual filter in Node after the page is fetched (the plan's `reason` says so). A set name the tenant does not have is a typed refusal: `{ "success": false, "errorCode": "EXQL_REFERENCE_SET", "supportedFields": [<the sets that exist>] }` rather than an empty result.

**Response:**
```json
{
  "success": true,
  "query": "firewall last 1h | head 100",
  "compiledSQL": "SELECT ...",
  "rows": [ ... ],
  "totalCount": 1234,
  "executionMs": 42,
  "columns": ["timestamp", "message"],
  "aggregation": { "groupBy": "sourceIp", "values": { } },
  "timechart": { "buckets": [ ] },
  "format": "table",
  "warnings": []
}
```

**Learned queries** (NL→ExQL pairs the AI generator has learned, analyst+):

```
GET    /api/exql/learned        — list
DELETE /api/exql/learned/:id    — prune one
DELETE /api/exql/learned        — wipe the tenant's store
```

### AI Log Search

```
POST /api/logs/ai-search
```
Natural-language search across logs (analyst+, AI rate limit; queries are audit-logged). **Request:** `{ "query": "failed SSH logins from external IPs in the last hour" (≤2000 chars), "timeRange"?, "startDate"?, "endDate"?, "logLevel"?, "category"?, "source"?, "executionMode"?: "interpreted" | "deterministic" }`. A query that is already ExQL runs verbatim and is metered on the structured-search budget instead of the AI one; so is plain English when no model would answer it (none resolves for the tenant and the `log_search` task, or the user's grant excludes the task) — on a server with no AI a keyword search used to answer `429 Too many AI search requests` after ten in five minutes. A bare keyword matches anywhere in the event, payload values included (`docs/EXQL_REFERENCE.md` § Keyword search). `executionMode: "deterministic"` refuses the model outright (the Log Search page's **Search** tab); prose is then translated by the built-in translator (`server/nlHeuristicTranslator.ts`). **Response:** the rows, the executed `exqlQuery`, `queryOrigin` (`ai` | `learned-cache` | `heuristic`), `naturalLanguage`, and `aiFallbackReason` (`model-unavailable` | `model-rejected` | `deterministic-mode` | `null`) saying why a natural-language input did not run through a model, plus the zero-result consistency fields (`reliability`, `hotStoreFallback`, `fallbackReason`, `warnings`) documented in `docs/EXQL_REFERENCE.md` §14, and `completeness` — the multi-tier receipt (`partial`, `totalIsLowerBound`, `degraded`, `tiers`, `reason`; per tenant and rolled up on a sweep) that says when a tier failed or was not read and when the count is a floor (`docs/EXQL_REFERENCE.md`, "The completeness receipt").

`POST /api/logs/search`, `POST /api/log-search`, and `POST /api/siem/logs/search` are `307` redirects to this endpoint.

**Cross-tenant sweep.** `"tenantIds": ["…", …]` runs the same query over each named tenant (superadmin, or an analyst whose tenant grants cover every one; never an API key — `403` otherwise). How many one sweep may name scales with the deployment — 20 per data node, see `GET /api/logs/sweep-capacity` below; more is `400 { code: "SWEEP_TENANT_LIMIT", message, requested, limit, capacity }`, the message saying how the limit was computed and how to raise it. The tenants are searched a few at a time (`SWEEP_CONCURRENCY`) inside a time budget (`SWEEP_TIME_BUDGET_MS`, default 90 s); a tenant the budget did not reach is still answered for. **Response (sweep):** `sweep: true`, the merged `logs` (newest first, first 200), `totalCount` (searched tenants only), and `tenantCounts[]` — one per tenant, in the order asked — each `{ tenantId, tenantName, count, status, notSearchedReason, error, exqlQuery, queryOrigin, reliability, hotStoreFallback, fallbackReason, completeness }`, where `status` is `searched`, `error` (the leg threw; `error` says why) or `not-searched` (`notSearchedReason: "time budget reached"`; `count` is 0 and means **no result**, not zero matches). `notSearchedTenants[]` lists `{ tenantId, tenantName, reason }` for the latter — send exactly those ids as `tenantIds` to finish the sweep — and the rolled-up `completeness` is `partial` with them named in `notSearched` and in `reason`. `reliability` is `partial` when any leg errored or was not searched. `sweepRun` is `{ tenants, limit, concurrency, peakInFlight, timeBudgetMs, budgetReached }`. `warnings` (each prefixed with its tenant's name) is capped at 20 messages; no tenant is ever capped out of `tenantCounts`.

```
GET /api/logs/sweep-capacity
```
How many tenants one sweep may name on this deployment, and why (superadmin, or an analyst with tenant grants beyond their home tenant; not API keys). **Response:** `{ limit, perNode, units, parts: [{ kind: "server" | "data-node" | "clickhouse", label, units }], computedLimit, override, explanation, howToRaise, concurrency, timeBudgetMs, graceMs }` — e.g. `limit: 40, explanation: "20 per data node × 2: this server + 1 database node"`. A unit is this server, each registered node of type `database`/`data`/`clickhouse`/`search` that is online with a heartbeat in the last 90 s (not `ingest`), and ClickHouse — not a read replica, which relieves dashboards and reports but carries no search (searches read the primary); `override` is `SWEEP_MAX_TENANTS` when set. The node count is cached for 30 s. Settings: `docs/CONFIGURATION.md` § Cross-tenant sweep.

### Search suggestions

```
GET /api/logs/suggest
```
The host or user names this tenant has seen, for Log Search's type-ahead (analyst+, tenant-isolated). **Query:** `kind` = `host` | `user` (required), `q` = what has been typed (may be empty; ≤255 characters; `%` and `_` are literal), `limit` = 1–50 (default 10). Names containing `q`, case-insensitively — those that start with it first, then the most recently seen. Hosts come from the tenant's logs (source, `host.name`, `host.hostname`), its registered agents and its network assets; users from the logs' user and `user.name` (`server/observedValues.ts`). **Response:** `{ "kind", "q", "suggestions": [{ "value", "lastSeen", "origins": ["logs" | "agent" | "asset", …] }] }`. An unknown `kind` or an over-long `q` is a `400`; the all-tenants aggregate view answers an empty list.

`POST /api/siem/ai-log-search` is the older **token-and-intent search**, kept for API callers: a `severity:` / `source:` / `ip:` / `category:` / `after:` / `before:` DSL inside the query string runs exactly (`mode: "structured"`); a token-less sentence of three or more words is translated by the tenant's `log_search` model into a strict JSON filter (`mode: "ai"`, `modelInvoked: true`, `normalizedFilters`, `interpretation`), with model-inferred `source`/`category` facets relaxed on a zero result and the evidence returned as a marked fallback (`queryRewrite`, `fallbackRows`); when no model answers, a literal substring search runs and the response says so (`mode: "literal_fallback"`). It does not use ExQL, the ExNorm fields or the built-in translator; `dateRange` and `storageBackend` are accepted for compatibility and ignored (only the local database is searched, over the window the intent names). New integrations should call `POST /api/logs/ai-search` above, which the Log Search page uses.

### Saved Searches

Saved (optionally scheduled/alerting) ExQL searches. Writes need analyst+.

```
GET    /api/saved-searches              — list
POST   /api/saved-searches              — create
GET    /api/saved-searches/:id          — get one
PATCH  /api/saved-searches/:id          — update
DELETE /api/saved-searches/:id          — delete
POST   /api/saved-searches/:id/run      — execute now and materialize the result cache
GET    /api/saved-searches/:id/cached   — read the last result without re-running (sub-10 ms)
GET    /api/saved-searches/:id/history  — last 50 runs (in-memory; lost on restart)
POST   /api/saved-searches/:id/opt-out  — a child tenant switches an inherited search off for itself (analyst+; only where the owner allows it)
DELETE /api/saved-searches/:id/opt-out  — …and back on
GET    /api/saved-searches/:id/opt-outs — the owner: which child tenants opted out, by name, when, by whom, why
```

**Create request:** `{ "name" (required), "query" (required, ExQL), "description"?, "schedule"?, "isEnabled"?: true, "alertOnResults"?, "alertSeverity"?: "critical|high|medium|low", "alertMinResults"?: 1, "tags"?, "appliesToChildren"?: false, "childMayDisable"?: false }`.

**Child tenants (policy propagation, phase 2b).** `appliesToChildren` lists the search — this one row, never a copy — in every tenant below its owner whose [link](#tenant-hierarchy-parent-and-child-tenants) path has `policyPropagationEnabled` on, and lets it be RUN there: `POST /:id/run` in a child executes the owner's query over the **child's own events** and answers the usual run shape plus `inherited: true`, `inheritedFrom`, `alertCreated: false` — nothing is written to the owner's row (no run stats, no cache) and no alert is raised. The schedule, the alerting and the result cache stay with the owner's tenant: a scheduled, alerting search does not fire alerts in its children (what propagates is the definition). In a child, an inherited search is listed only when every link on the path has `parentVisibleToChild` on, read-only (`inherited: true`, `inheritedFrom` the owner's name, `readOnly`, `optedOut`, `schedule: null`, `alertOnResults: false`, zeroed run stats, under the child's own `tenantId` with `createdBy: null`); `PATCH` and `DELETE` answer `403 inherited_saved_search_read_only` (or `404` while hidden); `GET /:id/cached` answers `cached: false` with no rows (the owner's cache never reaches a child); `/history` stays with the owner (`404` in the child). An owner's rows carry `inheritedBy` and `optOutCount`; `childMayDisable` lets a child opt out (`403 child_may_not_disable` otherwise; `400 own_saved_search` on the tenant's own search).

### Federated Search

Query across multiple ExSIEM installs. Instance management is admin; searches need analyst+.

```
GET    /api/federated/instances          — registered peer instances
POST   /api/federated/instances          — register a peer (admin)
PATCH  /api/federated/instances/:id      — update (admin)
DELETE /api/federated/instances/:id      — remove (admin)
POST   /api/federated/instances/:id/ping — liveness check
GET    /api/federated/search/history     — past federated searches
```

---

## The `/api/siem/*` Namespace

`/api/siem/*` is the production SIEM core (~105 routes): log-source lifecycle and ingest, log/alert retrieval and lifecycle, correlation rules, MITRE and compliance reference data, integration connectors, SLA config, AI task routing, data fields, Sigma import, and suppression rules. All routes are session/API-key authenticated + tenant-isolated except the two per-source ingest routes above (token-authenticated).

Several legacy prefixes are transparent aliases: `/api/alerts/*` → `/api/siem/alerts/*`, `/api/correlation-rules/*` → `/api/siem/correlation-rules/*`, `/api/logs/sources` → `/api/siem/log-sources`, `/api/siem/offenses` and `/api/soc/offenses` → `/api/offenses`.

### Log Sources

```
GET    /api/siem/log-sources                       — list (max 500; ?search=&sourceType=&status=; secrets stripped; EPS computed)
GET    /api/siem/log-sources/:id                   — one source
POST   /api/siem/log-sources                       — create (admin)
PATCH  /api/siem/log-sources/:id                   — update (admin; blank credential fields are back-filled, edits never wipe stored secrets)
DELETE /api/siem/log-sources/:id                   — delete (admin)
POST   /api/siem/log-sources/:id/rotate-token      — new ingest token, returned once (admin)
POST   /api/siem/log-sources/:id/test              — reachability test (synthetic event, or a live poll for cloud_api sources)
POST   /api/siem/log-sources/validate-endpoint     — dry-run cloud-API credentials before saving (admin)
POST   /api/siem/log-sources/:id/poll-now          — force an immediate cloud-API poll (admin)
```

**Create request (key fields):** `{ "name" (required), "sourceType": "syslog_udp|syslog_tcp|syslog_tls|webhook|agent|cloud_api|file_watch|kafka|beats" (required), "parserType"?: "auto|syslog_rfc3164|syslog_rfc5424|json|cef|leef|csv|regex|grok", "isEnabled"?: true, "apiEndpoint"?, "pollIntervalMinutes"?: 1–1440, "pollCredentials"?: { "authType": "none|bearer|api_key|basic|custom", ... } }` (credentials encrypted at rest). For push-type sources the response includes the raw `webhookToken` **once**.

### Logs

```
GET /api/siem/logs
```
Paginated log retrieval (requires the `read:logs` scope for API keys). **Query:** `page` (default 1), `limit` (1–500, default 50), `search`, `level`, `source`, `category`, `sourceIp`, `startDate`, `endDate`, and `tenantId` (superadmin only — superadmins search all tenants by default).

**Response:** `{ "logs": [ { ..., "offenseId", "offenseTitle" } ], "total", "page", "totalPages", "limit" }`.

### Alerts (`/api/siem/alerts`, aliased at `/api/alerts`)

```
GET   /api/siem/alerts                    — list (?limit=1–200&offset=&severity=&status=&search=) — bare array; total in X-Total-Count
GET   /api/siem/alerts/:id                — one alert
GET   /api/siem/alerts/clustered          — ML-deduplicated view (?severity=&limit=&hours=)
GET   /api/siem/alerts/stats/summary      — counts by status/severity/category
POST  /api/siem/alerts                    — create manually (analyst+)
PATCH /api/siem/alerts/:id                — update fields/status (analyst+)
POST  /api/siem/alerts/:id/acknowledge    — acknowledge & self-assign (400 if not status "new")
POST  /api/siem/alerts/:id/resolve        — resolve: { "resolution" (required), "rootCause"?, "isFalsePositive"? }
POST  /api/siem/alerts/:id/escalate       — escalate: { "escalatedTo"?, "reason"? }
POST  /api/siem/alerts/:id/feedback       — false-positive feedback loop
GET   /api/siem/alerts/:id/notes          — the alert's comments (noteType "comment") and history (acknowledge / escalate / resolve rows), newest first
POST  /api/siem/alerts/:id/notes          — add a comment { "content" } (stored with noteType "comment")
GET   /api/siem/alerts/sla/metrics        — SLA compliance metrics
GET   /api/siem/alerts/sla/breaches       — current SLA breaches
```

**Create request:** `{ "title" (required), "severity": "critical|high|medium|low|informational" (required), "category": "malware|intrusion|phishing|dos|data_exfil|policy_violation|reconnaissance|other" (required), "description"?, "sourceRuleId"?, "mitreTechniqueIds"?, "threatScore"?: 0–10 (the scale the correlation engine writes: critical 9, high 7, medium 5, low 3), "confidenceScore"?: 0–100 }`. Identical alerts within the last hour are deduplicated — you get `200` with `"deduplicated": true` instead of a new `201`.

Status lifecycle: `new → acknowledged → investigating → escalated → resolved | closed | false_positive`. Lifecycle timestamps (`acknowledgedAt`, `resolvedAt`, `closedAt`) are stamped automatically; reopening clears `resolvedAt`.

### Correlation Rules (`/api/siem/correlation-rules`, aliased at `/api/correlation-rules`)

```
GET    /api/siem/correlation-rules                 — list (?limit=&offset=&search=&origin=own|inherited; carries `scope`)
GET    /api/siem/correlation-rules/:id             — one rule
GET    /api/siem/correlation-rules/stats           — totals
GET    /api/siem/correlation-rules/noisy           — highest-firing rules
GET    /api/siem/correlation-rules/:id/stats       — per-rule fire/false-positive stats
POST   /api/siem/correlation-rules                 — create (content_developer+)
PATCH  /api/siem/correlation-rules/:id             — update (content_developer+)
DELETE /api/siem/correlation-rules/:id             — delete (content_developer+)
POST   /api/siem/correlation-rules/:id/test        — evaluate against a sample event, no DB write
POST   /api/siem/correlation-rules/:id/backtest    — replay over historical logs (analyst+)
POST   /api/siem/correlation-rules/ai-generate     — draft a rule from natural language (content_developer+, AI rate limit)
POST   /api/siem/correlation-rules/:id/suppress    — attach a suppression window (content_developer+)
POST   /api/siem/correlation-rules/:id/opt-out     — a child tenant switches an inherited rule off for itself (content_developer+; only where the owner allows it)
DELETE /api/siem/correlation-rules/:id/opt-out     — …and back on
GET    /api/siem/correlation-rules/:id/opt-outs    — the owner: which child tenants opted out, by name, when, by whom, why
```

**Create request:** `{ "name" (required), "description"?, "ruleType"?: "threshold|sequence|aggregation|pattern_match|baseline_deviation", "severity"?: "medium", "category"?, "conditions"?: [...], "timeWindow"?: 1–10080 (MINUTES — stored as `timeWindowMinutes`, the column the engine reads; `ruleLogic.timeWindow` is accepted too and means the same; omitted → 5), "threshold"?, "groupBy"?, "uniqueField"?, "mitreTechniqueIds"?, "ruleLogic"? }`. Conditions using `regex`/`not_regex` operators are rejected unless the pattern passes the ReDoS safety check (rules run on the ingest hot path).

**Child tenants (policy propagation, tenant hierarchy phase 2).** Two more fields, both default `false`: `appliesToChildren` — the rule is evaluated, from this one row, for every event of every tenant below its owner whose [link](#tenant-hierarchy-parent-and-child-tenants) path has `policyPropagationEnabled` on at every link; the alert lands in the child's tenant with the rule's id and name; `childMayDisable` — a child may opt out of it. Nothing is copied: edit the rule and every child follows at the engine's next refresh. In a **child**, an inherited rule is listed only when every link on the path has `parentVisibleToChild` on; a listed row carries `inherited: true`, `inheritedFrom` (the owner's **name**), `readOnly: true`, `childMayDisable`, `optedOut`, and is presented under the child's own `tenantId` with `createdBy: null` — the owner's tenant id and author never appear in a child's response. `PATCH`, `DELETE`, the enable toggle and `/suppress` on an inherited rule answer `403 inherited_rule_read_only` naming the owner (or `404` while the rule is hidden). `GET /:id`, `/test` and `/backtest` work read-only on a visible inherited rule (over the child's own events/logs); `/versions`, `/sigma` and restore stay with the owner (`404` in the child). The list's `scope` says `{ descendants, inherited, inheritedVisible }`; `/stats` adds `own`, `inherited` (rules the workspace is subject to from above, counted in `total`/`active`/`mitreTechniques` whether or not listed) and `propagated`; an owner's rows carry `inheritedBy` (tenants reached) and `optOutCount`, and its `/:id/stats` and list efficacy aggregate the alerts the rule raised across those tenants (`childTenants`, `childAlerts`). **Opt-out:** `POST /:id/opt-out` (`{ "reason"? }`) is `403 child_may_not_disable` until the owner sets `childMayDisable`, `404` while the rule is hidden, `400 own_rule` on the tenant's own rule; it is honoured by the engine at its next refresh and only while the owner keeps allowing it; `DELETE` undoes it (`changed: false` when there was none). Alerts a child's events raised through an inherited rule carry `ruleName`, `ruleInherited: true` and `ruleOpenable` (false while the rule is hidden — the client shows the name without a link).

`threshold`, `groupBy` and `uniqueField` may be given at the top level or inside `ruleLogic` — the engine compiles from `ruleLogic`, and the server folds the top-level values into it (synthesising a `ruleLogic` when none is sent). A top-level and nested `groupBy`/`uniqueField` that disagree are a `400 Conflicting grouping`; for `threshold` an explicitly sent nested value wins. On `PATCH`, grouping fields merge into the stored `ruleLogic` (patching one does not erase the other), and `null` clears a grouping field. Every read (`GET` list, `GET /:id`, and the create/patch responses) mirrors `threshold`, `groupBy` and `uniqueField` to the top level.

**Version history:** `GET /api/siem/correlation-rules/:id/versions` (newest first; `?limit=&offset=`; each entry carries `version`, `action` — `created | updated | enabled | disabled | deleted | restored | imported | auto_disabled` — `changedFields`, `diff` `{field: {from, to}}`, `actorType`/`actorLabel`, `note`, `createdAt`), `GET /api/siem/correlation-rules/:id/versions/:version` (adds the full `snapshot`), `POST /api/siem/correlation-rules/:id/versions/:version/restore` (content_developer+; writes the snapshot back through the same regex-safety and field gates an edit passes, records a `restored` version, and recreates a deleted rule under its original id — `recreated: true`). History is tenant-scoped and survives the rule's deletion. A rule that predates the history gets a baseline `created` version captured on its first change.

**Sigma export:** `GET /api/siem/correlation-rules/:id/sigma` (YAML; `?download=1` for an attachment, `?format=json` for `{ yaml, notes, correlation }`), `POST /api/siem/correlation-rules/sigma-export` with `{ "ids"?: [...], "enabledOnly"?: bool, "imported"?: "include|only|exclude" }` (one multi-document YAML file, up to 5,000 rules, `X-ExSIEM-Rule-Count` header). The Sigma body is the portable approximation (selection with `|contains`/`|startswith`/`|endswith`/`|re`/`|all`, value lists for OR, `filter_N` + `and not` for negations, a Sigma v2 `correlation` document when threshold > 1); `x-exsiem` carries the lossless native form (threshold, window, grouping, custom expression, type, category, exact conditions, and a hash of the detection block). Re-importing an untouched export is exact; a hand-edited detection block wins over the native conditions. What Sigma cannot say (reference-set membership, a custom expression) is listed under `x-exsiem.unexported` and in the export notes, never silently dropped.

**Sigma import:** `POST /api/siem/sigma/import` (bulk-convert Sigma YAML to correlation rules, content_developer+), `POST /api/siem/sigma/preview` (convert without persisting), `GET /api/siem/sigma/rules`, `DELETE /api/siem/sigma/rules/:id`.

**Suppression rules:** `GET|POST /api/siem/suppression-rules`, `GET|PATCH|DELETE /api/siem/suppression-rules/:id`, `POST /api/siem/suppression-rules/suggest` (propose suppressions from recent noise). **Child tenants (policy propagation, phase 2b):** `appliesToChildren` and `childMayDisable` on a rule (create and PATCH), both default `false`. A propagated rule is in a child's EFFECTIVE suppression set — its own rules plus the enabled propagated rules of every tenant above it reached through links with `policyPropagationEnabled` on, minus its honoured opt-outs — and suppresses the child's alerts at once; the hit counter lands on the owner's row. The list answers `{ rules, scope: { descendants, inherited, inheritedVisible } }`; in a child, an inherited rule is listed only when every link on the path has `parentVisibleToChild` on, read-only (`inherited: true`, `inheritedFrom` the owner's name, `readOnly`, `optedOut`, `hitCount: null`, under the child's own `tenantId` with `createdBy: null`); `PATCH` and `DELETE` on it answer `403 inherited_suppression_rule_read_only` (or `404` while hidden; `DELETE` of an id the tenant does not own is a `404`, no longer a silent `204`). An owner's rows carry `inheritedBy` and `optOutCount`. Opt-out: `POST|DELETE /api/siem/suppression-rules/:id/opt-out` (content_developer+; `403 child_may_not_disable` until the owner allows it, `404` while hidden, `400 own_suppression_rule` on the tenant's own rule; `{ ruleId, optedOut, inheritedFrom, appliesFrom }`), `GET /api/siem/suppression-rules/:id/opt-outs` (the owner: which child tenants opted out, by name, when, by whom, why).

### Readiness & First Run

```
GET  /api/setup/readiness          — is this tenant monitoring? named conditions, each verified by measurement
POST /api/setup/readiness/recheck  — recompute now (admin)
GET  /api/deployment-shape         — { shape: "single_org" | "mssp" | "unset", tenantCount }
PUT  /api/deployment-shape         — { shape } (admin); a single-org install hides the tenant switcher
POST /api/onboarding/invite        — { email, role?, firstName?, lastName? } → creates the account with a one-time
                                     temporary password; emailed when SENDGRID_API_KEY is set, otherwise returned ONCE
                                     with `emailed: false` (admin; role ≤ caller's; 409 if the email exists anywhere)
GET  /api/log-sources/listeners    — where THIS install listens (syslog/OTLP/HEC/Beats/NetFlow/agent), from the running config
```

`GET /api/setup/readiness` returns `{ ready, requiredTotal, requiredVerified, conditions[], computedAt }`. Each condition is
`{ key, label, required, status: "verified" | "unverified" | "attention", message, href, verifiedAt, detail }`. Required
conditions: `source` (a real, non-demo event reached this tenant — rows written by the demo seeder are excluded via
`demo_seed_ledger`), `alerting` (a notification channel PASSED a send test — `POST /api/notification-channels/:id/test`
records `last_test_at` / `last_test_ok` / `last_test_error` on the channel), `backup` (a backup completed; a restore is
proven only by restoring), `admin_mfa` (every active admin in the tenant has MFA). Optional: `ai_model` (a model answered
its test — `POST /api/ai-models/:id/test` now records the outcome in `ai_model_status`), `team` (more than one active user).
`ready` is true only when every required condition is verified. Cached 20 s per tenant.

### Reference Data, SLA, Integrations & More

```
GET /api/siem/mitre/techniques               — ATT&CK catalog (?tactic=&search=; global, not tenant-scoped)
GET /api/siem/mitre/techniques/:techniqueId  — one technique (also .../rules and .../alerts, tenant-scoped)
GET /api/siem/mitre/tactics                  — tactic list
GET /api/siem/mitre/coverage                 — technique coverage matrix
GET /api/siem/compliance-frameworks          — SOC 2, HIPAA, PCI DSS 4.0, NIST CSF, ISO 27001, GDPR, CIS Controls
GET /api/siem/dashboard/summary              — SOC dashboard cards + alert/infrastructure/health rollup
GET /api/siem/system-health                  — host + platform health (admin)
GET /api/siem/metrics/realtime               — live tenant counters
GET /api/siem/metrics/alert-trends           — alert time series
```

- **Compliance reports:** `GET|POST /api/siem/compliance-reports`, `POST /api/siem/compliance-reports/from-template`, `POST /api/siem/compliance-reports/:id/generate`, `GET /api/siem/compliance-reports/:id/runs`, `POST /api/siem/compliance/report` (ad-hoc), `GET /api/siem/compliance/coverage-matrix`. Frameworks: `soc2|hipaa|pci_dss|nist_csf|iso27001|gdpr|cis_controls|custom`.
- **Integrations:** `GET /api/siem/integration-providers` (catalog), `GET|POST /api/siem/integrations`, `POST /api/siem/integrations/from-provider`, `POST /api/siem/integrations/:id/test`, `PATCH|DELETE /api/siem/integrations/:id` (admin). Providers: Slack, Discord, Teams, Telegram, Mattermost, SMTP, Jira, ServiceNow, PagerDuty, OpsGenie, ntfy, Twilio, custom webhook. Stored secrets are masked on read.
- **SLA:** `GET|POST /api/siem/sla-configs`, `GET|PATCH|DELETE /api/siem/sla-configs/:id` (admin), `GET /api/siem/sla-metrics` — per-severity response/resolution targets.
- **AI task routing:** `GET /api/siem/ai-task-types`, `GET|POST /api/siem/ai-task-assignments`, `GET|PATCH|DELETE /api/siem/ai-task-assignments/:id`, `POST /api/siem/ai-task-assignments/:taskType/test`, `GET|PUT /api/siem/ai-token-budget` (admin) — route each AI task type to a model and cap monthly spend.
- **Data fields:** `GET|POST /api/siem/data-fields`, `GET|PATCH|DELETE /api/siem/data-fields/:id`, `GET /api/siem/data-fields/categories/summary`, `POST /api/siem/data-fields/seed` (content_developer+). Seed is additive and idempotent: it inserts only built-in catalog fields (`server/dataFieldCatalog.ts`) not already present, so re-running after an upgrade picks up newly shipped fields. `POST /api/siem/data-fields/discover` (content_developer+) samples the tenant's recent normalized payloads and registers non-catalog paths as `discovered` fields (typed, sampled, capped per tenant).
- **ExNorm (normalized data model):** `GET /api/exnorm` returns the shipped model (`shared/exnorm.ts`) — every data model, its fields, each field's short name, aliases, ingest keys, storage target and CIM name — cached like the ExQL syntax reference. `GET /api/exnorm/resolve?field=<spelling>` answers what one spelling means: the ExNorm field, and the exact column or normalized-document path the ExQL engine executes it against (the engine's own resolution, so it also covers legacy aliases and catalogued dotted paths the model does not define). Neither reads tenant rows. See [docs/EXNORM.md](EXNORM.md).

---

## Security Logs

```
GET /api/security-logs        (alias: /api/siem/security-logs)
```

**Query parameters:** `tenantId` (superadmin), `limit` (default 500, max 10000), `level` (`error|warn|info|debug`), `source`, `category`.

**Response:** array of log rows: `{ "id", "tenantId", "source", "level", "category", "message", "timestamp", "sourceIp", "sourceAgentType", "rawPayload" }`.

Related log endpoints:

```
GET  /api/logs/statistics         — aggregated stats by level/category/time window (superadmin)
GET  /api/logs/analytics          — time-series volume trends
GET  /api/logs/export             — export as CSV/JSON (?format=&from=&to=&level=&limit=)
GET  /api/logs/disk-usage         — storage usage of the host (superadmin)
GET  /api/logs/health             — ingestion pipeline health (syslog, batch writer, queues) (superadmin)
GET  /api/logs/management         — retention/tier configuration view
POST /api/logs/archive            — archive old logs to cold storage (superadmin)
POST /api/logs/cleanup            — remove logs past retention (superadmin)
POST /api/logs/emergency-cleanup  — emergency space recovery (superadmin)
POST /api/logs/verify-integrity   — verify stored checksums (superadmin)
```

The six statistics/health/disk-usage/archive/cleanup/verify-integrity routes act
on the server's OWN log directory — one set of files holding every tenant's
audit, security and application events — or on the host's disk, so they are
superadmin-only; a tenant administrator gets `403`.

---

## NetFlow

Network flow analysis (tenant-scoped, any authenticated role):

```
GET    /api/netflow/flows              — flow records (filterable)
DELETE /api/netflow/flows              — purge flow data
GET    /api/netflow/stats              — volume/protocol stats
GET    /api/netflow/timeline           — flow volume over time
GET    /api/netflow/top-conversations  — top talkers
GET    /api/netflow/collectors         — collector status
```

---

## Dashboard

```
GET /api/dashboard-stats                    — summary (total logs, active threats, alert counts)
GET /api/dashboard-data/security-logs       — recent logs for the dashboard widget
GET /api/dashboard-data/ai-insights         — recent AI insights
GET /api/dashboard-data/system-metrics      — CPU, memory, EPS
```

### Custom Dashboards

```
GET    /api/custom-dashboards                     — list
POST   /api/custom-dashboards                     — create
GET    /api/custom-dashboards/:id                 — one
PUT    /api/custom-dashboards/:id                 — update
DELETE /api/custom-dashboards/:id                 — delete
POST   /api/custom-dashboards/ai-generate         — generate a layout from plain English: { "prompt": "Executive overview with KPIs..." } → { dashboard, reasoning, generatedBy: "model" | "keyword-template", modelInvoked }. The keyword template answers when no model does, and the response says so.
GET    /api/custom-dashboards/:dashboardId/widgets — list widgets
POST   /api/custom-dashboards/:dashboardId/widgets — add widget
PUT    /api/dashboard-widgets/:id                 — update widget
DELETE /api/dashboard-widgets/:id                 — delete widget
GET    /api/custom-dashboards/:dashboardId/shares — list shares
POST   /api/custom-dashboards/:dashboardId/share  — share with users/tenants
```

---

## Offenses

Offenses are correlated security incidents composed of related alerts and logs. `/api/siem/offenses` and `/api/soc/offenses` are aliases. API keys need `read:offenses`/`write:offenses`.

```
GET    /api/offenses         — list (?status=&severity=&search=&limit=1–500&offset=; X-Total-Count header)
POST   /api/offenses         — create: { "title", "description", "severity", "status"?, "sourceIp"? }
GET    /api/offenses/:id     — full details
DELETE /api/offenses/:id     — delete
```

`status` accepts a single value, `active` (= `open,investigating`), or a comma-separated list of `open|investigating|resolved|closed|false_positive`. `search` matches title/description/category and offense-id prefixes (with or without `#`).

### Offense Evidence & Collaboration

```
GET  /api/offenses/:offenseId/logs         — associated logs
POST /api/offenses/:offenseId/ai-summary   — markdown risk assessment + recommended actions: { summary, generatedBy: "model"|"template", model, modelInvoked, cached }; the model is the incident_response assignment for the calling user, the template when none is usable
```

**Comments** (analyst+ to write). An offense's comments are stored as *offense notes* — the paths below keep that name — and the offense page shows them as its Comments thread; notes and comments are the same thing.

```
GET    /api/offenses/:offenseId/notes   — the offense's comments, newest first (with resolved author names)
POST   /api/offenses/:offenseId/notes   — add a comment: { "content", "title"?, "noteType"?: "general|investigation|remediation|escalation|closure", "priority"?, "tags"?, "isPrivate"?, "aiAccessible"? }
GET    /api/offense-notes/:id           — one comment
PATCH  /api/offense-notes/:id           — edit (stamps editedBy)
DELETE /api/offense-notes/:id           — delete
```

**Artifacts** (IOC-like items attached to an offense, analyst+ to write):

```
GET    /api/offense-artifacts        — list (?offenseId=). Without params: newest 2000 as a bare array (legacy shape). With ?limit= (1–2000, default 500) and/or ?offset=: paged envelope { artifacts, total, limit, offset, stats: { total, malicious, threatIntelMatches, expiringSoon } } — pages past the 2000-row window
POST   /api/offense-artifacts        — add: { "offenseId" (required), "value" (required), "artifactType"?: "ip_address", "description"?, "confidence"?: 80, "isMalicious"? }
GET    /api/offense-artifacts/:id    — one
PATCH  /api/offense-artifacts/:id    — update ({ "description"?, "confidence"?, "isMalicious"?, "retentionDays"?: 1–3650, "expiresAt"? })
DELETE /api/offense-artifacts/:id    — delete
```

**Note attachments** (25 MB max; images, PDF, txt/csv/json/log, doc(x)/xls(x), zip, pcap — MIME type *and* extension checked):

```
POST   /api/offense-notes/:noteId/attachments   — upload (multipart field "file")
GET    /api/offense-notes/:noteId/attachments   — list
GET    /api/note-attachments/:id                — metadata
GET    /api/note-attachments/:id/download       — stream (Content-Disposition: attachment)
DELETE /api/note-attachments/:id                — delete
```

---

## AI Models

```
GET  /api/ai-models             — list configured models
POST /api/ai-models             — add a model
POST /api/ai-models/:id/test    — test connectivity → { "success", "latencyMs", "modelResponse" }
GET  /api/ai/discover-local     — auto-discover local Ollama models
GET  /api/ai-model-status       — health of all models (latency, error rate, circuit breaker)
GET  /api/ai-cache-stats        — AI response cache stats
```

**Add-model request:**
```json
{
  "name": "llama3.2",
  "modelType": "ollama",
  "endpoint": "http://localhost:11434",
  "isActive": true,
  "maxTokens": 4096,
  "temperature": 0.7
}
```

`modelType` values: `openai`, `anthropic`, `google`, `azure`, `ollama`, `vllm`, `llamafile`, `lmstudio`, `custom_api`. API keys for model management use the `read:ai` / `use:ai` / `manage:ai` scopes.

Per-task model routing and token budgets live under `/api/siem/ai-task-assignments` and `/api/siem/ai-token-budget` (see [the /api/siem namespace](#the-apisiem-namespace)); AI harness metrics at `GET /api/ai/harness/metrics`. See [AI_MODEL_GUIDE.md](AI_MODEL_GUIDE.md).

---

## Threat Intelligence

### MISP

```
GET  /api/misp-configs                          — list MISP servers
POST /api/misp-configs                          — add: { "name", "url", "apiKey", "verifySsl"?, "isActive"? }
POST /api/misp-configs/:id/sync                 — manual sync
POST /api/misp-configs/:id/test                 — connectivity test
POST /api/misp-configs/:id/search-attributes    — search IOCs: { "value", "type" }
POST /api/misp-configs/:id/import-attributes    — import attributes from a MISP event
GET  /api/misp-configs/:id/events/:eventId      — one MISP event
```

### IOC Management

```
GET    /api/iocs                       — list (?type=ip|domain|hash|email|url&severity=&limit=)
POST   /api/iocs                       — create: { "value", "type", "severity", "description"?, "tags"? }
DELETE /api/iocs/:id                   — delete
POST   /api/iocs/:iocId/enrich-misp    — enrich from all configured MISP servers
```

IOCs are deduplicated per tenant on `(type, value)`. API keys use `read:ioc` / `write:ioc`.

### Threat Actors & Feeds

```
GET /api/threat-actors            — threat actor profiles
GET /api/threat-intel/feeds       — configured feeds (DELETE /api/threat-intel/feeds/:id to remove)
```

### Dark Web & Credential Monitoring

```
GET   /api/dark-web-mentions        — list (?status=&limit=)
POST  /api/dark-web-mentions        — create (analyst+)
GET   /api/dark-web-mentions/:id    — one
PATCH /api/dark-web-mentions/:id    — update (analyst+)

GET    /api/credential-monitoring/domains          — monitored domains
POST   /api/credential-monitoring/domains          — add (admin; response includes the DNS-TXT verificationCode)
GET    /api/credential-monitoring/domains/:id      — one
PATCH  /api/credential-monitoring/domains/:id      — update (admin)
DELETE /api/credential-monitoring/domains/:id      — remove (admin)
POST   /api/credential-monitoring/domains/:id/scan — scan now (analyst+; 403 until the domain is DNS-verified, 429 during cooldown, 503 when the upstream circuit is open)

GET   /api/credential-breaches       — list (?status=&limit=)
POST  /api/credential-breaches       — create (analyst+)
GET   /api/credential-breaches/:id   — one
PATCH /api/credential-breaches/:id   — update (analyst+)
```

See [THREAT_INTELLIGENCE_GUIDE.md](THREAT_INTELLIGENCE_GUIDE.md).

---

## UEBA (User and Entity Behavior Analytics)

```
GET|POST /api/ueba/user-profiles           PATCH /api/ueba/user-profiles/:id      — behavior profiles
GET|POST /api/ueba/anomalies               PATCH /api/ueba/anomalies/:id          — detected anomalies
GET|POST /api/ueba/risk-rules              PATCH|DELETE /api/ueba/risk-rules/:id  — risk scoring rules
```

API keys use `read:ueba` / `manage:ueba`. Users can be flagged for enhanced monitoring via `POST /api/response/watch-user` (see [SOAR & Active Response](#soar--active-response)).

---

## Entity Profiling

```
GET  /api/entity-profiling/entity-profiles                 — list (IPs, domains, users, hashes, emails)
GET  /api/entity-profiling/entity-profiles/:id             — one profile
GET  /api/entity-profiling/entity-profiles/:id/sightings   — occurrences across logs, IOCs, UEBA
POST /api/entity-profiling/entity-profiling/aggregate      — rebuild profiles from all sources
GET  /api/entity-profiling/entity-profiling/stats          — totals, high-risk count, last run
GET|POST /api/entity-profiling/entity-profiling-configs    — ML weights & thresholds per entity type
PATCH /api/entity-profiling/entity-profiling-configs/:id
```

---

## Reports

```
GET  /api/reports                       — list generated reports
POST /api/reports/generate              — generate: { "templateId", "period": { "from", "to" }, "title" }
GET  /api/reports/download/:filename    — download
GET|POST /api/report-templates          — templates (GET /:id, DELETE /:id)
GET|POST /api/scheduled-reports         — recurring report schedules (GET|PATCH|DELETE /:id)
```

Compliance reporting lives under `/api/siem/compliance-reports` (see [the /api/siem namespace](#the-apisiem-namespace)).

---

## Security & Access Control

### IP Access Rules

```
GET    /api/ip-access-rules        — list
POST   /api/ip-access-rules        — create: { "type": "block" | "allow", "cidr", "description"? }
GET    /api/ip-access-rules/:id    — one
DELETE /api/ip-access-rules/:id    — delete
```

### SSO Provider Configuration

Per-tenant SAML/OIDC provider CRUD (all **admin** — configs carry IdP secrets, which are encrypted at rest and masked on read):

```
GET|POST /api/sso-configs            — list / create
GET|PATCH|PUT|DELETE /api/sso-configs/:id
POST /api/sso-configs/validate       — validate a config without saving
POST /api/sso-configs/test           — test a body-supplied config
POST /api/sso-configs/:id/test       — test the stored config
```

The pre-auth login flow endpoints (`/api/auth/sso/providers`, `/api/auth/saml/*`) are documented under [Authentication](#sso-saml--oidc).

### SCIM Provisioning Tokens

Credentials an identity provider (Okta, Entra ID) presents to the SCIM 2.0 surface at `/scim/v2`, which answers only while SCIM is turned on (Single sign-on page, or `SCIM_ENABLED=true`). All **admin**, session only — an API key is refused with `403`.

```
GET    /api/scim/tokens       — list (masked: prefix, ceiling, last use, revoked — never the secret)
POST   /api/scim/tokens       — mint: { "name", "maxRole"?: "viewer" | "analyst" | "content_developer" | "admin" }
DELETE /api/scim/tokens/:id   — revoke (the IdP gets 401 from its next call on)
```

**POST response** (the `token` is returned **once**; only its SHA-256 is stored):
```json
{ "id": "…", "name": "Okta production", "tenantId": "…", "maxRole": "analyst",
  "tokenPrefix": "exsiem_scim_ab12cd34…", "token": "exsiem_scim_…", "baseUrl": "https://<host>/scim/v2" }
```
`maxRole` (default `analyst`) is the provisionable ceiling: a role the IdP asks for above it is clamped down and audited, `superadmin` can never be provisioned, and the token cannot modify an existing user above its ceiling. `503 scim_disabled` while SCIM is off.

The SCIM surface itself — `GET /scim/v2/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`, `GET|POST /scim/v2/Users`, `GET|PUT|PATCH|DELETE /scim/v2/Users/:id` — is bearer-only, tenant-bound to the token, rate-limited per token (`SCIM_RATE_LIMIT_PER_MIN`), capped at 64 KB bodies, and documented with the Okta / Entra setup in [USER_MANAGEMENT_GUIDE.md](USER_MANAGEMENT_GUIDE.md#scim-provisioning-okta--entra-id). `DELETE` deactivates and revokes the user's sessions; nothing is ever hard-deleted through SCIM.

### Security Audit Log

```
GET  /api/security/login-events            — login events with IP + outcome
GET  /api/security/audit-events            — all audit events (logins, key creation, config changes, response actions)
GET  /api/security/lockouts                — locked-out accounts (admin)
POST /api/security/lockouts/:userId/unlock — unlock (admin)
GET  /api/security/dashboard               — security summary (recent logins, suspicious activity)
```

API keys reading audit data need `read:audit`. Session management endpoints are under [Authentication → Sessions](#sessions).

---

## Webhooks & Notifications

Inbound alert notifications (distinct from [Data Export](#data-export) drains):

```
GET    /api/webhooks        — list
POST   /api/webhooks        — create
PATCH  /api/webhooks/:id    — update
DELETE /api/webhooks/:id    — delete

GET|POST /api/notification-channels        — notification channel configs
GET|PATCH|DELETE /api/notification-channels/:id
```

**Create request:** `{ "name", "type", "url", "events": ["offense.created", "alert.critical", "threat.detected"], "isActive" }`. `type` values: `slack`, `discord`, `teams`, `telegram`, `pagerduty`, `opsgenie`, `servicenow`, `jira`, `ntfy`, `email`, `custom`. Webhook secrets are encrypted at rest and never returned on reads.

### Ticket status webhooks (Jira / ServiceNow → case)

```
POST /api/integrations/tickets/webhook/jira
POST /api/integrations/tickets/webhook/servicenow
```

Inbound, unauthenticated by session: the ticket system presents the integration's `webhookToken` (configured on the Jira/ServiceNow integration, ≥ 16 characters, encrypted at rest) as `X-Webhook-Token: <token>` or `?token=<token>`; it is compared in constant time. The tenant is the one that owns the matching integration; the ticket is looked up inside that tenant only.

**Jira** — point a Jira webhook (Issue *updated*, optionally *created*) at the URL with `?token=`. The standard event body is accepted; what is read:

```json
{ "issue": { "id": "10042", "key": "SEC-12",
             "fields": { "status": { "name": "Done", "statusCategory": { "key": "done" } } } },
  "user": { "displayName": "Alice" } }
```

**ServiceNow** — a Business Rule (after update on `incident`) POSTs a flat record (also accepted under `incident` or `result`):

```json
{ "sys_id": "c1a2…", "number": "INC0010001", "state": "6", "state_label": "Resolved", "updated_by": "bob" }
```

**Responses:** `202 { "accepted": true }` for every authenticated delivery — a linked ticket that moved, a linked ticket whose status is unchanged (no-op), and an unknown ticket all answer identically, so the endpoint does not reveal which tickets are linked. `401` missing/wrong token · `404` unknown provider · `413` body over 256 KB · `429` more than 120 deliveries per minute for one integration.

**Effect:** the provider status maps to a case status (default map and per-integration `statusMap` in `docs/CONFIGURATION.md` → *Two-way ticketing*) and is applied through the same validated transition as `PATCH /api/cases/:id`, with a timeline entry *"Ticket SEC-12 moved to Done by Alice"* and an audit event. Resolving or closing the case in ExSIEM posts a comment to the Jira issue / resolves or closes the ServiceNow incident.

---

## Reference Sets & Network Inventory

```
GET|POST /api/reference-sets                 — named value lists (IPs, domains, users, hashes) that rules and ExQL test membership against
GET|PATCH|DELETE /api/reference-sets/:id
GET    /api/reference-sets/:id/usage         — the correlation rules whose conditions name this set
GET    /api/reference-sets/:id/entries       — the set's values; ?q= substring, ?limit= (≤10000), ?offset=; X-Total-Count header
POST   /api/reference-sets/:id/entries       — add { "value" } or { "values": [...] } (≤ 10,000 per call; a set holds ≤ 100,000; 413 past either)
DELETE /api/reference-sets/:id/entries       — remove one { "value" }

GET|POST /api/network-assets                 — asset inventory (agent inventory upserts land here too)
GET|PATCH|DELETE /api/network-assets/:id

GET|POST /api/network-segments               — network zones
GET|PATCH|DELETE /api/network-segments/:id
```

API keys use `read:assets` / `write:assets` (reference sets: `read:config` / `manage:config`).

**Reference sets** are keyed by **name** (case-insensitive, unique per tenant): a correlation-rule condition `{ "field": "sourceIp", "operator": "in_referenceset", "value": "Known scanners" }` and the ExQL filter `sourceIp in_referenceset "Known scanners"` both resolve the set by that name. `GET /api/reference-sets` returns each set with `entryCount` and `usedByRules`. Creating or renaming a set to a name the tenant already uses answers **409**. Writes need `content_developer`+. Membership changes reach correlation rules within the engine's cache interval (120 s, per node; the entry write responses carry `cacheRefreshMs`); ExQL reads the set live.

---

## Cases

Full incident case management with timelines, evidence, SLA tracking, and a restorable recycle bin. Reads need any authenticated role; writes need `analyst`+; delete/restore need **admin**.

```
GET    /api/cases                       — list (filters below; X-Total-Count header)
POST   /api/cases                       — create (analyst+)
GET    /api/cases/stats/summary         — counts by status/priority + live SLA-breach count
GET    /api/cases/deleted               — recycle bin (admin; ?limit=200, max 500)
GET    /api/cases/:id                   — case + timeline (activities) + comments + evidence + ticketLinks
PATCH  /api/cases/:id                   — update fields/status/assignment/SLA (analyst+)
DELETE /api/cases/:id                   — delete, snapshotted restorably (admin)
POST   /api/cases/:id/restore           — restore a deleted case (admin)
```

**List query params:** `status` (`open|in_progress|pending|resolved|closed`), `priority` (`critical|high|medium|low`), `assignedTo`, `search` (matches title, description, or case id), `limit` (default 100, max 200), `offset`.

**Create request:** `{ "title" (required, ≤500), "description"?, "priority"?: "medium", "severity"?, "category"?, "assignedTo"?, "offenseId"?, "tags"?, "slaDeadline"? }`. Status always starts `open`; `assignedTo`/`offenseId` must reference rows in your tenant (`400` otherwise). Closing a case via PATCH stamps `closedAt`/`closedBy` with the authenticated user (a client-supplied `closedBy` is ignored).

**Timeline & evidence:**

```
GET    /api/cases/:id/activities              — timeline (newest first, max 500), comments included
POST   /api/cases/:id/activities              — add a comment (analyst+): { "content" (required), "activityType"?: "comment" } — "note" is stored as "comment"
GET    /api/cases/:id/evidence                — list evidence
POST   /api/cases/:id/evidence                — attach (analyst+): { "title" (required), "evidenceType"?: "note", "description"?, "content"?, "source"? }
DELETE /api/cases/:id/evidence/:evidenceId    — remove (admin)
POST   /api/cases/:id/assign                  — { "assignedTo": "<userId>" | null } (analyst+)
POST   /api/cases/:id/link-offense            — { "offenseId": "..." } (analyst+)
POST   /api/cases/:id/ticket                  — { "provider": "jira" | "servicenow" } (analyst+): raise the ticket in the tenant's active integration and link it
```

`evidenceType` values: `log_snippet`, `screenshot`, `file`, `ip_address`, `domain`, `hash`, `note`, `artifact`.

**Comments:** a case's comments are its timeline rows of type `comment` — notes and comments are the same thing, so `POST /api/cases/:id/activities` with `"activityType": "note"` stores a `comment` (it used to store a `note`, which the case page then showed apart from the comments). `GET /api/cases/:id` answers them as `comments`: the newest 500, oldest first, read on their own so a comment never falls out of the thread behind the 200-row `activities` window. A `note` an API caller posted before this change — a person's words with no old/new value — is in `comments` too; the server's own `note` rows ("Case created: …", "Evidence removed: …", ticket sync) are not. `activities` and `GET /api/cases/:id/activities` are unchanged: the whole timeline, comments included.

**Tickets:** `POST /api/cases/:id/ticket` answers `201 { "link": { provider, externalId, externalKey, url, lastStatus, lastCaseStatus, lastSyncedAt, lastSyncSource, lastError } }`, `409` when the case already has a ticket in that provider, `404` when no active integration of that provider exists, `502` when the provider refused. `GET /api/cases/:id` carries the same objects under `ticketLinks`. Status then flows both ways — see [Ticket status webhooks](#ticket-status-webhooks-jira--servicenow--case) and `docs/CONFIGURATION.md` → *Two-way ticketing*.

---

## SOAR & Active Response

### Playbooks

```
GET    /api/soar/playbooks                    — list
GET    /api/soar/playbooks/:id                — playbook + steps (secrets redacted)
POST   /api/soar/playbooks                    — create (requires playbooks:create permission)
PATCH  /api/soar/playbooks/:id                — update (content_developer+)
DELETE /api/soar/playbooks/:id                — delete (content_developer+)
GET    /api/soar/playbooks/:id/steps          — list steps (action config secrets masked)
POST   /api/soar/playbooks/:id/steps          — add step
PATCH  /api/soar/playbooks/:id/steps/:stepId  — update step (masked secrets are merged back, edits never wipe stored credentials)
DELETE /api/soar/playbooks/:id/steps/:stepId  — delete step
GET    /api/soar/templates                    — built-in playbook templates
GET    /api/soar/playbooks/:id/export         — JSON export download (secrets redacted)
POST   /api/soar/playbooks/import             — import { "playbook": {...}, "steps": [...] }
POST   /api/soar/playbooks/:id/opt-out        — a child tenant switches an inherited playbook off for itself (content_developer+; only where the owner allows it)
DELETE /api/soar/playbooks/:id/opt-out        — …and back on
GET    /api/soar/playbooks/:id/opt-outs       — the owner: which child tenants opted out, by name, when, by whom, why
```

**Create request:** `{ "name" (required), "description"?, "category"?: "investigation", "triggerType"?: "manual" | "alert_based" | "offense_based" | "scheduled" | "threshold", "triggerConditions"?, "isEnabled"?, "priority"?: 1–10, "requiresApproval"?, "tags"?, "appliesToChildren"?: false, "childMayDisable"?: false, "steps"?: [ { "name", "actionType", "actionConfig", "onSuccess", "onFailure", "stepOrder" } ] }`.

**Child tenants (policy propagation, phase 2b).** `appliesToChildren` (create and PATCH; default `false`) puts the playbook — this one row, never a copy — into the trigger sweep of every tenant below its owner whose [link](#tenant-hierarchy-parent-and-child-tenants) path has `policyPropagationEnabled` on: an alert or offense in child C matches C's own playbooks plus the inherited ones, and an inherited playbook **runs in C** — the execution row carries `tenantId: C` with the owner's `playbookId`, and every step resolves its connectors (firewall, EDR, ticketing, notification channels, cases, offenses, the audit trail) from C's own integrations, never the owner's; a step that needs a connector C does not have fails the way a missing connector fails today, logged against C. The owner's `executionCount` / `successCount` / `failureCount` add up every run across the estate (they key on the playbook id); `GET /api/soar/executions` stays tenant-scoped, so C lists its runs (with `playbookName`) and the owner lists its own. Cooldown, `maxConcurrentExecutions` and the per-entity dedup are applied per tenant the playbook runs in. A `tenantId: null` (platform) playbook is a different thing and is unchanged; a scheduled playbook still runs only in its owner's tenant. In a child, an inherited playbook is listed (`GET /api/soar/playbooks`, same page and count as its own) only when every link on the path has `parentVisibleToChild` on, read-only (`inherited: true`, `inheritedFrom` the owner's name, `readOnly`, `optedOut`, null counters, under the child's own `tenantId` with `createdBy`/`lastModifiedBy` null); `GET /:id`, `/:id/steps`, `/:id/test` and `/:id/export` work read-only; `PATCH`, `DELETE`, the step writes, `/revert` and `/ai-refine` answer `403 inherited_playbook_read_only` (or `404` while hidden); `/:id/versions` stays with the owner. `POST /:id/execute` from a child that may see the playbook and is subject to it runs it **in the child** (`202`); a hidden or opted-out inherited playbook answers `403 Forbidden`, as any playbook outside the workspace. `/stats` adds `inherited` (counted into `total` and `enabled`) and `propagated`; an owner's list rows carry `inheritedBy` and `optOutCount`; `childMayDisable` lets a child opt out (`403 child_may_not_disable` otherwise; `400 own_playbook` on the tenant's own playbook).

Playbooks containing `run_script` steps can only be created or edited by **admins** (`403` otherwise). Step `actionConfig` secrets are encrypted at rest and masked on every read.

### Execution & approval

```
POST  /api/soar/playbooks/:id/execute   — run (requires playbooks:execute permission)
POST  /api/soar/playbooks/:id/test      — dry run: resolves the full step plan, no side effects
GET   /api/soar/executions              — list (?playbookId=)
GET   /api/soar/executions/:id          — one execution
PATCH /api/soar/executions/:id          — approve/reject/cancel (analyst+)
POST  /api/soar/check-triggers          — fire matching alert_based playbooks (admin)
GET   /api/soar/metrics                 — automation health summary
```

**Execute request:** `{ "triggerSource"?: "manual", "triggerEntityId"?, "triggerEntityType"?, "inputData"? }`. If the playbook `requiresApproval`, a `201` execution is created in `waiting_approval` and nothing runs; otherwise `202 { "message": "Playbook execution started" }` and the run proceeds asynchronously.

**Approval:** `PATCH /api/soar/executions/:id` with `{ "status": "approved" | "rejected" | "cancelled" }`. Allowed transitions: `waiting_approval → approved|rejected`, `running → cancelled`. Separation of duties is enforced — you cannot approve an execution you requested (`403`); concurrent approvals return `409`.

**Concurrency:** a playbook's `maxConcurrentExecutions` bounds how many of its
executions may be `running` at once, and it applies to **every** way a run
starts — a manual execute, an auto-trigger, and an approval resuming a queued
execution. Approving a second execution while the playbook is at capacity
returns the run's error rather than starting it, and the record **stays
`approved`** so it can be resumed once a slot frees. An execution stuck
`running` for more than six hours stops holding its slot, so a crashed worker
cannot wedge the playbook until the next restart. An unset value means **1**
(the column's default); set it to `0` to opt a playbook out of the cap entirely.

**Metrics response:** `{ "totalPlaybooks", "enabledPlaybooks", "totalExecutions", "successfulExecutions", "failedExecutions", "runningExecutions", "avgDurationMs", "successRate", "actionTypeCounts": {...}, "recentExecutions": [...] }`.

### One-click actions

```
POST /api/soar/execute           — dispatch a containment action (analyst+)
GET  /api/soar/actions           — history (?alertId=&offenseId=&limit=&offset=)
GET  /api/soar/action-playbooks  — static catalog of one-click action types
```

**Request:** `{ "actionType": "block_ip" | "create_ticket" | "isolate_host" | "quarantine_file" | "disable_user", "target" (required), "alertId"?, "offenseId"?, "caseId"?, "hostHint"? }`. Returns `201` with `status: "success"` when the action actually took effect, or **`502`** with `status: "failed"` when no effector (firewall/EDR/agent) was reachable — the API fails closed rather than pretending containment happened. Both carry `{ id, status, result, completedAt }`, with the reason in `result` (deliberately not in `message`: in production a 5xx whose `message` runs past 120 characters is replaced with a generic error). Only `block_ip`, `isolate_host` and `disable_user` are dispatched; `create_ticket` and `quarantine_file` always answer `502` (no effector is wired to this route — raise tickets with `POST /api/cases/:id/ticket`). With `caseId` (a case in your tenant) the outcome is also written to that case's timeline.

### Active response (`/api/response/*`)

Direct containment endpoints — analyst+ with the `respond:actions` API-key scope. Also mounted at `/api/v1/response/*` and `/api/soc/response/*`.

```
POST /api/response/block-ip       — { "ip" (required), "reason"?, "duration"? } — records an IOC and dispatches a real perimeter block
POST /api/response/unblock-ip     — { "ip" (required), "reason"? } — deactivates the IOC and removes the rule (verified by read-back)
POST /api/response/isolate-host   — { "hostname" or "ip" (required), "reason"? }
POST /api/response/watch-user     — { "username" (required), "reason"? } — flags the UEBA profile for enhanced monitoring
POST /api/response/unwatch-user   — { "username" (required) }
```

Block/isolate return `200 { "success": true, "enforced": true, "via": "<effector>", ... }` on real enforcement, or **`502`** with `"enforced": false` when nothing acknowledged the action (the indicator is still recorded).

---

## Autonomous Investigation

AI-driven end-to-end investigation (context gathering → IOC enrichment → MITRE mapping → AI summary → remediation → recommended playbooks). Analyst+; AI-rate-limited.

```
POST /api/investigate/alert/:alertId       — investigate an alert (409 if already in progress)
POST /api/investigate/offense/:offenseId   — investigate an offense
GET  /api/investigate/report/:id           — retrieve a stored report
GET  /api/investigate/running              — in-flight investigations (cluster-wide, tenant-scoped)
GET  /api/investigate/auto-status          — auto-trigger status and decline counters
```

Automatic triggering is configured with env vars `AI_AUTO_INVESTIGATE` (`off | ai-platform | all`), `AI_AUTO_INVESTIGATE_MIN_SEVERITY`, `AI_AUTO_INVESTIGATE_MAX_PER_HOUR`.

---

## SOC Analyst Metrics

Analyst performance tracking and gamification (`/api/soc-metrics/*`).

```
GET  /api/soc-metrics/leaderboard          — top 10 by score (?period=daily|weekly|monthly|all_time)
GET  /api/soc-metrics/me                   — caller's metrics + rank + achievements + 30-day history
GET  /api/soc-metrics/analyst/:userId      — one analyst's metrics
GET  /api/soc-metrics/achievements         — achievement catalog
GET  /api/soc-metrics/achievements/earned  — earned achievements, tenant-wide
POST /api/soc-metrics/record               — score a VERIFIED action (analyst+)
GET  /api/soc-metrics/team-summary         — tenant roll-up (MTTR, FP rate, top performer, coverage)
```

**Record request:** `{ "action", "entityId" }` → `{ "pointsEarned", "newScore", "newRank", "newAchievements", "rankInfo", "verified": { "action", "entityId", "evidence", "actedAt" }, "streakExtended" }`.

Points are awarded only for an action the server can verify against the product's own record — the caller names the entity the action was performed on, and the server checks that **this** user performed **that** action on it within the last 7 days. The points are the catalogue's (`alert_triaged` 2, `alert_correctly_closed` 5, `false_positive_identified` 3, `true_positive_found` 8, `offense_resolved` 15, `offense_created_from_hunt` 20, `threat_hunt_completed` 12, `playbook_executed` 3); nothing in the body can change them.

| `action` | `entityId` | What the server checks |
|---|---|---|
| `alert_triaged` | alert id | the alert's `assignedTo` is the caller and it was acknowledged in the window, or the caller's own acknowledge left a status-change note |
| `alert_correctly_closed` | alert id | the alert is resolved/closed in the window and the caller resolved it (their note) or is its assignee |
| `false_positive_identified` | alert id | the alert is `false_positive` and the caller's resolve/feedback note is on it |
| `true_positive_found` | alert id | the caller's feedback marked it a true positive |
| `offense_resolved` | offense id | the offense is resolved/closed in the window and the caller is its assignee or the durable `offense_updated` audit event shows the caller changed its status. **MTTR is derived** from the offense's own `resolvedAt − createdAt`; the fast-MTTR bonus (`mttr_under_5min` 25, `mttr_under_30min` 10) is added on top when it applies. |
| `offense_created_from_hunt` | offense id | the caller created the offense and a threat hunt escalated to it |
| `threat_hunt_completed` | hunt id | the hunt is concluded in the window and assigned to the caller |
| `playbook_executed` | execution id | the execution completed in the window and the caller triggered or approved it |

`mttr_under_30min`, `mttr_under_5min` and `streak_day` are **derived, never claimed** (400): the MTTR bonus comes from the offense's clock, and a streak extends by itself when a verified action lands on the day after the last one (the `streak_day` points are then added and `streakExtended` is true).

Responses: `400` malformed body, unknown or derived action; `404` the entity is not in the caller's workspace; `403` the record shows no such action by the caller (`reason` says what was looked for; `pointsEarned` is 0); `409` this (user, action, entity) was already scored (`soc_scored_actions` keeps one row per credited action). Bulk-acknowledged/closed alerts leave no actor on the row and are not scoreable.

---

## Detection Rules & Content

ExSIEM has several detection layers, each with its own API: **correlation rules** (threshold/aggregation rules, documented under [the /api/siem namespace](#the-apisiem-namespace)), **detection rules** (IDS-style pattern rules, incl. imported Sigma content), **threat-scan rules** (file hash/YARA-subset rules pulled by endpoint agents), **gate rules** (ingest-time drop/keep filters), and **log pipeline rules** (agent-side drop/sample/redact/enrich). Content-mutating endpoints require the `content_developer` role or higher (gate rules require `admin`).

### Detection Rules

```
GET    /api/detection-rules            — list tenant rules (served from a 60 s cache)
GET    /api/detection-rules/:id        — get one rule
POST   /api/detection-rules            — create (content_developer+)
PATCH  /api/detection-rules/:id        — partial update (content_developer+)
DELETE /api/detection-rules/:id        — delete (content_developer+)
```

**Create request (key fields):** `name` (required), `category` (default `custom`), `severity` (default `medium`), `ruleType` (default `correlation`), `ruleLogic` (`{ "operator": "AND", "conditions": [...] }`), `isEnabled`. Validation failures return `400 {"message": "Validation failed", "details": [...]}`.

```
POST /api/detection-rules/:id/backtest
```
Replays the rule against up to 50,000 historical logs. **Request:** `{ "days": 7 }` (1–90). **Response:** `{ "totalEvents", "matchingEvents", "matchRate", "wouldHaveFired", "avgMatchesPerDay", "sampleMatches": [...], "recommendation" }`. Regex patterns are only applied if they pass the ReDoS safety check.

```
POST /api/detection-rules/seed-cloud
```
**Admin.** Seeds the built-in AWS/Azure/GCP rule pack (deduped by Sigma id): `{ "success": true, "inserted": 42, "skipped": 6 }`.

### Detection Content Hub (Sigma feeds)

All `content_developer`+. Imported rules always arrive **disabled** pending review (`autoEnableRules` defaults to false).

```
GET    /api/detection-content/catalog             — curated Sigma sources + enablement state
PUT    /api/detection-content/catalog/:catalogId  — { "isEnabled": bool } toggle a curated source
GET    /api/detection-content/sources             — list configured sources (API keys never returned)
POST   /api/detection-content/sources             — register a custom Sigma feed
PATCH  /api/detection-content/sources/:id         — { "isEnabled": bool }
DELETE /api/detection-content/sources/:id         — remove a source
POST   /api/detection-content/sources/:id/poll    — poll immediately, ignoring the schedule
```

**Register request:** `{ "name", "url", "format": "sigma" | "sigma_github_dir", "licence"?, "autoEnableRules"?: false, "pollIntervalMinutes"?: 15–43200, "apiKey"? }`. The server fetches the URL, so it is checked against the SSRF allowlist (`400` if not allowed). **Poll response:** `{ "imported": 37, "skipped": 4, "errors": [], "rulesEnabled": false, "message": "..." }` — upstream fetch failures land in `errors[]`, not as an HTTP error.

### Threat-Scan Rules

File-scanning rules (hash lists, YARA-subset) distributed to endpoint agents.

```
GET    /api/threat-rules        — list
POST   /api/threat-rules        — create (content_developer+)
PATCH  /api/threat-rules/:id    — update enabled/name/severity/definition (content_developer+)
DELETE /api/threat-rules/:id    — delete (content_developer+)
```

**Create request:** `{ "kind": <one of the supported rule kinds>, "name", "severity"?: "high", "definition": { ... }, "enabled"?: true }`. The `definition` is validated with the same validator the agent runs; invalid definitions return `400 {"message": "Invalid <kind> rule: <reason>"}`.

### Gate Rules (ingest filter)

**Admin.** Layer-2 drop/keep regex rules applied in the ingest gate; changes take effect within ~30 s.

```
GET    /api/gate-rules        — list (up to 500)
GET    /api/gate-rules/:id    — get one
POST   /api/gate-rules        — create
PUT    /api/gate-rules/:id    — update the supplied fields (validated; omitted fields are left unchanged)
DELETE /api/gate-rules/:id    — delete

A saved, updated or deleted rule takes effect on the **next line** the node that handled the request gates — the compiled-rule cache is invalidated on every write (verified by `tests/gate-rule-applies-immediately.test.ts`). Other workers in a cluster hold their own cache and pick the change up within its 5-minute TTL; an in-process invalidation cannot reach them.
```

**Create/update request:** `{ "name", "type": "drop" | "keep", "pattern": "<regex>", "source"?, "category"?, "isEnabled"?: true, "priority"?: 100 }` — lower priority evaluates first. `pattern`, `source`, and `category` are all compiled as regexes on the ingest hot path, so each is ReDoS-checked; an unsafe pattern is rejected with `400`.

### Log Pipeline Rules (agent-side)

Drop/sample/redact/enrich rules that agents apply **before** shipping events; evaluated in ascending `priority`.

```
GET    /api/log-pipeline-rules        — list
POST   /api/log-pipeline-rules        — create (content_developer+)
PATCH  /api/log-pipeline-rules/:id    — update (content_developer+)
DELETE /api/log-pipeline-rules/:id    — delete (content_developer+)
```

**Create request:** `{ "name", "definition": { ... }, "priority"?: 100, "enabled"?: true }` — the definition is validated with the same validator the agent uses.

### Custom Parsers

Tenant-defined log parsers, hot-reloaded on change. Mutations require `content_developer`+.

```
GET    /api/custom-parsers          — list (ordered by priority)
GET    /api/custom-parsers/stats    — compiled-engine stats { "loaded", "overrides", "lastRefresh" }
GET    /api/custom-parsers/:id      — get one
POST   /api/custom-parsers          — create
PATCH  /api/custom-parsers/:id      — partial update
DELETE /api/custom-parsers/:id      — delete
POST   /api/custom-parsers/test     — dry-run a config against sample lines
POST   /api/custom-parsers/ai-generate — AI-draft a parser config from sample lines
POST   /api/custom-parsers/:id/opt-out  — a child tenant switches an inherited parser off for itself (content_developer+; only where the owner allows it)
DELETE /api/custom-parsers/:id/opt-out  — …and back on
GET    /api/custom-parsers/:id/opt-outs — the owner: which child tenants opted out, by name, when, by whom, why
```

**Create request (key fields):** `{ "name", "detectRegex" (required), "detectContains"?, "fieldRules": [ { "field", "regex"?, "group"?, "value"?, "default"?, "map"?, "type"? } ], "priority"?: 1–999, "defaultSource"?, "defaultCategory"?, "defaultLevel"?, "timestampField"?, "timestampFormat"?, "overridesBuiltIn"?, "appliesToChildren"?: false, "childMayDisable"?: false }`. All regexes are ReDoS-checked (`400` on rejection).

**Child tenants (policy propagation, phase 2b).** `appliesToChildren` (create and PATCH; default `false`; dropped on a global parser, which already runs for every tenant) compiles the parser ONCE and places that same compiled object in the parser set of every tenant below its owner whose [link](#tenant-hierarchy-parent-and-child-tenants) path has `policyPropagationEnabled` on, so it parses the child's events from the next refresh (within a minute; a link change or an opt-out marks the set stale at once); its `matchCount` lands on the owner's row. `GET /api/custom-parsers/stats` for a tenant adds `inheritedParserCount` and counts it into `effectiveParserCount`, whether or not the links let the tenant list it. In a child, an inherited parser is listed only when every link on the path has `parentVisibleToChild` on, read-only (`inherited: true`, `inheritedFrom` the owner's name, `readOnly`, `optedOut`, `matchCount: null`, under the child's own `tenantId` with `createdBy: null`); `PATCH` and `DELETE` answer `403 inherited_parser_read_only` (or `404` while hidden). An owner's rows carry `inheritedBy` and `optOutCount`; `childMayDisable` lets a child opt out (`403 child_may_not_disable` otherwise; `400 own_parser` on the tenant's own parser).

**Test request:** `{ "config": { ... }, "sampleLines": ["<raw line>", ...] }` — max 20 lines, each truncated to 2000 chars. **Response:** `{ "results": [ <NormalizedLog> | null ], "errors": [...] }`.

**AI-generate request:** `{ "sampleLines": ["<raw line>", ...], "hint"?: "<analyst context or change request>", "currentParser"?: { <create-request shape> } }` — max 20 lines / 2000 chars each. With `currentParser` set, the call is an iterative REFINEMENT: `hint` is the analyst's change request (e.g. "also extract SensorId") and the AI revises that draft instead of starting over. Uses the model assigned to the `parser_generation` AI task (falls back to the default model). The draft is ReDoS-gated and dry-run against the submitted samples before it is returned; nothing is saved — review, tweak, then `POST /api/custom-parsers`. **Response:** `{ "success", "parser"?: <create-request shape + name/description/explanation>, "validation"?: { "matchedLines", "totalLines", "fieldCoverage", "warnings", "errors" }, "explanation", "modelUsed"?, "repaired"?, "error"? }` (`502` when the AI produced no usable draft). Extraction rules whose `field` is not a core field name land in the event's custom `fields` map, usable by detection rules and ExQL.

### Detection Validation

Continuous purple-team validation — injects fabricated telemetry and verifies rules fire.

```
GET  /api/detection-validation/history    — coverage time series + regression stats (?limit=96, max 500)
POST /api/detection-validation/run        — run one cycle now (analyst+; API key: manage:rules); { "scenarioIds"?: [...] }
```

**Run response:** `{ "snapshot": { "overallCoverage", "detectedCount", "partialCount", "missedCount", "perScenario": [...], "regressions": [...] }, "regressionCount": 1 }`. Returns `409` with code `VALIDATION_RUN_IN_PROGRESS` if a cycle is already running.

### Detection Coverage & Rule Testing

Telemetry-aware coverage inspection and per-rule test execution:

```
GET  /api/detection-coverage/telemetry                    — what data sources are actually arriving, and how we know
GET  /api/detection-coverage/data-source                  — data-source inventory with coverage mapping
GET  /api/detection-coverage/data-source/blind-spots      — rules whose data source is not ingesting
GET  /api/detection-coverage/data-source/export           — CSV export
POST /api/detection-coverage/rules/:ruleId/test           — test a stored rule against live telemetry
POST /api/detection-coverage/rules/:ruleId/autotest       — auto-generate and run a test for a rule
GET  /api/detection-coverage/rules/:ruleId/compilation    — how the rule compiles against current telemetry
POST /api/detection-coverage/rules/test-draft             — test an unsaved rule draft
```

---

## Threat Hunting

Two distinct hunting features:

| | `/api/threat-hunts/*` | `/api/hunts/*` |
|---|---|---|
| Concept | Hypothesis-driven investigation case (lifecycle, evidence, AI analysis, escalation to offense) | Saved ExQL search run on a schedule, alerting on result count |
| Query engine | Keyword/regex/IOC scan of security logs (50-row cap) | Full ExQL engine |

### Hypothesis Hunts (`/api/threat-hunts`)

Writes need analyst+.

```
GET    /api/threat-hunts                          — list (?status=&priority=&assignedTo=; max 200)
POST   /api/threat-hunts                          — create: { "title" (required), "hypothesis"?, "huntType"?, "priority"?, "assignedTo"?, "tags"? }
GET    /api/threat-hunts/:id                      — one hunt
PATCH  /api/threat-hunts/:id                      — update (status "active" stamps startedAt)
DELETE /api/threat-hunts/:id                      — delete (204; 404 if not in your tenant)
POST   /api/threat-hunts/:id/queries              — run a query & append: { "query" (required), "queryType"?: "exql|regex|ioc", "description"? }
GET    /api/threat-hunts/:id/queries              — stored queries
POST   /api/threat-hunts/:id/evidence             — attach: { "logId"?, "summary"?, "relevance"?: 1–10 }
PATCH  /api/threat-hunts/:id/evidence/:evidenceId — re-score relevance
DELETE /api/threat-hunts/:id/evidence/:evidenceId — remove (204)
POST   /api/threat-hunts/:id/analyze              — AI assessment of the evidence (falls back to rule-based if AI is down)
POST   /api/threat-hunts/:id/conclude             — { "conclusion"?, "isTruePositive"?, "severity"?, "mitreMapping"? }
POST   /api/threat-hunts/:id/escalate             — create a linked offense (no body) → { "offenseId", "message" }
```

Enums: `status` `draft|active|evidence_gathering|analyzing|concluded|false_positive`; `huntType` `hypothesis|ioc_sweep|ttp_hunt|anomaly_hunt|scheduled`; `priority` `critical|high|medium|low`.

### Saved Hunts / Hunt Workbench (`/api/hunts`)

Writes need analyst+.

```
GET    /api/hunts               — list
POST   /api/hunts               — create: { "name" (required), "query" (required, ExQL), "description"?, "tags"?, "schedule"?: "hourly|daily|weekly", "alertOnResults"?, "alertThreshold"? }
GET    /api/hunts/:id           — one hunt
PUT    /api/hunts/:id           — update
DELETE /api/hunts/:id           — delete (204; 404 if not in your tenant)
POST   /api/hunts/:id/run       — run now; records a result row
GET    /api/hunts/:id/results   — last 10 runs
```

**Run response:** `{ "resultCount": 4210, "results": [ ≤1000 rows ], "returnedRows": 1000, "truncated": true, "durationMs": 812, "triggered": true }`. When `alertOnResults` is set and `resultCount >= alertThreshold`, a medium alert is created and a `hunt_alert` WebSocket event broadcast. A failing query returns `200` with the message in `error`, not a `500`.

---

## Deception (Honeypots & Honey Tokens)

**All deception endpoints are admin-only — including reads** (revealing trap locations or token values to ordinary users defeats the deception). Decoy paths are also excluded from the route inventory and generated docs.

```
GET    /api/deception/honeypots       — list
POST   /api/deception/honeypots       — create
GET    /api/deception/honeypots/:id   — one
PATCH  /api/deception/honeypots/:id   — update/toggle (isActive: false unregisters the live route)
DELETE /api/deception/honeypots/:id   — deactivate + delete
GET    /api/deception/events          — decoy-hit events (?page=&limit=&honeypotId=&sourceIp=&timeRange=1h|24h|7d|30d)
GET    /api/deception/stats           — summary tiles (triggers, unique attacker IPs, top trap)
POST   /api/deception/test/:id        — fire a synthetic trigger (marked isTest)
GET    /api/deception/honey-tokens    — list honey tokens
POST   /api/deception/honey-tokens    — generate a canary credential
GET    /api/deception/attacker-intel  — top 50 attacker IPs, last 7 days
```

**Create honeypot:** `{ "name" (required), "honeypotType": "http_endpoint|fake_login|honey_token|canary_file|fake_service|dns_sinkhole", "path"? (required for endpoint types; must be a plain path, reserved prefixes like /api rejected), "tokenValue"?, "alertSeverity"?: "critical", "responseTemplate"?, "description"? }`. Path collisions return `409`. Decoy bodies with active content types (HTML/XML) are **superadmin-only**; inert types (`text/plain`, `application/json`, `text/csv`) are fine for tenant admins.

**Create honey token:** `{ "name" (required), "tokenType"?: "github|aws_access_key|aws_secret|slack|generic", "alertSeverity"?, "description"? }` — the server generates a realistic canary value (e.g. `AKIAEXSIEM…`).

---

## Zero Trust

Zero-trust maturity assessment across six pillars (identity, device, network, application, data, visibility).

```
GET  /api/zero-trust/assessment   — latest assessment (kicks a background compute and returns a "pending" placeholder if none exists)
POST /api/zero-trust/assess       — run a fresh assessment now (admin)
GET  /api/zero-trust/history      — historical assessments (up to 52)
GET  /api/zero-trust/gaps         — latest gaps, sorted by impact ([] when never assessed)
GET  /api/zero-trust/roadmap      — improvements sorted by estimated score gain
```

**Assessment shape:** `{ "overallScore": 62, "maturityLevel": "initial|developing|advanced|optimal", "pillarScores": { "identity": 70, ... }, "gaps": [...], "improvements": [...] }`.

---

## Supply Chain

Third-party/supply-chain risk detection over ingested logs. Triage and scans require admin.

```
GET    /api/supply-chain/risks             — list (?status=&severity=&riskType=&limit=; alias: /api/supply-chain/vendors)
GET    /api/supply-chain/risks/:id         — one risk
PATCH  /api/supply-chain/risks/:id         — triage: { "status": "active|investigating|resolved|false_positive" } (admin)
GET    /api/supply-chain/stats             — dashboard counters + risk-type breakdown + last scan
POST   /api/supply-chain/scan              — scan now (admin; 429 if one is already running)
GET    /api/supply-chain/allowlist         — trusted package sources (built-in + custom)
POST   /api/supply-chain/allowlist         — add hostname: { "hostname" (required), "description"? } (admin; 409 on duplicate)
DELETE /api/supply-chain/allowlist/:id     — remove (admin)
GET    /api/supply-chain/scan-history      — last 20 scans
```

---

## Purple Team & MITRE Coverage

### Attack Simulation (`/api/purple-team`)

Built-in scenario library; running a simulation **injects fabricated attack telemetry into the live pipeline** (fires real alerts) — analyst+ required, and an API key needs `manage:rules`.

```
GET  /api/purple-team/scenarios       — scenario library (?tactic=&category=&difficulty=)
GET  /api/purple-team/scenarios/:id   — full detail incl. log templates
POST /api/purple-team/run             — start: { "scenarioIds": "all" | [...], "dryRun"?: false, "delayMs"?: 500–30000 }
GET  /api/purple-team/runs            — recent runs (?limit=)
GET  /api/purple-team/runs/:id        — full run detail with per-scenario results
GET  /api/purple-team/coverage        — aggregate coverage matrix by tactic (?historyLimit=)
```

Run returns `202` with a poll pointer (or `200` with the finished run for fast dry-runs); `409` if a simulation is already running for the tenant. Scoring: detected = 100, partial = 50, missed = 0.

### MITRE Coverage (`/api/mitre-coverage`)

Telemetry-verified ATT&CK coverage (viewer-accessible, 5-min cache):

```
GET /api/mitre-coverage                  — full heatmap + summary (naive vs telemetry-verified coverage, blind techniques, critical gaps)
GET /api/mitre-coverage/gaps             — uncovered techniques ranked by CISA KEV priority, with remediation hints
GET /api/mitre-coverage/export           — CSV export for auditors
GET /api/mitre-coverage/navigator-layer  — MITRE ATT&CK Navigator layer (JSON attachment, layer format 4.5, domain enterprise-attack)
```

A technique is `blind` when a rule exists but its data source isn't ingesting — the summary separates `coveragePercent` (verified) from `naiveCoveragePercent`.

The Navigator layer carries the same verdict as the heatmap and the CSV: one `techniques[]` entry per technique with a distinct score and colour for COVERED / BLIND / GAP / UNMONITORED (score is the coverage rank 3…0, not a percentage), a `comment` with the rule and alert counts, and `legendItems` explaining each colour. When the telemetry inventory cannot be read the cells are grey and unscored (UNVERIFIED) rather than green. Downloads as `exsiem-attack-coverage-<date>.json`; open it with *Open Existing Layer → Upload from local* in the Navigator.

---

## Breach Exposure

### Breach Assessments (`/api/breach-assessments`)

Regulatory fine/exposure calculator (GDPR, state breach laws, etc.). Writes need analyst+.

```
GET  /api/breach-assessments                       — list
POST /api/breach-assessments                       — create (returns the record + computed exposure)
GET  /api/breach-assessments/:id                   — record + freshly computed exposure
PATCH /api/breach-assessments/:id                  — update & recompute
POST /api/breach-assessments/:id/recalculate       — recompute only
POST /api/breach-assessments/auto-detect/:offenseId — build an assessment from an offense
```

**Create fields:** `offenseId`?, `assessmentName`?, `breachType`?, `dataTypesExposed`?, `estimatedRecordsAffected`?, `affectedCountries`?, `affectedUSStates`?, `industryVertical`?, `annualRevenue`?, `hasEncryption`?/`hasDataBackups`?/`hasIncidentResponsePlan`?/`hasPriorViolations`?, `breachDiscoveredAt`?, `breachOccurredAt`?. **Exposure:** `{ "regulations": {...}, "notificationDeadlines": {...}, "totalLikelyFineUSD", "reputationScore", "mitigationFactors", "aiNarrative" }`.

### Breach Likelihood (`/api/breach-likelihood`)

A breach **risk index**, recomputed every five minutes: a weighted score of ten
indicators (open critical offenses, active attack chains, dwell time, lateral
movement, IOC hits, AI confidence, escalation rate, defense evasion, data staging,
C2). `probability4h` is that index, 0.0–1.0; it is **0 when none of the ten is
present** (`signalsPresent: 0`). It has not been calibrated against breach
outcomes, so despite the field name it is not a probability. The weights are a
judgment held to one rule — observed late-stage attacker behaviour (C2, data
staging, lateral movement) and correlated evidence (attack chains, critical
offenses) outweigh ratios derived from alert volume and the model's own
confidence; the shares are listed in the README. `probability1h` and
`probability24h` are fixed multiples of it (0.4× and 2.2×, capped at 1), not
separate estimates.

```
GET  /api/breach-likelihood            — current score (cached ≤5 min); 404 until first computed
GET  /api/breach-likelihood/history    — up to 288 entries (24 h at 5-min intervals)
POST /api/breach-likelihood/compute    — force a fresh computation (broadcasts BREACH_LIKELIHOOD_UPDATE over WebSocket)
```

**Score shape:** `{ "probability1h": 0.08, "probability4h": 0.19, "probability24h": 0.41, "riskLevel": "high", "confidenceScore", "drivingFactors": [...], "recommendations": [...], "estimatedBreachWindow", "trendDirection" }`.

---

## Attack Chains & Attack Paths

**Attack chains** are engine-generated kill-chain correlations (a background analyzer runs every 5 minutes); **attack paths** are analyst-authored graph visualizations.

```
GET   /api/attack-chains              — list (?status=active|resolved|monitoring|all)
GET   /api/attack-chains/active       — active chains
GET   /api/attack-chains/:id          — chain + predicted next moves
POST  /api/attack-chains/analyze      — run the analyzer now (analyst+)
PATCH /api/attack-chains/:id/status   — { "status": "active|resolved|monitoring" } (analyst+)

GET    /api/attack-paths        — list (?offenseId=)
GET    /api/attack-paths/:id    — path + nodes + edges
POST   /api/attack-paths        — create with inline nodes/edges (analyst+; edges resolve node tempIds)
PATCH  /api/attack-paths/:id    — update (analyst+)
DELETE /api/attack-paths/:id    — delete (analyst+)
```

Chain rows carry `observedTactics/Techniques`, `predictedNextTactics`, `sourceIps`, `targetAssets`, `alertIds`, `attackerProfile`, `killChainProgress`, and `confidence`.

---

## Endpoint Agents & Fleet

The endpoint agent (XDR) has **two disjoint auth paths**:

- **Machine endpoints** — called by the running agent with `Authorization: Bearer <agentApiKey>`. If the agent has a pinned client certificate, mTLS is also enforced (the Bearer key alone is insufficient; fingerprint compared constant-time). Keys are stored hashed; downloading a new installer **rotates the key** and locks out the previously deployed copy.
- **Operator endpoints** — session/API-key auth + RBAC + tenant isolation, for managing the fleet from the UI or automation.

### Machine endpoints (agent token)

```
POST /api/agents/register                     — startup check-in; enriches the agent record with host facts
POST /api/agents/heartbeat                    — periodic liveness + resource metrics (drives fleet health)
GET  /api/agents/config                       — pull effective config (group template ⊕ agent overrides; configUpdatedAt drives re-pull)
GET  /api/agents/version                      — signed manifest of the agent runtime (self-upgrade)
GET  /api/agents/addons                       — signed manifest of optional kernel-telemetry sidecars (eBPF/ETW)
GET  /api/agents/threat-rules                 — pull enabled file-scan rules (hashes + YARA subset)
GET  /api/agents/log-pipeline                 — pull edge pipeline rules (drop/sample/redact/enrich)
GET  /api/agents/detection-rules              — pull on-endpoint detection rules
POST /api/agents/logs                         — bulk log ingest (JSON array, max 10,000 entries; 413 above; 503 + Retry-After when any event was not retained)
POST /api/agents/inventory                    — asset-inventory snapshot (packages, ports, users, patches, dependencies)
POST /api/agents/enroll-cert                  — trust-on-first-use mTLS pin: { "certificateFingerprint" } or { "certificatePem" }
GET  /api/agents/actions/pending              — poll pending response actions (pending → sent); each carries sigEd25519 (v1) and sigEd25519V2 + expiresAt (v2, binds the action id)
POST /api/agents/actions/:actionId/result     — report outcome: { "status": "completed|failed", "result"? } (HMAC re-verified; 409 on tampering)
GET  /api/agents/queries/pending              — poll pending live queries; v1 and v2 signatures as for actions
POST /api/agents/queries/:queryId/result      — report query rows (row/byte-capped)
```

The enrolled hostname is authoritative — a differing hostname in `register`/`inventory` bodies is logged and ignored (host-identity forgery guard); credential-shaped keys are stripped from `cloudMetadata`.

### Operator endpoints

```
GET    /api/agents                       — list (?search=&conn=online|offline&staleAfterSecs=&limit=&offset=; X-Total-Count; keys masked)
GET    /api/agents/summary               — fleet stat cards + version histogram
POST   /api/agents                       — create an agent record (content_developer+; 409 on duplicate name; the response includes the plaintext apiKey ("exs_<64 hex>") ONCE — only its hash is stored)
GET    /api/agents/:id                   — one agent (masked)
PATCH  /api/agents/:id/config            — push config (content_developer+; strict schema: FIM paths/interval, log sources, syslog, OTLP, process monitor…)
POST   /api/agents/:id/revoke            — revoke the agent token (content_developer+)
POST   /api/agents/:id/enroll-cert       — admin pin/rotate the agent's client cert (content_developer+)
POST   /api/agents/:id/unpin-cert        — remove the pin, reverting to Bearer-only (content_developer+)
POST   /api/agents/:id/group             — { "groupId": "..." | null } (content_developer+)
GET    /api/agents/attack-coverage       — tenant ATT&CK coverage derived from agent capabilities + enabled rules
GET    /api/agent-version                — current runtime version the server ships (drives the "outdated" badge)
```

**Response actions & live queries (admin):** every dispatch requires a `reason` (≥3 chars, audited) and is HMAC-signed; results are verified against the signature (`409` on mismatch).

```
POST /api/agents/:id/actions             — enqueue: { "actionType": "block_ip|unblock_ip|kill_process|disable_user|isolate_host|unisolate_host|upgrade_agent|uninstall_agent|restart_agent|restart_host|collect_file|quarantine_file|restore_file|collect_diagnostics|remove_persistence", "params", "reason" (required), "ttlSecs"? }
GET  /api/agents/:id/actions             — audit list (?status=)
POST /api/agents/:id/queries             — enqueue a read-only live query: { "queryType": "processes|connections|listening_ports|users|installed_package|file|find_file|service_status|kernel_modules", "params", "reason", "ttlSecs"? }
GET  /api/agents/:id/queries             — audit list + answers
POST /api/agents/queries/broadcast       — same query to many agents: { "queryType", "params", "reason", "target": {"mode":"all"} | {"mode":"group","groupId"} | {"mode":"agents","agentIds":[...]} } (max 1000 targets)
GET  /api/agents/queries/batches         — recent broadcast batches with rollups
GET  /api/agents/queries/batches/:id     — batch detail + per-agent rows (row-budgeted to 5000 total)
```

**Query packs (admin):** a recurring live query whose answers are diffed into security events (category `agent_query_pack`); the first answer from each agent is its baseline. Targets must have `enableLiveQuery` on.

```
GET    /api/agent-query-packs            — the tenant's packs
POST   /api/agent-query-packs            — { "name", "queryType", "params", "targetSpec": {"mode":"all"} | {"mode":"group","groupId"} | {"mode":"agents","agentIds":[...]}, "intervalSecs" (60..604800, default 900), "emitEvents", "emitRemoved", "severity": "info|medium|high|critical", "description" }
PATCH  /api/agent-query-packs/:id        — any of the above; "enabled": false pauses it (snapshots kept)
DELETE /api/agent-query-packs/:id        — removes the pack and its snapshots
POST   /api/agent-query-packs/:id/run    — fan it out now → { "batchId", "totalTargets" }
GET    /api/agent-query-packs/:id/runs   — the batches this pack produced, newest first (?limit=)
```

Destructive actions are capped by a blast-radius breaker (`EXSIEM_ACTIVE_RESPONSE_MAX_PER_WINDOW` per window; reversals never capped) — `429` when tripped.

`restart_host` takes `{ "delaySecs": 0-3600 }` (default 60) and nothing else —
there is no command and no shutdown mode. `remove_persistence` takes
`{ "surface", "id" }`: the exact identifier the agent minted for an autorun it
reported, never a path. The agent re-enumerates and acts only on an entry it can
still see with both fields matching exactly, and refuses `winlogon`, Windows
`service`, `shell-profile` and `rc-local` outright — see
[README → Removing what an attacker left behind](../README.md#removing-what-an-attacker-left-behind).

`restore_file` takes `{ "artifactId" }` — the id of the quarantine record (the
`agent_artifacts` row a completed `quarantine_file` produced, or that action's
own id) — **or** `{ "sha256", "path" }`: the lowercase hex the file was
quarantined under and its absolute original path. Never both. The server
resolves either into the canonical signed params
`{ "sha256", "path", "quarantinePath"? }` before it signs and stores the action
— a record that is not a completed quarantine of this agent in this tenant is
a `404`, an already-restored one a `400` — and that canonical shape is what the
agent executes: it refuses a copy outside its own quarantine directory, a
symlink, and any destination the machine needs in order to boot.

**Staged rollouts (admin):** update a fleet in waves, releasing the next only
once the previous one has checked back in *at the new version* — see
[README → Staged rollout](../README.md#staged-rollout--the-canary-decides-whether-the-rest-gets-it).

```
POST /api/agents/rollouts                — start: { "target": {"mode":"all"} | {"mode":"group","groupId"} | {"mode":"agents","agentIds":[...]},
                                                   "reason" (required), "canarySize"? (3), "waveSize"? (25),
                                                   "failureThreshold"? (1), "healthGraceSecs"? (900),
                                                   "actionTtlSecs"? (3600), "includeUpToDate"? (false) }
                                           409 while another rollout is running for the tenant
GET  /api/agents/rollouts                — recent rollouts with member-state rollups
GET  /api/agents/rollouts/:id            — one rollout + per-agent members
POST /api/agents/rollouts/:id/halt       — stop it; cancels updates no endpoint has collected yet
```

Member states: `pending` → `dispatched` → `upgraded` (the agent said so) →
`healthy` (it came back at the target version). `failed` counts toward
`failureThreshold`; `unreachable` (never collected the update — the machine was
off) deliberately does not; `skipped` is everything a halt never sent.

### Installer & downloads

```
GET /api/agents/:id/installer?os=windows|linux|debian|macos|docker
```
Generates a ready-to-run installer with the server URL and a **freshly minted agent key** baked in (content_developer+). ⚠️ Downloading rotates the credential — the previous installer's key stops working. Cross-site requests are refused (`403`).

Unauthenticated, whitelisted artifact downloads: `GET /downloads/agent/:file` (runtime), `GET /downloads/node/:file` (offline Node.js dist), `GET /downloads/agent-addons/:file` (sidecar binaries, sha256-verified by the agent).

### Agent Groups

Groups carry a partial config template; a member's effective config = template ⊕ its own overrides. Mutations need content_developer+.

```
GET    /api/agent-groups        — list with member counts
POST   /api/agent-groups        — create: { "name", "description"?, "config"? } (409 on duplicate name)
PATCH  /api/agent-groups/:id    — update (config change bumps configUpdatedAt → members re-pull)
DELETE /api/agent-groups/:id    — delete; members are unassigned, never deleted
```

### Agent Detection Rules

On-endpoint rules evaluated locally by the agent (distinct from server-side correlation rules). Mutations need content_developer+.

```
GET    /api/agent-detection-rules       — list
POST   /api/agent-detection-rules       — create: { "name", "definition" (required), "target": "process|log|connection|container", "severity"?, "mitre"?, "enabled"? }
PATCH  /api/agent-detection-rules/:id   — update (definition re-validated)
DELETE /api/agent-detection-rules/:id   — delete
```

### Fleet

Two scopes: cluster-node infrastructure (**superadmin**) and tenant endpoint-agent health (**admin**).

```
GET  /api/fleet/overview                 — cluster-wide node rollup (superadmin)
GET  /api/fleet/nodes/:nodeId/history    — node metric time series (?hours=1–168)
GET  /api/fleet/eps-trend                — 24 h EPS in 5-min buckets per node
GET  /api/fleet/alerts                   — fan-out alert query across online nodes (response includes coverage: partial results are flagged, an empty list is not an all-clear)
GET  /api/fleet/storage                  — latest disk/log usage per node
POST /api/fleet/nodes/:nodeId/ping       — force an immediate poll (SSRF-guarded)

GET  /api/fleet/health                   — endpoint-agent health roster with live staleness (admin)
GET  /api/fleet/health-policy            — effective SLA policy (admin)
PUT  /api/fleet/health-policy            — upsert: { "staleAfterSecs": 30–86400, "degradedCpuPct", "degradedRamPct", "degradedDiskPct", "autoQuarantineOnTamper", "enabled" }
```

### EDR Collectors

Third-party EDR pollers (CrowdStrike/SentinelOne-class). Credentials are encrypted at rest and redacted on every read; posting the mask back preserves the stored secret. Mutations need admin.

```
GET    /api/edr-collectors            — list (redacted)
POST   /api/edr-collectors            — create: { "name", "platform", "baseUrl"?, "clientId"?, "clientSecret"?, "apiToken"?, "extraConfig"?, "enabled"?, "pollInterval"? }
GET    /api/edr-collectors/:id        — one (redacted)
PUT    /api/edr-collectors/:id        — update
DELETE /api/edr-collectors/:id        — delete
POST   /api/edr-collectors/test       — pre-save connectivity check (persists nothing)
POST   /api/edr-collectors/:id/test   — connectivity check with stored secrets
POST   /api/edr-collectors/:id/poll   — poll now → { "eventsIngested", "cursor" }
GET    /api/edr-collectors/:id/stats  — poll telemetry (events collected, last cursor, last error)
```

`baseUrl` must be a public URL — private/loopback addresses are blocked (`400`, SSRF guard).

---

## Agent Identity Service (AIS)

Identity, attestation, and policy gateway for **AI agents** (see [AGENT_IDENTITY_SERVICE.md](AGENT_IDENTITY_SERVICE.md)). Two deliberate auth models:

- **Human-authenticated** (session + RBAC + tenant isolation) — acts of *authority*. An agent can never grant itself capabilities or un-revoke itself:

```
POST /api/ais/register                 — register an agent identity
POST /api/ais/revoke                   — revoke an instance
POST /api/ais/revoke-type              — revoke every instance of an agent type
POST /api/ais/revoke-principal        — revoke a principal
POST /api/ais/restore-principal       — restore a revoked principal
GET  /api/ais/principal-revocations    — revocation list
POST /api/ais/override                 — record a human override decision
GET  /api/ais/status/:instanceId       — identity status
GET  /api/ais/identities               — list identities
GET  /api/ais/pubkey                   — the service's public key
```

- **Signature-authenticated** (Ed25519 proof of key possession, no session; independently rate-limited, replay-suppressed) — acts of *use*, called by agents outside ExSIEM's session world:

```
POST /api/ais/attest        — obtain a short-lived attestation
POST /api/ais/verify        — verify a signed action request
POST /api/ais/verify-peer   — verify another agent's attestation; the verifier signs the request with its own key
```

---

## Data Export

Outbound event forwarding to external systems. **All endpoints admin-only** (they configure channels holding tokens and arbitrary URLs). Every destination URL is SSRF-guarded: must be a public HTTPS endpoint (private/loopback/metadata addresses, decimal/hex IP tricks, and `.local`/`.internal` names are rejected; plain HTTP only with `EXSIEM_EXPORT_ALLOW_HTTP=true`).

### Webhook Drains

```
GET    /api/data-export/webhooks          — list
GET    /api/data-export/webhooks/:id      — one
POST   /api/data-export/webhooks          — create (max 50/tenant; 409 above)
PUT    /api/data-export/webhooks/:id      — partial update
DELETE /api/data-export/webhooks/:id      — remove (delivery stops immediately)
POST   /api/data-export/webhooks/:id/test — send a synthetic alert
```

**Create request:** `{ "name" (required), "url" (required), "secret"? (HMAC key, encrypted, never read back), "format"?: "json|cef|leef", "events"?: ["alert", "offense", "log", "threat", "ioc", "compliance", "audit", "all", "alert.created", "offense.created", "log.critical", "log.warning"] }`.

### Splunk HEC

```
GET    /api/data-export/hec/config   — read (token omitted)
POST   /api/data-export/hec/config   — upsert: { "splunkUrl" (required), "token" (required, encrypted), "index"?: "main", "source"?: "exsiem" }
DELETE /api/data-export/hec/config   — stop forwarding
POST   /api/data-export/hec/test     — POST a test event to /services/collector/event
```

### OTLP Drains

```
GET    /api/data-export/otlp          — list
POST   /api/data-export/otlp          — create: { "name", "endpoint" (e.g. https://collector/v1/logs), "headers"? (encrypted, never read back), "minSeverity"?: "info|low|medium|high|critical", "enabled"? } (max 20/tenant)
PUT    /api/data-export/otlp/:id      — update
DELETE /api/data-export/otlp/:id      — delete
POST   /api/data-export/otlp/:id/test — send one sample OTLP log
```

---

## Storage, Retention & Backups

### Log Storage Configuration

```
GET  /api/storage/config    — tenant storage backend config (synthesizes a local default when unset)
POST /api/storage/config    — create/update (admin; audited)
POST /api/storage/test      — test with body-supplied credentials (admin)
GET  /api/storage/usage     — per-tier byte totals { "totalSize", "hotTierSize", "warmTierSize", "coldTierSize", "archiveTierSize", "objectCount" }
```

**Config fields:** `storageBackend` (`local|s3|gcs|azure|minio`), `bucketName`, `bucketRegion`, `basePath`, `customEndpoint` (SSRF-guarded), `encryptionEnabled` (default true, `aes-256-gcm`), `keyRotationDays`, `compressionEnabled`, `hotRetentionDays`/`coldRetentionDays`/`archiveRetentionDays`, `autoTierEnabled`, `storageFormat` (default `parquet`), `partitionBy`, plus write-only backend credentials (vaulted, never echoed).

### Storage Buckets

Multiple named buckets per tenant (credentials masked as `***ENCRYPTED***` on read). Admin.

```
GET    /api/storage/buckets           — list
GET    /api/storage/buckets/:id       — one
POST   /api/storage/buckets           — create
PATCH  /api/storage/buckets/:id       — update
DELETE /api/storage/buckets/:id       — delete
POST   /api/storage/buckets/:id/test  — probe the stored bucket
POST   /api/storage/buckets/test      — probe with body credentials before saving
```

**Disk tiering** (opt-in via `STORAGE_DISK_TIERS_ENABLED=true`; node-wide, shared across every tenant on the node — superadmin): `GET /api/storage/disk-tiers?nodeId=`, `POST /api/storage/disk-tiers/measure` (`{ "mountPath" }` → measured IOPS + class), `POST /api/storage/disk-tiers/designate` (rank disks hot/warm/cold/frozen and provision tablespaces).

### ClickHouse / TimescaleDB

```
GET  /api/clickhouse/status          — configured/reachable (degrades to enabled:false, never errors)
GET  /api/clickhouse/storage-tiers   — bytes/parts/rows per physical disk (superadmin — shared ClickHouse store)
POST /api/clickhouse/move-cold       — { "olderThanDays"?: 30 } force-move old partitions to the S3 volume (superadmin; requires CH_S3_TIER=on)
GET  /api/timescaledb/status         — extension version + compression stats (admin)
```

### Retention Policies

```
GET    /api/retention-policies                  — list
GET    /api/retention-policies/default          — platform default (admin)
GET    /api/retention-policies/effective       — effective policy for EVERY visible tenant, keyed by id
GET    /api/retention-policies/tenant/:tenantId — effective policy for a tenant (superadmin may read any)
GET    /api/retention-policies/:id              — one
POST   /api/retention-policies                  — create (admin; isDefault: true needs superadmin)
PATCH  /api/retention-policies/:id              — update (admin)
DELETE /api/retention-policies/:id              — delete (admin; the default policy cannot be deleted)
```

**Fields:** `name`, `logRetentionDays` (alias `retentionDays`), `warmRetentionDays`, `coldRetentionDays`, `frozenRetentionDays`, `isDefault`. Validation rejects `logRetentionDays` shorter than warm/cold tiers. All mutations emit `RETENTION_POLICY_*` audit events.

### Backups & Table Exports

Admin; API keys additionally need the `export:data` scope (a backup contains the whole tenant — grant sparingly).

```
GET  /api/backups                 — tenant backup history
POST /api/backups                 — create a backup (audited DATA_EXPORT; response flags truncation)
GET  /api/backups/:id/download    — stream the backup JSON (audited)
GET  /api/exports/:tableName      — dump one table (?format=json|csv; global tables like users/tenants need superadmin; X-Export-Row-Count / X-Export-Truncated headers)
GET  /api/storage-info            — { "storageBackend", "backupDir", "backupCount", "totalBackupSize", "lastBackup": {...} }
```

### Configuration Backup to Git

Admin, tenant-scoped. Commits the tenant's configuration (rules, playbooks, parsers, saved searches, reference sets, integrations, settings) to a Git repository, one JSON file per object, with every secret replaced. Guide: [CONFIG_BACKUP_GIT.md](CONFIG_BACKUP_GIT.md).

```
GET    /api/config-backup/git           — { settings | null, environment: { gitVersion, privateRemotesAllowed, sets, schedules } }; settings carry hasToken, never the token
PUT    /api/config-backup/git           — { remoteUrl (https), branch, pathPrefix, authUsername?, authToken?, schedule: manual|hourly|daily|weekly, isEnabled }; omit authToken to keep the stored one (refused if the host changed)
DELETE /api/config-backup/git           — removes settings, token and run history; the repository is not touched
POST   /api/config-backup/git/test      — { ok, branchExists, error }; ls-remote only
GET    /api/config-backup/git/preview   — { files, objects: { "<kind>": n }, redactions, incomplete }
POST   /api/config-backup/git/run       — { status: pushed|unchanged, commit, filesChanged, redactions, incomplete, changes }; 422 failed · 409 busy · 404 not configured (audited DATA_EXPORT)
GET    /api/config-backup/git/runs      — [{ id, trigger, actor, startedAt, finishedAt, status, commit, filesChanged, redactions, incomplete, error }]
```

---

## Cluster / HA

Multi-node deployments: collector/data nodes register with the manager and forward logs. Node-to-node routes authenticate with the shared `CLUSTER_KEY` plus per-node secrets (never user sessions); management routes are superadmin/admin.

```
POST   /api/cluster/nodes/register      — node self-registration (CLUSTER_KEY + x-enrollment-token; returns a per-node secret)
POST   /api/cluster/nodes/heartbeat     — node liveness + EPS counters (x-node-id / x-node-secret)
POST   /api/cluster/logs/forward        — forward a log batch (written under the registered node's tenant; body tenantId ignored)
POST   /api/cluster/enrollment-tokens   — mint a single-use, expiring, tenant-bound token (superadmin, signed in — an API key gets 403 interactive_session_required): { "tenantId"?, "nodeType"?, "ttlMinutes"?: 1–10080 }
GET    /api/cluster/nodes               — list nodes with heartbeat age (superadmin)
DELETE /api/cluster/nodes/:id           — mark a node offline (superadmin)
GET    /api/cluster/status              — rollup { "mode", "nodeCount", "onlineCount", "totalEps", "managerIp" } (superadmin — platform-wide totals and the manager address; alias /api/system/cluster-status)
GET    /api/cluster/ai-pool             — AI endpoint-pool health (admin)
GET    /api/cluster/node-stats          — node-wide EPS / gate accepted / 24h alert counts / log-table size, for the fleet poller (CLUSTER_KEY)
GET    /api/cluster/alerts              — recent local alerts for the fleet Unified Alert Feed fan-out: ?severity=critical,high&limit=20 (CLUSTER_KEY)
```

See [HA_AND_RECOVERY.md](HA_AND_RECOVERY.md) for topology and failover.

---

## Multi-Tenant Management

```
GET   /api/tenants        — list tenants (superadmin)
POST  /api/tenants        — create a tenant (superadmin)
PATCH /api/tenants/:id    — update (":id" or "current" for the caller's own tenant)
```

**Update request:** the same fields, plus `retentionDays` (1–3650), which rewrites the retention policy governing the tenant. `apiQuotaPerMinute` is **superadmin-only** even on your own tenant. A `PATCH` only ever answers `200` for a row that actually changed: an unknown tenant id is `404`, and `PATCH /api/tenants/current` is `400` when no single tenant is in scope — a superadmin viewing **all tenants** has no "current" one, so the edit would have no target.

**Create request:** `{ "name" (required), "contactEmail" (required), "alertThreshold"?: "critical|high|medium|low", "emailEnabled"?, "mfaRequired"?, "allowBackupCodes"?, "apiQuotaPerMinute"?: >= 0, "bindplaneAgentId"?, "fluentbitAgentId"? }`. Creating a tenant is **superadmin-only** (it fans out heavy per-tenant seeding — roles, detection rules, cloud rules) and seeds the built-in Administrator/Analyst/Viewer roles automatically. Unknown fields are ignored. `bindplaneAgentId`/`fluentbitAgentId` are unique (blank is stored as null); `apiQuotaPerMinute` must be a non-negative integer.

All data is tenant-scoped; see [Conventions](#conventions). Per-tenant AI budgets live at `GET|POST /api/enterprise/budget/:tenantId`.

### Tenant hierarchy (parent and child tenants)

A tenant may sit under a parent tenant, at any depth (an MSSP over regional parents over customer tenants). Each child has one **link** to its parent, carrying four switches:

| Switch | Default | What it does today |
|---|---|---|
| `parentAccess` | `manage` | **In effect.** What the parent's users are inside this child: `manage` — their own role; `triage` — at most `analyst`. The most restrictive link on the path from a user's home tenant down to the child wins. |
| `policyPropagationEnabled` | `true` | **In effect for detection rules, alert suppression rules, saved searches, SOAR playbooks and custom parsers.** What a tenant above marks `appliesToChildren` is in force for this child when every link on the path down has it on — a rule is evaluated for its events, a suppression silences its alerts, a playbook is fired by its alerts and offenses and runs in it with its own connectors, a parser parses its events, a saved search is listed and runs there on demand; a link with it off cuts the whole subtree below that link. |
| `detectionAggregationEnabled` | `true` | **In effect.** With it on at every link on the path down, the child's offenses, alerts, cases, dashboard counts and Log Search results appear in the parent's [aggregated view](#detection-aggregation-the-aggregated-tenant-view) (`X-Tenant-Scope: aggregated`). A link with it off cuts the whole subtree below that link out of that view. |
| `parentVisibleToChild` | `false` | **In effect.** When every link on the path from the item's owner down has it on, the child may list what it inherits (of every kind) read-only, marked with the owner's name. Off, inherited content is in force but appears nowhere in the child's API. It never grants access to the parent's data. |

```
GET    /api/tenant-hierarchy                — the caller's estate, flat, in tree order, with counts (superadmin; admin)
GET    /api/tenant-hierarchy/tree           — the same, nested                                   (superadmin; admin)
GET    /api/tenant-hierarchy/switchable     — home tenant + every tenant below it, with paths      (any role)
PUT    /api/tenant-hierarchy/:id/parent     — { "parentTenantId", ...switches? }                   (superadmin)
DELETE /api/tenant-hierarchy/:id/parent     — make the tenant top-level again                     (superadmin)
PATCH  /api/tenant-hierarchy/:id/link       — { any of the four switches }                         (superadmin, or an admin who manages that tenant)
GET    /api/tenant-hierarchy/aggregation-scope — what the aggregated view reads for this user: home + every aggregating tenant, by name (any role)
GET    /api/tenant-hierarchy/propagation    — this workspace's place in policy propagation: descendants reached, and per kind what it propagates, inherits and opted out of (any role)
```

**Who sees what.** A superadmin's view is every tenant. Anyone else's view is their home tenant and everything below it — never their tenant's parent, never their own link (it describes what the parent may do to them), never a sibling. Each node carries `id`, `name`, `parentTenantId` (null for a root of the view), `depth`, `path` (names), `childCount`, `descendantCount`, `link` (the four switches plus `updatedAt`/`updatedBy`, or null), `access` (`superadmin` | `home` | `manage` | `triage`) and `canEditLink`. `counts` gives `entities`, `parents`, `tenants` (no children), `links`, `propagationEnabled`/`Disabled`, `aggregationEnabled`/`Disabled` and `triageLinks`. The flat and tree reads are for superadmins and administrators (`403` otherwise); `switchable` is for every user, since a parent tenant's analysts work in its children too.

**Who changes what.** Setting or clearing a parent is superadmin-only — moving a tenant between MSSPs is an estate decision. `PUT` refuses a tenant under itself (`400`) and a cycle (`409 hierarchy_cycle`, naming both tenants); switches it does not give start from the defaults on a new parent and are kept on the same one. A link's switches may be changed by a superadmin, or by an administrator whose home tenant is above that tenant **and who manages it** (every link on the way down is `manage`, this one included) — so nobody below a `triage` link can loosen it, and a tenant can never change its own link (`404`, as for a tenant outside the caller's estate). An unknown field is a `400`, never a silent `200`. Every change is durably audited as `tenant_hierarchy_changed` with the link's before and after, and takes effect on every cluster worker on the next request.

**Policy propagation.** `GET /api/tenant-hierarchy/propagation` answers `{ tenantId, descendants, inheritedVisible, types: { rules, suppressions, savedSearches, playbooks, parsers: { propagated, inherited, optedOut } } }` for the request's workspace tenant — the pages that author propagatable content read it to offer the switches only where they can reach something. Each node of `GET /api/tenant-hierarchy` carries the same `types` under `propagation`, beside the rule counts phase 2 introduced. See [Suppression rules](#correlation-rules-apisiemcorrelation-rules-aliased-at-apicorrelation-rules), [Saved Searches](#saved-searches), [Playbooks](#playbooks) and [Custom Parsers](#custom-parsers) for what each kind does in a child; agent policies are not a tenant-level object (an agent's config is its group's template under its own overrides) and have no entry. **Inherited detection rules.** See [Correlation Rules](#correlation-rules-apisiemcorrelation-rules-aliased-at-apicorrelation-rules): `appliesToChildren` and `childMayDisable` on a rule, the read-only inherited rows a child lists, and the opt-out routes. A hierarchy change (a link's propagation switch, a tenant moved) reaches the engine's compiled rule set on every worker at its next refresh; a rule or opt-out change is picked up within the refresh interval (two minutes).

**What else holds.** A tenant that is a parent cannot be deleted (`DELETE FROM tenants` is refused by the database with a message naming its children; nothing cascades). An API key is confined to its own tenant: it cannot call these routes, and `POST /api/api-keys` is refused inside a child reached through the hierarchy, as it is inside a granted tenant. There is no cap on depth or on the number of children; the cycle check is the safety.

### Detection aggregation (the aggregated tenant view)

A parent tenant's user reads, from their HOME tenant and without switching, their own rows plus the rows of every tenant below them whose link path has `detectionAggregationEnabled` on **at every hop** — a link with it off cuts the whole subtree below it. It is a third scope mode beside the single tenant and the superadmin's "all tenants", for **reads only**:

```
X-Tenant-Scope: aggregated        (a session header; sent alone, never with X-Selected-Tenant naming a child)
```

| What | In the aggregated view |
|---|---|
| `GET /api/offenses`, `GET /api/offenses/counts` | The set's offenses; `counts` adds `byTenant: [{ tenantId, tenantName, total, open }]`. |
| `GET /api/siem/alerts`, `GET /api/siem/alerts/stats/summary` | The set's alerts and totals. Rule names resolve against the viewer's tenant first (openable), then the row's tenant (named, `ruleOpenable: false`). |
| `GET /api/cases`, `GET /api/cases/stats/summary` | The set's cases and totals. |
| `GET /api/dashboard/metrics`, `GET /api/dashboard-stats`, `GET /api/system-status`, `GET /api/soc-command-center/overview` | KPIs, the risk light and the SOC overview over the set (cached under a key of the set's own, never shared with the single-tenant entry). |
| `POST /api/logs/ai-search` | With no `tenantIds`, a **sweep over the set** — the existing fan-out, with `sweep: true`, `tenantCounts` and the deployment's per-sweep limit; a set past the limit is searched in chunks (the rest come back `not-searched` with the reason) and `tenantIds` naming the remaining tenants completes it. An explicit `tenantIds` inside the set is allowed; one reaching outside it is `403`. |
| Every list row | carries `tenantId` and `tenantName`. `?scopeTenant=<id>` narrows a list to one tenant of the set (`400 scope_tenant_outside_view` for any other id). |
| A by-id route (`GET`/`PATCH`/`POST …/:id…`, `DELETE`) | A row of a tenant in the set is handled as a switch into that tenant: the request is bound to the row's tenant (the write, the audit row and the cache invalidation land there) with the role the links give — the caller's own under `manage`, at most `analyst` under `triage`; a route that demands more than that (an admin-only delete under a triage link) answers `403 aggregation_triage_only`. A row outside the set is `404`, as any other tenant's. A create (`POST /api/offenses`, …) still lands in the caller's home tenant. |
| `GET /api/tenant-hierarchy/aggregation-scope` | `{ available, active, homeTenantId, homeTenantName, tenants: [{ tenantId, tenantName, depth, access }] }` — read it **without** the header. A tenant below a link with aggregation off is not listed, not even by name. |

The header is refused with a stable `error` code, never silently narrowed to one tenant: `403 aggregation_not_for_api_keys` (an API key), `403 aggregation_requires_home_tenant` (the request is switched into another tenant), `403 aggregation_no_descendants` (nothing aggregates to this tenant), `503 aggregation_unavailable` (the hierarchy could not be read). A superadmin's "all tenants" view is unchanged by it; with a concrete tenant selected, a superadmin gets that tenant's set. The child is unaffected: its own views never include the parent, and a link change (a tenant moved, aggregation switched off) removes the subtree from the parent's view on the next request, on every cluster worker. Not in the aggregated view, deliberately: the live event streams (SSE and WebSocket stay single-tenant), web-push recipients, scheduled reports, and the log-rollup dashboards (`/api/dashboards/top`, `/distinct`).

---

## User Management, Roles & LDAP

### Users

```
GET    /api/users        — list tenant users (admin; passwordHash/mfaSecret/backupCodes always masked)
POST   /api/users        — create: { "email", "password", "firstName", "lastName", "role" }
GET    /api/users/:id    — one user (masked)
PATCH  /api/users/:id    — update (assigning superadmin requires superadmin)
DELETE /api/users/:id    — delete
```

`role` is one of `viewer`, `analyst`, `content_developer`, `admin`, `superadmin` (see [Conventions → Roles](#roles-rbac)).

### Custom Roles

```
GET    /api/roles        — list tenant roles
POST   /api/roles        — create: { "name" (1–100), "displayName"?, "description"?, "permissions"? } (admin)
GET    /api/roles/:id    — one role (own tenant or a system built-in)
PATCH  /api/roles/:id    — update a non-system role (admin; system roles are 403)
DELETE /api/roles/:id    — delete a non-system role (admin)
```

The names `admin` and `superadmin` are reserved (`400` on create or rename).

### LDAP / Active Directory

One directory connection per install, saved from the Single sign-on page (stored in `system_settings`, the bind password encrypted) or, while nothing is saved, read from the `LDAP_*` variables ([CONFIGURATION.md](CONFIGURATION.md#ldap-on-premises-directory)). Changes take effect at once. A saved or environment password is only ever sent to the host, port and bind DN it was configured with.

```
POST   /api/ldap/test     — bind-test a supplied config: { "host", "baseDn", "bindDn" (required), "bindPassword"?, "port"?: 389, "userFilter"?, "emailAttr"?, "groupAttr"?, "adminGroupDn"?, "analystGroupDn"?, "useSsl"? }
                            (admin). A blank bindPassword reuses the connection in force's password — superadmin only, and only when host, port, bindDn and useSsl match it
POST   /api/ldap/sync     — sync users into the selected tenant → { "synced", "created", "updated", "errors": [] } (superadmin, audited).
                            An empty body syncs from the connection in force; a body naming host, port, bindDn or useSsl must carry its own bindPassword
GET    /api/ldap/config   — the connection in force: { "source": "database"|"env"|"none", host, port, useSsl, baseDn, bindDn, userFilter, …, "bindPasswordSet", "problem" } (admin; never the password)
PUT    /api/ldap/config   — save it: the same fields plus "bindPassword". Blank keeps the saved password only if host, port and bindDn are unchanged → 400 { "errors": [] } otherwise (superadmin, audited)
DELETE /api/ldap/config   — forget the saved connection; LDAP_* applies again if set (superadmin, audited)
```

---

## GeoIP, Enrichment & Reputation

```
GET  /api/geoip/maxmind             — MaxMind config (admin; returns hasLicense, never the key)
PUT  /api/geoip/maxmind             — save { "accountId", "licenseKey", "editionId", "enabled" } (superadmin)
POST /api/geoip/maxmind/test        — validate the stored license (superadmin)
POST /api/geoip/maxmind/sync        — download/import GeoLite2 ({ "fromFile"? } for air-gapped loads) (superadmin)
GET  /api/geoip/maxmind/lookup/:ip  — look up an IP in the local DB

GET  /api/enrich/ip/:ip       — IP context: geo, IOC hit, recent alerts/logs (prefers local MaxMind, falls back to ip-api.com)
GET  /api/reputation/ip/:ip   — full reputation score for one IP
POST /api/reputation/ips      — batch: { "ips": ["1.2.3.4", ...] } → object keyed by IP (analyst+)
```

---

## Executive Risk & ROI

```
GET /api/executive/risk-summary   — board-level rollup: risk score and posture grade (null with `enoughData: false` when the last 30 days hold no event and no alert), trend, alerts and events counted in the last 30 days, MTTD/MTTR, the risks and recommendations those alerts call for (often none). No breach probability or cost: neither is modelled.
GET /api/executive/report         — the same data rendered as a text/plain board briefing
```

MTTD/MTTR are `null` (not fabricated) when too few resolved incidents support a measurement; compliance scores are always `null` — ExSIEM does not assess control compliance.

```
GET  /api/cost-metrics                 — stored cost metrics (?periodType=)
POST /api/cost-metrics                 — create (admin)
GET  /api/threat-value-estimates       — global threat-cost reference table
POST /api/threat-value-estimates       — upsert an install-wide estimate (admin)
GET  /api/calculated-roi-metrics       — derived ROI (?periodType=daily|weekly|monthly|quarterly|yearly)
```

ROI dollar fields stay `null` until `ROI_ANALYST_HOURLY_USD`, `ROI_HOURS_PER_RESPONSE`, `ROI_PLATFORM_COST_PER_DAY_USD`, and `ROI_AVG_INCIDENT_COST_USD` are configured — counts and timings are always measured from platform data.

**GPU hosting (Ori.co):** `POST /api/ori/configure` (admin), `GET /api/ori/instance-types`, `POST /api/ori/deploy` (admin), `GET /api/ori/instances/:instanceId`, `POST .../pause|resume`, `DELETE /api/ori/instances/:instanceId` (analyst+), `GET /api/ori/cost-summary`.

---

## License, Community & Support

### License

ExSIEM is AGPLv3 — `edition` is always `"community"` and **no feature is gated on a key**; the license endpoints manage an optional support-access grant.

```
GET    /api/license/status     — current grant (non-admins see only the minimal shape)
POST   /api/license/activate   — { "key" } validate & persist (superadmin; a rejected key returns 200 with valid: false)
DELETE /api/license/activate   — revoke early (superadmin)
```

### Community Threat Network

Opt-in IOC sharing across ExSIEM installs (anonymized). Writes need admin.

`anonymizationLevel` decides what the shared `iocValue` looks like: `partial`
(the default) keeps a recognisable but incomplete form — `1.2.x.x`, `*.evil.com`,
`a***@example.com` — and `full` replaces it with a one-way digest. Either way the
row's dedup key is a **keyed** digest (HMAC under a key derived from this
install's `FIELD_ENCRYPTION_KEY`), not a bare hash: a plain SHA-256 of an IPv4
address is reversible in milliseconds, so it would have handed back what
`partial` deliberately withheld. The key is install-local, so digests are
comparable within one deployment; matching indicators across two installs is a
key exchange, not something a bare hash can be substituted for.

```
GET  /api/community/config                  — sharing config
POST /api/community/opt-in                  — { "shareThreshold"?: "critical|high|medium", "anonymizationLevel"?: "full|partial" }
POST /api/community/opt-out                 — leave
GET  /api/community/feed                    — received IOCs (?page=&limit=&type=&threatLevel=&malwareFamily=&search=)
GET  /api/community/stats                   — global + per-tenant contribution stats
GET  /api/community/enrichment/:iocValue    — community context for one indicator
GET  /api/community/trending                — top-10 last-24h IOCs, family breakdown, threat of the day
GET  /api/community/contributions           — this tenant's shared IOCs + percentile rank
POST /api/community/sync                    — force a feed sync
POST /api/community/share                   — share one IOC: { "iocValue", "iocType", "threatLevel", "tags"?, "malwareFamily"? } (409 with a reason if refused)
```

### Support

```
GET  /api/support/status     — registration state
POST /api/support/register   — trigger the registration ping (admin; { "companyName"? })
```

---

## System & Observability

### Health Probes (unauthenticated — for load balancers / Kubernetes)

```
GET /api/health      (alias /health)   — 200 {"status":"healthy"} or 503; body deliberately minimal
GET /api/readiness   (alias /ready)    — 200 ready / 503 with reason (ingest_critical, rules_loading —
                                          held until the shipped rule library is seeded AND loaded,
                                          not merely until the first rule is)
GET /api/liveness    (alias /alive)    — always 200 with uptime
GET /api/metrics/prometheus (alias /metrics) — Prometheus text; gated on METRICS_ENABLED, optional METRICS_TOKEN bearer
```

### Authenticated Diagnostics (admin)

```
GET /api/health/detailed    — full diagnostics (DB latency, replicas, heap, ingest metrics)
GET /api/metrics            — latest stored system metrics, or live pipeline stats (EPS, drops, cluster totals)
GET /api/meta/routes        — self-describing route inventory { "count", "groups", "routes": [...] } — feeds the OpenAPI generator
GET /api/system-status      — overall system health (database, syslog, AI models, batch writer)
                              non-admins receive the tenant fields only; `pipeline` and
                              `ingestion` are omitted (see Platform-scope telemetry)
```

### Platform-scope telemetry

Some counters this API reports are **tenant** data — an alert count, a per-source
breakdown, an offense aggregate — derived from the database with a `tenant_id`
predicate. Every authenticated user gets their own.

Others are **platform** data: `getPipelineStats()`, the batch writer, cluster
totals, the file tailer, and host/process values (`os.*`, `process.*`). These are
in-memory counters for the whole node or cluster. They have no tenant partition,
so in a multi-tenant or MSSP deployment they would let any tenant read the
estate's ingest volume, detection activity and host shape.

**The rule: tenant-derived counts are available to any authenticated user;
platform/node/process telemetry requires `admin` or `superadmin`.**

It is applied two ways, depending on what the route returns:

| Route | Non-admin result |
|---|---|
| `GET /api/system/performance` | `403` — response is entirely host/process telemetry |
| `GET /api/file-watch-stats` | `403` — node-wide tailer counters |
| `GET /api/siem/metrics/performance` | `403` — heap, uptime, PID, Node version, platform |
| `GET /api/system/gate-stats` | `403` |
| `GET /api/system-status` (and `/api/system/status`) | `200` without `pipeline` / `ingestion` |
| `GET /api/dashboard/live-stats` | `200` with `openAlerts` only |
| `GET /api/metrics/sources` | `200` without `processWide` |
| `GET /api/storage/stats` | `200` without the writer counters and `used` |
| `GET /api/siem/dashboard/summary` | `200` without the `eps` card and `health.uptime` |
| `GET /api/siem/metrics/realtime` | `200` without `logIngestion.eventsPerSecond` |
| `GET /api/performance/dashboard` | `403` — host CPU/load/memory plus node-wide API analytics |
| `GET /api/performance/api` | `403` — per-endpoint timing across every tenant's traffic |
| `GET /api/performance/alerts` | `403` — the node's global alert buffer |
| `GET /api/performance/regressions` | `403` — derived from node-wide analytics |
| `GET /api/performance/analytics` | `403` — same tenant-ignoring source |
| `GET /api/performance/system` | `403` — **superadmin** only |
| `GET /api/logs/live/stats` | `403` — node-wide live-tail subscriber count |
| `GET /api/ai/harness/hardware` | `403` — hostname, OS, CPU model, RAM, disk, GPU |
| `GET /api/ai/harness/config` | `403` — embeds the same host profile |
| `GET /api/ai/stats` | `200` without `live` (the AI load balancer's node-wide counters) |

Withheld fields are **absent, never zero**. A zero is a measurement, and blanking
`eps` to `0` would tell an analyst the platform ingested nothing. Every response
carrying platform-scope fields is stamped `telemetryScope: "platform" | "tenant"`
so a client can render "requires an administrator" rather than a false `0`.

`GET /api/ai/harness/metrics` is deliberately **not** gated: it reads the host
profile only to derive a health verdict and returns no host identity — verified
against a live viewer session. `GET /api/ai-cache-stats` and the `cache` block of
`GET /api/ai/stats` are tenant-scoped (`aiQueryCache.tenantId`), so their
`topQueries` are the caller's own and stay.

Several `PerformanceMonitor` methods accept a `tenantId` and **ignore it**
(`getDashboardMetrics`, and `detectPerformanceRegressions`, which only stamps the
value onto results computed from node-wide data). A tenant-looking call site is
therefore not evidence of tenant scope in this family.

`server/platformTelemetryScope.ts` holds the policy — including
`PLATFORM_TELEMETRY_SOURCES`, the list of platform-scope data sources the gate
enumerates from;
`tests/platform-telemetry-scope.test.ts` enumerates the routes from source, so a
new endpoint reading a platform counter fails CI unless it is gated or redacted.

### Performance Monitoring

```
GET /api/performance/dashboard     — composite tenant dashboard
GET /api/performance/api           — per-endpoint analytics
GET /api/performance/system       — host/process metrics (superadmin)
GET /api/performance/alerts        — performance alerts (?timeWindow= minutes, max 10080)
GET /api/performance/regressions   — detected regressions
GET /api/performance/analytics     — trends (?period=&component=)
```

### Enterprise Observability

```
GET    /api/enterprise/observability   — health score, batch-writer stats (EPS, peak, queue depths per lane), event queue, AI load balancer, system
GET    /api/enterprise/queue-stats     — event queue only
GET    /api/enterprise/ai-health       — AI load balancer health
GET    /api/enterprise/cache           — AI response cache stats
DELETE /api/enterprise/cache           — clear the AI cache
GET    /api/enterprise/budget/:tenantId — AI token/cost budget
POST   /api/enterprise/budget/:tenantId — set budget
```

---

## Mobile API & Push

Minimal-payload endpoints for the mobile app:

```
GET /api/mobile/dashboard
GET /api/mobile/offenses
GET /api/mobile/alerts
GET /api/mobile/ueba-anomalies
GET /api/mobile/playbooks
GET /api/mobile/quick-stats
```

Web push notifications:

```
GET    /api/push/vapid-public-key   — public VAPID key (unauthenticated — needed before subscribing)
POST   /api/push/subscribe          — { "endpoint", "keys": { "p256dh", "auth" } }
DELETE /api/push/unsubscribe        — { "endpoint" } (scoped to the caller)
GET    /api/push/status             — { "subscribed", "count" }
```

---

## WebSocket API

Real-time events at `wss://your-exsiem/ws`.

- **Auth:** the session cookie is checked **before** the handshake completes — unauthenticated upgrades are rejected with `401`. Cross-origin handshakes are refused unless the Origin matches the host or `ALLOWED_ORIGINS`.
- **Tenancy:** every channel is transparently tenant-scoped server-side (you subscribe to `threats`, the server keys it as `<tenantId>:threats`).
- **Limits:** 64 KB max message, per-connection message rate limit and subscription cap.

```javascript
const ws = new WebSocket('wss://your-exsiem/ws');

ws.onopen = () => {
  ws.send(JSON.stringify({ type: 'subscribe', channel: 'threats' }));  // or 'offenses', 'alerts', 'ueba', 'dark_web', ...
};

ws.onmessage = (event) => {
  const msg = JSON.parse(event.data);
  // msg.type: 'subscribed' | 'new_threat' | 'new_offense' | 'new_alert' | 'ueba_anomaly'
  //         | 'hunt_alert' | 'BREACH_LIKELIHOOD_UPDATE' | 'session_revoked' | 'pong' | 'error'
};
```

Client → server frames: `{ "type": "subscribe" | "unsubscribe", "channel": "<name>" }` and `{ "type": "ping" }` (answered with `pong`). If your session is revoked you receive `session_revoked` and the socket is closed.

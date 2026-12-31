# ExSIEM Configuration Reference

All configuration is done via environment variables. The Docker stacks read them from the `.env` beside the compose file and pass the documented settings through explicitly — a setting the compose file does not list never reaches the container, so for anything else add it to the `environment:` block or pass `-e`. For systemd (Ubuntu install), edit `/opt/exsiem/.env`.

---

## Required Variables

| Variable | Description | Example |
|---|---|---|
| `DATABASE_URL` | PostgreSQL connection string | `postgresql://exsiem:password@localhost/exsiem_db` |
| `SESSION_SECRET` | Random string for session signing (min 32 chars) | `openssl rand -base64 64` |
| `FIELD_ENCRYPTION_KEY` | Key for stored-credential encryption and tamper-evident signing — see below. **Min 32 characters with at least 8 distinct characters, and never the same value as `SESSION_SECRET`**; production refuses to boot without it, on a weaker value (same rule as `SESSION_SECRET`), or when the two are equal | `openssl rand -base64 32` |

The Docker stacks need their service passwords in the `.env` beside the compose file as well: `POSTGRES_PASSWORD`, `CLICKHOUSE_PASSWORD` and `REDIS_PASSWORD` for the quick-start stack (`scripts/quickstart.sh` generates them), `DB_PASSWORD`, `CLICKHOUSE_PASSWORD` and `REDIS_PASSWORD` for `deploy/` (from `deploy/.env.production`). Compose refuses to start without them, and a template placeholder left in place is refused at boot.

What Redis is for: the bundled AI service's response cache and the health probe. The ExSIEM server keeps neither its cache (`server/cacheService.ts`) nor the experimental enterprise event queue (`/api/enterprise/queue/*`) in Redis — both are in-process memory, lost on restart and not shared between nodes, and setting `REDIS_URL` does not change that. Durable ingest is the PostgreSQL queue (`INGEST_QUEUE_MODE=pg`), not Redis. The enterprise event queue is not started by the shipped server, so its enqueue endpoint answers `503` rather than accepting events nothing will process.

### `FIELD_ENCRYPTION_KEY`

It anchors four things: encryption of stored federated-search API keys
(`server/federatedSearch.ts`), the HMAC on forensic export bundles
(`server/forensicExporter.ts`), signed agent action dispatch
(`server/activeResponse.ts`), and the audit-trail seal chain
(`server/auditSeal.ts`).

**Production requires it, and requires it to be its own key.** Each of those
consumers used to fall back to `SESSION_SECRET` when it was unset, so the
product ran without it — but the two then shared one key across unrelated
trust domains (a leaked cookie-signing secret also decrypted every stored
credential), and rotating the session secret silently invalidated every
existing forensic signature, audit seal and encrypted column. So
`enforceStartupSecurity` now refuses to start in production when
`FIELD_ENCRYPTION_KEY` is unset **or equal to `SESSION_SECRET`**, naming the
variable. Outside production the `SESSION_SECRET` fallback still works for a
laptop `.env`, and field encryption logs one warning when it is in use.
`install.sh`, `scripts/quickstart.sh` and the Helm chart all generate a distinct
value; a from-source install sets it by hand.

**Strength is checked at boot.** In production, `FIELD_ENCRYPTION_KEY` — and
`ORI_ENCRYPTION_KEY`, `LOG_ENCRYPTION_MASTER_KEY`, `AGENT_MANIFEST_SIGNING_KEY`,
`EXSIEM_COLD_MASTER_KEY`, `BACKUP_ENCRYPTION_KEY` when set — must be at least 32
characters with at least 8 distinct characters, the rule `SESSION_SECRET` has
always had; a shorter or repeated-character value stops the server with a
message naming the variable (development logs a warning instead). This key is
the scrypt master for every encrypted column, so a hand-written short value
turned a database dump into an offline guess. `install.sh` generates a strong
value; the from-source `.env` path is where the check matters.

Leaving **both** unset does not produce unsigned artifacts, which would be worse
than none because they look like protection: audit sealing logs
`Audit tamper-evidence DISABLED` and stops, and forensic export refuses to run.

---

## Database

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | — | Full PostgreSQL connection string. Use `postgresql://` for local, `postgres://...neon.tech/...` for Neon. |
| `DB_POOL_MAX` | `50` | Maximum open DB connections. Increase for higher EPS. For 500K+ EPS on dedicated hardware, set to 100. |
| `DB_MAX_CONNECTIONS` | `100` | The server's `max_connections` **assumed** when the boot-time probe (`SHOW max_connections`) cannot run; a measured value always wins. Only the pool clamp reads it. Set it to match a server you have tuned *down* so the clamp sizes the pools against the real ceiling rather than an optimistic one. A value that does not parse falls back to the default. |
| `DB_IDLE_TX_TIMEOUT_MS` | `60000` | `idle_in_transaction_session_timeout` applied to every pool (floor `5000`; the bulk COPY pool uses twice this). A session left idle inside an open transaction past it is terminated by PostgreSQL instead of holding locks and table bloat indefinitely. |
| `DB_CLUSTER_NODE_COUNT` | `1` | Number of **application nodes** (independent processes/hosts) sharing one PostgreSQL server. Each node sizes its pools inside `usable max_connections × 0.85 ÷ nodes`, so two nodes can never jointly exhaust the server (B39-P1-01). In production, an explicitly declared multi-node topology that cannot fit the measured ceiling **refuses to start** rather than exhausting connection slots under load. Beyond a handful of nodes, front PostgreSQL with **PgBouncer** (transaction pooling) instead of slicing the ceiling thinner. It is also the fleet's **authoritative pod count** for the one-time-artifact replay guard, which refuses a TOTP code / SAML assertion id / OIDC `jti` when its shared store fails unless the process is provably alone — so leaving it undeclared on a multi-node install is a security setting, not only a sizing one (2.1339.0 L-05). The Helm chart now renders it for you at every replica count, from `autoscaling.maxReplicas` when the HPA is in charge and `replicaCount` otherwise. |
| `DB_POOL_MIN` | `2` | Minimum idle connections kept warm per worker (standard pg driver only, not Neon). |
| `DB_IDLE_TIMEOUT` | `30000` | Milliseconds before idle connections are closed (standard pg driver only). |
| `DATABASE_REPLICA_URL` | *(unset)* | Connection string of a streaming read replica. Replica-safe reads (dashboards, analytics, reports — the lag-tolerant ones) go there; unset, every query uses the primary. Reads fall back to the primary transparently while the replica is unhealthy. |
| `DB_REPLICA_PING_MS` | `10000` | How often (ms) the replica's health is probed to drive that fallback (floor `1000`). |
| `STARTUP_DDL_LOCK_WAIT_MS` | `120000` | How long a boot-time `CREATE TABLE` waits for the cross-process startup-DDL advisory lock before running unserialized. It used to be bounded by the pool's ordinary 30 s query timeout, and on a pristine single-node boot the last caller in line was cancelled past 30 s and ran unserialized — the lock giving up at the moment it exists for. Sized for a cold start; still bounded so a holder that never releases cannot wedge boot. |
| `MIGRATION_LOCK_TIMEOUT` | `3s` | How long a statement in `npm run db:migrate` may WAIT for its lock before giving up (any PostgreSQL interval — `3s`, `500ms`, `30s`). The service keeps ingesting through an upgrade, and PostgreSQL will not let a lock request jump an incompatible one already queued: a `DROP INDEX` parked behind a long-running search therefore puts every `INSERT` on that table behind *itself*. Measured on a 477k-row `security_logs`, a one-row insert stalled **22.5 s** behind a drop that was waiting on a 20 s read — and the stall lasts exactly as long as the reader, so it is unbounded. Bounded, the same test released the insert in 4.0 s and the DDL failed cleanly, which is the right loser. Raise it only if you would rather ingest waited. |
| `MIGRATION_LOCK_RETRIES` | `3` | How many times a migration statement that lost its lock race is retried (5 s, then 10 s apart) before the migration fails. Losing once is normal on a busy estate; failing the upgrade for it is not, because the installer only warns on a failed migration and restarts the service on the old schema anyway. |
| `MIGRATION_CHAIN_LOCK_WAIT_MS` | `900000` | How long a second copy of `npm run db:migrate` waits for the one already running before giving up (milliseconds). The migration is a CHAIN — extensions, the push ledger, an index snapshot, `drizzle-kit push`, restoring what the push dropped, recording the fingerprint, the sentinel check, then the supplemental SQL — and it holds a PostgreSQL session advisory lock for all of it, so only one runs at a time. That matters because every pod of a Helm install runs the chain as an init container: two interleaved copies can restore indexes from a stale snapshot, and either can record the fingerprint that makes every LATER upgrade skip the push while the other applied nothing. A copy that gives up applies nothing and exits non-zero, saying so. Raise it for a very large first-time migration; a wait this long otherwise means the other copy is stuck, so look at it rather than at this setting. |
| `EXSIEM_FORCE_DB_PUSH` | *(unset)* | `1` makes `db:migrate` run `drizzle-kit push` even when `shared/schema.ts` and `drizzle.config.ts` are unchanged since the last successful push. Normally that push is skipped: it would apply nothing, but it still drops every index the schema file does not declare (the ones the SQL migrations and `server/dbOptimize.ts` create) and they all have to be rebuilt — 41 of them, 25 s, on a 599 MB test database, and far longer on a real one. Set this when the *database* has been changed out of band, which no fingerprint of ExSIEM's own files can see. |

**Driver selection:** ExSIEM auto-detects the driver from `DATABASE_URL`:
- URLs containing `neon.tech` or `neon.database` → Neon serverless driver (WebSocket-based)
- All other URLs → standard `pg` driver (TCP, supports all PostgreSQL instances)

**PostgreSQL tuning for 500K+ EPS (edit `/etc/postgresql/*/main/postgresql.conf`):**
```conf
max_connections = 200          # Must be > DB_POOL_MAX
shared_buffers = 4GB           # 25% of RAM
wal_buffers = 256MB
checkpoint_completion_target = 0.9
                               # NOTE: do NOT set synchronous_commit = off here.
                               # See "Commit durability" below.
work_mem = 64MB
effective_cache_size = 12GB    # 75% of RAM
```

### Commit durability

Earlier versions of this page recommended `synchronous_commit = off`
database-wide, described as "safe for logs". It is not safe, and the effect is
not limited to logs.

With it off, PostgreSQL acknowledges a `COMMIT` before the write-ahead log
record reaches disk. On any unclean stop — crash, OOM kill, power loss,
`pg_ctl stop -m immediate` — the last few hundred milliseconds of
**already-acknowledged** commits are gone. The database recovers cleanly; the
rows are simply absent, and nothing in ExSIEM knows, because PostgreSQL reported
success. Set database-wide it applies to alerts, offenses, audit records,
session rows and account-lockout state, not just ingested logs.

Measured on the development box: hard-killing PostgreSQL mid-ingest lost 379
acknowledged events with it off and zero with it on, while the writer reported
`dropped: 0` in both runs.

ExSIEM now asserts `synchronous_commit = on` per-connection on every pool, so
this setting in `postgresql.conf` no longer silently strips durability from the
application's writes. Leave it at the PostgreSQL default (`on`).

To trade durability for bulk-log ingest throughput, use the application-level
knob instead — it is scoped to the log COPY pool alone and leaves alerts, audit
and authentication state durable:

```bash
INGEST_FAST_COMMIT=true   # ~7.6% faster ingest; loses up to ~0.5s of logs on an unclean stop
```

---

## Application Server

| Variable | Default | Description |
|---|---|---|
| `PORT` | `5000` | HTTP server port |
| `HOST` | `0.0.0.0` | Interface the HTTP listener binds — an IP literal only. Unset keeps every interface, so nothing changes for an existing install. `install.sh` writes `127.0.0.1` on a **standalone** host, where nginx is the port's only client: nothing on the network can then reach the Node port directly and skip the proxy's TLS, rate-limit zones and `X-Forwarded-*` rewriting (which is also what made `TRUSTED_PROXY_HOPS=1` forgeable). A **manager** stays on `0.0.0.0` because its ingest nodes dial the port directly; a container binds `0.0.0.0` and is narrowed on the host side. A hostname is refused at boot rather than resolved, and an invalid value never falls back to every interface. The boot line says which socket was bound. |
| `NODE_ENV` | `development` | Set to `production` for deployment |
| `SESSION_SECRET` | — | **Required.** Random string for cookie signing |
| `OIDC_DOMAINS` | (none) | Comma-separated domains to enable OIDC SSO (e.g., `your-domain.com`) |
| `CLUSTER_WORKERS` | `auto` | Worker processes. `auto` (or unset) sizes from CPU cores, capped at 8 in production: each worker holds its own database pools, and an unbounded count on a high-core host exhausted PostgreSQL's `max_connections` at boot. A number sets it explicitly — bounded by what PostgreSQL can hold, not by cores. |
| `TRUSTED_PROXY_HOPS` | `1` | Trusted reverse-proxy hops in front of the app. Decides how `req.ip` is derived, which drives per-IP rate limiting, API-key IP allowlists, the tenant session IP-binding policy (on HTTP and, computed the same way from the upgrade request, on the `/ws` live feed) and the first-admin registration "must come from the local network" gate. Behind the documented nginx install leave `1`; behind N chained proxies or a cloud load balancer set N; exposed directly with no proxy set `0` — with a non-zero value and no real proxy, a client can forge `req.ip` through `X-Forwarded-For`. `install.sh` writes it explicitly per mode (`1` for standalone and manager, `0` for an ingest node); `deploy/docker-compose.yml` passes `0` and the Caddy TLS overlay `1` — see [Reverse Proxy and TLS](#reverse-proxy-and-tls). It has no bearing on the `Secure` cookie flag, which follows `X-Forwarded-Proto` on its own. |
| `EXSIEM_ALLOW_REMOTE_REGISTRATION` | `false` | The first admin registers from the local or a private network only, so a stranger who finds a fresh install on the internet cannot claim it; a caller from a public address sees the ordinary login page. Set `true` to allow that first registration from anywhere — only for a host nobody else can reach before you do (the one-time bootstrap token printed to the server log is still required). |
| `COOKIE_SECURE` | *(unset)* | Leave unset for a normal HTTPS deployment: in production the session cookie is automatically marked `Secure`. Set `false` only on a plain-HTTP install with no TLS terminator, and never ship a copied `.env` that still says so. |
| `AUTH_USER_CACHE_TTL_MS` | `5000` | How long (ms) an authenticated request may reuse the user row read for the previous one instead of re-reading it, so `isAuthenticated` does not hit the database on every request. A deactivation or role change takes effect within this window; the primary deactivation control (the user PATCH handler destroys the user's sessions) stays immediate. `0` disables the cache. |
| `WORKER_INDEX` | *(set by the cluster primary)* | The slot a forked worker was given; it suffixes that worker's log files and spool lanes so workers never share a file. Not an operator setting — a process without it (the primary, or a single-process server) keeps the plain filenames. |
| `INSTALL_DIR` | *(set by the installer)* | Where the installer placed ExSIEM. The update service reads `VERSION` from there first. |
| `SSL_CERT_PATH` | `/etc/exsiem/tls/server.crt` | The TLS certificate (PEM) when Node terminates TLS itself; the installer's TLS flow writes it there. The maintenance monitor watches it for expiry, and its presence counts as "HTTPS configured" for the production plain-HTTP warning. |
| `SSL_KEY_PATH` | `/etc/exsiem/tls/server.key` | The matching private key. |
| `BEHIND_PROXY_HTTPS` | `false` | `true` states that a reverse proxy terminates TLS in front of the app, which silences the production plain-HTTP warning when neither `SSL_CERT_PATH` nor `COOKIE_SECURE=true` says so. |
| `HTTPS_ENABLED` | *(unset)* | Any value counts as "HTTPS configured" for the same warning. |
| `EXSIEM_DB_PUSH_TIMEOUT_SECS` | `1800` | Ceiling on the installer's schema step. `drizzle-kit push` **introspects the whole database** — every table, column, index and constraint — before it computes a statement, and that scales with the schema (145 tables) and the disk under it. The old fixed 300s was measured on an empty database and aborted a real upgrade that was seconds from finishing. Raise it for a very large database; lower it in CI. A non-numeric or negative value falls back to the default rather than meaning "no timeout", because an unbounded push wedges the installer on a lock. |

### Single sign-on from the environment

Per-tenant SSO — an OIDC or SAML provider per tenant, with its own
provisioning policy — is configured on the console's SSO page and stored in the
database; that is the usual path, and a stored configuration wins for its
tenant. The settings below configure one global, environment-sourced provider
instead, reached at `/api/login` (OIDC) or `/api/auth/saml` (SAML).

**OIDC** (enabled by `OIDC_DOMAINS` above):

| Variable | Default | Description |
|---|---|---|
| `ISSUER_URL` | `https://accounts.google.com` | The OIDC issuer; its discovery document is fetched from here. |
| `OIDC_CLIENT_ID` | *(unset)* | The client id registered at the issuer. Required once `OIDC_DOMAINS` is set. |
| `OIDC_CLIENT_SECRET` | *(unset)* | The client secret, when the issuer requires one. |
| `OIDC_ALLOWED_EMAIL_DOMAINS` | *(unset)* | Comma-separated email domains. When set, an authenticated identity whose email domain is not listed is refused — closes open self-provisioning by any account the issuer will authenticate (with the default issuer, any Google account). |
| `OIDC_DEFAULT_ROLE` | `viewer` | Role for a user created at first OIDC login. Clamped to `viewer`, `analyst` or `content_developer`; anything else becomes `viewer`, so an env typo cannot mass-provision admins. |

**SAML 2.0** (Okta, Entra ID, ADFS, Google Workspace):

| Variable | Default | Description |
|---|---|---|
| `SAML_ENABLED` | `false` | `true` registers the environment SAML provider. It is live only when `SAML_ENTRY_POINT` and `SAML_CERT` are also set. |
| `SAML_ENTRY_POINT` | *(unset)* | The IdP's SSO URL the AuthnRequest is sent to. |
| `SAML_CERT` | *(unset)* | The IdP's signing certificate (PEM) that assertions are verified against. Assertions must be signed. |
| `SAML_ISSUER` | `exsiem-sp` | This service provider's entity id, as registered at the IdP. |
| `SAML_CALLBACK_URL` | `/api/auth/saml/callback` | The assertion consumer URL registered at the IdP. |
| `SAML_PRIVATE_KEY` | *(unset)* | Service-provider private key (PEM). When set, AuthnRequests are signed. |
| `SAML_NAME_ID_FORMAT` | *(unset)* | NameID format requested from the IdP; unset leaves the library default. |
| `SAML_EMAIL_CLAIM` | `email` | Assertion attribute read for the user's email. |
| `SAML_FIRSTNAME_CLAIM` | `firstName` | Assertion attribute read for the given name. |
| `SAML_LASTNAME_CLAIM` | `lastName` | Assertion attribute read for the family name. |
| `SAML_ROLE_CLAIM` | `role` | Assertion attribute read for a new user's role. Only `analyst` is honoured from the assertion; anything else, or none, provisions `analyst` — an admin elevates after first login. |
| `SAML_DEFAULT_TENANT_ID` | *(unset)* | Tenant a user created by the environment provider is placed in. Unset, the user is created with no tenant. |
| `SAML_SESSION_SECONDS` | `28800` | Lifetime of a session established by the environment SAML provider (floor 300). |

**Stored (per-tenant) SSO** — settings that apply to configurations created on the console:

| Variable | Default | Description |
|---|---|---|
| `SSO_DEFAULT_TENANT_ID` | *(unset)* | The tenant whose stored configuration answers a login when neither a tenant hint nor the request's Host resolves one; falls back to `SAML_DEFAULT_TENANT_ID`, then to the built-in default tenant. |
| `SSO_SESSION_SECONDS` | `28800` | Lifetime of a session established through a stored configuration (floor 300); falls back to `SAML_SESSION_SECONDS`. |
| `SSO_CONFIG_CACHE_TTL_MS` | `30000` | How long a stored configuration is cached per worker before it is re-read. |
| `EXSIEM_ALLOW_INSECURE_SSO_URLS` | `false` | `true` permits `http://` IdP URLs in a stored configuration — lab only: an AuthnRequest or authorization code over plain HTTP is trivially interceptable. |
| `EXSIEM_ALLOW_UNSIGNED_SAML_ASSERTIONS` | `false` | `true` permits `wantAssertionsSigned=false` in a stored configuration, which accepts unsigned assertions: anyone who can POST to the ACS URL can log in as anyone. Lab only; the configuration validator warns while it is set. |

**Tenant MFA policy and federated logins** — applies to every SSO provider,
environment-sourced and stored alike:

A tenant's *Require MFA for all users* policy is enforced on the **session**,
not on the login method. A SAML or OIDC session in an MFA-required tenant is
admitted only when it has proven a second factor, one of two ways:

- **Upstream assurance.** The verify reads the identity provider's own
  statement, taken from the same signed token or assertion the identity came
  from: an OIDC `amr` naming a non-password method (`mfa`, `mca`, `otp`, `hwk`,
  `swk`, `sc`, `fido`, `pop`, `face`, `fpt`, `iris`, `retina`, `vbm` — never
  `pwd` alone, and not `sms`/`tel`/`pin`/`kba`), an OIDC `acr` in the accepted
  set (PAPE multi-factor, `phr`/`phrh`, `urn:okta:loa:2fa:any`, NIST AAL2/AAL3,
  the SAML two-factor classes), or a SAML `AuthnContextClassRef` of
  `TimeSyncToken`, `X509`, `SmartcardPKI`, `Smartcard`,
  `MobileTwoFactorContract`, `MobileTwoFactorUnregistered` or Microsoft's
  `http://schemas.microsoft.com/claims/multipleauthn` (also honoured in the
  ADFS/Entra `authnmethodsreferences` attribute). `PasswordProtectedTransport`,
  `Password`, `unspecified` and `Kerberos` are a password and count for nothing.
  The vocabularies live in `server/sessionAssurance.ts`, one comment per entry.
- **Step-up in ExSIEM.** Otherwise the session's requests answer
  `403 { mfaStepUpRequired: true }` and the console sends the user to
  `/mfa-setup/step-up`, where a code from the authenticator they enrolled here
  (or a backup code) marks the session verified — `POST /api/auth/mfa-step-up`,
  with the same lockout, replay claim and audit trail as the login-time
  verification. A user with no authenticator enrolled gets
  `403 { mfaSetupRequired: true }` and the enrolment page, as before.

A user-verified passkey login satisfies the policy on its own (possession plus
the PIN or biometric that unlocked it), so a passkey-only user is never asked
to enrol a weaker TOTP factor on top of it.

| Variable | Default | Description |
|---|---|---|
| `SSO_ACCEPT_UPSTREAM_MFA` | `true` | `false` ignores the identity provider's MFA assertion: every federated login into an MFA-required tenant must step up with an ExSIEM authenticator, whatever the IdP claims. Use it when the IdP's second factor is one you do not accept, or when the IdP marks `amr`/`AuthnContext` in a way you have not verified. |

### Agent certificate pinning (mTLS)

When an agent has enrolled a client certificate (`authMethod='mtls'`), its bearer
key is no longer sufficient on its own: the request must also present a matching
client-certificate fingerprint. Bearer-only agents, the default, are unaffected.

| Variable | Default | Description |
|---|---|---|
| `TRUSTED_PROXY_CERT_HEADER` | `false` | Trust the client-certificate fingerprint a reverse proxy forwards (`X-SSL-Client-Fingerprint` / `X-Client-Cert-Fingerprint`). Set `true` only when a trusted proxy terminates client-cert TLS, forwards the **SHA-256** fingerprint, and strips or overwrites the header on inbound requests. Pins are SHA-256 (64 hex): Caddy's `{http.request.tls.client.fingerprint}` is SHA-256 and works as-is, but nginx's `$ssl_client_fingerprint` is **SHA-1** (40 hex) and nginx has no SHA-256 variant — forwarding it rejects every mTLS-enrolled agent with `a SHA-1 fingerprint was presented; pins are SHA-256`. Behind nginx, compute the SHA-256 with njs (`js_set` over `$ssl_client_raw_cert`) or terminate agent mTLS on the app's own TLS listener instead. Off, the header is ignored so a client cannot spoof it; a certificate presented to Node's own TLS listener is always trusted. |
| `ALLOW_AGENT_SELF_ENROLL` | `false` | Let an already-pinned agent re-pin its own certificate through the bearer self-enroll endpoint (trust-on-first-use rotation). First-use self-enroll of an agent with no pin is always permitted; re-pinning is refused unless this is `true`. Prefer the admin enroll API. |

---

## Syslog Receiver

| Variable | Default | Description |
|---|---|---|
| `SYSLOG_PORT` | `5514` | UDP port for syslog ingestion, and the TCP port unless `SYSLOG_TCP_PORT` is set. Note: ports below 1024 require root. Default 5514 works without root. |
| `SYSLOG_TCP_PORT` | *(= `SYSLOG_PORT`)* | TCP syslog on its own port. The Log Sources "How to send logs" card reports the port that is actually bound. |
| `SYSLOG_ENABLED` | `true` | `false` starts no syslog listener at all — neither UDP nor TCP, nor the early UDP socket (`SYSLOG_EARLY_INTAKE`) — and no parser pool. Other ingest paths (HTTP, Beats, agents, NetFlow) are unaffected. |
| `SYSLOG_TRUSTED_NETWORKS` | *(unset)* | Comma/space-separated CIDRs (explicit prefix length required) that may send syslog **without** a matching Log Sources row, in addition to the built-in private/reserved set. **Behaviour changed in 2.1246.0** (Build 84 audit, EX84-003): an unmatched sender used to be accepted from anywhere and filed into the default tenant, and `deploy/docker-compose.yml` publishes 5514 on all interfaces while `install.sh` opens it in UFW — so on an internet-facing host anyone could inject forged telemetry and pollute source inventory. Unmatched senders are now accepted only from private/reserved space (RFC1918, loopback, IPv6 ULA, link-local, CGNAT) unless listed here. This **adds** to that set rather than replacing it, so admitting one cloud range cannot silently cut off LAN collectors. Every refusal increments `untrustedDropped` in the `[Syslog diag]` line and logs once per sender per minute — nothing is dropped silently. |
| `SYSLOG_REQUIRE_SOURCE_MATCH` | `0` | Set `1` for the strictest posture: any sender with no Log Sources row is dropped **wherever it comes from**, ignoring `SYSLOG_TRUSTED_NETWORKS`. Auto-discovery never runs in this mode, so nothing is ever registered from traffic. |
| `EXSIEM_SYSLOG_AUTODISCOVER` | `true` | First event from a syslog sender no Log Sources row covers registers one automatically (named by the sender's socket address, typed by listener protocol, marked auto-discovered). Set `false` to disable. Rows an admin disabled are never re-created or re-enabled by traffic, and strict deployments (`SYSLOG_REQUIRE_SOURCE_MATCH=1`) drop unmatched traffic before discovery can run, so nothing auto-registers there. |
| `SOURCE_CIDR_MIN_PREFIX` | `16` | Narrowest IPv4 prefix a **non-default** tenant's Log Source CIDR may route by. A tenant admin could register `0.0.0.0/0` (or `10.0.0.0/8` ahead of another tenant's `10.1.0.0/16`) and claim every sender no exact row matched — including public senders the trust gate would have refused. Wider prefixes are loaded but not routed (logged); overlapping prefixes resolve longest-match; an identical prefix claimed by two tenants stays ambiguous and routes nothing. |
| `EXSIEM_SYSLOG_AUTODISCOVER_MAX` | `200` | Per-tenant cap on auto-discovered syslog source rows (UDP sender addresses are spoofable, so row creation is bounded; events past the cap still ingest, they just aren't registered). Max 10000. |
| `EXSIEM_SOURCE_REATTRIBUTION` | `true` | Background sweeper that heals stored logs whose `source` is the literal `unknown`: each tick re-runs a small batch through the current identity chain (header hostname → format-parser hostname → sender address) and updates only the `source` column. Deliberately slow (one batch per 5 minutes, leader node only) so it never competes with live ingest. Set `false` to disable; `POST /api/siem/log-sources/reattribute-unknown` remains for an on-demand pass. |
| `EXSIEM_SOURCE_REATTRIBUTION_BATCH` | `2000` | Rows examined per sweeper tick (max 50000). At the default, a backlog of ~27k unknown rows drains in about an hour. |
| `GEOIP_PUBLIC_FALLBACK` | `off` | Whether this instance may query the public ip-api.com GeoIP provider when the local MaxMind database has no answer. **Default changed to `off` in 2.1246.0** (Build 84 audit, EX84-004): ip-api.com's free tier serves `/json` over plain HTTP only, so every such lookup is observable on the network path — and the `country` / `isp` / `hosting` / `proxy` fields it returns feed threat scoring and analyst prioritisation, so a network-path adversary who rewrites the response can influence triage, not just read it. With the fallback off, an IP the local database cannot place simply has no geo data, which degrades a badge rather than a decision. Set `on` to accept that exposure. Enabling it logs a startup warning naming the trade-off. |
| `GEOIP_PROVIDER_URL` | *(unset)* | Base URL of a TLS-capable GeoIP provider to use **instead of** ip-api.com. Queried as `<base>/<ip>?fields=<fields>`. Setting it enables network geolocation without the plaintext exposure above, and takes precedence over `GEOIP_PUBLIC_FALLBACK`. |
| `GEOIP_FALLBACK_TIMEOUT_MS` | `1500` | Per-request abort budget for a public GeoIP lookup. |
| `GEOIP_MAX_CONCURRENCY` | `4` | Maximum simultaneous outbound GeoIP lookups. Requests for the same IP are coalesced, and repeated failures open a circuit breaker rather than paying the timeout per IP. |
| `GEOIP_IMPORT_DIR` | `./data/geoip` | Directory the synced MaxMind database is read from. A local lookup never leaves the host, so it is used for private and reserved addresses too. |
| `GEOIP_AUTO_SYNC_DAYS` | `7` | How old the local MaxMind database may get before ExSIEM looks for a newer one. With a license linked and GeoIP enabled (**System → Health → IP geolocation**), one worker per node checks every six hours; when the database is this old it asks MaxMind for the current archive's checksum and downloads only if it differs from the one loaded, at most one check a day. "Last loaded" is therefore the age of the data and "last checked" shows the schedule is alive. The first sync is always started by hand, so a mistyped key is seen at once. Nothing is attempted when `EXSIEM_OFFLINE=true` or no license is linked; such an install loads the archive from `GEOIP_IMPORT_DIR`. **System Health → IP geolocation: age of the MaxMind database** warns at 45 days old or when the last sync failed. `0` turns the refresh off. |
| `ENABLE_OTLP_GRPC` | `false` | Set `true` to bind the OTLP/gRPC receiver (native OpenTelemetry `otlp` exporter). OTLP/HTTP (`/v1/logs`, `/v1/metrics`, `/v1/traces`) is always available on the main port; this is the separate gRPC listener. |
| `OTLP_GRPC_PORT` | `4317` | Port for the OTLP/gRPC receiver (the OTLP gRPC standard). |
| `OTLP_GRPC_BIND` | `0.0.0.0` | Bind address for the OTLP/gRPC receiver. |
| `OTLP_GRPC_MAX_BODY_MB` | `16` | Max decoded size of a single OTLP/gRPC message. Binds **h2c** (cleartext HTTP/2) — terminate TLS at a proxy or use the exporter's `tls.insecure: true`. |
| `ENABLE_OTLP_EXPORT` | `false` | Set `true` to forward detection alerts OUT to an external OpenTelemetry collector as OTLP/HTTP logs (ExSIEM as an OTEL source). |
| `OTLP_EXPORT_ENDPOINT` | — | The collector's OTLP/HTTP logs URL, e.g. `https://collector.example.com/v1/logs`. Required when export is enabled. |
| `OTLP_EXPORT_HEADERS` | — | Optional JSON object of extra request headers, e.g. `{"authorization":"Bearer <token>"}`. |
| `OTLP_EXPORT_TIMEOUT_MS` | `5000` | Per-request delivery timeout. |
| `OTLP_EXPORT_BATCH_MAX` | `100` | Flush when this many alerts are buffered. |
| `OTLP_EXPORT_FLUSH_MS` | `2000` | Also flush on this interval. Delivery is SSRF-guarded (private/metadata hosts blocked) and best-effort (overflow/failed batches drop + count; no back-pressure on ingest). |
| `SYSLOG_TZ_OFFSET_MINUTES` | `0` | Minutes east of UTC that a device's zoneless wall clock is read in (e.g. `-420` for a US-Pacific DST fleet; at most ±840). Applies to RFC 3164 headers, to zoneless ISO stamps, and to CEF `rt=`/`end=` and LEEF `devTime=`. A time with no year (`Nov 14 22:13:20`, which CEF allows) takes the most recent such date that is not in the future. A CEF/LEEF time that names its zone is read in that zone: an offset, `GMT+01:00`, UTC/GMT, or an unambiguous short name (CET, CEST, EET, MSK, JST, AEST, the US names, which keep the US meaning they always had here). An ambiguous name — `IST`, `BST` — is not guessed: the wall clock is read with this offset, as if no zone were written. LEEF `devTimeFormat` (a Java date pattern) is honoured for the y M d H h a m s S E z Z X letters. A per-source `timezoneOffsetMinutes` in Log Sources overrides this for RFC 3164 headers. |
| `SYSLOG_FAST_LANE` | `false` | `true` defers live-log streaming and AI enrichment after each flush so only raw ingest throughput is spent — for a sustained-EPS run; re-enable afterwards. |

Beyond the single env destination above, **per-tenant OTLP drains** can be managed at runtime via `POST/PUT/DELETE /api/data-export/otlp` (admin-only) — each drain has its own endpoint, optional (encrypted) headers, and a `min_severity` floor. Alerts fan out to the env destination plus every matching per-tenant drain.

To receive on the standard syslog port 514 on Ubuntu, either:
1. Run ExSIEM as root (not recommended), or
2. Use `iptables` to redirect port 514 → 5514:
   ```bash
   sudo iptables -t nat -A PREROUTING -p udp --dport 514 -j REDIRECT --to-port 5514
   sudo iptables -t nat -A PREROUTING -p tcp --dport 514 -j REDIRECT --to-port 5514
   ```

---

## Batch Log Writer

| Variable | Default | Description |
|---|---|---|
| *(no env vars)* | See below | Configured in code at `server/batchLogWriter.ts` |

**Lane configuration (hardcoded defaults, change in `batchLogWriter.ts` if needed):**

| Lane | Max buffer size | Flush interval | Triggered by |
|---|---|---|---|
| `critical` (error logs) | 50,000 entries | 10 ms | Severity = error |
| `high` (warn logs) | 100,000 entries | 25 ms | Severity = warn |
| `medium` (info logs) | 250,000 entries | 50 ms | Severity = info |
| `low` (debug logs) | 500,000 entries | 100 ms | Severity = debug |

Eager flush triggers when any lane reaches **50% of max size**.

**Parse/score chunking before the writer:**

| Variable | Default | Description |
|---|---|---|
| `INGEST_PARSE_CHUNK` | `50` | Events parsed and scored per burst before the worker yields to its event loop (`setImmediate`). Applies to `/api/logs/ingest` **and** the shared ingest pipeline every other receiver uses (agents, HEC, OTLP, Beats, Fluent Bit, OCSF import, file watch). Without the yield a large batch ran entirely in the microtask queue and health checks, sessions and dashboards on that worker stalled until it finished. Larger values trade that responsiveness for slightly less scheduling overhead; a malformed value or `0` falls back to `50`, a negative one clamps to `1`. |

**Scaling the batch writer for 500K+ EPS:**
- Ensure `DB_POOL_MAX` is at least 20 (4 flush threads × 5 concurrent batches)
- On multi-socket systems, run multiple ExSIEM instances behind a load balancer, each with its own connection pool
- Monitor via `/api/enterprise/observability` → `batchWriter` section

---

## High-Throughput Ingest (staging table)

Off by default. `SYSLOG_STAGING_TABLE=true` routes batch-ingest COPY into the
`security_logs_staging` table (no indexes), and a background drain
(`server/stagingFlusher.ts`) moves rows into the indexed `security_logs` table
in large CTE batches.

**A database crash loses nothing that was accepted.** The staging table is an
ordinary write-ahead-logged table, and each drain batch is one statement — the
rows leave staging and arrive in `security_logs` in the same transaction, or
not at all. Until 2026-11-16 the table was UNLOGGED, which PostgreSQL empties
during crash recovery; that trade is gone:

- An install upgraded with an unlogged staging table has it converted at
  start-up (`ALTER TABLE … SET LOGGED`, rows kept), whether or not the mode is
  still on.
- A process writes to staging only after it has seen that the table is logged.
  If the table cannot be made so, staging is refused and ingest writes directly
  to `security_logs` — slower, nothing lost — and the log says why.
- If the mode is turned off while rows are still in staging, they are drained
  into `security_logs` at the next start instead of being left there.

Keeping the write-ahead log costs part of the speed-up, not most of it: loading
100,000 rows (PG 16, 2 cores, median of five) took 240 ms into an unlogged
table, 468 ms into the logged one, and 9,512 ms straight into the indexed
table. Through the shipped writer on that host, COPY accepted 45–54k rows/s
into logged staging against 11–12k on the direct path.

What remains a trade is visibility: a row is searchable once drained, at most
`STAGING_FLUSH_MS` plus drain time after it was accepted. The mode buys burst
absorption and sender latency, not a higher sustained
ceiling: measured on one 4-vCPU host with the then-unlogged table, same corpus and batching, COPY accepted
41–43k rows/s into staging against 6.9–7.6k on the direct path, but the drain
into the indexed `security_logs` table ran at the direct path's rate, so end to
end the mode persisted 3.9–6.7k EPS — no more than the default path on that
host (see [BENCHMARKS.md](../BENCHMARKS.md) §2 for method and caveats; an
earlier appendix quoted 72k EPS, which was the COPY-only half of that path).

| Variable | Default | Description |
|---|---|---|
| `SYSLOG_STAGING_TABLE` | `false` | The mode switch. `true` sends batch-ingest COPY to the write-ahead-logged staging table and starts the background drain. Anything else keeps the default direct-to-`security_logs` path. |
| `STAGING_FLUSH_MS` | `500` | How often the drain wakes. Also the ceiling on how long a newly ingested row can stay invisible to queries. |
| `STAGING_BATCH_MAX` | `100000` | Rows each drain lane moves per CTE call. |
| `STAGING_LANES` | `4` | Parallel drain workers (one PG connection each). Sustained drain ≈ ~30k rows/sec per lane; size so drain keeps pace with ingest. |
| `STAGING_MAX_DRAIN_MS` | `4000` | Per-cycle drain time budget; the drain yields when it is spent even if staging is not empty. |
| `STAGING_CONTINUOUS_DRAIN` | `true` | After draining a full batch, re-run immediately instead of waiting for the next tick. Set `false` to strictly pace drains at `STAGING_FLUSH_MS`. |

---

## ExQL Cross-Tier Query Planner

How ExQL decides which storage tiers answer a query. The chosen plan is
visible on every result's `plan` field.

| Variable | Default | Description |
|---|---|---|
| `CH_FANOUT_DAYS` | `30` | Time ranges reaching further back than this fan out to ClickHouse (when enabled) and the Parquet cold tier. The effective boundary is the smaller of this and the tenant's warm-retention days, so rows tiered out of PostgreSQL are never invisible. |
| `EXQL_CH_PRIMARY` | *(off)* | `on`/`1`/`true`: consult ClickHouse for **every** time-bounded row query, not only past the fan-out boundary — the petabyte-scale posture where PostgreSQL shrinks to a hot buffer. Merge semantics are unchanged (PG rows win on id overlap), so enabling this can only add rows PG no longer retains. |
| `EXQL_CH_GROUP_CAP` | `5000` | Most-frequent groups read from ClickHouse for a long-range `count by` (clamped 1–100000). Hitting the cap is detected and reported as a truncation warning on the result rather than silently dropping groups. |
| `COLD_WORKER_THRESHOLD` | `10000` | Number of candidate Parquet files past which a cold-tier search reads them through a `worker_threads` pool. The default is effectively off: worker boot cost beat the parallelism win on the development container. Deployments with many small cold files may set it lower. |
| `EXQL_CACHE_TTL_MS` | `10000` | Result-cache TTL for config/reference sources (rules, parsers, …). Log queries are never cached — logs are live. |

---

## Go Processor (enterprise firehose lane)

The Go processor (`go-processor/`) consumes `exsiem.raw-logs` from Redpanda/Kafka,
parses + MITRE-matches each line, and batch-writes to ClickHouse. It reads:

| Variable | Default | Description |
|----------|---------|-------------|
| `PROCESSOR_WORKERS` | *(number of CPU cores)* | Consumer/parser goroutines, each with its own Kafka reader. Defaults to the machine's core count (GOMAXPROCS) so a 2-vCPU box isn't oversubscribed and a 16-core box isn't half idle; set explicitly to pin. Malformed or `< 1` values clamp to 1 (never 0 — a zero-worker processor reports healthy while ingesting nothing). |
| `PROCESSOR_BATCH_SIZE` | `5000` | Rows per ClickHouse insert batch. Larger batches amortize insert overhead at the cost of flush latency and memory (in-flight memory is bounded at ~(3×`PROCESSOR_FLUSHERS`+1) × this many rows). |
| `PROCESSOR_BATCH_FLUSH_MS` | `100` | Max time a partial batch waits before flushing, so low-volume tenants still get sub-second writes. |
| `PROCESSOR_FLUSHERS` | `2` | Concurrent ClickHouse insert goroutines. Sustained write throughput ≈ flushers × batch size ÷ insert latency (inserts wait for the durable server-side flush), so the default clears ~200K EPS against a local ClickHouse; raise this (with `PROCESSOR_BATCH_SIZE`) for 500K+ EPS targets or a remote/high-latency ClickHouse. Malformed or `< 1` clamps to 1. |
| `KAFKA_BROKERS` | `localhost:9092` | Comma-separated broker list. |
| `KAFKA_GROUP_ID` | `exsiem-processor` | Consumer group for the raw-logs topic. |
| `KAFKA_REQUIRED_ACKS` | `all` | Producer acknowledgement level for the Go lane's detections and punts. `all` waits for every in-sync replica, so a broker loss cannot lose an acknowledged message; `one` (leader only) trades that for latency. |
| `KAFKA_REPLICATION_FACTOR` | `min(3, brokers)` | Replication factor for the topics the **ExSIEM server** creates (`exsiem.raw-logs` and the rest). Larger than the cluster is clamped and logged. Existing topics are never changed automatically — one below this is reported at startup. To raise it, run `npx tsx tools/kafka-raise-replication.ts` (a plan; changes nothing), then again with `--apply` to start the partition reassignment. `min.insync.replicas` is raised by a re-run once the copy has finished, never before (that would refuse acks=all writes), and never lowered. A target larger than the cluster is refused by the tool. |
| `KAFKA_MIN_INSYNC_REPLICAS` | replication factor − 1 (at least 1) | `min.insync.replicas` for those topics. With acks=all, a write is refused rather than kept on fewer copies. |
| `CLICKHOUSE_URL` | `clickhouse://localhost:9000` | Native-protocol DSN. May embed `user:pass@` and `/db`, which win over the discrete vars below. |
| `CLICKHOUSE_USER` / `CLICKHOUSE_PASSWORD` / `CLICKHOUSE_DB` | `default` / *(empty)* / `exsiem` | Auth for credential-free DSNs. |
| `PUNT_TOPIC` | *(unset = off)* | When set, lines the firehose parsers can't claim are forwarded to this topic for the Node full-fidelity chain instead of being stored raw. |
| `CUSTOM_PARSERS_TOPIC` | `exsiem.custom-parsers` | Compacted control topic carrying tenant custom parsers. `off` disables. |
| `KAFKA_SSL` | `false` | `true` enables TLS on the Go lane's readers and producer (same name the Node client uses). |
| `KAFKA_SASL_USERNAME` / `KAFKA_SASL_PASSWORD` / `KAFKA_SASL_MECHANISM` | *(unset)* / `scram-sha-256` | SASL for the Go lane (`plain`, `scram-sha-256`, `scram-sha-512`). Unset, the lane is unauthenticated plaintext. |
| `KAFKA_START_OFFSET` | `earliest` | Where a consumer group with **no committed offset** starts. `earliest` processes the backlog (a first deploy, a renamed group, an outage longer than the broker's offset retention); `latest` skips it — the pre-round-five behaviour, which silently skipped everything produced before the group existed. |
| `CLICKHOUSE_SECURE` | `false` | `true` (or `?secure=true` on `CLICKHOUSE_URL`) uses TLS for the native connection. The DSN flag used to be stripped and ignored. |
| `PROCESSOR_SPOOL_DIR` | `.processor-spool` (bare binary, relative to the working directory); `/var/lib/exsiem-processor/spool` in the container image, owned by its non-root user and declared a volume | Directory where a batch that exhausted its ClickHouse insert retries is written, fsynced, and replayed every 30 s. The processor **refuses to start** when this directory cannot be created and written (it used to run silently without a spool). `off` disables the spool. |
| `PROCESSOR_SPOOL_MAX_MB` | `1024` | Disk cap for the spool; past it batches are dropped and `spool_dropped` in `/health` counts them. |

Kafka offsets on the Go lane are committed **only after the rows up to them are durable** — inserted into ClickHouse, or fsynced to the spool. A batch that is dropped (insert failed, spool off or full) is never acknowledged, so its partition's offset stays where it is and Kafka redelivers it after a restart: delivery is at-least-once (a crash can replay rows; it cannot lose them). The same holds for a **detection**: when a line matches a MITRE pattern its offset waits for the detection to be acknowledged on `exsiem.detections` as well as for the row. A detection whose publish fails is kept and retried every two seconds, in order, until the topic takes it (`/health`: `detections_pending`, and `detection_publish_errors` for failed attempts); if the processor stops first, the line is redelivered and its detection raised again. Before, the row alone settled the offset, so with ClickHouse healthy and the detection topic unavailable the log was stored and its detection lost for good. `/health` reports `uncommitted_dropped_rows` and `kafka_commit_errors`; a worker stops fetching while 200,000 of its messages are uncommitted. `/health`'s `writer_stalled` also fires when the very first insert never completes. The startup banner prints `CLICKHOUSE_URL` with any `user:password@` replaced by `***@`.
| `AI_SAMPLE_RATE` | `0.05` | Fraction of logs sampled for AI classification. |

---

## AI Models

| Variable | Default | Description |
|---|---|---|
| `OPENAI_API_KEY` | — | OpenAI API key for GPT models |
| `ANTHROPIC_API_KEY` | — | Anthropic API key for Claude models |
| `GOOGLE_AI_API_KEY` | — | Google AI API key for Gemini models (a key stored on the model in the console takes precedence) |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Base URL for a local Ollama instance. Probed **first**, ahead of the built-in guesses, by both discovery paths — the generic local-AI probe and the Ollama-specific one — and a value ending in `/v1` (what the models page shows) is normalised, so pasting the console's endpoint back in works. Set it whenever Ollama is not on the same host and port as the ExSIEM server: **a containerised ExSIEM reaching an Ollama on the host needs a host-reachable address**, not `localhost`. Without a setting the candidates are `localhost`, `127.0.0.1`, `host.docker.internal` (mapped to `host-gateway` by the shipped Compose files) and the `172.17.0.1` docker0 gateway. |
| `AI_MODEL_PULL_IDLE_TIMEOUT_SEC` | `600` | How long a model download started from the console (AI → Models → Install) may receive **nothing** from Ollama before it is stopped. The deadline is on silence, not on duration: a slow download that keeps reporting progress is never stopped by it. A stopped download is marked failed, frees the tenant's one download slot, and can be started again (Ollama resumes from what it already fetched). Before this setting a connection that stayed open and silent held the slot indefinitely. Minimum 30; a lower or non-numeric value falls back to 600. An install is **done** only when the model is downloaded *and* registered for the tenant; one that downloaded but could not be registered reads **downloaded**, says why, and offers **Register it**. One download runs per tenant across all worker processes on the host. |
| `VLLM_BASE_URL` | — | Base URL for vLLM inference server |
| `AI_ENDPOINTS` | *(unset)* | Comma-separated OpenAI-compatible base URLs (`http://ai1:11434/v1,http://ai2:11434/v1`) pooled for load balancing, together with `OLLAMA_BASE_URL` and `OPENAI_BASE_URL` when set; duplicates collapse to one entry. |
| `CLAUDE_MODEL` | `claude-sonnet-4-6` | Model name used for an Anthropic entry that names none. |
| `OPENAI_BASE_URL` | *(unset)* | An OpenAI-compatible base URL added to the endpoint pool (with `AI_ENDPOINTS` and `OLLAMA_BASE_URL`). |
| `LOCAL_AI_ENDPOINTS` | *(unset)* | Comma-separated extra endpoints local AI discovery scans besides the well-known local ports. |
| `AI_ALLOWED_LOCAL_HOSTS` | *(unset)* | Comma-separated hostnames trusted as local AI endpoints by exact match. Only loopback literals (`localhost`, `127.x`, `::1`) are trusted on their own; a private-network AI host must be listed here or its endpoint is refused as a rebinding risk. |
| `AI_OUTBOUND_SCRUB` | `remote` | What is removed from a prompt before it is sent to a model. `remote` (default): credentials and regulated identifiers — vendor keys and tokens, JWTs, private keys, `password=…` / `api_key=…` / `Authorization: …` values, passwords inside URLs, card numbers that pass Luhn, US SSNs — are replaced by `[REDACTED:<kind>]` when the model's endpoint is **not** a loopback or private address. `all`: local models are scrubbed too. `off`: prompts are sent as built. An unrecognised value means `remote`, so a typo cannot disable it. **Not removed, on purpose:** IP addresses, host names, user names, e-mail addresses and command lines — they are what an investigation is about. If those may not leave your network, use a local model. A model reached by a private host *name* (not an address) is treated as remote and scrubbed. |
| `AI_OUTPUT_FILTER` | `on` | The same replacements on every model's **answer**, local and remote, before it reaches a case note, an AI summary, a playbook draft, the AI Analyst or a log line: a model quotes its evidence, and a local model's prompts (not scrubbed under `remote`) contain every secret in the logs it was given. Credentials and regulated identifiers become `[REDACTED:<kind>]`; IP addresses, hosts, users and command lines stay. Each replacement is logged by kind and count, never by value. `off`: answers pass as the model wrote them. It does not judge whether an answer is harmful — that is the security-domain directive every prompt carries, and the refusal category of the ExSIEM AI evaluation. |
| `EXSIEM_MCP` | `on` | Whether this server answers as a [Model Context Protocol](https://modelcontextprotocol.io) server at `POST /api/mcp` for external AI clients: an ExSIEM API key as the bearer token, analysts and above, a scoped key needing `use:ai`; the AI investigator's read-only actions as tools, plus `exsiem_agent_run` (an agent on the model this tenant assigned to `agent_run`) and `exsiem_rate_run`. `off` closes the endpoint. |
| `EXSIEM_MCP_SIDE_EFFECTS` | `off` | Whether the MCP endpoint also offers the investigator's side-effecting actions (`block_ip`, `isolate_host`, `agent_live_query`, `create_ticket`, `run_playbook`) to **admin** keys — narrowed, for a key with an explicit scope list, to the actions its scopes cover (`respond:actions`/`manage:soar` for containment and `run_playbook`, `manage:soar` for `draft_response_playbook`, `write:offenses` for `create_ticket`, `manage:config` for `agent_live_query`; `use:ai` alone acts on nothing). Off, every MCP tool only reads and `exsiem_agent_run` runs read-only agents. On, each such call is resolved against the role, verified through the Agent Identity Service and recorded with signed provenance — the path an `ai_agent` playbook step takes. |

**AI models are also configurable via the UI** (Settings → AI Models). The UI config is stored in the database and takes precedence over environment variables for model-specific settings. The endpoint shapes the console presets write all work for the Test button and for inference alike: Anthropic `https://api.anthropic.com/v1/messages` (native SDK), Google `…/v1beta/models` (mapped to Gemini's OpenAI-compatible `…/v1beta/openai/`), Ollama `http://host:11434/api/chat`, `http://host:11434` or `http://host:11434/v1` (all mean the OpenAI-compatible `/v1`), an OpenAI-compatible `…/v1` or `…/v1/chat/completions`, and an Azure deployment URL with its `api-version` query. A gateway of your own is used as written.

### Ollama Configuration

```bash
# Install Ollama (Linux)
curl https://ollama.ai/install.sh | sh

# GPU models (recommended for analysis)
ollama pull llama3.2              # General purpose, 3B params, fast on CPU
ollama pull llama3.1:8b           # Better quality, requires ~8GB VRAM or 16GB RAM
ollama pull mistral               # Good for log analysis
ollama pull deepseek-r1:7b        # Strong reasoning for threat correlation

# Verify Ollama is accessible
curl http://localhost:11434/api/tags

# Auto-discover in ExSIEM
curl -H "Cookie: <session>" https://your-exsiem/api/ai/discover-local
```

### vLLM Configuration (GPU cluster)

```bash
pip install vllm

# Single GPU
vllm serve meta-llama/Llama-3.1-8B-Instruct \
  --port 8000 \
  --max-model-len 8192

# Multi-GPU tensor parallel
vllm serve meta-llama/Llama-3.1-70B-Instruct \
  --tensor-parallel-size 4 \
  --port 8000

# In ExSIEM: Add AI Model
# Type: vllm, Endpoint: http://gpu-server:8000
# Model: meta-llama/Llama-3.1-8B-Instruct
```

### AI Sampling Rates (per tenant)

Configure how aggressively logs are sent to AI analysis. At high EPS, sampling prevents AI from becoming the bottleneck:

| Severity | Default sample rate | Recommended at 500K EPS |
|---|---|---|
| `error` | 100% (always) | 100% |
| `warn` | 20% | 10% |
| `info` | 3% | 1% |
| `debug` | 0.5% | 0.1% |

The AI rate cap (default 20 AI calls/second/tenant) prevents runaway costs regardless of EPS.

---

## Notifications

| Variable | Description |
|---|---|
| `SENDGRID_API_KEY` | SendGrid API key for email alerts (`EMAIL_FROM` sets the sender). |

Slack, Discord, Telegram, PagerDuty and OpsGenie are **not** environment
settings: each channel is created in the console (Notification Channels) with
its webhook URL or API key, stored encrypted in the database. Earlier versions
of this table listed `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`,
`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `PAGERDUTY_API_KEY` and
`OPSGENIE_API_KEY`; nothing ever read them.

---

## Log gate and the detection rules

**By default the log gate stores every accepted event** (`LOG_GATE_REDUCTION`,
below): it parses, scores and classifies, and obeys a tenant's own keep/drop
rules (Log Sources → Stored & Dropped), but discards nothing on its own
judgement. The rest of this section describes what it does once reduction is
switched on: built-in noise patterns, a security-relevance score, a duplicate
window and per-source rate limits then decide what is stored. The score is a heuristic. The
detection rules are the exact statement of what is wanted — so before the gate
drops an event for its score, it asks the rule engine whether an **enabled rule
of that tenant matches it**, and stores it if one does (the stored reason reads
`rule-match:…`, and the gate's statistics count it as `keptByRule`).

| Variable | Default | Description |
|---|---|---|
| `LOG_GATE_REDUCTION` | off | **Off (the default): every accepted event is stored.** The gate still parses, scores and classifies, and Log Sources → Stored & Dropped still shows its verdicts, but none of its own heuristics discards anything. `on` lets the gate cut volume on its own judgement, as it did by default before 2026-11-22: it then drops lines matching a built-in noise pattern (health probes, NTP sync, log rotation, routine systemd and cron session lines), info-level events scoring below `LOG_GATE_MIN_SCORE` that no enabled rule matches, events whose parsed text repeats inside `LOG_GATE_DEDUP_TTL`, events from a source over its rate, and unknown-format lines an AI model votes against. Each of those is a log a sender delivered and ExSIEM did not keep — an info line with no security keyword is often exactly what an investigation later needs — so turn it on only when storage matters more than completeness, and expect storage to grow when it is off. Three things drop in **both** modes, because none is the gate's judgement: a **drop rule you wrote** (Log Sources → Stored & Dropped), an empty line, and a byte-identical record of a kind rules count (a sign-in failure, say) sent again inside the dedup window — a sender's retry, which must not be counted twice. |
| `LOG_GATE_MIN_SCORE` | `1` | **Only with `LOG_GATE_REDUCTION=on`.** Events whose security-relevance score is below this are dropped, unless a rule matches them (next row). Sign-in events, error-level events and the security categories all score 2 or more. |
| `LOG_GATE_KEEP_RULE_MATCHES` | on | `off` returns to score-only gating: an event a rule matches is dropped whenever its score is below `LOG_GATE_MIN_SCORE`, and the rule cannot fire on it. Leave it on unless a broad rule of your own is keeping far more than you want stored — and then narrow or disable that rule instead. |

What follows from it:

- Writing or enabling a rule can **increase what is stored**. A rule on
  `message contains "cron"` keeps every cron line. Check the kept-by-rule
  count after adding a broad rule.
- A rule can only keep an event. Noise patterns, a tenant **drop** rule and the
  hard per-source EPS block still apply to events a rule matches.
- Two different events a rule matches are never folded into one because their
  parsed text is the same; the identical record sent twice still is. A rule
  that **counts** events (threshold above 1) receives every one of them.

---

## Correlation Rule Regex Safety

Rule conditions using `regex` / `not_regex` are compiled through two gates before
a rule is allowed to run. A **shape gate** statically refuses patterns whose cost
is exponential in input length (nested/alternation groups such as `(a+)+$`), and
an **execution budget** then measures the survivors against an adversarial battery
— homogeneous fills at escalating lengths up to 2,048 characters — and refuses any
pattern that exceeds the budget. Both run at rule-compile time, not per event, and
each distinct pattern is measured once and cached.

A pattern the gates refuse cannot match anything, so the rule is **disabled at
load** with an `error` log naming the rule and the offending condition, and a
`correlation_rule_disabled` audit event. That is deliberate: a rule that cannot
fire must not sit in the UI reporting coverage it does not provide.

| Variable | Default | Description |
|---|---|---|
| `CORRELATION_REGEX_BUDGET_MS` | `25` | CPU budget for one pattern's adversarial battery. Because the limit is enforced by **measuring**, it is relative to the machine: a pattern that clears it on an idle host can exceed it on a loaded one, and the cost of compiling every rule at boot (each worker, alongside seeding) is exactly when that happens. If you see `Correlation rule … DISABLED: … refused by the regex safety gate` for rules that used to work, raising this to `50`–`75` restores them without a code change; the shape gate still refuses the exponential class independently. Shipped patterns are held to 16% of the default by `tests/correlation-regex-execution-budget.test.ts`, so on a current build no shipped rule should need this. Minimum 1. |

## Rule replay (backtest)

Replaying a rule over stored logs — **Correlation Rules → Backtest**, for a saved
rule or one still in the editor — walks the requested window newest-first in
pages and keeps only the events that matched, so its memory follows the matches
and not the size of the window. It stops at the first of: the start of the
window, the event ceiling below, a 20-second time budget, or 50,000 matches
(past which the answer is "far too noisy" whatever else is read). When it stops
early the result says so (`truncated`, `truncatedBy`: `events` / `time` /
`matches`) and reports the span it did cover; per-day figures use that span.

| Variable | Default | Description |
|---|---|---|
| `RULE_REPLAY_MAX_EVENTS` | `2000000` | The most events one replay reads, clamped to 1,000–20,000,000. The time budget usually binds first; raise this on a server whose storage reads faster than about 100,000 rows a second. |

## Streaming threshold engine

A threshold rule ("5 failed logins from one IP in 5 minutes") is evaluated from
**event-time bucket counters kept in PostgreSQL**, not by re-reading the window
from `security_logs`. A matching event is one in-memory increment; every
`THRESHOLD_FLUSH_MS` one flush writes all pending buckets with one upsert, reads
the window sum for every key touched since the last flush with one query, and
hands the keys that crossed their threshold to the same cooldown / trigger-stamp
/ alert path the recount used. Cost per flush is proportional to the distinct
keys touched, never to events, and a burst of thousands of distinct users or
source IPs — the shape that filled the waiter scheduler on 2026-11-01 — is one
flush. The counters live in the shared database, so a cluster's nodes count
together, a count survives a restart, and the per-group cooldown
(`threshold_fired`) is cluster-wide. Windows are measured in buckets of
`THRESHOLD_BUCKET_MS`, so a count may include up to one bucket older than the
exact window. A rule edited mid-window keeps the counts its old conditions
produced until they age out. `GET /api/system/gate-stats` is unchanged; the
engine's counters are in `getThresholdCounterStats()` (see
`server/thresholdCounters.ts`).

| Variable | Default | Description |
|---|---|---|
| `THRESHOLD_ENGINE` | `streaming` | `waiters` restores the per-key window recount and the scheduler below for one release. Anything else is the streaming engine. |
| `THRESHOLD_BUCKET_MS` | `10000` | Width of one event-time bucket (ms, minimum 1000). Smaller buckets measure the window more exactly and keep more rows. |
| `THRESHOLD_FLUSH_MS` | `200` | How long hits accumulate before a flush (ms, minimum 10). Adds up to this much to detection latency. |
| `THRESHOLD_FLUSH_KEYS` | `2000` | Pending distinct keys that trigger a flush before the interval elapses. |
| `THRESHOLD_PENDING_MAX` | `200000` | Pending keys held while the database is unreachable. Past this, hits are dropped, counted in `lostTotal` and logged as DETECTION LOST. |
| `THRESHOLD_FIRE_CONCURRENCY` | `8` | Crossings that create their alert at once. Alert creation (~15 ms each) runs off the flush, so one flush never waits for it. |
| `THRESHOLD_FIRE_QUEUE_MAX` | `50000` | Crossings that may wait to fire. Past this, a crossing is dropped, counted in `fireQueueDropped` and logged as DETECTION LOST. |
| `THRESHOLD_RECENT_IDS_PER_BUCKET` | `32` | Event ids kept per bucket as alert evidence (`source_log_ids`). |
| `THRESHOLD_CONTRIBUTING_IDS_MAX` | `200` | Event ids an alert carries at most, newest buckets first. |
| `THRESHOLD_RETENTION_SWEEP_MS` | `60000` | How often buckets, distinct members and firing marks older than every loaded window are deleted. Any node runs it; it is index-backed and cheap. |

## Correlation threshold scheduler

This scheduler is the recount path, used when `THRESHOLD_ENGINE=waiters`.


Every correlation match schedules a threshold check — a bounded database
recount of the rule's window for that rule/group key. At most 12 checks run at
once per worker; that bound protects the database, not the process. The keys
waiting for a slot used to sit in an unbounded array with no age limit and no
notion of tenant, so high-cardinality matching traffic (a port scan sweeping
thousands of source addresses against a per-source rule, one tenant's password
spray) grew the heap without limit and queued every other tenant's detections
behind it. The wait is now bounded, aged and fair: one FIFO per tenant, freed
slots rotate across tenants, and when a cap is hit the **arriving** key is
refused a **slot** — counted and logged (throttled) with the tenant and rule —
rather than admitted to a queue that cannot drain. Single-event rules are also
evaluated by the streaming matcher, which has its own bounded queue
(`MAX_QUEUED_THRESHOLD_CHECKS`).

| Variable | Default | Description |
|---|---|---|
| `THRESHOLD_WAITERS_MAX` | `5000` | Keys that may wait for a check slot, across all tenants, per worker. An arriving key beyond this is refused a slot and becomes a dirty recount (below). |
| `THRESHOLD_WAITERS_PER_TENANT_MAX` | `1000` | Keys one tenant may have waiting. Bounds how far a flooding tenant can fill the global queue. |
| `THRESHOLD_WAITER_MAX_AGE_MS` | `60000` | A key that has waited longer than this when it reaches the front is taken out of the queue instead of run: a recount that late is a stale answer, and it would hold a slot a live check needs. It becomes a dirty recount, not a discard. |

### Dirty recounts — overload defers detection work, it does not cancel it

Being refused a slot used to end the check. The reasoning was that the next
matching event would schedule the key afresh, which is true for a rule that
keeps matching and false for the case that matters: the **last** event of a
window, a one-off, the final burst of an exfiltration. There is no next event,
so the recount that would have crossed the threshold never ran.

A key that cannot be admitted — at a cap, or because its waiter aged out — is
now recorded as a **dirty recount**: one obligation per rule/group key, holding
the latest event as the window anchor, bounded globally and per tenant, and
re-offered to the scheduler every 250 ms until it is evaluated. A flood of
further events for the same key costs no extra memory; it only refreshes the
anchor.

| Variable | Default | Description |
|---|---|---|
| `THRESHOLD_DEFERRED_MAX` | `10000` | Distinct rule/group keys that may be owed a recount at once, per worker. `0` disables deferral entirely — overload then discards refused checks, as it did before. |
| `THRESHOLD_DEFERRED_PER_TENANT_MAX` | `2000` | Keys one tenant may have owed. Bounds how much retained work a flooding tenant can buy itself. |
| `THRESHOLD_DEFERRED_MAX_AGE_MS` | `900000` | How long a recount stays owed before it is abandoned. Measured from when the key first went dirty; new events do not reset it. Abandonment is counted as a lost detection. |

`GET /api/system-status` carries `thresholdChecksActive`,
`thresholdChecksWaiting`, `thresholdWaitersDropped`, `thresholdOldestWaitMs`,
`thresholdRecountsPending`, `thresholdRecountsRedriven` and
`thresholdOldestRecountMs`.

**`thresholdWaitersDropped` is a detection-completeness SLO counter.** It now
moves only when a threshold evaluation will *never* run — the obligation queue
was full, or a recount was abandoned at its age bound — so any movement at all
is a breach to alert on, not a tuning hint. `thresholdRecountsPending` and
`thresholdOldestRecountMs` are the pressure gauges to watch before it does:
they are detection *latency*, and a rising `thresholdOldestRecountMs` is the
warning that the next thing to move is the SLO counter. `thresholdOldestWaitMs`
remains in-the-moment latency under load.

## Offense Storm Breaker

Offense creation is the most amplified write in the platform: every new offense
fans out into case auto-creation, an AI narrative job, WebSocket broadcasts and
notification dispatch, and the correlation flush loop waits on offense
stitching — so a detection engine minting offenses without bound doesn't just
make noise, it throttles log ingestion and the UI with it. The breaker caps how
fast **automated** creators (correlation engine, AI insight batch, alert
stitching, BLADE/UEBA, SOAR `create_ticket`, AI-analyst `create_ticket`) may
INSERT *new* offense rows, per tenant, cluster-wide. Linking new alerts and
evidence onto **existing** offenses is never capped, and offenses created by a
person in the UI are never capped.

| Variable | Default | Description |
|---|---|---|
| `OFFENSE_RATE_MAX_PER_MIN` | `60` | Maximum new automated offenses per tenant per minute, fleet-wide. `0` (or negative) disables the breaker. The default is one brand-new incident per second sustained for a minute — beyond any triage capacity; a genuine storm runs far hotter. |
| `AI_INSIGHT_BROADCAST_MAX_PER_MIN` | `120` | Maximum `ai_insight` WebSocket pushes per tenant per minute. Past the cap the live push is shed — the insight rows persist and the UI's lists fetch on demand — so an AI analysis burst cannot drown open browser tabs (during the storm above, ~2.5 msg/s made the *client* the bottleneck while the server was healthy). `0` disables the throttle. Shed pushes surface as `exsiem_ai_insight_broadcasts_suppressed_total`. |

Suppressed creations are counted on `/metrics` as
`exsiem_offenses_rate_limited_total` and logged (once per tenant per minute).

### SOAR integration endpoints

The out-of-box playbook library addresses the systems it acts on by **relative
path** — `/api/identity/disable-account`, `/api/waf/geo-block`,
`/api/email-gateway/quarantine`. Those name *your* IdP, WAF and mail gateway, not
anything ExSIEM serves, so a playbook's `api_call` step has to be told where that
API lives before it can run. 27 of the 52 shipped playbooks carry at least one.

| Variable | Default | Description |
|---|---|---|
| `SOAR_INTEGRATION_BASE_URL` | *(unset)* | Base URL a SOAR `api_call` step's relative endpoint is resolved against (e.g. `https://soar-gw.internal.example`). While unset, any step with a relative endpoint fails with the endpoint it wanted and this variable's name — it is never reported as success. A step whose endpoint is already an absolute `https://` URL ignores this setting entirely. |
| `SOAR_SCRIPTS_DIR` | `/opt/exsiem/scripts` | Directory holding the pre-approved `run_script` scripts. A step runs `<name>.sh` from here; nothing outside this directory is executable, and names are restricted to `[a-zA-Z0-9_-]`. |
| `SOAR_AI_DEFAULT_POLICY` | `permissive` | What an AI playbook-generation request that states **no** constraint is allowed to author. `permissive` (default) lets a generated draft notify, call external APIs and contain, as it always has. `restrictive` makes every request deny-by-default — a caller must opt in per request with the `executionPolicy` field. This setting only decides the **absence** of an instruction: a request that explicitly says "local only", "do not notify" or "no containment" is enforced either way, and enforcement is re-applied from the persisted policy on every execution. |

An AI-generated playbook records the boundary its author asked for, and the
engine re-reads it before every step: approval controls **when** a playbook runs,
never **what** it may reach, so a draft saved as local-only cannot become an
external delivery path through a later step edit, a direct API write, or a
notification integration configured after the fact. A step refused this way is
recorded in the execution log with the surface it wanted and why it was withheld
— never silently dropped.

The SSRF guard applies to the resolved URL exactly as it does to any other
outbound SOAR request: private, loopback and cloud-metadata addresses are refused
unless `EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true` is set deliberately, and the
check is re-run at connect time so a DNS rebind cannot slip past it.

Configuration a playbook step declares that **no effector in this product can
carry out** — a `duration` lease on a firewall block, a `ttlDays` on a watchlist
row, `waitFor: acknowledgment` — is not silently dropped: the step result lists it
under `declaredNotEnforced`, so the run log names the authored intent that went
unenforced instead of leaving an operator to assume a block expires on its own.
Nothing is lost that matters: the alerts and logs behind a suppressed offense
are already persisted, and the next qualifying event after the window rolls
re-opens an offense.

In front of the breaker sits the **universal exact-title stitch**: before any
automated creator inserts a new offense, an open/investigating offense with
the exact same title from the last 24 hours — whichever engine created it —
absorbs the recurrence instead (severity rolled up, never down; last-updated
refreshed). One recurring issue is one open offense with one case, not a queue
of copies — this is what keeps case management free of duplicate cases, since
every high/critical offense auto-creates one. Stitching is never rate-limited;
only genuinely new titles ask the breaker.

| Variable | Default | Description |
|---|---|---|
| `OFFENSE_TITLE_STITCH_ENABLED` | `true` | The exact-title stitch. **On by default** so recurring issues do not flood the offense queue and case management with duplicates. Set to `false` (also accepts `0`/`off`) to disable — every automated occurrence then opens its own offense (and, when high/critical, its own case); the storm breaker still caps the rate. Only an explicit false value disables it: unset or unrecognized values keep it on. |
| `BLADE_BASELINE_WARMUP_DAYS` | `7` | BLADE (UEBA) warm-up: while the tenant's log estate is younger than this many days, only **critical** behavioral anomalies mint offenses — high-severity ones stay alerts. Baselines built on days of data flag nearly everything (a fresh estate produced 1,484 open BLADE offenses in nine hours); a week in, deviation starts meaning something. `0` disables. Anomalies always persist as alerts regardless. |
| `BLADE_OFFENSE_MAX_PER_CYCLE` | `10` | At most this many **new** BLADE offenses per tenant per 5-minute sweep (highest-arriving first); further anomalies that sweep raise alerts only. 10/cycle is still 120/hour — beyond any triage pace. `0` disables. Suppressions surface as `exsiem_blade_offenses_suppressed_total`. Absorbing a recurrence into an existing BLADE offense is never capped. |

### Two-way ticketing (Jira / ServiceNow)

A Jira issue or ServiceNow incident raised for a case — from the case page's
**Ticket** panel, `POST /api/cases/:id/ticket`, or a SOAR `create_ticket` step
whose `ticketSystem` is `jira` or `servicenow` — is remembered on the case
(`case_ticket_links`: key, id, URL, last provider status). From then on status
flows both ways:

- **Ticket → case.** The ticket system POSTs its new status to
  `/api/integrations/tickets/webhook/jira` or `.../servicenow`, authenticated
  by the integration's own **`webhookToken`** (set it on the integration; at
  least 16 characters; encrypted at rest) sent as `?token=` or
  `X-Webhook-Token`. The tenant is the one that owns that integration and the
  ticket is looked up inside it — nothing in the payload chooses the tenant.
  The mapped case status is applied through the same validated transition the
  case PATCH uses (timeline entry *"Ticket SEC-12 moved to Done by …"*, audit
  event, live update). A status equal to the last one seen is ignored, so
  redeliveries are no-ops. Unknown tickets answer `202` with nothing done;
  wrong or missing tokens `401`; bodies over 256 KB `413`; more than 120
  deliveries a minute per integration `429`.
- **Poll fallback.** When the ticket system cannot reach ExSIEM, set
  **`pollTickets`** to `true` on the integration and the cluster leader
  re-reads every open case's ticket on the interval below (at most 200 links
  per pass, oldest first) and applies the same mapping.
- **Case → ticket.** Resolving or closing a case posts the resolution to Jira
  as a comment (workflow transition ids differ per instance, so none is
  attempted) and resolves (`state` 6) or closes (`state` 7) the ServiceNow
  incident with `close_notes` and a `close_code` (**`closeCode`** on the
  integration; default `Solution provided`). A failure is recorded on the link
  and never blocks the case update.

| Variable | Default | Description |
|---|---|---|
| `TICKET_SYNC_INTERVAL_MINUTES` | `15` | Minutes between poll sweeps of linked tickets for open cases (integrations with `pollTickets=true` only). `0` disables the sweep; the inbound webhook keeps working. Leader-only, like every other shared-table writer. |

**Default status map** (override per integration with a `statusMap` JSON
object of provider status → case status, keyed by Jira status *name* or
category, or ServiceNow `state` number or label — e.g.
`{"In Review": "pending", "Won't Do": "closed"}`):

| Provider | Ticket status | Case status |
|---|---|---|
| Jira | category `new` | `open` |
| Jira | category `indeterminate` | `in_progress` |
| Jira | category `done` | `resolved` |
| ServiceNow | `1` New | `open` |
| ServiceNow | `2` In Progress | `in_progress` |
| ServiceNow | `3` On Hold | `pending` |
| ServiceNow | `6` Resolved | `resolved` |
| ServiceNow | `7` Closed / `8` Canceled | `closed` |

Provider-side setup (the Jira webhook, the ServiceNow Business Rule) is in the
[enablement guide](COMPLETE_ENABLEMENT_GUIDE.md#two-way-ticketing-jira--servicenow);
the payloads are in [API.md](API.md#ticket-status-webhooks-jira--servicenow--case).
Outbound calls obey the SSRF policy below like every other integration target.

---

## Public Address

| Variable | Default | Description |
|---|---|---|
| `PUBLIC_BASE_URL` | derived from the request | Canonical external URL of this instance. Used for the Mobile App QR code / install link and agent-installer callback URLs. It is also the one address the server will connect to when it is **not** one of this host's own — to read the certificate agent installers carry ([Agents and the server's certificate](#agents-and-the-servers-certificate)); behind NAT, a load balancer or the Docker TLS overlay, set it or the installers carry no certificate. |

Without it, each surface resolves an address per request. That used to mean the administrator's own browser origin verbatim — commonly `http://127.0.0.1:5000` — which a phone scanning a QR code resolves to itself, and which an endpoint agent dials as *itself*. Both surfaces now refuse a loopback answer they were not explicitly given:

| Order | Source | Notes |
|---|---|---|
| 1 | An address typed for one download | The **Change** control in the Agents page install dialog, or `baseUrl` in the body of `POST /api/agents/fleet-installer`. Honoured verbatim — including a loopback address, which is correct for an agent watching the ExSIEM host itself. The per-agent `GET` accepts `?baseUrl=` only from the UI's own request (it must carry `X-Requested-With`), and the unauthenticated `/install-agent.sh` accepts none at all: that address becomes a root-level download URL on every endpoint that runs the file, so it must not be settable by a link someone can be sent. |
| 2 | `PUBLIC_BASE_URL` | The durable answer. Skips every guess below. |
| 3 | The request's own host | Used only when another machine could dial it — a reverse proxy's `X-Forwarded-Host`, or an administrator already browsing by IP or hostname. |
| 4 | This host's LAN address | A routable IPv4 from a real interface. **An address needs no resolver**, which is why it is chosen before a name: it either routes from where the endpoint is standing or it does not, with nothing in between that can differ between this machine and that one. Container and VM bridges (`docker0`, `virbr0`, `vEthernet`) and link-local `169.254.x` rank below a physical NIC, and on a host with several, the one the **routing table** uses to leave the network is offered first. |
| 5 | This host's DNS name | `os.hostname()` and the PTR records of this host's own addresses, each confirmed with `dns.resolve4` — a real DNS server, not `/etc/hosts` or mDNS. **Offered, not chosen automatically.** A name survives a DHCP lease change and is the better address once DNS is known to serve it fleet-wide, but only you can know that: this host previously advertised `http://jstump-ubuntu.lan:5000` to a fleet that could not resolve it, because the check used `getaddrinfo` and the name was local to the SIEM. Pick it from the install dialog in one click. |

If none of those yields an address — a host with nothing but loopback — the download is **refused** with the reason rather than producing a file no endpoint can use.

The same resolution serves every surface that shows an address for something else to call — the agent installers, the mobile QR code, and the endpoint URLs on **Log Sources**, **API Keys** and the forwarder panels (`GET /api/system/public-address`). Those pages used to print `window.location.origin`, which is where *your browser* is pointed, so an address meaning "this machine" got copied into firewalls and forwarder configs on other machines. They now show the resolved address and say when it differs from the one in your address bar.

It also decides what goes in a link with **no browser behind it**. A scheduled report or compliance e-mail is composed by a timer, so there is no request to derive an address from: those links used to be root-relative paths, which a mail client resolves to nothing, and every "Download report" button was dead unless `PUBLIC_BASE_URL` was set. They now fall back to this host's own resolved address.

> One consequence worth deciding about: with `PUBLIC_BASE_URL` unset, an outbound report e-mail now carries this host's LAN address or internal hostname. That is useful to a colleague on the same network and useless to anyone else — but if your report recipients are outside your network, set `PUBLIC_BASE_URL` to the address you want in those e-mails rather than letting the internal one travel.

`install.sh` carries an existing `PUBLIC_BASE_URL` across a reinstall or `exsiem-update` — it regenerates `.env` from a template, and this variable used to be lost with everything else the operator had added by hand. A fresh install writes the detected address as a **commented** suggestion rather than setting it, because a static value guessed at install time would override the correct per-request answer on a host whose networking was not finished.

Two consequences worth knowing:

- The choice is visible before it is baked in. The Agents page shows the address in the install dialog, names where it came from, and offers this host's other addresses to pick from. The download responses carry it in `X-ExSIEM-Installer-Base-Url`.
- The address is not a credential, so an already-downloaded installer can be re-pointed rather than regenerated: `--url https://siem.example.com` (Linux `.sh`, macOS `.command`, `ExSIEMAgent.exe`), `-Url https://siem.example.com` (Windows `.ps1`), or `EXSIEM_URL` in the environment. `tlsVerify` is derived from the address in force, so re-pointing an HTTP-generated installer at HTTPS verifies the certificate.
- An endpoint that cannot reach the address is told so within seconds. The Linux `.sh` and macOS `.command` installers stop after **15 seconds** without an answer (`EXSIEM_CONNECT_TIMEOUT=<seconds>` in the environment changes it) and say which failure it was — refused, no answer (usually a firewall dropping the port, or an address that is no longer the server's) or a name that does not resolve — then what to check from the endpoint and on the server (`curl -vk …/api/health`, `ip -4 addr`, `ss -ltnp`, `ufw status`) and that `--url` re-points the same file. They used to wait out the kernel's retries, over two minutes, and print only curl's "Couldn't connect to server".

On a multi-homed host — several NICs, a VPN, an overlay — steps 4 and 5 can only pick the address that *looks* best from inside the machine. Set `PUBLIC_BASE_URL` and the question does not arise.

That guess used to be made on the **interface name in alphabetical order**, which is how `enp3s0` came to beat `wlp3s0` for no reason beyond the spelling. It is now made by asking the kernel which source address it would use to leave this network — a `connect()`ed UDP socket that sends no packet and contacts nothing. Better, and still a guess: the address this host reaches the internet from is not necessarily the address your endpoints reach *it* at, and they differ on a box whose default route is a VPN while the fleet sits on the LAN.

**System Health → Reachability** reports the split directly. When this host holds addresses on more than one network it lists each one, in CIDR, with the interface, and marks which network carries the address agents are being given:

```
192.168.1.0/24  — 192.168.1.133 (enp3s0)  ← the address endpoints are given
192.168.12.0/24 — 192.168.12.191 (wlp3s0)
```

It is a **warning**, never a failure — two networks is an ordinary deployment, and whether they route to one another is a fact about routers this host cannot see. It is reported because nothing else reports it: the service is up, the port is open, the local probe passes, and an agent on the wrong side of the split simply never appears. If your endpoints are not on the marked network, set `PUBLIC_BASE_URL` to an address they can reach, or take the unused interface down (`nmcli radio wifi off` on a server that is also wired).

### Installs and updates never hinge on a browser download

`install.sh`, `exsiem-update` and `exsiem-rollback` all run npm with
`PUPPETEER_SKIP_DOWNLOAD=1`. Puppeteer is a **devDependency** used only by the QA
scan tools in `tools/`; the server never loads it. Its postinstall downloads
Chrome, and when that download arrives truncated — a flaky link, or a proxy that
mangles it — the postinstall exits non-zero, **npm treats the whole install as
failed and stops**, so `vite` is never installed, the build dies with
`vite: not found`, and a rollback dies at the identical step. A production SIEM
must not be taken down by a package production does not load.

`.puppeteerrc.cjs` in the source tree sets `skipDownload: true` for the same
reason, and reaches further than the scripts do: `exsiem-update` is generated at
install time and frozen on disk, so a server running an older one has no env
guard — but it still syncs the source tree in before running npm, so the config
file covers that update too.

If you do want the browser on a machine (to run `tools/ui-smoke.mjs` and
friends): `cd /opt/exsiem && npx puppeteer browsers install chrome`.

### The installer's scratch directory and `TMPDIR`

`install.sh` runs as root and keeps its own logs (schema push, npm, migrations,
the validator) and its temporary downloads (the NodeSource and TimescaleDB
signing keys, the git pull/stage/clone it syncs into `/opt/exsiem`, the nginx
config test) in one private `mktemp -d` directory, mode 0700, named
`exsiem-install.XXXXXXXX`. It is not deleted on exit: when a step fails the
installer prints the log path inside it.

That directory is created under `TMPDIR` **only when `TMPDIR` is a directory only
root can change** — it and every directory above it owned by root (or by whoever
runs the installer) and writable by nobody else, or sticky like `/tmp` and
`/var/tmp`. `sudo -E`, `su` without `-`, or a root shell with `TMPDIR` set all
carry the caller's value, and a 0700 directory is private only while its parent
is: the parent's owner can rename it away and put their own in its place, with a
symlink at a name root later writes through (EXSIEM-109-014). Any other `TMPDIR`
is ignored with a `[WARN]` in the install log and `/tmp` is used. The checked
directory is then exported as `TMPDIR`, so npm, git and gpg inherit it rather
than the caller's.

### Checking it actually works

**System Health → Reachability** (also `GET /api/system/reachability`, admin only) reports three things, kept separate because they are not equally provable:

| Finding | What it means | How it is established |
|---|---|---|
| Address | The address endpoints are being told to use | The resolution above |
| Bound | This host answers on that address | ExSIEM dials its own advertised address. Catches a server bound to loopback only, the wrong port, and this host's own firewall. |
| Agents | Something on another machine actually got here | Agent check-ins. Not a probe — no amount of probing from this process can prove a different machine can route to it. |

A green "Bound" with no agent that has ever checked in reports as **unknown**, not OK: the probe never left the machine. The gap between "Bound" and "Agents" is a network this code cannot see — a switch, a VLAN, a security group, a client-side firewall — and the panel says so rather than implying the check covered it.

An agent that was already installed with a wrong address does not need reinstalling: edit `url` in `agent-config.json` (`/opt/exsiem-agent/` on Linux and macOS, `C:\Program Files\ExSIEM Agent\` or `C:\ExSIEM-Agent\` on Windows), set `tlsVerify` to match the scheme, and restart the service (`systemctl restart exsiem-agent`, or `Restart-ScheduledTask -TaskName "ExSIEM Agent"`).

Prefer an HTTPS value: phone browsers withhold service workers, "Add to Home Screen" and push notifications outside a secure context, so **Enable Offense Alerts** cannot work from a plain-HTTP address no matter how reachable it is.

It also names the hostname no tenant may claim. Per-tenant SSO configs carry a
`hostHint` that routes `/api/auth/saml` and the login page's IdP button by the
hostname the browser used; the hostname in `PUBLIC_BASE_URL` (and its first DNS
label) is reserved for the platform, so a tenant admin cannot re-point every
tenant's sign-in at their own IdP by claiming the shared portal address.

---

## Web push (Mobile App offense alerts)

| Variable | Default | Description |
|---|---|---|
| `VAPID_PUBLIC_KEY` | *(ephemeral, minted at boot)* | The application server key every phone's push subscription is bound to. `install.sh` and `scripts/quickstart.sh` mint a pair once and carry it across re-runs; set it yourself on a from-source or hand-built Docker install. |
| `VAPID_PRIVATE_KEY` | *(ephemeral, minted at boot)* | Its private half. Treat it like `SESSION_SECRET`: a secret, never logged. |
| `VAPID_EMAIL` | `mailto:admin@exsiem.local` | The contact the push services (Apple, Google, Mozilla) may use about this sender. `mailto:` or `https:`. |

Why it is first-run: with the pair unset the server mints an **ephemeral** one at every boot, and push works until the next restart. After it, every phone that enabled offense alerts is bound to a key that no longer signs: the push service refuses each send (403), the server retires the subscription, and the Mobile App asks the phone to re-enable alerts. A pair that persists is what makes "Enable Offense Alerts" a thing an on-call analyst does once.

Mint a pair without Node:

```bash
pem=$(openssl ecparam -name prime256v1 -genkey -noout)
echo "VAPID_PUBLIC_KEY=$(printf '%s\n' "$pem" | openssl ec -pubout -outform DER 2>/dev/null | tail -c 65 | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
echo "VAPID_PRIVATE_KEY=$(printf '%s\n' "$pem" | openssl ec -outform DER 2>/dev/null | dd bs=1 skip=7 count=32 2>/dev/null | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
```

or, in a checkout, `npx web-push generate-vapid-keys`. Push also needs a secure context: the phone must reach ExSIEM over HTTPS (`PUBLIC_BASE_URL`), and on iOS (16.4 or later) only the app installed from Safari's *Add to Home Screen* can receive it.

## Native iOS app push (APNs)

Only for an iOS app of your own that registers its device token with `POST /api/mobile/device-register`. The Mobile App (the installed web app) uses Web Push above and needs none of this.

| Variable | Default | Description |
|---|---|---|
| `APNS_KEY_FILE` | — | Path to the `.p8` push key from the Apple Developer portal (Certificates, Identifiers & Profiles → Keys, with Apple Push Notifications service enabled). |
| `APNS_KEY` | — | The key itself instead of a file, newlines written as `\n` — for a container without a mount. |
| `APNS_KEY_ID` | — | The key's 10-character Key ID. |
| `APNS_TEAM_ID` | — | The account's 10-character Team ID. |
| `APNS_BUNDLE_ID` | — | The app's bundle identifier; it is the APNs topic. |
| `APNS_ENVIRONMENT` | `production` | `production` for TestFlight and App Store builds, `sandbox` for a development build (its tokens are sandbox tokens; production refuses them as `BadDeviceToken`). |

With all four set, every high or critical offense (and every alert a "Mobile Push" channel carries) is also sent to the tenant's registered iOS tokens, and "Send Test" on that channel reports what APNs accepted. The server signs with an ES256 provider token, reused for 50 minutes as Apple requires, over HTTP/2 to `api.push.apple.com` — through the egress proxy when one is configured. A token Apple reports as `Unregistered`, `BadDeviceToken` or `DeviceTokenNotForTopic` is deactivated until the app registers again. Some of the settings without the rest is reported at boot and in the `device-register` response; there is no FCM sender, so an Android token is stored and not paged.

## Ingest Queue Mode

With `INGEST_QUEUE_MODE=pg` every HTTP-family surface (agents, HEC, OTLP,
Beats, file tailer, `/api/logs/ingest`) lands events in the durable
`ingest_queue` table and the drain moves them into `security_logs`. Two things
round five changed there:

- **Drained rows are correlated.** The drain used to be a pure SQL move that
  never reached the correlation engine, so in queue mode those surfaces were
  stored but never produced alerts, offenses or SOAR runs — only syslog (which
  bypasses the queue) kept detecting. The rows the drain moves are now handed
  to the same engine the batch writer feeds.
- **Poison rows are parked, not retried forever.** A row the main table refuses
  (a tenant deleted while its rows were queued, a column added to
  `security_logs` that the queue never gained) used to roll the whole batch
  back on every lane on every node, every 500 ms. The lane now moves rows one at
  a time when a batch fails and parks the undeliverable ones in
  `ingest_queue_dead` with the database's reason (`dead_reason`). Inspect that
  table when `/health` shows the queue depth growing.

`INGEST_QUEUE_POISON_PASS_MAX` (default `200`) bounds how many rows one lane
moves individually after a failed batch before returning to batch mode.

| Variable | Default | Description |
|---|---|---|
| `INGEST_QUEUE_MODE` | `off` | `pg` routes every HTTP-family surface through the durable `ingest_queue` table and the drain described here; `off` sends events straight to the batch writer. |
| `INGEST_QUEUE_LANES` | `4` | Drain lanes per node at rest. Each lane holds one connection from the COPY pool while it drains. |
| `INGEST_QUEUE_LANES_MAX` | `4 × INGEST_QUEUE_LANES` | Ceiling the capacity monitor may raise the lane count to while the queue backs up (it eases back to the base when healthy); it therefore also bounds the connection draw. |
| `INGEST_QUEUE_DRAIN_MS` | `500` | Drain tick interval. |
| `INGEST_QUEUE_BATCH_MAX` | `10000` | Rows one lane claims per drain statement. |
| `INGEST_QUEUE_MAX_DRAIN_MS` | `4000` | Time budget of one lane's drain pass; a deep backlog is drained in bounded slices rather than one blocking pass. |

- **Correlation owed by a drained row is durable.** The move commits before
  detection runs, and detection can fail (a database blip in the window
  recount, a rule that throws, a crash between the commit and the call). That
  failure used to be a log line: the row sat in `security_logs`, searchable,
  while its alert, offense and SOAR run were never going to happen. The drain
  now records every moved id in `correlation_outbox` **in the same statement**
  as the move, deletes the record only when correlation succeeds, and on
  failure stamps the attempt count, the error and an exponential backoff (5 s
  doubling to 10 min). A sweeper — on its own 30 s timer and whenever the
  drain is idle — retries due rows in batches of 500, re-reading the logs from
  `security_logs`. Rows that exhaust their attempts move to
  `correlation_outbox_dead` with the last error; inspect that table when the
  drain stats show `correlationOutbox.deadTotal` rising. Retries are
  at-least-once: alert fingerprint dedup absorbs a repeat, but a repeated run
  can still bump `duplicate_count`/`trigger_count` and re-emit the live
  `RULE_MATCH_IMMEDIATE` broadcast. A moved row is leased to the lane that
  moved it for two minutes from the insert, so the sweeper only picks up what
  that lane's own inline attempt did not settle — not rows it is still
  correlating.

`INGEST_CORRELATION_MAX_ATTEMPTS` (default `10`) is the number of correlation
attempts (the inline one counts) before a row is parked in
`correlation_outbox_dead`.

The ClickHouse mirror is still written only on the batch-writer path; queue-mode
rows reach PostgreSQL and the correlation engine but not ClickHouse.

## Licensing and registration

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_LICENSE_KEY` | *(unset)* | A license grant supplied from the environment. It takes precedence over a key activated in the console while it is valid; an invalid or expired value is logged and the database-activated license is used instead. It cannot be revoked from the console — the revocation record says so. |
| `EXSIEM_INSTALL_ID` | *(unset; the installer generates one)* | Identifier of this installation, sent with the registration ping and included in support bundles. |
| `EXSIEM_REGISTRATION_URL` | *(unset)* | Where a completed installation registration is posted, in the background, after the first admin registers. Unset, nothing is ever sent. |

## Object storage and S3

The object-storage service backs uploads and backup artifacts on a configured
object store; the cold tier's S3 writer uses AWS credentials when the bucket
row carries none of its own.

| Variable | Default | Description |
|---|---|---|
| `PRIVATE_OBJECT_DIR` | *(unset)* | Directory (bucket path) for private objects — backups and uploads. Required by anything that writes a private object; the service refuses without it. |
| `PUBLIC_OBJECT_SEARCH_PATHS` | *(unset)* | Comma-separated directories searched for public objects. |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` | *(unset)* | Credentials for an S3 cold-tier bucket whose row stores none. Unset, the writer expects an IAM role (instance or task role) and fails with a message naming both variables when there is none. |
| `AWS_REGION` | `us-east-1` | Region for that bucket (`AWS_DEFAULT_REGION` is honoured too). |

## Backups

| Variable | Default | Description |
|---|---|---|
| `BACKUP_DIR` | `/var/lib/exsiem/backups` | Directory the in-app Backup & Recovery dashboard writes backup files to. **Required first-run setting on a from-source install** — see below. **Both** Compose stacks set it to a named volume pre-created for the runtime user by their image — `app_backups` in `deploy/docker-compose.yml`, `exsiem_backups` in the root quick-start `docker-compose.yml` — so leave it there: moving it puts backups back inside the container's writable layer, where an image update discards them. The root stack used to set nothing at all, so the default path existed in neither the image nor a mount and the backup failed its write preflight (audit M-08). |
| `OBJECT_STORAGE_ENDPOINT` | (none) | Object storage endpoint URL for cloud backups (local filesystem used if unset) |

For self-hosted deployments, backups are written to the local filesystem. Cloud backup to GCS/S3 can be configured in Settings → Storage Backends.

Secure (passphrase) backups are **format 4**: the whole archive is encrypted.
The PBKDF2 passphrase key (600,000 iterations) is a master from which HKDF
derives four independent keys — field encryption for the credential columns,
an HMAC-SHA256 over the serialized body, a *file* key, and a passphrase
verifier. The serialized body (records, field-encrypted credentials, HMAC) is
then sealed under the file key with AES-256-GCM, a 16-byte tag, and the format
name, version and backup id bound as additional authenticated data. What is
written to `BACKUP_DIR` is a small cleartext envelope — format, version, backup
id, KDF parameters, salt, IV, ciphertext length — and the ciphertext. Nothing a
tenant put into the system is readable without the passphrase; a wrong
passphrase fails at the verifier before any decryption; one modified byte
anywhere fails authentication and nothing is returned.

Backups taken under **formats 2.x/3.0** encrypted only six credential columns
and left offenses, alerts, IOCs, rules, login and audit events and user records
readable in the file. They still verify and restore (format 3 files are
HMAC-checked, format 2 files are not), and every verify or restore of one logs
and returns a *legacy plaintext-bearing* warning — treat an off-box copy as
disclosed and re-take the backup under the current release.

`BACKUP_DIR` holds **tenant exports**, not a deployment. The whole-deployment
archive — every table, the cold directory, `.env` and the key files — is made by
the root helper `exsiem-recovery`, which has no `.env` settings of its own (its
secret is a `--key-file`/`--passphrase-file`, its output `--out`, defaulting to
the root-only `<install dir>-backup`). What it carries from this file matters:
`FIELD_ENCRYPTION_KEY`, `SESSION_SECRET`, `EXSIEM_COLD_MASTER_KEY(_FILE)` and the
retired keys in `EXSIEM_COLD_MASTER_KEY_RING`; on restore every value comes from
the archive except `DATABASE_URL`, which stays the restoring host's. See
[DEPLOYMENT.md → Whole-deployment recovery](../DEPLOYMENT.md#whole-deployment-recovery-exsiem-recovery).

### `BACKUP_DIR` on a from-source install

`install.sh` writes an explicit `BACKUP_DIR` into `.env` (`<install dir>-backups`, e.g. `/opt/exsiem-backups`) and creates it owned by the service user, and `deploy/docker-compose.yml` mounts the `app_backups` volume there (the image creates the directory for uid 1001, so a fresh volume inherits it). A **from-source** deployment does neither, so the default path exists only as root-owned territory (or not at all) and the first backup fails its write preflight with `EACCES`.

Before first run, either create the default path for the account ExSIEM runs as, or set `BACKUP_DIR` to one you own:

```bash
# option A — provision the default
sudo mkdir -p /var/lib/exsiem/backups
sudo chown "$(id -u):$(id -g)" /var/lib/exsiem/backups
sudo chmod 700 /var/lib/exsiem/backups

# option B — choose your own location in .env
echo 'BACKUP_DIR=/srv/exsiem/backups' >> .env
mkdir -p /srv/exsiem/backups && chmod 700 /srv/exsiem/backups
```

Mode `0700` is not cosmetic. A current (format 4) backup is ciphertext, but its envelope still reveals that a backup exists, its id and its size, and a copied ciphertext is material for an offline passphrase attack; a legacy (format 2/3) backup in the same directory is the entire tenant — offenses, alerts, IOCs, login history, audit trail — with only the auth columns encrypted.

`GET /api/storage-info` reports the destination's readiness (`backupDirReady`, `backupDirProblem`, `backupDirRemediation`), and the Backup dashboard disables **Create Backup** with a *Recovery readiness: blocked* card while it is unwritable, rather than letting the failure surface as a failed backup at recovery time.

---

## Audit Tamper-Evidence

`security_audit_events` is the record an auditor asks about — user and tenant
deletion, MFA disable, retention purge, data export. It is sealed periodically
into signed checkpoints so that database write access alone is not enough to
rewrite history. Sealing is on whenever a signing key exists; it uses
`FIELD_ENCRYPTION_KEY`, which production requires (see
[`FIELD_ENCRYPTION_KEY`](#field_encryption_key) — the boot check refuses a
missing key, or one equal to `SESSION_SECRET`). Outside production it falls
back to `SESSION_SECRET`. With neither set, sealing is **disabled rather than
unsigned** — an unsigned checkpoint is worse than none, because it looks like
protection.

| Variable | Default | Purpose |
|---|---|---|
| `AUDIT_SEAL_INTERVAL_MS` | `300000` (5 min) | How often a checkpoint is cut. Floored at 60 s. |
| `AUDIT_SEAL_SETTLE_MS` | `60000` (60 s) | Only rows at least this old are sealed. Sealing right up to "now" is unsound: a row written a moment later can sort *inside* a range that was just closed. The unsealed tail is at least this long. |
| `AUDIT_SEAL_MAX_ROWS` | `10000` | Rows per checkpoint. Floored at 100. Bounds memory and keeps one checkpoint verifiable in a single pass. |

Re-sealing after the checkpoint table is truncated or restored is deliberate
(a restore must not read as tampering forever), which also means someone with
database write access can delete the trailing checkpoints and have the chain
heal. What cannot be made to disappear is the record of that: every truncation
writes an `audit_chain_truncated` (critical) row into `security_audit_events`
**before** the next checkpoint, so it is sealed by the chain that replaced the
missing one. Alert on that event type.

### `pg_read_all_stats` on the application role

`install.sh` grants this when it creates the database role, so a standard
install already has it. Grant it by hand on an existing install, or on a managed
instance that refused it. It confers no data access — only read-only visibility
of other backends' transaction start times.

Verification has to tell two things apart that look identical in the row itself:

* an **honest slow transaction** — one that opened before a checkpoint was cut
  and wrote its audit event afterwards. `created_at` defaults to `NOW()`, which
  in PostgreSQL is transaction-**start** time, so such a row is stamped inside a
  range that has already been sealed.
* a **back-dated write** — a fabricated record dropped into a window that had
  already closed.

The separator is the oldest transaction that was still open when the checkpoint
was cut: an honest late arrival cannot be stamped before it. Reading that
requires observing other backends, which needs `pg_read_all_stats` (or
superuser):

```sql
GRANT pg_read_all_stats TO exsiem;   -- the role in your DATABASE_URL
```

A verification environment needs it too, not just production.
`tests/audit-seal-late-arrival.test.ts` proves the back-dating detection, which
cannot be proven without it — so run as a role that lacks the grant, the gate
refuses up front with that exact statement rather than failing five assertions
that read as the product missing a back-dated write (EXSIEM-106-010). CI's
`http-integration` lane grants it when it creates its database.

Without it, every other backend's transaction start reads NULL, and a bound
derived from that would be the sealer's own transaction — far too new, turning
every honest late arrival into a tamper alarm. So when the sealer cannot observe
backends it records **no bound**, and verification **reports** those rows
(`unprovableLateArrivals` in `GET /api/admin/audit/verify`) instead of judging
them. `GET /api/admin/audit/verify` re-derives the newest 2,000 checkpoints by
default, anchored on the signature of the checkpoint just before that window
(`partial: true`, `verifiedFromSeq` in the response); `?full=true` re-derives
the entire history, which on a year-old trail takes minutes and should run as a
scheduled check rather than from a dashboard. Everything else still verifies exactly as before: modifying a sealed row,
deleting one, clearing its seal mark, and removing, reordering or forging a
checkpoint are all detected without this grant. What the grant adds is the
ability to *convict* a back-dated write rather than merely report it.

A tamper alarm that cannot tell a slow writer from a forgery trains the operator
to ignore the one that matters, so the unprovable case is always reported and
never failed.

## Security Headers

The per-IP request limits are fixed, not settings: authentication routes allow
5 attempts per 15 minutes per address, the general API 500 requests per 15
minutes per address-and-user (loopback addresses and the passive
`GET /api/auth/user` probe are exempt). The Content-Security-Policy nonce is
generated per response. Earlier versions of this table listed
`RATE_LIMIT_WINDOW_MS`, `RATE_LIMIT_MAX_REQUESTS`, `AUTH_RATE_LIMIT_MAX`,
`CSP_NONCE` and `CORS_ORIGINS`; nothing ever read them.

| Variable | Default | Description |
|---|---|---|
| `ALLOWED_ORIGINS` | *(unset)* | Comma-separated browser origins allowed to call the API cross-origin, with credentials. Unset in production, cross-origin requests are refused: the console and the API share one origin, and that is the safe posture. In development the local origins (`localhost:5000` and equivalents) are allowed instead. |
| `AGENT_RATE_LIMIT_MAX` | `3000` | Requests per 15-minute window per **agent credential** on the endpoint-agent machine routes (config pull, heartbeat, log upload, action and query polls, registration, certificate enrolment). These authenticate with a Bearer agent key rather than a session, so the browser limiter keyed `ip:user` collapsed to `ip:anonymous` and merged an entire NAT'd fleet into one bucket: at the shipped cadences roughly a dozen idle agents behind one egress address exhausted it, the server answered 429, heartbeats stopped advancing and the health sweeper raised a high-severity "Agent silent" alert per agent. The bucket is now the agent's own credential, so agents cannot starve each other; the floor is 60. Operator routes in the same namespace (`/api/agents/summary`, `queries/broadcast`, `queries/batches`, `manifest-key`) are session-authenticated and keep the browser limits. |
| `HSTS_PRELOAD` | `false` | Append `preload` to the `Strict-Transport-Security` header (sent on TLS responses only, 1 year, `includeSubDomains`). `preload` is consent to permanent inclusion of the **whole registrable domain** in the browser preload lists, so it is no longer implied: opt in once every subdomain serves HTTPS. |
| `MAX_SSE_PER_USER` | `5` | Concurrent live-log SSE streams one user may hold, alongside the per-tenant cap `MAX_SSE_PER_TENANT` (`50`). Without it one analyst with 50 open streams locked every tenant-mate out of the live tail. |

Every HTTP rate limit (login, API, AI search, ExQL, upload) is **fleet-wide**:
the limiters count through the same cluster limiter the offense storm breaker
and tenant quotas use (workers report to the primary, the fleet total is folded
back), so "5 login attempts per 15 minutes" means 5 across every worker on the
host, not 5 × the core count. Windows are aligned to the clock (a limit resets
at the top of each window) rather than rolling per key.

---

## API key write floor

A key with an explicit scope list may `POST`/`PUT`/`PATCH`/`DELETE` only where
one of its scopes covers the path. Most namespaces have a rule naming the scope
(for example `/api/purple-team` and `/api/detection-validation` take
`manage:rules`; the full map is in [API.md](API.md#scopes)). A path with **no**
rule falls through to a catch-all, and this setting decides what that catch-all
accepts. Unscoped keys (bounded by the owner's role) and `admin` keys are not
affected either way, and neither is any path that has a rule.

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_APIKEY_STRICT_WRITE_FLOOR` | `false` | **Off (default):** an unmapped write path accepts a key holding *any* write-ish scope (`write:*`, `manage:*`, `respond:*`, `use:*`, …) — so an ingest key scoped only `write:logs` can write to every namespace nobody has mapped yet. That keeps scoped integrations that write to the long tail working, and it is exactly how purple-team runs were reachable from an ingest key until they were mapped. **On** (`true`, `1`, `yes` or `on`): an unmapped write path requires a `manage:*` scope, so a narrow `write:logs` / `write:alerts` / `use:ai` key is refused there with `403 insufficient_scope`. Turn it on when your keys are scoped deliberately and you would rather an integration fail loudly than a leaked narrow key reach an unmapped write. Set it in `.env` and restart the server. |

---

## LDAP (on-premises directory)

**Set the directory on the page instead.** A superadmin enters the connection under **Sign-in & Access → Single sign-on → On-premises Active Directory / LDAP**: server, port, LDAPS, base DN, service account and its password, tests it, saves it, and syncs. It takes effect at once with no restart, and the password is stored encrypted (`FIELD_ENCRYPTION_KEY`) and never shown again. The page says when the connection in force comes from these variables instead.

These variables are the **fallback**, used only while nothing is saved on the page. A saved connection takes over from them; **Remove saved settings** on the page hands back to them. Either way, a password is only ever sent to the server, port and bind DN it was configured with.

| Variable | Default | Description |
|---|---|---|
| `LDAP_HOST` | *(unset)* | Directory server host name. Nothing is read from the other `LDAP_*` variables while this is unset. |
| `LDAP_PORT` | `389` | Port. Use `636` with `LDAP_USE_SSL=true`. |
| `LDAP_USE_SSL` | `false` | `true` connects with LDAPS. Without it the service account's simple bind sends its password in clear text. |
| `LDAP_BASE_DN` | *(unset)* | Where to search for people, for example `DC=corp,DC=example,DC=com`. Required. |
| `LDAP_BIND_DN` | *(unset)* | The read-only service account ExSIEM binds as. Required. |
| `LDAP_BIND_PASSWORD` | *(unset)* | That account's password. Used only against `LDAP_HOST`:`LDAP_PORT` as `LDAP_BIND_DN`; a request naming any other target must bring its own password. (Earlier versions of the page listed this as `LDAP_BIND_PW`, which nothing reads.) |
| `LDAP_USER_FILTER` | `(objectClass=user)` | Which entries are people. One parenthesised LDAP filter. |
| `LDAP_EMAIL_ATTR` | `mail` | Attribute holding the email address (`userPrincipalName` on some AD estates). |
| `LDAP_FIRST_NAME_ATTR` | `givenName` | First-name attribute. |
| `LDAP_LAST_NAME_ATTR` | `sn` | Last-name attribute. |
| `LDAP_GROUP_ATTR` | `memberOf` | Attribute listing a person's groups. |
| `LDAP_ADMIN_GROUP_DN` | *(unset)* | Members of this group are synced as admins. A sync never lowers a superadmin. |
| `LDAP_ANALYST_GROUP_DN` | *(unset)* | Members of this group are synced as analysts. |

---

## SCIM Provisioning

| Variable | Default | Description |
|---|---|---|
| `SCIM_ENABLED` | `false` | Forces the SCIM 2.0 provisioning surface at `/scim/v2` on, so an identity provider (Okta, Entra ID) can create, update and deactivate users. **You normally do not need it**: a superadmin turns SCIM on and off from **Sign-in & Access → Single sign-on**, which takes effect on every node within seconds with no restart (stored in `system_settings`). Set this to `true` only to pin SCIM on from the server's own configuration; the page then shows it as on and cannot turn it off. **Off by default, deliberately**: the surface is reachable from the network with nothing but a bearer token, so it exists only on installs that opted in. While off, every `/scim/v2` path is a plain 404 and `POST /api/scim/tokens` answers `503 scim_disabled`; listing and revoking existing tokens still works. |
| `EXQL_MAX_INFLIGHT_PER_USER` | `4` | How many ExQL searches ONE caller may have running at once. The rate limiter (300/min) bounds how often they may search; this bounds how many are in flight, which is a different failure — 300/min is satisfied by 300 searches fired in the same second. A search can fan out across PostgreSQL, ClickHouse and cold Parquet and hold a database connection for its whole life. The (N+1)th is refused with `429` and a `Retry-After`, not queued: a queue turns "too many searches" into "every search is slow". `0` disables this bound. |
| `EXQL_MAX_INFLIGHT_PER_WORKER` | `16` | The same cap for the whole worker, so that even with many distinct users the connection pool (50/worker) keeps capacity for everything that is not a search. The 429 body carries `scope` (`user` or `worker`) so an operator can tell "wait" from "add capacity". `0` disables this bound. |
| `EXQL_CH_COUNT_MAX_ROWS` | `10000000` | On the ClickHouse (warm) tier, how many rows a search's **count** may scan before it stops and reports the total as a lower bound. An exact count over months of warm data is a full scan; this caps the work at ~10M rows read, after which the UI shows "at least N". `0` disables the cap and every count is exact (and unbounded). Set alongside `EXQL_CH_TOTAL_CAP`. |
| `EXQL_CH_TOTAL_CAP` | `100000` | Matches after which a warm-tier search stops counting and reports "N+" — the total is a floor, and the result carries `totalCountIsLowerBound` so the client labels it instead of presenting a capped number as exhaustive. Raise it when analysts routinely need exact totals over large windows and the tier can afford the scan. The Query screen applies the same cap to the hot tier (PostgreSQL): past it the count stops and reads "at least N", so a broad search is not held up counting every match (about 100 ms per 720,000 matching rows when exact; 15–27 ms bounded). An API client gets the exact hot-tier count unless it sends `boundedCount: true` to `POST /api/exql/execute`. |
| `WEBAUTHN_RP_ID` | *(PUBLIC_BASE_URL's hostname, else the request Host)* | The WebAuthn relying-party id passkeys are bound to. A registrable domain — `exsiem.example.com`, not a URL and not a port. Resolution order is `WEBAUTHN_RP_ID`, then `PUBLIC_BASE_URL`, then the request's `Host`; a configured value always wins over the request, which is what stops a caller who can set `Host` from binding a credential to an origin they control. **Pin this before anyone registers a passkey**: a credential is created for one rpId and does not travel to another, so a passkey registered while the server answers on an IP stops working once you move to a hostname. `GET /api/auth/passkeys/support` reports which source is in effect. |
| `WEBAUTHN_RP_NAME` | `ExSIEM` | The name the browser shows in its passkey prompt ("Sign in to …"). Cosmetic; it does not affect which credentials match. |
| `TENANT_DEFAULT_QUOTA` | `10000` | Requests per minute for a tenant whose `api_quota_per_minute` is `NULL` — the fair-share limit between tenants that share one server, so a noisy tenant cannot degrade the others. **Not applied on a single-organisation install** (deployment shape `single_org`, or a lone tenant with no shape chosen): with one tenant there is nobody to be fair to, and the per-user, per-IP and per-API-key limits remain in force. Set a tenant's own column to `0` for unlimited (trusted internal tenants). Was `1000`, which [BENCHMARKS.md](../BENCHMARKS.md) measured as capping a single SOC at ~40 active analysts. |
| `SCIM_RATE_LIMIT_PER_MIN` | `300` | Requests per minute one SCIM token may make (fleet-wide, through the same cluster limiter store as every other HTTP limit; floor 10). A second bucket of 5× this applies per source address, so a flood of invented tokens is bounded too. Over either limit → `429` with a SCIM error body. |
| `TENANT_QUOTA_SHAPE_TTL_MS` | `300000` | How long `TENANT_DEFAULT_QUOTA`'s single-organisation exemption caches its "is this a single-org deployment?" check before re-reading it. A read error keeps the cached answer in force (fails closed on the side of the quota staying applied) rather than silently exempting every tenant. |
| `TENANT_HIERARCHY_CROSS_NODE` | `on` | Each worker caches the tenant hierarchy (which parent may act in which child, and with what access) and LISTENs on PostgreSQL for changes, so a link downgraded or removed on one node stops granting access on every node at once (migrations/0045 adds the notifying trigger). While a worker cannot listen it re-reads the hierarchy for every decision instead of trusting its cache. `off` drops back to per-node invalidation plus a 30-second cache — only correct for a deployment that is a single node. |

Tokens are minted per tenant by a tenant admin (`POST /api/scim/tokens`, see [API.md](API.md#scim-provisioning-tokens)) and carry a **provisionable ceiling** (`maxRole`, default `analyst`, never above `admin`): a role the IdP asks for above the ceiling is clamped down to it and audited, `superadmin` is refused, and a token cannot modify an existing user above its ceiling. `DELETE` through SCIM deactivates — it never removes the row — and ends the user's live sessions. Setup for Okta and Entra ID, and the attribute contract, are in [USER_MANAGEMENT_GUIDE.md](USER_MANAGEMENT_GUIDE.md#scim-provisioning-okta--entra-id).

---

## Outbound Integration Targets (SSRF policy)

Server-side fetches — webhooks, EDR/cloud collectors, threat-intel feeds — are
restricted to public hosts by default. One switch relaxes that, and it relaxes
exactly one thing.

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS` | `false` | Permit RFC1918 / loopback outbound targets, for an on-prem Splunk, Elasticsearch, webhook receiver or LDAP server (the `/api/ldap/test` connection test and the object-storage `customEndpoint` test follow the same policy). **Cloud metadata addresses stay blocked in both modes** — `169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254` and the rest — and connect-time DNS re-checking stays on, so a public name that rebinds to metadata is still refused at the socket. Also what lets the **configuration backup to Git** push to a Git server on a private address ([CONFIG_BACKUP_GIT.md](CONFIG_BACKUP_GIT.md)). |
| `EXSIEM_ROW_SECURITY` | *(off)* | `enforce` turns on PostgreSQL row-level security as a second layer under the application's tenant isolation: queries made while serving a tenant-scoped request run as a confined database role that can only see and write that request's tenants. Ingest, engines, migrations and the superadmin all-tenants view are not confined. **Opt-in and not yet verified against the whole route suite** — read [ROW_SECURITY.md](ROW_SECURITY.md) first, including what your own extra database roles need. Any value other than `enforce` is off. |
| `WEBHOOK_ALLOW_PRIVATE` | `false` | Compatibility alias for the same policy. Prefer the name above; either being `true` enables private targets. |
| `EXSIEM_WEBHOOK_ALLOW_HTTP` | `false` | Permit a **new** notification/integration destination on plain `http:`. Slack/Discord/Teams webhook URLs embed their token in the path and Splunk HEC sends it in a header, so an `http:` destination puts the credential on the wire in cleartext. Applied when a destination is created or edited — a webhook URL, and a Jira/ServiceNow instance URL, Splunk HEC URL or ntfy server URL (each carries a credential); destinations stored before this setting existed keep working (with the send-time warning). Same precedent as `EXSIEM_EXPORT_ALLOW_HTTP`. |

The decision is the same at every point of an integration's life: creating it,
editing it, running its connectivity test, and actually sending or polling. It
used to differ between them — a webhook could be saved and then never delivered,
and an EDR collector honoured the flag when polling but not when being
configured.

### Egress proxy (server)

Everything the server fetches — threat-intel feeds, the update check, AI
providers, webhooks, EDR and cloud collectors — can go out through a corporate
proxy. It could not before: nothing server-side read `HTTPS_PROXY`, and
Node's `fetch` and `http.request` ignore it, so on a network that forces egress
through a proxy every feed showed "not fetched" and every provider
"unreachable" — indistinguishable from a wrong key or a dead service. The
[agent had already learned this](#agents-behind-a-corporate-proxy); the server
now uses the agent's own proxy module, so the box has one answer to "which
proxy, and how".

| Variable | Default | Description |
|---|---|---|
| `HTTPS_PROXY`, `HTTP_PROXY` | unset | Per-scheme proxy URL (`http://proxy.corp.example:3128`, credentials allowed as `http://user:pass@…`). https targets go through a `CONNECT` tunnel and negotiate TLS with the real server — the proxy is a pipe, not a party — so certificate verification is unchanged. http targets are asked of the proxy as absolute URLs. Lower-case `https_proxy` / `http_proxy` and `ALL_PROXY` are honoured too. |
| `NO_PROXY` | unset | Hosts reached directly: exact host, `.suffix` or bare suffix (`corp.example` matches `siem.corp.example`, never `notcorp.example`), `host:port`, `*`. Put loopback and cluster peers here. |
| `EXSIEM_PROXY` | unset | Beats the environment for every target; a bare `host:port` is accepted. For a service started with no environment to speak of. |
| `EXSIEM_OFFLINE` | `false` | Air-gapped: threat-intel polling, the update check and the licence registration ping stop trying and say so, rather than failing every cycle. Package vulnerability scans of agent inventories then use only the local OSV mirror (an imported archive); with none for a host's distribution the scan is reported as not run, and api.osv.dev is never asked. |
| `EXSIEM_NETWORK_OFFLINE` | unset | Written `true` by `install.sh --offline`. The lifecycle helpers then make no network call: `exsiem-update` requires `--source` (no git clone), npm installs only from its local cache, the agent `.exe` build, apt and the MSI download are skipped, and `exsiem-rollback` restores from its local archive only; the build's world-atlas step never downloads. Separate from `EXSIEM_OFFLINE`, which only stops the product's own phone-home. Delete the line to allow network use again. A re-run of the installer keeps every setting it does not manage — this one included. |
| `EXSIEM_UPDATE_MIN_FREE_MB` | `3072` | Read by `exsiem-update` from its own environment (not `.env`): the available memory plus free swap, in MB, an update must find before it changes anything. Below it the update stops with the install untouched and prints the commands that add a swap file. Set it for one run: `sudo env EXSIEM_UPDATE_MIN_FREE_MB=2048 exsiem-update …`. |
| `EXSIEM_UPDATE_IGNORE_MEMORY` | unset | `1` lets `exsiem-update` go ahead when it found less than `EXSIEM_UPDATE_MIN_FREE_MB`; the shortfall is still reported. If the kernel then kills the build, the running service keeps serving and the rollback point undoes the half-applied update. |
| `EXSIEM_UPDATE_REINSTALL_DEPS` | unset | Read by `exsiem-update` from its own environment (not `.env`). An update keeps `node_modules` when `package-lock.json` and the Node version are the ones it was last installed from (a stamp, `node_modules/.exsiem-deps`, written after a clean `npm ci`) and the build tools are present; `1` runs `npm ci` regardless: `sudo env EXSIEM_UPDATE_REINSTALL_DEPS=1 exsiem-update …`. |
| `EXSIEM_EGRESS_MODULE_PATH` | unset | Where the proxy module lives, if not `agent/exsiem-proxy.js` beside the server. The server reuses the agent's module; a deployment that ships `dist/` without `agent/` boots and runs **direct**, and the boot line says `Egress: DIRECT although a proxy is configured — …`. Both Dockerfiles ship `agent/`. |

Three things are worth knowing:

- **The SSRF policy above is unchanged behind a proxy.** A guarded fetch resolves and checks the target *before* the tunnel is opened (every address it resolves to), so a private or cloud-metadata target is refused whether or not a proxy is configured. The proxy is then asked for the **address that was checked**, not the name, so it cannot resolve the name again into a different one; TLS still verifies the certificate against the name, and an http request still carries the name in `Host`. When the name has an IPv4 address, that is the one the proxy is asked for — most corporate proxies egress on IPv4 only — otherwise its IPv6 address. A proxy whose ACL allows destinations **by name** sees an IP address on the `CONNECT` line: allow the destination's addresses there, or put the name in `NO_PROXY` if it is reachable directly. (`tests/a-proxied-request-goes-to-an-address-the-proxy-can-reach.test.ts`)
- **Every outbound path is covered, not just the guarded ones.** Global `fetch()` is wrapped once at boot when a proxy is configured, so the integrations that call it directly go through the same proxy. With nothing configured, `fetch` is untouched.
- **The boot line says where egress is going**: `Egress: via http://proxy.corp.example:3128; direct for NO_PROXY=localhost,127.0.0.1` or `Egress: direct (no proxy configured …)`. Credentials are never printed. `tests/egress-proxy.test.ts` proves all of it against a real proxy and a real TLS target.

## Reported-Phishing Mailbox Poller

A "report phishing" mailbox (Microsoft 365 via Graph, or Google Workspace via
the Gmail API — no IMAP, no extra dependency) is a pull integration like the
EDR collectors: it is created per tenant under **Log Sources → API pull
integrations**, its credentials are AES-256-GCM encrypted at rest and masked in
every response, and it polls on the collector schedule. Setup steps (Entra app
registration with `Mail.Read` scoped by an Application Access Policy; Google
service account with domain-wide delegation) are in
[docs/LOG_INGESTION_GUIDE.md → Reported Phishing Mailbox](LOG_INGESTION_GUIDE.md#reported-phishing-mailbox).

Everything about a mailbox is attacker-influenced input, so the poller is
bounded on every axis. These three are the environment-level caps; the rest
(20 attachments per message, 100 URLs per message, 64 KB of `.eml` headers)
are fixed.

| Variable | Default | Description |
|---|---|---|
| `MAILBOX_POLL_MAX_MESSAGES` | `200` | Messages fetched per poll per mailbox (1–1000). A source can ask for fewer via its `max_messages` setting, never more. The cursor (Graph `receivedDateTime`, Gmail `historyId`) advances only over what was fetched, so a burst larger than the cap is drained across polls, not skipped. |
| `MAILBOX_POLL_MAX_BODY_BYTES` | `524288` | Bytes of each message body examined for URL extraction (4 KB–8 MB). Bodies are never stored — only the URLs, domains and a 256-character preview extracted from them. Truncation is recorded on the event (`bodyTruncated`). |
| `MAILBOX_POLL_MAX_ATTACHMENT_BYTES` | `8388608` | Largest attachment whose bytes are fetched and SHA-256 hashed (0 disables hashing; up to 64 MB). Only the name, size, content type and hash are kept; the bytes are discarded. Larger attachments are recorded as metadata with `hashSkipped: "too_large"`. |

Per-source settings live in the source's configuration (the UI form, or
`extraConfig` on `POST /api/edr-collectors`): `mailbox` (the address), `mail_folder`
(Graph well-known name/folder id, default `inbox`; Gmail label id, default
`INBOX`), `mark_as_read` and `move_to_folder` (both off by default — the poller
cursors, it does not need to touch the mailbox; enabling either needs
`gmail.modify` on the Google side), `max_messages`, and for Graph
`azure_tenant_id`. The Gmail service-account JSON is stored under
`service_account_credential`, a key the shared secret-classifier encrypts and
masks. `POST /api/edr-collectors/test` (or `/:id/test`) authenticates, fetches
the newest message and returns the parsed event as `sample` without storing it.

## Legacy Forwarder Ingest

The BindPlane and Fluent Bit endpoints (`POST /api/bindplane/logs/:agentId`,
`/api/fluentbit/logs/:agentId`) take a **non-secret identifier** in the path and
a **secret in a header**. **A tenant with no secret is refused by default.**

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_REQUIRE_FORWARDER_SECRET` | *(unset)* | Emergency cut-off: `true` refuses identifier-only ingest for every tenant at once, **including tenants inside a legacy window**. There is no "off" side any more — refusing is already the default; the only way identifier-only ingest is admitted is a dated per-tenant window (below). |

**Generate a secret:** `POST /api/tenants/:id/forwarder-secret` (admin). The raw
value is returned **once** — only its SHA-256 is stored, and no route can hand it
back. Configure the collector with `X-API-Key: <secret>` (or
`Authorization: Bearer <secret>`).

Setting a secret makes it **mandatory for that tenant from the next request**,
and there is no way back to identifier-only ingest once one exists — not even an
open legacy window reopens it.

### The legacy window (migration only)

A collector that exists, is ingesting, and cannot be reconfigured today can be
given a **dated, tenant-scoped exception** instead of a fleet-wide switch:

| Endpoint | Who | What |
|---|---|---|
| `POST /api/tenants/:id/forwarder-legacy-window` `{ "days": n }` | tenant admin / superadmin | Admit identifier-only ingest for this tenant for `n` days (1–90). Replaces any earlier end date rather than adding to it. Refused with `409` once the tenant has a secret. Audited as `forwarder_legacy_window_granted`. |
| `DELETE /api/tenants/:id/forwarder-legacy-window` | tenant admin / superadmin | Close the window early. Audited. |
| `GET /api/admin/forwarder-auth-inventory` | superadmin | Every tenant with its mode — `secret`, `legacy-window` (with the end date and days left) or `refusing` — plus a summary and whether the fleet cut-off is set. |

Inside its window a tenant logs a warning hourly per forwarder, escalating to an
error in the last seven days; after it closes, ingest for that tenant is refused
with `401` and a message naming both endpoints above. **Upgrading grants thirty
days automatically** to every tenant that already exists with no secret
(`migrations/0034`), so the upgrade itself stops no deployed collector; a
tenant created after the upgrade gets no window.

> Why: the agent ID used to be the entire credential. A value carried in a URL
> path is recorded by every reverse proxy and load balancer that sees the
> request, kept in browser history, and captured in screenshots and support
> bundles — and it was returned in ordinary tenant API reads besides. Guessing
> was never the threat; disclosure and replay were.

## Reverse Proxy and TLS

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_HTTP_BIND` | `127.0.0.1` | Host interface the base stack's bundled **HTTP-only** nginx publishes on. Loopback by default because that proxy has no active TLS listener — publishing it on `0.0.0.0` served logins, session cookies and every API call in plaintext to whatever network the host sits on. Set it to `0.0.0.0` only when you are deliberately putting your own TLS terminator in front. |
| `EXSIEM_DOMAIN` | `localhost` | FQDN for the Caddy TLS overlay. |
| `EXSIEM_TLS_MODE` | `internal` | `internal` serves a locally-trusted self-signed certificate; **any email address** switches Caddy to automatic Let's Encrypt for `EXSIEM_DOMAIN`. |

**The production deployment is base + TLS overlay:**

```bash
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.tls.yml up -d
```

Exactly one process must terminate TLS and own ports 80/443. The overlay's
`ports: !reset []` releases the bundled proxy's ports so Caddy owns them — a
plain `ports: []` would *merge* with the base list and collide. If you prefer to
terminate TLS on the host, stop the container proxy first and point your own at
`127.0.0.1:5000`; `deploy/nginx.conf` is written for the Docker network
(`exsiem`, `ai-service`) and is not a drop-in for `/etc/nginx/nginx.conf`.

**Trusted hops in the two Compose stacks.** The base stack passes
`TRUSTED_PROXY_HOPS=0`: both of its entry points — the bundled nginx on
`127.0.0.1:80` and the app port on `127.0.0.1:5000` — are loopback-only, a hop
count right for one is wrong for the other, and trusting nothing costs nothing
there. The TLS overlay sets `1` for Caddy, a real network-facing proxy. This is
not about the session cookie: `express-session` runs with `proxy: true`, so the
`Secure` decision reads `X-Forwarded-Proto` whatever the hop count says, and the
cookie behind Caddy was always `Secure`. What `0` behind Caddy did break was
`req.ip`: every client appeared as Caddy's container address, so all of them
shared one per-IP rate-limit bucket, API-key IP allowlists matched the proxy
rather than the caller, and the first-admin registration gate passed for any
internet client, because a Docker bridge address is private. Set `2` in
`deploy/.env` when Caddy itself sits behind a load balancer.

**Bare-metal (`install.sh`).** A standalone or manager install must choose how
it is reached, before the host is touched: `--tls-self-signed` (a 10-year
self-signed certificate is generated into `/etc/exsiem/tls/`, HTTPS from the
first boot, replace it from *System → Certificates*), `--tls-cert`
+ `--tls-key` (your own PEM pair), or `--allow-plaintext` (lab only — logins,
session cookies, API keys and every log record cross the network in clear).
With none of the three the installer asks on a terminal and refuses everywhere
else, including under `--yes`.

The generated certificate names **every** address and hostname this host answers
on: `--tls-server-name` when you gave one, the FQDN, the short hostname, every
global IPv4 on the box, `localhost` and `127.0.0.1`. It used to name only the
address `ip route get` returns — the one the kernel leaves the network from —
which is every address on a single-NIC host and half of them on a host with
wired and Wi-Fi both up. The omitted half fails in the two places it is most
expensive: a browser opened there reports `ERR_CERT_COMMON_NAME_INVALID`, which
some browsers will not let you click through and which reads, correctly, as
interception; and an agent pointed there fails TLS verification **hard**, with
no logs arriving and a certificate field as the cause. Neither is fixable
without re-minting, and re-minting cuts off every agent that pinned the old
fingerprint — so a certificate too narrow at install time bills you months
later. A pair from an earlier run is reused while it has more than 30 days
left, for that same reason; delete `/etc/exsiem/tls/selfsigned.{crt,key}` and
re-run to widen an existing one, then re-pin the agents. Either TLS choice writes `COOKIE_SECURE=true`;
a standalone install also binds the app to loopback (`HOST=127.0.0.1`) so the
nginx it configured is the port's only client, and `ufw` opens `Nginx Full`
(80 + 443) with TLS but only `Nginx HTTP` (80) for plaintext — recorded in
`/etc/exsiem/installer-ufw-rules` so `uninstall.sh` closes exactly that.
Endpoint agents verify the server certificate by default and refuse a
self-signed one until it is pinned (`SERVER_FINGERPRINT=<sha256>` in the
agent's environment, `serverFingerprint` in its config), installed in the
endpoint's trust store, or replaced; the generated `install-agent.sh` does not
pin it for you.

## Optional AI Microservice (`deploy/ai-service`)

An optional FastAPI service, **not used by the application** — ExSIEM's own AI
plane is `server/aiModelProvider.ts`, where tenant model enablement, per-user
model and task ACLs, the token budget and the inference log live. Nothing in the
product calls this service; it ships for operators who want a standalone
inference endpoint, and it is no longer reverse-proxied at `/ai/*`.

| Variable | Default | Description |
|---|---|---|
| `AI_SERVICE_TOKEN` | *(unset)* | **Required to enable the service.** Sent as `X-AI-Service-Token`, compared in constant time. Unset means the service answers `/health` and refuses everything else — it fails closed rather than defaulting to open. |
| `AI_SERVICE_ALLOWED_MODELS` | *(empty)* | Comma-separated models this service may spend `OPENAI_API_KEY` on. `model` arrives in the request body, so an empty list means nothing is callable. |
| `AI_SERVICE_CORS_ORIGINS` | *(empty)* | Comma-separated browser origins. Empty means none; credentials are only allowed when an origin is configured. |
| `AI_SERVICE_MAX_LOG_LINES` | `50` | Log lines accepted per request. |
| `AI_SERVICE_MAX_LOG_LINE_CHARS` | `4000` | Characters kept per log line. |
| `AI_SERVICE_REDIS_TIMEOUT_S` | `1.0` | Bound on every Redis call. A cache is an optimisation and must never be why a request hangs. |
| `AI_SERVICE_CACHE_TTL_S` | `3600` | Analysis cache lifetime. |

`GET /health` is liveness and unauthenticated, so an orchestrator can probe it
without a credential. `GET /ready` is authenticated and reports what each
dependency actually answered — a configured-but-unreachable Redis reads
`degraded`, not `healthy`.

> Why the token is required rather than optional: this service applies none of
> the application's trust boundary — no session, no API-key scope, no tenant
> authorization, no RBAC. The base deployment used to publish it through nginx at
> `/ai/*`, so anyone who could reach the host could spend the operator's provider
> quota and choose the model it was spent on. The proxy is gone, but "not routed
> publicly" is a property of one config file, and config files get edited.

## Beats (Lumberjack) Receiver

| Variable | Default | Description |
|---|---|---|
| `BEATS_ENABLED` | `true` in the code; **`false` in a new `.env`** | Listen for Filebeat/Winlogbeat (Lumberjack v1/v2). Since the 2.1388.0 assessment (EXSIEM-108-001) `install.sh` writes `BEATS_ENABLED=false` into a fresh `.env`, because with none of the three controls below set the listener accepts events from any sender; `sudo bash install.sh --enable-beats` writes `true` (and opens 5044 in ufw), and an upgrade keeps the value the `.env` already had — an `.env` that predates the line keeps the listener on. The variable absent, the code's default is on. |
| `BEATS_PORT` / `BEATS_BIND` | `5044` / `0.0.0.0` | Listener address. |
| `BEATS_LISTEN_RETRY_MS` | `5000` | First wait before the Beats listener is opened again after it failed to bind (the port was taken) or errored. Doubles to 60 s and continues for as long as the process runs. |
| `BEATS_SHARED_TOKEN` / `BEATS_TOKEN_FIELD` | (none) / `exsiem_token` | Optional per-event token the shipper must carry (`fields.exsiem_token`). Unset, the listener is unauthenticated — bind it to a trusted network. With none of `BEATS_SHARED_TOKEN`, `BEATS_TLS_CLIENT_CA` or `BEATS_REQUIRE_SOURCE_MATCH` set, the boot log carries a `SECURITY:` warning naming the open listener and those three ways to close it (or `BEATS_ENABLED=false`). |
| `BEATS_REQUIRE_TOKEN` | `0` | Set to `1` to refuse events that carry no valid token even when `BEATS_SHARED_TOKEN` is unset (setting the token implies it). One of this, `BEATS_SHARED_TOKEN`, `BEATS_TLS_CLIENT_CA` or `BEATS_REQUIRE_SOURCE_MATCH` silences the boot-time `SECURITY:` warning about an open listener. |
| `BEATS_MAX_CONNS` / `BEATS_MAX_CONNS_PER_IP` | `2000` / `64` | Connection caps. |
| `BEATS_MAX_TOTAL_BUFFER_MB` | `512` | Cap on un-parsed frame bytes held across all connections; the connection that crosses it is closed un-acked and replays. |
| `BEATS_MAX_RAW_PAYLOAD_KB` | `256` | Largest document kept verbatim as `rawPayload`. A larger document keeps its first-class fields (timestamp, host, message, level, category) plus a size marker under `@metadata`; the full tree is dropped. The wire cap on a single frame is 16 MiB, and without this bound a shipper could enqueue multi-megabyte documents faster than the writer drained them until the process ran out of memory. |
| `BEATS_IDLE_TIMEOUT_MS` | `1800000` | Idle connection timeout (floored at 60 s). |

**The installer's ufw rule for 5044 follows the value it writes** (EXSIEM-109-015).
The firewall step runs before `.env` is rewritten, so the installer works out the
final `BEATS_ENABLED` first — from `--enable-beats` and the `.env` already there,
with the same rule the `.env` block uses — and then:

| This run | 5044/tcp in ufw |
|---|---|
| `--enable-beats` | Opened, and recorded in `/etc/exsiem/installer-ufw-rules`. |
| Beats ends up **off**, and the record holds 5044/tcp | **Closed** — exactly that rule — and dropped from the record. A re-run of `install.sh` is what closes it; until then, `ufw delete allow 5044/tcp`. |
| Beats stays on, and the record holds 5044/tcp | Left open and recorded, so `uninstall.sh` still closes it. |
| Beats stays on (an upgrade keeps `true`, or the `.env` predates the line), no flag, not recorded | **Not opened.** You may have scoped 5044 to your shippers, and an `.env` that predates the line counts as on, so opening it would widen every such host to the world. When no ufw rule mentions 5044 the installer warns and prints `ufw allow from <cidr> to any port 5044 proto tcp`. |

A 5044 rule the installer did not record — your own, scoped or not — is never
touched.

On an **ingest node** (events forwarded to the manager), a batch is acknowledged
to the shipper only once it is held durably: forwarded, or spooled to disk with
the ingest spool on (the production default; see below). When the manager is
unreachable and the spool is off, the batch is neither buffered in memory nor
acknowledged — Filebeat keeps it and replays. Keep the spool on for an ingest
node that must absorb manager outages without shipper backpressure.

## Ingest spool (durable buffer)

When a worker's ingest lanes are full, or an ingest node cannot reach its
manager, acknowledged events go to an on-disk spool instead of being dropped
and are replayed once capacity frees. An acknowledgement is a durability
promise: production keeps the spool on unless the operator opts out.

The **ingest node forward path** (`EXSIEM_MODE=ingest`, events forwarded to the
manager) follows the **same default** and the same flag. It used to read the
flag as "true only", so a production ingest node with the variable unset ran
with no spool while this table said otherwise: forward-buffer overflow was shed
and a restart during a manager outage lost the in-memory backlog. Both paths
now resolve the flag identically (`tests/forward-spool-production-default.test.ts`).

What the forward path does with a batch it could not deliver is reported to the
sender rather than hidden behind a 200 — see `/api/logs/ingest` in
[API.md](API.md): held on this spool is `202 durable:true`, held in memory only
(spool off) is `202 durable:false`, and any loss is a `503` with `Retry-After`
so the shipper re-sends. Loss is counted in `exsiem_forward_buffer_dropped_total`.

| Variable | Default | Description |
|---|---|---|
| `INGEST_SPOOL_ENABLED` | `true` in production, off elsewhere | `false` opts a production node out; `true` turns the spool on outside production (unset there keeps it off, so development and tests behave as before). Applies to the batch writer and to the ingest-node forward buffer alike. |
| `INGEST_SPOOL_DIR` | `.ingest-spool` under the working directory | Where spool segments are written. Put it on a disk that survives a restart — the segments hold events that were already acknowledged to the sender. **Both** Compose stacks set `/var/lib/exsiem/ingest-spool` on a named volume — `ingest_spool` in `deploy/docker-compose.yml`, `exsiem_ingest_spool` in the root quick-start `docker-compose.yml` — so a recreate or an image update no longer discards them with the container's writable layer. The root stack set nothing until 2.1340.0, and since it runs `NODE_ENV=production` (which turns the spool on) the default resolved to `/app/.ingest-spool` inside that layer: acknowledged events died on the next `up --force-recreate` (audit M-08). A bare-metal install spools under its install directory, which survives a restart, so it needs no value. |
| `INGEST_SPOOL_MAX_DISK_MB` | `10240` | Disk the spool may occupy before the oldest segments are evicted (evictions are counted and reported). |
| `INGEST_SPOOL_SEGMENT_MB` | `64` | Size at which a spool segment is rolled. |
| `INGEST_SPOOL_FSYNC` | `interval` | When what the spool holds is forced to disk. `interval` (the default) fsyncs the segments appended to since the last pass, once every `INGEST_SPOOL_FSYNC_MS` — a power cut costs at most that much of the spool, at almost no throughput cost. `always` fsyncs every append (nothing spooled is lost to a power cut, at a throughput cost). `os` never fsyncs and leaves it to the kernel's writeback, which can be tens of seconds; it was the default before. | In every mode a write is completed or reported as not written — a short write is never counted as spooled — and a segment the disk will not read or delete is kept, retried and logged (`ingest spool I/O problem`), not treated as empty.
| `INGEST_SPOOL_FSYNC_MS` | `1000` | Period of the `interval` policy's fsync pass, 100–60000 ms. |
| `INGEST_JOURNAL` | on wherever the spool is on | The write-ahead journal. Every syslog line is written to it as it is accepted, and every parsed event as it is queued for storage; each is forgotten once it is stored (or spooled). What a **killed** process leaves there — `SIGKILL`, the kernel's out-of-memory killer, a crash — is replayed by the next start, where before it was lost (syslog has no retry: the sender believes the line delivered). It also holds, for another try, lines whose batch could not be processed at the time (parser queue shed, a failed tenant lookup) and lines over a source's rate cap (`burst_limit`, 5,000 a second by default) — those used to be counted and dropped. Delivery is at-least-once: a kill can store again the events of the last quarter second. Lives in `INGEST_SPOOL_DIR/journal` and `INGEST_SPOOL_DIR/syslog-journal`. It holds the same way the tail over a tenant's cap (`SYSLOG_TENANT_EPS_LIMIT`), and the lines of a multi-line event while the joiner is still assembling it. A journal segment is fsynced when it rolls (every quarter to half second in use), so a power cut can cost the open segment and no more; `INGEST_SPOOL_FSYNC=always` fsyncs every write. Not covered: lines accepted in the same event-loop turn as the kill. `off` returns to the old behaviour. `SYSLOG_FAST_LANE=true` runs without the journal unless this is set to `on`. |
| `SYSLOG_TENANT_EPS_LIMIT` | `100000` | The most syslog events one tenant may have processed in a second, so one tenant's misconfigured source cannot starve the others. With the journal on, the tail over the cap is held and stored when the retry runs (`tenantRateDeferred`); without it the tail is dropped and counted. `0` disables the cap. |
| `INGEST_JOURNAL_MAX_DISK_MB` | `2048` | Disk each journal may use, per worker. Past it, new events are **not journaled** (they are still processed, and the node says so in its log and in the writer's `journalUnjournaled` count) until earlier ones are stored. Nothing already journaled is deleted to make room. |
| `SYSLOG_JOURNAL_RETRY_MS` | `60000` | How long a journaled syslog line may stay unprocessed before it is tried again (a shed batch, a failed lookup, a line over its source's rate cap). The wait doubles, up to 10 minutes, while lines keep coming back. |
| `SYSLOG_EARLY_INTAKE` | `on` | Opens the UDP syslog port at the top of the process — before the schema is checked, and with `CLUSTER_WORKERS` > 1 before any worker exists — and keeps what arrives in memory until the listener starts, which is then given the same socket. `off` binds the port when the listener starts instead; every datagram sent before that is refused by the kernel. Only the primary process does this. |
| `SYSLOG_EARLY_INTAKE_MAX` | `250000` | How many datagrams the early socket keeps (and never more than 256 MB). Beyond that they are counted and not kept, so a start that never completes cannot exhaust memory. |
| `SYSLOG_FD_STORE` | `on` | Under systemd, hands the bound UDP syslog socket to the service manager to keep across a restart (the unit written by `install.sh` sets `FileDescriptorStoreMax=` and `NotifyAccess=all`), and reads the kept socket at the next start instead of binding. Datagrams sent while no process is running wait in that socket's queue, up to its receive buffer. Needs systemd 254 or later and `SYSLOG_EARLY_INTAKE` on; without either, or outside systemd, nothing is kept and a restart closes the port for a moment. `off` never stores the socket and removes one that was stored. |
| `NOTIFY_SOCKET` | set by systemd | Not a setting to put in `.env`. systemd sets it for a unit with `NotifyAccess=`; the server reads it to know there is a service manager to give the syslog socket to (`SYSLOG_FD_STORE`). The same goes for `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES`, with which systemd hands the kept socket back. |
| `RULES_CHANGE_LOG` | `on` | Database triggers on the rule table record, per tenant, every statement that really changes a rule — not a rule's trigger count going up when it fires, and not a statement that writes a rule back as it already was. Each worker's rule-cache check reads that record: nothing recorded, nothing re-read; something recorded, only the named tenants' rules are re-read. Every tenant's rules are read at start, when how rules propagate between tenants changes, and every 30 minutes regardless (the record is trimmed to its last hour then); the log line `[Rules] reading every tenant's rules: …` says why when it happens otherwise. `off` removes nothing but stops the triggers being installed and read; the cache then goes by the rule count and newest timestamp and every tenant's rules are re-read whenever those move. |
| `RULE_SEED_TENANT_BATCH` | `5` | How many tenants the shipped-rule seeder brings up to date at a time (1 to 50). Each batch is written and marked done before the next begins, so a restart part-way keeps what was finished, and tenants that have no rules at all go first. Larger batches finish sooner and hold more rows in memory at once. |
| `SYSLOG_LISTEN_RETRY_MS` | `2000` | First wait before a syslog listener (UDP or TCP) that failed to bind is tried again. Doubles to 10 s and continues for as long as the process runs. While one is closed, `exsiem_syslog_listeners_down` is above zero and Log Ingestion reads degraded. |
| `EXSIEM_SPOOL_OWNER` | *(unset)* | A name for this server instance, stable for as long as the instance is — set it when **several instances share one spool volume**. The Helm chart sets it to the pod name; a single host, Compose, and a bare-metal cluster (each node on its own disk) leave it unset and nothing changes for them. With it, the spool lives in `INGEST_SPOOL_DIR/owners/<owner>/w<N>` instead of `INGEST_SPOOL_DIR/w<N>`. Without it, replicas on a shared volume all opened the same `w0`, and two of them replayed and delivered the same events. An instance that is gone leaves its directory to be adopted: each owner renews a lease file, and once a lease is older than `EXSIEM_SPOOL_LEASE_TTL_SEC` a running instance claims that directory (an atomic rename — exactly one instance gets it) and replays its segments. Adoption never evicts: segments that do not fit under `INGEST_SPOOL_MAX_DISK_MB` stay on disk where they are and are taken as the spool drains. A backlog written before owners existed (`INGEST_SPOOL_DIR/w<N>`) is adopted once nothing in it has changed for 10 minutes. Delivery across an adoption is at-least-once. |
| `EXSIEM_SPOOL_LEASE_TTL_SEC` | `60` | How long an instance's spool lease may go unrenewed before another instance adopts its backlog (it is renewed four times per period). Only read when `EXSIEM_SPOOL_OWNER` is set. Minimum 10. |

### The ingest ledger

One row per tenant, source and hour: received, filtered (by which filter), accepted, stored, spooled, replayed, dropped. Shown on **Log Sources → Stored & Dropped** and served by `GET /api/assurance/ledger`.

| Variable | Default | What it does |
|---|---|---|
| `INGEST_LEDGER` | `on` | `off` stops the counting. Nothing else depends on it. |
| `INGEST_LEDGER_FLUSH_MS` | `30000` | How often each worker adds its counts to the table (minimum 1000). A killed process loses the counts since its last flush — not the logs. |
| `INGEST_LEDGER_RETENTION_DAYS` | `35` | Hours older than this are deleted. |

### Source clocks

| Variable | Default | What it does |
|---|---|---|
| `SOURCE_CLOCK_WATCH` | `on` | Compares each source's event times with arrival and reports a clock that is ahead, in the wrong timezone or steadily behind. `off` stops it, and with it any correction applied from the clocks card. Timestamps are not rewritten unless an administrator applies a source's measured correction there. |
| `SOURCE_CLOCK_FLUSH_MS` | `60000` | How often each worker writes its readings (minimum 1000). |

### Replaying a new rule over the past

| Variable | Default | What it does |
|---|---|---|
| `RULE_RETRO` | `on` | A rule that is created, enabled or has its logic changed is replayed over stored logs, and one alert is raised if it would have fired. `off` stops it. |
| `RULE_RETRO_DAYS` | `14` | How far back, 1–90 days. |
| `RULE_RETRO_DELAY_MS` | `5000` | Wait after the change before replaying, so several quick edits replay once. |

### Alert seals

| Variable | Default | What it does |
|---|---|---|
| `ALERT_SEAL` | `on` when `FIELD_ENCRYPTION_KEY` or `SESSION_SECRET` is set | Signs and chains the record of what each alert said at creation. `off` stops the signing; the creation record is still kept. |
| `ALERT_SEAL_INTERVAL_MS` | `10000` | The fallback timer (minimum 1000). An alert's record is normally signed as its insert commits — the trigger notifies and one process per node, listening on a connection of its own, signs then (about 15 ms). The timer signs whatever was written while nothing was listening, so that is the longest a record can stay unsigned. |

## What a planned stop writes down

A SIGTERM is not an exceptional event: it is what `exsiem-update` does on every
upgrade, what a redeploy does, and what the heap guard does when it recycles a
worker. Several hot paths coalesce in memory and write on a timer — one row-lock
per request does not scale — so the graceful shutdown drains them, in the order
they depend on, before the process exits:

1. the OTLP/HEC/webhook alert batch, **awaited** (bounded by each destination's
   `timeoutMs`), because `stopOtlpExporter()` is synchronous and its own flush
   could only be fire-and-forget;
2. acknowledged ingest lanes, flushed and then spilled to the durable spool
   above — the one case that exits **unclean** if anything is still unwritten;
3. AI enrichment verdicts (while ClickHouse is still reachable) and IOC hit counts;
4. log→offense evidence links that the write-order race deferred. These need
   their logs committed, which is why they come after the flush in (2) rather
   than before it;
5. the API-key usage window, so a key that was in use does not look unused;
6. the count of notifications the per-tenant rate cap suppressed, so a storm that
   ended is still reported;
7. **last, the pending durable audit rows.** `auditLog()` registers its write
   synchronously and never awaits it, so the row for an export, a lockdown, a
   retention change or a deleted user lands a few milliseconds after the
   response. A stop inside those milliseconds used to leave the event in the
   rotating log file and **missing from `security_audit_events`** — the table the
   audit UI and every compliance query read. It is drained last because every
   step above it can still raise an audit event.

A hard-exit timer (30 s) sits over the whole sequence, so a drain that cannot
finish delays a restart rather than preventing it. An **unclean** exit (SIGKILL,
power loss) is a different case: the ingest tail is still spilled synchronously
by the fatal handler, but one window of the coalesced telemetry in (5) and (6)
is lost by design.

`tests/shutdown-drains-in-memory-state.test.ts` holds this list, its order, and a
check that a newly added coalescer is either drained here or carries a stated
reason why it needs no drain.

| Variable | Default | Description |
|---|---|---|
| `API_KEY_USAGE_FLUSH_MS` | `5000` | How long API-key usage telemetry (`usage_count`, `last_used_at`, last IP and user agent) is coalesced per key before one `UPDATE` carries the window's sum and its latest values. A single-event shipper that cannot batch (a PAN-OS HTTP server profile is the canonical case) otherwise takes hundreds of row locks a second on one `api_keys` row to say "used again". `0` restores a write per use. The window is drained on a planned stop, so only an unclean exit can lose one. |

## Deception

| Variable | Default | Description |
|---|---|---|
| `DECEPTION_ALERTS_PER_MINUTE` | `30` | Per-tenant budget of individual decoy-hit alerts per minute. The (source, trap) dedup alone is defeated by a rotating source pool; past the budget the hits are still served, counted and visible in deception stats, and one "alert storm" alert is raised per window instead of one alert per address. |

## SOAR Containment Guardrails

| Variable | Default | Description |
|---|---|---|
| `SOAR_PROTECTED_TARGETS` | *(unset)* | Comma-separated hostnames, IP addresses and usernames that `isolate_host`, `block_ip` and `disable_user` refuse to act on, in addition to the built-in refusals: the SIEM host itself and ExSIEM admin/superadmin accounts. These are absolute — nobody can approve past them. Assets marked **critical** in the asset inventory, and anything on the tenant's **Protected assets** list (Response page; no variable needed), are *held* instead: the action does not run until a second person approves it there. A refusal or hold is logged with its reason and the step reports `refused: …` rather than a containment that never happened. Host targets must be an IP address or an RFC-1123 hostname before any EDR query is built; user targets are limited to principal characters. |

An effected `block_ip` or `isolate_host` whose step authored a `duration` ("2h", "24h", "30d") now records a row in `containment_leases`, and a leader-gated sweep lifts it with the reverse effector every 60 seconds. Previously no effector accepted a TTL, so the engine echoed `duration` as unenforceable and every automated containment was permanent until a human lifted it. A lift that cannot run (no connector, host offline) records its reason and is retried up to five times; `disable_user` has no automated re-enable and is closed out for a human. Setting the duration to `permanent`, `indefinite` or leaving it unset holds the containment as before.

Shipped playbooks that contain a containment step (`isolate_host`, `block_ip`, `disable_user`, `run_script`, `rate_limit`) are seeded with **`requiresApproval` on**. An approval binds the step set it was granted for: a playbook edited between queue and approval is refused at resume. Approving a playbook that runs scripts, and loosening the approval / enablement / trigger settings on one, require an admin.

## Housekeeping

| Variable | Default | Description |
|---|---|---|
| `DELETION_ARCHIVE_RETENTION_DAYS` | `90` | Deleted offenses and cases sit in a restorable archive (`offense_deletions`, `case_deletions`) together with the attachment objects they reference. Archive rows older than this are purged each retention cycle **and the objects are deleted**, so "deleted" evidence is actually gone once the restore window closes. |
| `TABLE_RECLAIM` | `auto` | Retention deletes old logs; PostgreSQL does not return the disk, and a search that cannot use an index reads the whole file, empty pages included. Every ten minutes one worker per node checks each table over 1 GB: one whose rows account for under 40% of its main file is reported in **System Health → Storage: space left behind by deleted logs**. `auto` also rewrites it compactly (`VACUUM FULL` — no rows are deleted) when its live rows are 5 GB or less **and** either nothing has been written to it since the last check or it is 02:00–05:00 server time. The lock is taken only if free within 5 seconds and the rewrite is cancelled at 15 minutes; a rewrite that does not finish leaves the table unchanged. Logs arriving during the lock wait in the ingest spool, so `auto` never rewrites when `INGEST_SPOOL_ENABLED` is off. Larger tables are reported with the command for a maintenance window. `advise` reports and never rewrites; `off` does neither. |
| `DB_DISK_PATH` | *(found automatically)* | **System Health → Capacity: when the database's disk fills** divides the free space on the disk PostgreSQL writes to by the database's measured growth, warns when that is under 30 days and is critical under 7 (or under 5% / 1 GB free at any rate). With PostgreSQL on this host the disk is found from `data_directory`, or `/var/lib/postgresql` / `/var/lib/pgsql`. Set this to the path when that fails, or when a remote database's volume is mounted here. With PostgreSQL on another host and no path given, the check says it cannot see the disk rather than report this host's free space as the database's. |
| `AGENT_ACTIVITY_RETENTION_DAYS` | `30` | `agent_activity` rows older than this are pruned each retention cycle. |
| `AGENT_ACTIVITY_VERBOSE` | `false` | Write an `agent_activity` row per heartbeat and per log upload (≈19k rows per agent per day at the default cadences). Off by default: `agents.last_seen` carries liveness and the table keeps registrations, certificate events and failures. |

## Prometheus Metrics

| Variable | Default | Description |
|---|---|---|
| `METRICS_ENABLED` | `false` | Exposes `/metrics` and `/api/metrics/prometheus` in Prometheus text format (`server/routes/metrics.ts`) — the ingest SLO (`exsiem_ingest_dropped_total`), queue/spool depth, EPS, drain rate, capacity state, and more. Off by default: the endpoint 404s, absent. |
| `METRICS_TOKEN` | *(none)* | Bearer token scrapers must present (`Authorization: Bearer <token>`, constant-time compared). Enabling metrics with no token serves all of the above, unauthenticated, to anyone who can reach this port — `enforceStartupSecurity()` refuses to start in production unless this is set or `METRICS_ALLOW_UNAUTHENTICATED=true` names the exposure as deliberate. |
| `METRICS_ALLOW_UNAUTHENTICATED` | `false` | Explicit, named opt-out of the `METRICS_TOKEN` requirement above — set `true` only when `/metrics` is reachable solely from a network segment with its own access control (e.g. a cluster-internal Prometheus scrape). |

## File Watch Sources

| Variable | Default | Description |
|---|---|---|
| `FILE_WATCH_ALLOWED_ROOTS` | `/var/log` | Colon-separated directories a `file_watch` log source may tail. Paths are resolved (symlinks followed) and re-checked before every open. `*` allows any path. |

Whatever the roots say, ExSIEM's **own** log directory (`/var/log/exsiem`,
`./logs`, or `EXSIEM_LOG_DIR`) is never tailable. The audit and security logs
there are process-wide — every tenant's events in one file — so a tenant admin
creating a source under it would index every other tenant's audit trail into
their own search. Read your own audit events through the audit API instead.

## Storage Directories

| Variable | Default | Description |
|---|---|---|
| `BACKUP_DIR` | `/var/lib/exsiem/backups` | Where database backups are written. Checked at boot: exists, writable by the service user, not world-accessible, owned by the running uid. |
| `COLD_STORAGE_PATH` | `/var/lib/exsiem/cold` | Cold-tier export destination. Checked at boot the same way. Both checks warn loudly and never block startup — an install that does neither must still serve. |
| `COLD_EXPORT_DIR` | *(unset)* | Older name for `COLD_STORAGE_PATH`; honoured when that is unset. |
| `COLD_REMOTE_MAX_OBJECT_BYTES` | `268435456` (256 MB) | Largest remote cold object a search will fetch, checked against the object's recorded size before the download and against the streamed bytes during it. A larger object is counted as skipped-over-cap and the answer is flagged partial, rather than an unbounded body being pulled into memory. |
| `RETENTION_TENANT_CAP` | `5000` | Upper bound on the tenants one hourly retention or rule-seeding pass sweeps (floor `100`), read per cycle. |
| `EXSIEM_SUPPORT_DIR` | the invoking user's Downloads | Where `./logs_collect` writes support bundles. Unset, they go to `~/Downloads` — under `sudo`, `$SUDO_USER`'s rather than root's, chowned back to them — resolved through `$XDG_DOWNLOAD_DIR` / `~/.config/user-dirs.dirs` for a desktop that moved or localised the directory. Set this for a fleet that collects bundles somewhere central. Either way `--out=` overrides a single run, and a host with no usable home falls back to the log directory and says why on stdout. |

A from-source install does not create either directory for the service user. The
cold-tier check exists because an unusable path otherwise surfaces as `EACCES`
inside a scheduled lifecycle run, days after go-live, on the job whose whole
purpose is moving data off the hot tier.

**Local storage buckets** (Storage Settings → Add Bucket → Local) live in the
tenant's own storage area, `$COLD_STORAGE_PATH/tenants/<tenant id>`. A blank
directory becomes `$COLD_STORAGE_PATH/tenants/<tenant id>/<bucket name>`
(`-2`, `-3`… if that name is taken — two buckets never share a directory). A
directory you type must lie **inside that area**: on a shared (MSSP) server the
directory is not one tenant's to choose, so another tenant's directory, the rest
of the cold-storage root, any other path on the host, a path with `..`, and a
symbolic link inside the area that leads out of it are all refused with `400`.
This holds for superadmins too — to put local buckets on another disk, move the
whole cold-storage root there (`COLD_STORAGE_PATH`, and `ReadWritePaths` in
`exsiem.service` on an install made by `install.sh`, whose service runs under
systemd with `ProtectSystem=strict`). Saving writes a probe file there first,
and a directory the service cannot use is refused with the reason. System
directories (`/etc`, `/usr`, `/tmp`, …) are refused whatever the permissions.

The same rule is applied every time a local bucket is **used**, so a bucket
saved before it existed — including one made with a blank directory, which used
to become `$COLD_STORAGE_PATH/buckets/<bucket name>` — or restored from a dump,
that points outside its tenant's area is never written to, read from or deleted
in. What you see: Storage Settings shows the bucket as failed with the reason,
and **Test** reports it without touching the directory; the tiering job logs
`Local storage bucket "<name>" points at <dir>, which is not inside its tenant's
storage area …` and leaves the rows it could not export on the hot tier; a
search over cold data skips that bucket's objects and is marked partial. To
bring such a bucket back, move its directory into the area and point the bucket
at the new location — move first, then edit, because saving probes the
directory:

```bash
sudo -u exsiem mkdir -p /var/lib/exsiem/cold/tenants/<tenant id>
sudo mv /var/lib/exsiem/cold/buckets/<bucket dir> /var/lib/exsiem/cold/tenants/<tenant id>/
# then Storage Settings → edit the bucket → Directory: /var/lib/exsiem/cold/tenants/<tenant id>/<bucket dir>
```

Nothing is moved automatically: which tenant a directory belongs to is exactly
the question the old rule never asked, so ExSIEM does not guess.

## Request Filtering

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_BLOCK_SQLI_PATTERNS` | `false` | Reject any request whose query string or body contains a SQL-injection signature (`UNION SELECT`, `xp_cmdshell`, SQL comments, …) with HTTP 400. **Off by default, deliberately.** On a SIEM those strings are the evidence: an analyst searching for the payload they are investigating, or a detection rule being tested against the log line that triggered it. ExSIEM's own database access is parameterized, so the block protected nothing and cost the analyst their search. The match is still detected and logged as telemetry either way. Turn it on only if these routes front something that is not parameterized. |

---

## Multi-Node Cluster

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_MODE` | `standalone` | `standalone`, `manager` or `ingest`. An ingest node runs the collectors and forwards to the manager at `EXSIEM_MANAGER_URL`; it is also the only mode that accepts a cluster-key-authenticated update push (`POST /api/system/update`) — a manager takes updates from a superadmin session only. The layout is in [HA_AND_RECOVERY.md](HA_AND_RECOVERY.md). |
| `EXSIEM_MANAGER_URL` | *(unset)* | The manager's base URL as an ingest node reaches it (`http://192.168.1.10:5000`; a trailing slash is ignored). Where the ingest forwarder delivers events. Its host also counts as one of the SIEM's own addresses, which a SOAR firewall block action refuses to target. |
| `MANAGER_IP` | *(unset)* | The manager's address, reported by `GET /api/cluster/status` (superadmin) and counted among the SIEM's own addresses for the same firewall safety check. |
| `EXSIEM_NODE_NAME` | *(hostname)* | This node's label in capacity-monitor scale-out webhooks and in the ingest forwarder's identity. |
| `CLUSTER_KEY` | *(unset)* | Shared secret an ingest node presents (`X-Cluster-Key`) to the manager for node-to-node calls, and that a manager's cluster update presents to each ingest node. Compared in constant time. Set the same value on every node; a node-to-node request must additionally satisfy the cluster mTLS policy (`EXSIEM_CLUSTER_MTLS`). |
| `CLUSTER_LEADER_ELECTION` | `false` | Elect ONE node (Postgres advisory lock) to run the singleton engines — UEBA, alert stitching, storage tiering, the SOAR scheduler, partition/rollup refreshers. Leave off on a single node. **Set `true` on every node of a multi-node deployment**: without it each node runs every scheduled engine once per node, so a scheduled playbook can fire on each of them (only `maxConcurrentExecutions` and the cooldown then stand between a two-node cluster and a double-fired containment). Leadership is released and re-elected when the leader stops. Per-node engines (ingest drain, capacity monitor) stay per-node either way. |
| `EXSIEM_CLUSTER_PRIVATE_CIDRS` | *(unset)* | Comma-separated private CIDRs (`10.0.0.0/8,192.168.0.0/16,fd00::/8`) the outbound-URL guard re-permits for cluster calls — polling and updating peers on a private network, which the guard otherwise rejects. Cloud-metadata ranges are never re-permitted. |

## Cross-tenant sweep (Log Search)

A sweep runs one Log Search query over a chosen set of tenants (Tenant Scope →
*Choose tenants…*). **The rule: 20 tenants per sweep per data node — a single
all-in-one box sweeps 20, and each added data node adds 20.**

What counts today, one unit each:

- **this server;**
- **each node registered with the manager whose type serves data** (`database`,
  `data`, `clickhouse`, `search`) **and that is online with a heartbeat in the
  last 90 seconds;**
- **ClickHouse** when `CLICKHOUSE_URL` is configured — one unit, not one per
  ClickHouse node: the app reads it through one URL into a table that is not
  `Distributed`, so a sweep does not fan out across ClickHouse replicas. A
  ClickHouse host that is also registered as a node counts once.

What does not count:

- an `ingest` or `manager` node — ingest nodes forward logs and serve no searches;
- a node that is offline, revoked, or has not heartbeated in 90 seconds;
- **a read replica (`DATABASE_REPLICA_URL`) — it relieves dashboards and reports,
  but does not raise the sweep limit, because searches read the primary;**
- a host set up with `install.sh --mode database` that nobody registered. That
  mode installs PostgreSQL alone and runs no ExSIEM process, so nothing
  registers or heartbeats the host for you: register it yourself (`POST
  /api/cluster/nodes/register` with `nodeType: "database"` and `X-Cluster-Key`,
  then `POST /api/cluster/nodes/heartbeat` with the returned `x-node-id` /
  `x-node-secret` at least every 90 seconds — see [API.md](API.md)), or set
  `SWEEP_MAX_TENANTS` to what your hardware carries.

The registered-node count is re-read at most every 30 seconds.

The tenant picker shows the limit and how it was computed (`20 per data node × 2:
this server + 1 database node`), read from `GET /api/logs/sweep-capacity`; a
sweep over it is refused with a `400` (`code: "SWEEP_TENANT_LIMIT"`) saying the
same and how to raise it. The tenants' searches run a few at a time, never all at
once, and the sweep stops starting new ones when its time budget runs out: those
tenants come back by name as *not searched — time budget reached* (a partial
result, never a zero and never a `504`), and the page offers **Search the
remaining N tenants**.

| Variable | Default | Description |
|---|---|---|
| `SWEEP_TENANTS_PER_NODE` | `20` | Tenants one sweep may name per capacity unit. The limit is this × the units above. |
| `SWEEP_MAX_TENANTS` | *(computed)* | Replaces the computed limit outright, for an operator who knows their hardware — higher or lower. The picker and the refusal then say the limit comes from this setting, and what the computed one would be. |
| `SWEEP_CONCURRENCY` | *(computed)* | How many tenants' searches one sweep runs at once. Computed: a quarter of this worker's main database pool per capacity unit (at least 2), never more than half that pool and never more than `EXQL_MAX_INFLIGHT_PER_WORKER` — one tenant's search can hold two connections at once, and every other request on the worker shares the pool. A single box with the default pool (50) runs 12; a box with data nodes added runs 16. Set explicitly, it is clamped to the pool size. A tenant search abandoned at the time budget still counts against the next sweep's concurrency until it ends. |
| `SWEEP_TIME_BUDGET_MS` | `90000` | After this long no new tenant search starts; one already running gets a tenth of the budget more (at most 20 s) to finish. Sized under the tightest timeout in front of the request: the Log Search page's own request gives up at **120 s**, install.sh's nginx at 300 s, the Compose nginx at 300 s for this route (`deploy/nginx.conf`). Raise it past ~105 s and the page will abandon a sweep before the server answers; if you put your own proxy in front, its read timeout must exceed this plus the grace. |

## Storage disk tiers

Designate the physical disks a data node uses per storage tier, ranked by IOPS:
fastest (NVMe) → HOT, mid (SSD) → WARM, slowest → COLD. Implemented with
PostgreSQL tablespaces on each disk's mount, so it needs a partitioned
`security_logs` and a database role that can `CREATE TABLESPACE`. Off by
default — leave it unset unless tiered disks are provisioned. Disks are
designated through `POST /api/storage/disk-tiers/designate` (admin);
`COLD_STORAGE_PATH` still names the cold disk for object/local archives.

| Variable | Default | Description |
|---|---|---|
| `STORAGE_DISK_TIERS_ENABLED` | *(off)* | `true` turns the tablespace-based tiering on. |
| `STORAGE_DISK_TIERS_HOT_DAYS` | `2` | Days a daily partition stays on the hot disk before it ages to warm (floor `1`). |

## Cold-tier encryption at rest

AES-256-GCM applied to Parquet/NDJSON cold files. Required when any
`log_storage_buckets.encryptionEnabled` is `true`. Generate the key with
`openssl rand -hex 32`; its strength is checked at boot like the other master
keys (see [Required Variables](#required-variables)).

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_COLD_MASTER_KEY` | *(unset)* | The 64-hex-character master key, given inline. |
| `EXSIEM_COLD_MASTER_KEY_FILE` | *(unset)* | A file holding the key instead, read once at boot (`/etc/exsiem/cold-master.key`). | Until 2026-11-21 this setting did not work in the built server: the file was read with `require()`, which an ES-module bundle does not have, so a deployment configured with only the file had no key and encrypted cold buckets refused to write. `tests/no-bare-require-in-es-modules.test.ts` now loads the key from a real bundle under plain node.
| `EXSIEM_COLD_MASTER_KEY_RING` | *(unset)* | Retired keys after a rotation, as JSON `{"<keyId>":"<64 hex>", …}`: objects written under an older key stay readable (the reader tries the primary, then each of these). Losing an entry loses every object written under it — `exsiem-recovery` carries this value with `.env` and its restore decrypts every local cold object to prove the ring is complete. |
| `EXSIEM_COLD_MASTER_KEY_ID` | *(a fingerprint of the key)* | The name stored with each envelope-encrypted object for the key that wrapped it. Unset, it is `kek-` plus the first 12 hex of the key's SHA-256. The reader does not depend on it: an object is read with the key of that name if the ring has one, and otherwise with whichever ring key unwraps it (AES-GCM authenticates the unwrap, so a wrong key fails cleanly) — a retired key may be filed in the ring under any name. |
| `EXSIEM_COLD_ENVELOPE_ENCRYPTION` | `false` | `true` makes the cold writer use **envelope** encryption: every object gets its own random data key, and only that small key is encrypted with the master key. A key rotation then re-wraps the data keys (`tools/exsiem-cold-rekey.ts`, below) instead of re-encrypting every archived file. Objects already written keep the scheme they were written with — the reader follows each object's recorded algorithm, so turning this on or off never makes an object unreadable. |

### Cold-tier key rotation

1. Generate the new key (`openssl rand -hex 32`). Move the **old** key into
   `EXSIEM_COLD_MASTER_KEY_RING` (`{"old-2026":"<old 64 hex>"}`, any name) and set the new one as
   `EXSIEM_COLD_MASTER_KEY`. Restart. New objects use the new key; old ones still read through the ring.
2. With `EXSIEM_COLD_ENVELOPE_ENCRYPTION=true` objects, re-wrap their data keys to the new key — on the
   server, with its environment:

   ```
   sudo -u exsiem env $(cat /etc/exsiem/exsiem.env | xargs) npx tsx tools/exsiem-cold-rekey.ts [--tenant <id>]
   ```

   Only the key metadata in `log_object_references` changes; no archived file is read or rewritten. It is
   idempotent and walks every object not yet on the new key. Exit code 2 means some could not be
   re-wrapped (each is logged): keep the old key in the ring and find out why before going on.
3. Objects written **without** envelope encryption (the default) are encrypted with the master key itself
   and cannot be re-wrapped: the old key must stay in the ring for as long as those objects are retained.
4. Only when step 2 reports `0 failed` and no non-envelope object written under the old key remains may
   the old key leave the ring. Losing a ring key loses every object that still needs it.

## Dashboard Rollups

The dashboard reads pre-aggregated hourly counts rather than scanning raw logs. A
background refresher keeps a trailing window current; a second one maintains the
HyperLogLog sketches behind the *distinct users / distinct IPs* tiles.

| Variable | Default | Description |
|---|---|---|
| `ROLLUP_REFRESHER` | `true` | Set to `false` to stop the hourly-count refresher. The dashboard then shows whatever the last pass left behind. |
| `ROLLUP_REFRESH_MS` | `60000` | How often (ms) the trailing window is recomputed. |
| `ROLLUP_REAGG_HOURS` | `2` | Size of the trailing window, in hours. Widen it if events arrive late enough that a 2-hour window closes before they land. |
| `DISTINCT_ROLLUP_REFRESHER` | `true` | Same switch for the distinct-count (HyperLogLog) refresher. |
| `DISTINCT_ROLLUP_REFRESH_MS` | `60000` | Refresh interval (ms) for the distinct-count rollups. |
| `DISTINCT_ROLLUP_MAX_CELLS` | `5000` (floor `100`) | Cap on how many aggregation cells one refresh pass holds in memory. **Only applies to the JavaScript fallback**, used when the Postgres `hll` extension is not installed; with the extension the aggregation happens in the database and no cap is needed. A cell is one `(tenant, hour, source, level, category)` combination and costs up to 32 KB once both of its sketches exist, so the default bounds a pass at roughly 160 MB. Past the cap the pass stops adding *new* cells — the ones it already has stay accurate — and logs a warning naming how many were dropped. Raise it if that warning appears on a wide estate; the alternative is a worker that grows until it is killed. |

---

## Agent Manifest Signing

| Variable | Default | Description |
|---|---|---|
| `AGENT_MANIFEST_SIGNING_KEY` | *(unset → a key **derived** from `FIELD_ENCRYPTION_KEY`)* | HMAC key for the agent self-upgrade manifest (`GET /api/agents/version`) and the sidecar add-ons manifest. This is the value an agent needs as its `UPDATE_VERIFY_TOKEN` to verify an upgrade before installing it, so it is the **one server secret that is meant to leave the server**. Set it (`openssl rand -hex 32`) rather than handing agents `FIELD_ENCRYPTION_KEY`, which is also the at-rest encryption master key, the audit-seal key and the active-response signing key. When unset the server signs with an HKDF-derived verify-only key (label `exsiem-agent-manifest-v1`) — **never the master itself** — logs a warning at the first signature, and a superadmin can read the value agents need from `GET /api/agents/manifest-key`. Agents that were handed `FIELD_ENCRYPTION_KEY` under the old fallback stop verifying: set a fresh dedicated key and re-issue their token. Agents refuse unsigned upgrades by default; see `agent/README.md` → *Signed self-upgrade*. |
| `AGENT_SIGNING_SEED` | *(unset → derived from `FIELD_ENCRYPTION_KEY`, else `SESSION_SECRET`)* | Input keying material for the server's Ed25519 **agent signing key** — the key agents pin as `serverSigningKey` and verify every upgrade manifest, add-on manifest and action against. When set, the key is derived from this value (HKDF, label `exsiem-agent-signing-ed25519-v1`) instead of the master secret, so it can be rotated — or left alone — independently of `FIELD_ENCRYPTION_KEY`. Any long random string (`openssl rand -hex 32`); every manager in a cluster must share it; it never leaves the server. Changing it **is** a key rotation: pair it with `AGENT_SIGNING_PREVIOUS_SEED` for the window, or every pinned agent refuses the new key. |
| `AGENT_SIGNING_PREVIOUS_SEED` | *(unset)* | The value the **previous** signing key was derived from — the previous `AGENT_SIGNING_SEED`, or, when no seed was set, the master secret (`FIELD_ENCRYPTION_KEY` else `SESSION_SECRET`) that was in force. While set and deriving a different key than the current one, the server is in a **rotation window**: the key descriptor it hands agents (`GET /api/agents/signing-key`, the register/heartbeat responses) carries `continuity: { previousKeyId, signature }` — the previous private key's signature over the new key — and an agent pinning the previous key verifies it with the key it already trusts and rotates its pin on its next register/heartbeat (`agent-health` event `signing-key-rotated` with `previousKeyId` and `keyId`). Agents that ignore `continuity` behave as before. **Runbook:** set `AGENT_SIGNING_SEED` to the new seed and `AGENT_SIGNING_PREVIOUS_SEED` to the value the current key was derived from, then restart; watch Events (source `agent-health`, `signing-key-rotated`) until every agent has reported the new key id — any `signing-key-mismatch` tamper event names one that could not; then remove `AGENT_SIGNING_PREVIOUS_SEED` and restart. The server logs once, at derivation, that it is in a rotation window. An agent that missed the whole window (still pinning a key two rotations back) refuses the new key as before — edit `serverSigningKey` in its `agent-config.json` or reinstall it. Neither private key is ever exported. |

**Agent signing key (Ed25519).** Every upgrade manifest, add-on manifest and active-response action is also signed with an Ed25519 key the server derives from `FIELD_ENCRYPTION_KEY` (else `SESSION_SECRET`) under the label `exsiem-agent-signing-ed25519-v1`; only the public half leaves the server (`GET /api/agents/signing-key`, the register/heartbeat responses, `GET /api/agents/manifest-key`, and every generated installer's `serverSigningKey`). No setting is required; a cluster sharing the master secret shares the key. Set `AGENT_SIGNING_SEED` to derive it from a value of its own instead, and `AGENT_SIGNING_PREVIOUS_SEED` for the rotation window in which pinned agents rotate to the new key on their own (the two rows above); without a window, agents re-pin by hand (edit `serverSigningKey` in `agent-config.json` or reinstall). `AGENT_MANIFEST_SIGNING_KEY` / `UPDATE_VERIFY_TOKEN` remain an optional additional HMAC check.

---

## Agent Fleet Enrollment

Set on the **endpoint**, not on the server. These are the credential the agent
presents at startup; exactly one of the two is required.

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_API_KEY` | *(unset)* | This agent's **own** unique key. What the per-agent installer bakes in. Mutually exclusive with `EXSIEM_ENROLL_TOKEN`. |
| `EXSIEM_ENROLL_TOKEN` | *(unset)* | A **shared fleet enrollment token** (`exse_…`), for one artifact deployed to many machines. On first boot the agent calls `POST /api/agents/enroll`, receives its own unique key, writes that key to `agent-config.json` and **deletes the shared token from its config** — so the token is not left sitting on every endpoint it enrolled. Because the key is persisted, a restart never re-enrolls, which is what stops reboots from draining a token's `maxUses` or accumulating duplicate agent rows. Enrolment under a hostname that an agent of the tenant already holds (online or not, until an administrator revokes or removes it) is refused with 409 `hostname_in_use`; the agent logs what to do and asks again every 5 minutes, so a reinstalled host enrols once its old agent is retired (README → *Deploying to a fleet*). Mutually exclusive with `EXSIEM_API_KEY`. |

Tokens are minted server-side (`POST /api/agent-enrollment-tokens`, admin) and
only their SHA-256 is stored — the plaintext is shown once at creation and cannot
be read back. Each token is tenant-scoped, expiring (30 days by default, one year
maximum), optionally capped by `maxUses`, and revocable at any time. The tenant an
enrolling agent lands in is taken from the token row, never from the agent's
request.

Give a token a `defaultGroupId` so enrolled agents inherit that group's config
template. Without it they enroll with every capability off, which is valid but
means a fleet arrives silent.

## Collecting files from endpoints

An analyst could kill a process and never obtain the binary that started it.
Three actions on the Agents page close that, gated by the agent's
`enableActiveResponse`: **Collect File** (copies it here, changes nothing),
**Quarantine File** (moves it where it cannot execute, reversibly) and **Restore
File**. **Collect Diagnostics Bundle** returns the agent's own support bundle,
secrets redacted.

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_ARTIFACT_DIR` | `./agent-artifacts` | Where collected bytes are stored, on disk rather than in the database — a 200 MB core dump in a column takes the SIEM down with it. Per-tenant subdirectories, server-chosen filenames. |
| `EXSIEM_ARTIFACT_MAX_BYTES` | `67108864` (64 MB) | Hard ceiling on one upload. The body is cut off mid-flight when it exceeds this; buffering it and rejecting afterwards *is* the attack. |

Four things worth knowing:

- **A download is an opaque blob named by its sha256**, never the name it had on
  the endpoint. A collected artifact is frequently the malware itself, and
  `invoice.pdf.exe` is how a sample gets double-clicked by the person
  investigating it. Every download is audited.
- **The endpoint refuses to quarantine what the machine needs to boot**, and
  anything belonging to the agent. The server can check a path is well-formed;
  only the endpoint knows what is on it.
- **Quarantine is reversible** — hash and original path are recorded, with a
  sidecar on the endpoint so a restore works even if the server's record is lost.
  Restore never overwrites a file that now occupies the original path.
- **Deleting an agent deletes the artifacts it collected.** Download anything
  worth keeping first.

## Agents behind a corporate proxy

The agent had no proxy path at all: it connected straight to host and port. On a
network that forces egress through a proxy every request failed, and the symptom
was "the agent never checks in" — indistinguishable from a wrong URL, a dead
service, or a firewall.

It now follows the conventions everything else on the box already uses:

| Agent setting | What it does |
|---|---|
| `EXSIEM_PROXY` / `proxyUrl` | The proxy to use. Beats the environment. A bare `host:port` is accepted. |
| `HTTPS_PROXY`, `HTTP_PROXY` | Per-scheme, as usual — they are separate settings, and https and http reach a proxy in genuinely different ways. |
| `NO_PROXY` / `noProxy` | Hosts to reach directly. Beats both. |

Two details worth knowing:

- **https goes through a `CONNECT` tunnel**, so TLS is negotiated with your
  server, not with the proxy. Server verification, a pinned CA, a pinned
  fingerprint and client certificates all behave exactly as on a direct
  connection — the proxy is a pipe, not a party.
- **An `https://` proxy is spoken to over TLS** — for an `http://` server too,
  on port 443 unless the URL names another — so the request and the proxy's
  credentials never cross the network in cleartext. Only `http://` and
  `https://` proxy URLs are accepted; anything else (`socks5://…`) is refused
  before any credential is attached.
- **The setting is written into `agent-config.json` when the agent is
  installed.** A systemd unit or a Windows scheduled task starts with almost no
  environment, so an agent that only read `HTTPS_PROXY` at run time would work
  during the install and never again.

The startup banner prints where egress is going (`Egress : http://proxy:8080` or
`direct (no proxy)`), and the Windows installer's reachability check goes through
the same proxy — otherwise the check added to catch a broken install would have
become the thing that blocked a proxied one.

**On Windows, the proxy Windows is configured with is found for you.** The
scheduled task runs as SYSTEM, which has no Internet Explorer settings of its
own, so on a network where the proxy is the only way out the agent used to time
out while the browser beside it worked. `ExSIEMAgent.exe` now tries a direct
connection first; when that cannot reach the server it reads the machine's
WinHTTP proxy (`netsh winhttp set proxy`, read from the registry rather than
from `netsh`'s translated output) and then the installing user's Internet
Settings, honours their bypass lists, and writes the first proxy that reaches
the server into `agent-config.json` as `proxyUrl`. A proxy chosen by an
auto-config script (PAC/WPAD) cannot be evaluated by the installer; it says so
and asks for `ExSIEMAgent.exe --proxy http://<proxy>:<port>`, which also
overrides discovery outright.

## Updating agents from the console

An admin can press **Update agent** on the Agents page — one endpoint, a
selection, or every agent counted as outdated — and the agent upgrades itself on
its next command poll. The command travels the same audited channel as active
response (HMAC-signed, TTL'd, a mandatory reason, the outcome reported back) and
carries **no parameters**: no target version and no URL, so a console cannot aim
an agent's root-privileged self-replacement at anything this server did not sign.

Two agent settings govern it, and they answer different questions:

| Agent setting | Default | What it allows |
|---|---|---|
| `enableRemoteUpgrade` (env `ENABLE_REMOTE_UPGRADE`) | `true` | An admin pressing **Update agent**. Does **not** require `enableActiveResponse` — no fleet should have to arm its containment capability to be patched. |
| `enableAutoUpgrade` (env `ENABLE_AUTO_UPGRADE`) | `false` | The agent upgrading itself on a timer, unattended. |

A forced update skips the **timer**, never a **check**: the signed manifest, the
per-file sha256, the all-or-nothing swap and the rollback copy all still apply.
An agent with `enableRemoteUpgrade=false` reports the refusal rather than going
quiet, so an operator sees why it did not happen.

**Agents installed as `ExSIEMAgent.exe` upgrade their executable.** A single
executable carries the whole agent compiled inside it, so the `.js` runtime beside
it is never loaded — replacing those files would change nothing while looking
like a successful upgrade at every step. Such an agent requests
`GET /api/agents/version?kind=sea` and gets a signed manifest whose one file is
the executable, built by this server (below). Until that build exists the manifest
lists **no files** and the agent says so; `install.sh` and `exsiem-update` build
it, and `npm run agent:exe` builds it by hand.

For end-to-end authenticity — not just integrity — agents verify the manifest's
Ed25519 signature against the server public key they pin as `serverSigningKey`
(baked in by every generated installer, else pinned on first contact); see
*Agent signing key (Ed25519)* above. `AGENT_MANIFEST_SIGNING_KEY` on the server,
given to agents as `UPDATE_VERIFY_TOKEN`, is an optional extra HMAC check. An
agent with no key pinned yet refuses unsigned delivery unless the operator has
locally set `allowUnsignedUpgrade`.

## Agent query packs

A query pack is a recurring live query — "every 15 minutes, ask every agent in
the Servers group for its listening ports" — fanned out by the server on its
interval through the same signed per-agent query the broadcast creates, so the
agent runtime is unchanged and `enableLiveQuery` must be on for the targets.
The server keeps one snapshot per (pack, agent) of the last answer's row
identities and turns the **difference** between answers — a new listening port,
a new local user, a package that appeared, a service that stopped — into
security events (category `agent_query_pack`) through the same gate every
collector uses, so rules, searches and dashboards see them. An agent's first
answer is its baseline and emits nothing. Managed at `/api/agent-query-packs`
(see docs/API.md) and on the Agent Hub.

| Variable | Default | Description |
|---|---|---|
| `AGENT_QUERY_PACK_TICK_MS` | `30000` | How often the scheduler (one node of a cluster) looks for packs whose interval has elapsed. Minimum 5000. |
| `AGENT_QUERY_PACK_MAX_EVENTS` | `500` | Changes one answer may turn into events; beyond this the rest is counted and logged, not emitted. Minimum 10. |

## Realtime file integrity (agent)

File integrity was a periodic walk: list every watched file, hash each one,
compare, every `FIM_INTERVAL_SECS` (default 300). That is a five-minute window
in which a web shell can be dropped, used and deleted, leaving nothing behind
but a deletion — and on a large tree the walk is the agent's most expensive
loop, so shortening the interval is not the answer.

The agent now also **watches**. The operating system says which path changed,
the change is debounced, and the path goes through exactly the same per-file
processing the walk uses: one baseline, one event shape, one set of rules.

**The walk is not replaced.** It remains the reconciliation pass, and it is the
only thing that can report a deletion, catch what changed while the agent was
down, or recover what the kernel dropped under load. Realtime narrows the
window; the walk closes it.

| Variable | Default | Description |
|---|---|---|
| `ENABLE_FIM_REALTIME` | `true` | Watch the FIM paths as well as walking them. Requires `ENABLE_FIM`; turning FIM off takes realtime with it. |
| `FIM_DEBOUNCE_MS` | `1000` | How long a path must be quiet before it is processed. An editor writes a file three times in a second and a package manager rewrites a whole directory; without this each would be several events. |
| `FIM_MAX_WATCHED_DIRS` | `2000` | Upper bound on watched directories. A tree larger than this is watched partially and **says so** rather than silently covering a subset; the rest stays covered by the walk. |

Platform notes, all of them handled rather than assumed:

- Where the platform supports a **recursive** watch, one handle covers a tree.
  Where it does not, each directory is watched individually up to the cap, and
  `.git`, `node_modules`, `__pycache__` and similar churn directories are
  skipped — they consume the kernel's watch budget and produce nothing anyone
  reads.
- On Linux, watches are a finite kernel resource. Running out (`ENOSPC`) is
  reported with the setting to raise (`fs.inotify.max_user_watches`) and a note
  that the walk still covers everything, never as a crash.
- A watched **file** is watched through its directory, because editors replace
  files rather than writing them in place, which invalidates a watch on the
  inode but not on the directory entry.
- A path that does not exist yet is not an error: the walk picks it up when it
  appears.

## Agent resource budget

Only the agent's disk spool was capped. A file-integrity walk over a large tree
— hashing every watched file — an inventory enumerating every installed
package, and a configuration assessment all ran flat out. On a build server or
a database host that is a core pinned for a minute, and the first thing an
operator does about an agent that costs them a core is uninstall it.

| Variable | Default | Description |
|---|---|---|
| `AGENT_CPU_PERCENT` | `40` | Target duty cycle for the heavy scans, 1–100. The scan sleeps between work items when it is over target. `100` disables pacing. Measured against the CPU time the process **actually used**, so a loop waiting on disk or network is never slowed. Centrally pushable. |
| `AGENT_MAX_MEMORY_MB` | `512` | A heavy scan does not start when the agent's RSS is already over this. `0` disables the check. Centrally pushable. |
| `AGENT_NICENESS` | `0` | Lower the agent's scheduling priority (1–19). `0` leaves it alone. **Local only, never pushable**: a server that could deprioritise the agent could also delay its own alerts. Only lowering is possible without privilege, so a negative value is refused. A platform that rejects the call is logged and the agent carries on. |

Two things worth knowing:

- **Standing down beats being killed.** Over the memory budget the scan is
  skipped, not attempted. A file-integrity walk killed halfway leaves the
  baseline holding files it never re-saw, and the deletion sweep reports those
  as deletions — a page of phantom "file removed" events.
- **This is not a hard limit.** Node cannot bound its own CPU share, and a heap
  cap can only be set when the process starts. This is what the agent can
  enforce from inside itself; the duty cycle it reports is measured, not
  assumed.

## Linux journald and macOS unified log (agent)

The agent tails **files**. A host with rsyslog has the files to tail; Fedora,
RHEL and most minimal cloud images do not, so the agent logged "Custom log path
not found" once at boot and then shipped no operating-system logs at all —
sshd accepting and refusing logins, sudo granting root, systemd restarting
units, none of it. macOS collected nothing general either.

`exsiem-oslog.js` reads the OS's own store from a saved position:

- **journald** has a cursor, an opaque string identifying one entry, and
  `--after-cursor` resumes exactly after it. No overlap, no gap. The position
  is saved to `agent-oslog-state.json`; a host with none starts at *now* rather
  than replaying the journal.
- **macOS** has no cursor, so the unified log is read over a time window taken
  from the last entry's own timestamp, re-read with a one-second overlap, with
  entries de-duplicated by content so the overlap ships nothing twice.

Two journald queries run, not one, and the reason matters: `journalctl` **ANDs**
`-u` with `-p`, so a single query filtered to warning-and-worse would drop
`Accepted publickey for root` — a notice. The priority query catches everything
serious; the unit query catches the authentication and privilege units at any
priority. Their overlap is de-duplicated by cursor, which also means two
identical lines with different cursors are still two events: dropping the
second is what turns a brute force into a single failed login.

| Variable | Default | Description |
|---|---|---|
| `ENABLE_OS_LOG` | `true` | Collect journald (Linux) or the unified log (macOS). A no-op on Windows, and on a host with no `journalctl` or `log` binary — where it says so once and leaves file tailing alone. Config key `enableOsLog`, centrally pushable. |
| `OS_LOG_PRIORITY` | `4` | syslog severity floor for the priority query: 0 emergency … 7 debug. 4 is warning. |
| `OS_LOG_UNITS` | the list below | JSON array replacing the units collected at **any** priority. Names are whitelisted, not escaped. |
| `OS_LOG_POLL_SECS` | `60` | Seconds between passes. Floored at 15. |
| `OS_LOG_MAX_EVENTS_PER_POLL` | `500` | Per query, per pass. |
| `OS_LOG_MAX_EVENTS_PER_SEC` | `50` | Shipping ceiling. Entries above it are dropped and counted, and the cursor stops at the last one shipped so the rest is re-read. |

Default units: `sshd`, `ssh`, `sudo`, `systemd-logind`, `cron`/`crond`,
`auditd`, `firewalld`, `ufw`, `systemd`, `polkit`.

Everything collected goes through the edge log pipeline, so a noisy unit can be
sampled or redacted on the endpoint before it ships.

## Windows Event Log channels (agent)

The agent's Security-log collectors read specific event ids: logons and account
changes (`exsiem-identity`), credential access (`exsiem-credguard`), process
creation with lineage (`exsiem-proctree`). Everything else Windows records was
not collected at all — service failures, application faults, PowerShell script
blocks, Defender detections, scheduled tasks, WinRM sessions — which is most of
what an analyst asks for once an alert fires.

`exsiem-winlog.js` tails whole channels. Each channel has a cursor, the
`EventRecordID` Windows increments monotonically, and the cursor is saved to
`agent-winlog-cursors.json` beside the agent: a restart resumes where the last
poll stopped instead of re-shipping the channel or missing what arrived while
the agent was down. A channel with no saved cursor starts at its **newest**
record, so a freshly installed agent ships what happens next rather than a year
of history.

| Variable | Default | Description |
|---|---|---|
| `ENABLE_WIN_EVENTLOG` | `true` | Collect Windows event channels. Windows-only; a no-op on Linux and macOS. Config key `enableWinEventLog`, centrally pushable. |
| `WINLOG_CHANNELS` | the six below | JSON array replacing the default list. An entry is `"Name"` or `"Name\|<XPath predicate>"`, where the predicate is ANDed with the cursor — `"System\|(Level=1 or Level=2 or Level=3)"`. Names and predicates are whitelisted, not escaped: anything carrying a quote, backtick, ampersand, pipe or redirect is refused and logged. |
| `WINLOG_POLL_SECS` | `60` | Seconds between passes over every channel. Floored at 15. |
| `WINLOG_MAX_EVENTS_PER_POLL` | `400` | Per channel, per pass. A backlog drains across polls rather than in one burst. |
| `WINLOG_MAX_EVENTS_PER_SEC` | `50` | Module-wide shipping ceiling. Events above it are dropped and counted, and the cursor stops at the last event actually shipped, so the next poll re-reads them. |

The default channels, and why each is there:

| Channel | Collected | Why |
|---|---|---|
| `System` | Level 1–3 | Service control manager failures, driver and disk errors, unexpected shutdowns. |
| `Application` | Level 1–3 | Application crashes and faults. |
| `Microsoft-Windows-PowerShell/Operational` | all | 4104 script block and 4103 module logging — where fileless PowerShell shows up. |
| `Microsoft-Windows-Windows Defender/Operational` | all | Detections, remediations, and Defender being disabled or tampered with. |
| `Microsoft-Windows-TaskScheduler/Operational` | all | Task registration and execution: a classic persistence surface. |
| `Microsoft-Windows-WinRM/Operational` | all | Remote management sessions — lateral movement over WinRM. |

Two channels are deliberately **not** in the defaults. `Microsoft-Windows-Sysmon/Operational`
is already read by `exsiem-proctree.js` for events 1 and 10 with full process
lineage, so collecting the channel as well would ship every process start twice;
add it to `WINLOG_CHANNELS` if you want the rest of Sysmon and accept the
volume. `Security` stays with the collectors that read it for specific ids and
correlate them.

Everything collected goes through the edge log pipeline
(`enableLogPipeline`), so a noisy channel can be sampled, filtered or redacted
on the endpoint before anything is shipped or spooled.

## Installed software on Windows and macOS (NVD)

Windows and macOS have been inventoried for a long time — Get-Package on
Windows, the installed applications on macOS — and neither was ever matched
against anything. OSV has no ecosystem keyed on "Google Chrome
118.0.5993.88", so those hosts were skipped and the software list sat in the
asset record doing nothing. An estate's real exposure — an old Chrome, a 7-Zip
from 2019, a TeamViewer nobody updated — was invisible.

The National Vulnerability Database keys on CPE, a vendor/product pair, and
turning a display name into a CPE is where this either earns its keep or
produces noise. Three rules keep it honest:

- **A curated map decides.** Nothing reaches NVD that is not an explicit entry.
  Software the map does not cover is **counted as unmatched** and reported, not
  guessed at. A fuzzy vendor guess turns "Python Launcher" into Python and
  files every CPython CVE against a shim.
- **The version has to be in range.** A CVE is recorded only when NVD's
  affected-version range contains the version actually installed. The presence
  of a CVE for a product is not a finding.
- **The product, version and platform have to be this one's.** An updater, a
  maintenance service, a reference pack or a Windows update carries a
  product's name and a version of its own — "Microsoft Edge Update" 1.3, the
  .NET Framework targeting pack 4.8.1 — and is matched to nothing. Firefox ESR
  is its own product (`mozilla:firefox_esr`), not rapid-release Firefox. A
  build number in parentheses ("5.17.5 (24604)") and leading text ("Version
  3.0") are not part of the version, and a pre-release ("10.0.0-rc1") is older
  than its release. A CVE NVD records for another platform's build — a CPE
  whose `target_sw` is Android or iOS, or a configuration that ANDs the
  application with Android, iOS or Linux — is not filed against a Windows or
  Mac host, and one for Windows or Android is not filed against a Linux host's
  snap or Flatpak.
- **An incomplete scan resolves nothing.** If the feed could not be read for a
  product, or the product list was capped, existing findings stay open. An
  unreachable feed is not evidence a host was fixed. The same holds for the
  inventory itself: a package list the agent sent as partial
  (`packagesComplete: false` — a listing cut off at its 60-second limit, more
  than 6,000 packages, a Mac's `pkgutil` fallback without versions) resolves
  nothing, and a product listed without a version keeps its findings. This
  applies to the OS-package scan of Linux hosts too, and to the on-demand
  rescan of a stored snapshot.

| Variable | Default | Description |
|---|---|---|
| `NVD_MATCHING_ENABLED` | `true` | Match installed Windows and macOS software against NVD. `false` leaves the inventory collected but unmatched, and the hosts are reported as not assessed rather than clean. |
| `NVD_API_KEY` | unset | An NVD API key. Without one the public limit is 5 requests per 30 seconds and the scanner spaces its requests accordingly; with one it is 50, and a large estate's first scan finishes in a fraction of the time. Free from nvd.nist.gov. |
| `NVD_API_BASE_URL` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Point at an internal mirror on a network that cannot reach NVD. |
| `NVD_STORE_ENABLED` | `true` | Keep a persistent local copy of NVD's CVEs for the products in the curated map (table `nvd_product_cache`; see [The local NVD store](#the-local-nvd-store)). `false` goes back to the in-memory cache alone: every restart re-reads NVD, and an offline manager matches nothing. |
| `NVD_STORE_TTL_HOURS` | `24` | How long a stored product counts as fresh, 1 to 720. A fresh copy is used without asking NVD; an older one is re-read, and served — labelled stale — only when NVD cannot be asked. A value outside the range is clamped to it; one that is not a number falls back to 24. |
| `NVD_STORE_REFRESH_MAX_PRODUCTS` | `40` | The most products one background refresh run reads, 1 to 200. The store holds about eighty products (the curated map's, the other CPEs they are filed under, and macOS), so a manager with an empty store fills it in two runs; at the public rate (no key) each request costs six seconds. Clamped like the setting above. |

`EXSIEM_OFFLINE=true` never contacts NVD. Matching still runs, from the local
store below, and a manager that holds nothing for a product reports the host as
not assessed rather than clean. `NVD_MATCHING_ENABLED=false` stays the hard off
switch: nothing is read from any source. In memory, results are cached per
product for 12 hours, so one request covers every host running that product,
and a failed lookup is retried after 30 minutes rather than on every scan.

Findings carry the source `nvd`, the product as an operator knows it, the
installed version, and the version the fix lands in where NVD names one.

### What each install is matched as

- **A Windows host's Store and MSIX apps.** The agent lists them with
  `Get-AppxPackage -AllUsers` (see
  [agent/README.md](../agent/README.md#asset-inventory)), by the package's
  identity name, and they are matched through a map of their own — never
  through the display-name map, and only where both the CPE and the version
  are certain. A Store app's version is the package's, not necessarily the
  product's. That holds for one so far: the Store's Python
  (`PythonSoftwareFoundation.Python.3.12` → `python:python`), whose package
  version is `3.12.2032.0` for Python 3.12.7 — the third field is the micro
  version shifted left eight bits with the release level and serial below it
  (CPython's own packaging, `PC/layout/support/constants.py`) — and is read
  back as `3.12.7`; an alpha, beta or release candidate is recognised,
  decided by nothing, and keeps its findings. A finding names where it is
  patched — `Python (MSIX PythonSoftwareFoundation.Python.3.12)` — and a Store
  Python beside a python.org one is two installs and two findings. Listed but
  not matched: the new Teams (`MSTeams`; NVD's entries for it mix build
  schemes), Firefox's MSIX (`Mozilla.Firefox`, `Mozilla.MozillaFirefox` — one
  identity for the release and ESR, and the version loses ESR's `esr`:
  `128.3.1esr` is `128.3.1.0`), Windows Terminal, PowerShell, WhatsApp,
  Spotify, and every other package.
- **A Linux host's snaps and Flatpaks.** What a Linux host installed outside
  its distribution — on a current Ubuntu desktop, the browser — is in no
  distribution's advisories, so it is matched here against NVD, never through
  OSV; OSV is asked only about the distribution's packages (`dpkg`, `rpm`,
  `apk`), and those are never matched here. The agent lists them (see
  [agent/README.md](../agent/README.md#asset-inventory) for how they are read),
  and they are matched by the snap's name or the Flatpak's application ID,
  exactly, through a map of their own: snaps `firefox` (`mozilla:firefox`),
  `thunderbird` (`mozilla:thunderbird`) and `chromium` (`google:chrome`);
  Flatpaks `org.mozilla.firefox`, `org.mozilla.Thunderbird`, `com.google.Chrome`
  and `org.chromium.Chromium` (`google:chrome`). Chromium is Chrome's CPE
  because NVD files Chromium's CVEs there ("in Google Chrome prior to …");
  `chromium:chromium` holds a few stray entries from 2011, and Chromium's
  versions are Chrome's. The packager's iteration is not the release
  (`131.0.3-1` is 131.0.3, Flathub's Chrome `156.0.8078.47-1` is
  156.0.8078.47); Firefox from the snap's `esr` channel (`128.3.1esr-1`) is
  `mozilla:firefox_esr`; Thunderbird's ESR and monthly lines are both
  `mozilla:thunderbird`, which NVD writes as two ranges; a Firefox beta or
  nightly (`132.0b9`) is recognised, decided by nothing, and keeps its
  findings. The host's platform is Linux: a CVE whose `target_sw` is Windows or
  Android, or a configuration that ANDs the product with Windows, is not filed.
  A finding names where to patch it — `Mozilla Firefox (snap firefox)`,
  `Google Chrome (Flatpak com.google.Chrome)` — and that name is the same on
  every scan. Listed but not matched, for want of a certain CPE or version:
  VS Code's snap (its version is a commit), VLC's (a `git describe`), certbot
  (no NVD CPE was found for it), Docker's snap (Docker Engine, not Docker
  Desktop), and every
  other ID. A Linux host with no snap or Flatpak, and none of their findings to
  close, is not assessed here; a whole list without one closes its findings.
- **A Mac's Homebrew and MacPorts packages.** The agent lists Homebrew's
  formulae and MacPorts' active ports beside the applications (see
  [agent/README.md](../agent/README.md#asset-inventory) for how they are read),
  and they are matched by **package name**, through a map of their own: only
  packages whose CPE is certain — `curl` (`haxx:curl`), `openssl@3`
  (`openssl:openssl`), `git`, `node`, `python@3.12`, `nginx`, `postgresql@16`,
  `redis`, `php`, `ruby`, `go`, `mysql`, `nmap`, `wireshark`, `openvpn`,
  `tomcat`, `wget` (`gnu:wget`), `sqlite` (`sqlite:sqlite`), `libxml2`
  (`xmlsoft:libxml2`). The version a name carries is not the product
  (`python@3.12`, MacPorts' `python312`, `nodejs22`, `php83`), and an
  extension is not its base (`python-tk@3.12`, `php83-openssl`); Homebrew's
  `docker` is the CLI, not Docker Desktop, and is not matched. A finding names
  where to patch it — `OpenSSL (Homebrew openssl@3)`, `curl (MacPorts curl)` —
  and that name is the same on every scan. Homebrew's `python@3.12` carries
  the `Python.app` that the application listing also shows: the same product
  at the same version from an application and from a package manager is one
  install and one finding, under the package manager's name. Two versions are
  two installs (a python.org Python 3.11 beside Homebrew's 3.12 is two
  findings), and two kegs of one formula are one finding, under that formula.
- **A Mac's own macOS release.** The applications on a Mac were matched and the
  OS was not, though NVD files hundreds of CVEs a year against it. The release
  comes from the agent's OS string (`macOS 14.2.1 (23C71) Darwin 23.2.0`) and is
  matched as an operating system: `cpe:2.3:o:apple:macos` for macOS 11 and
  later, `cpe:2.3:o:apple:mac_os_x` for Mac OS X 10.x; findings name it
  `macOS`. Two cases are matched to nothing and resolve nothing filed against
  the OS: an OS string with no release in it (an agent whose `sw_vers` could
  not be read sends only `Darwin 23.2.0`), or one older than 10. And NVD
  records many 10.x CVEs by the **security update** installed on the last
  point release (`10.15.7` with `security_update_2021-004_catalina`) — which
  the OS string does not say — so such an entry is undecided at that release:
  no finding is raised from it, and none of the OS's findings is resolved on
  that scan. A Windows host's OS is assessed by its missing updates, through
  MSRC (the `windows-update` source), not here.
- **python.org's Python on Windows, at its release.** The python.org installer
  writes the release into its version's third field as
  `micro × 1000 + level × 10 + serial` (CPython's `PCbuild/python.props`: level 10
  alpha, 11 beta, 12 release candidate, 15 final), so the uninstall entry for
  Python 3.12.7 says `3.12.7150.0`, 3.13.0 `3.13.150.0`, and 2.7.18 `2.7.18150`.
  Compared as written, `3.12.7150` sat above every fix NVD names, and a python.org
  Python on Windows was never matched. It is read as its release (`3.12.7`); an
  alpha, beta or release candidate is undecided (its findings stand). A third
  field under 100 is no encoding — no CPython micro release reaches 100 — and is
  read as written: what another installer, or a Mac's application, reports. The
  Store's Python is matched by its package (below).
- **Oracle Java, by its release line.** Windows names the JRE `Java 8 Update
  381` (DisplayVersion `8.0.3810.9` — the update ×10, then the build) and the
  JDK `Java(TM) SE Development Kit 17.0.9 (64-bit)` (`17.0.9.0`); the name
  cleaner left neither matchable, so Java was never matched at all. Each is
  read as its release — `1.8.0_381`, `17.0.9`, from the version or else the
  name — and matched against both `oracle:jre` and `oracle:jdk`. Oracle's
  Critical Patch Updates name only the **last** affected release of each line
  ("8u391, 11.0.21, 17.0.9, 21.0.1"), and NVD writes them as exact entries
  (`jdk:1.8.0:update391`, `jdk:17.0.9`), so such an entry is an inclusive
  upper bound **within its line**: 8u381 is affected by an entry for 8u391,
  17.0.10 is not affected by one for 17.0.9, and a Java 17 is never matched
  against a Java 8 entry. Findings name the line (`Oracle Java 8`,
  `Oracle Java 17`), so two lines on one host are two findings and an update
  within a line keeps its finding until it is fixed. The Enterprise
  Performance Pack (`sw_edition` `enterprise_performance_pack`) is a separate
  build and is not matched against an ordinary install; other vendors' OpenJDK
  builds (Temurin, Corretto, Zulu, Microsoft's) are not Oracle's and are not
  matched as Oracle Java.
- **Adobe Acrobat and Reader, on their own track.** Adobe ships two tracks
  with their own CPEs: **Continuous** (Acrobat DC and Reader DC, monthly —
  builds `2xxxx`, `24.003.20180`) is `adobe:acrobat_dc` /
  `adobe:acrobat_reader_dc` with `sw_edition` `continuous`, and **Classic**
  (Acrobat 2017, 2020, 2024, quarterly — builds `3xxxx`, `20.005.30636`) is
  `adobe:acrobat` / `adobe:acrobat_reader` with `sw_edition` `classic`. The
  display name does not say which ("Adobe Acrobat (64-bit)" is either), and
  the tracks' numbers overlap — a Classic `20.005.30636` sits inside the
  Continuous range `15.008.20082`–`25.001.20531` — so the build's third
  segment decides the CPE, and only entries for that track (or for no track)
  apply. "Adobe Acrobat (64-bit)" used to be matched against the Classic CPE,
  so a Continuous 24.x install was never matched. A version from before the
  tracks (Acrobat XI, `11.0.23`) is matched against the original CPE; one that
  places the build on no track (`24.003`) is matched to nothing and keeps its
  findings. Findings are still named `Adobe Acrobat` and `Adobe Acrobat
  Reader`.
- **Zoom and Docker Desktop, under every CPE NVD uses.** Zoom's client since
  6.0 — "Zoom Workplace (64-bit)" on Windows, `zoom.us` on a Mac — is
  `zoom:workplace_desktop` in NVD, with `target_sw` naming its platform
  (`windows`, `macos`, `linux`); its older CVEs are filed as `zoom:meetings`
  and `zoom:zoom`, and the version line runs on from 5.x to 6.x, so all
  three are read, and `target_sw` keeps a Windows CVE off a Mac. Docker
  Desktop ("Docker Desktop" on Windows, the `Docker` application on a Mac) is
  in NVD as both `docker:desktop` and `docker:docker_desktop`; both are read.
  A CVE filed under more than one of a product's CPEs is one finding, named
  `Zoom` or `Docker Desktop` as before. A plug-in or add-in ("Zoom Plugin for
  Microsoft Outlook", "Microsoft Teams Meeting Add-in for Microsoft Office")
  is another product's extension with a version of its own, and is matched to
  nothing — the Teams add-in used to be matched as Teams.

### The local NVD store

Until this existed, the only copy of NVD's data was an in-memory map, so every
restart re-read NVD — a first scan of a large estate took minutes at the public
rate — and when NVD was unreachable, or `EXSIEM_OFFLINE=true`, the scanner had
nothing to match against and software findings were skipped.

The store is a table, `nvd_product_cache`, with one row per product in the
curated map — and per operating system the scan matches (macOS, as
`apple:macos` and `apple:mac_os_x`) — and **nothing else**. It is not a mirror of NVD: the matcher never
looks up anything outside the map, so the rest of NVD would be storage nobody
reads, and an import refuses a product the map does not name. It holds public
data and is global — it has no tenant column, and every tenant matches against
the same rows.

A product is read in this order: the in-memory copy while it is fresh, then the
stored row while it is younger than `NVD_STORE_TTL_HOURS`, then NVD itself
(which refreshes both the memory copy and the row), and finally the stored row
**however old it is** when NVD cannot be asked — it answered with an error, or
the manager is offline.

That last case is never passed off as fresh. The data is labelled `stale-store`
with the time it was read, and the software-scan log line says
`NVD data is STALE — the stored copy read <time>`. A stale copy still matches the
products it knows; what it cannot know is a CVE published after it was read.
Where the products of one scan came from different places, the scan reports the
least current source and the oldest read time.

The background refresher re-reads the products whose row is past the TTL, or
missing, oldest first, at NVD's published request rate and at most
`NVD_STORE_REFRESH_MAX_PRODUCTS` per run. It runs on the cluster leader, the first
time five minutes after the manager starts — so a fresh install fills the store
(about eighty products, two runs) before the first Windows or macOS software scan
has to ask — and then every hour, when most runs find nothing due. It stops early
when three products in a row fail, and it never runs when `EXSIEM_OFFLINE=true` or
`NVD_MATCHING_ENABLED=false`. An NVD API key (`NVD_API_KEY`) raises NVD's request
rate and shortens the fill; without one each request costs six seconds, and the
products with the most CVEs are read in several pages, so the first fill takes a
while (it was not timed against the live service for this release).

The store is a cache and never fails a scan: if the database refuses a read or a
write, that is logged and the scan goes to NVD as if there were no store.

#### Seeding an air-gapped manager

A manager that cannot reach NVD can be loaded from a machine that can. The
connected machine writes its store with `exportNvdProductDocs(dir)` and the
air-gapped one reads the directory with `importNvdProductDocs(dirOrFile)` (both
in `server/nvdStore.ts`). One UTF-8 JSON file per product:

```json
{
  "format": "exsiem-nvd-product/1",
  "productKey": "google:chrome",
  "fetchedAt": "2026-10-01T04:30:00Z",
  "pages": 2,
  "doc": { "totalResults": 2413, "vulnerabilities": [ { "cve": { "id": "CVE-2026-0001" } } ] }
}
```

`productKey` is `vendor:product` and must be a product in the curated map.
`fetchedAt` is when the data was read from NVD, not when the file was written —
an old export is reported as old. `doc` is the NVD CVE API 2.0 response merged
across pages; every vulnerability needs a `cve.id`. `format` and `pages` are
optional. Anything else at the top level is refused, as is a file over 128 MiB,
a `vulnerabilities` that is not an array, more than 10,000 CVEs for one product,
a `fetchedAt` in the future, and a copy older than the one already held. Every
refusal comes back with its reason; nothing is stored from a refused file.

## Which hosts the vulnerability scanner can assess

Agent inventory is matched against [OSV.dev](https://osv.dev), which carries a
fixed set of distribution ecosystems. A host whose operating system is not one
of them is **not assessed by the OS-package path**, and the console says so
rather than showing it as clean: the Agent Hub marks it "OS not covered" with
the reason, counts it separately from assessed hosts, and the vulnerability
report's *Coverage and method* section names the gap.

| Operating system | OS packages | How |
|---|---|---|
| Ubuntu, Debian, Alpine | assessed | OSV, keyed by source package and release (`Ubuntu:22.04`, `Debian:12`, `Alpine:v3.18`) — answered from the manager's own mirror where it holds the release (see [the local vulnerability data mirror](#the-local-vulnerability-data-mirror)), from `api.osv.dev` otherwise. |
| Rocky Linux, AlmaLinux | assessed | OSV, keyed by major release. |
| openSUSE, SUSE | assessed | OSV, matched against the host's **own release** (below): `openSUSE:Leap 15.5`, `openSUSE:Leap Micro 5.5`, `openSUSE:Tumbleweed`; for SLES, SLED, SLES for SAP and SLE HPC every product and module of the host's service pack (`SUSE:Linux Enterprise Module for Basesystem 15 SP5`, `SUSE:Linux Enterprise Server 15 SP5-LTSS`, …) and SUSE Manager's client tools for its major release; SLE Micro and SUSE Linux Micro by their own release. |
| Red Hat Enterprise Linux | assessed | OSV carries Red Hat's own advisories. A host is matched against its **major release's mainline** entries only (below): `Red Hat:enterprise_linux:9::appstream`, `::baseos`, `::crb`, … — RHEL 10 files each minor release apart (`Red Hat:enterprise_linux:10.0`, `10.1`, …), all of which are RHEL 10's. |
| Windows | assessed differently | No OSV package ecosystem. Missing security updates are collected and mapped to CVEs through MSRC, and installed software is matched against NVD by CPE — see the sections above and below. |
| CentOS | **not assessed** | No OSV ecosystem of its own. Its packages are deliberately **not** matched against Red Hat's advisories: the build strings differ, and a wrong fixed-in version is worse than an honest gap. |
| Oracle Linux | **not assessed** | Publishes its own ELSA advisories, which OSV does not carry. |
| Amazon Linux | **not assessed** | Publishes ALAS advisories, which OSV does not carry. |
| Fedora | **not assessed** | Not carried by OSV. |
| macOS | assessed differently | No OSV ecosystem. Installed applications are matched against NVD by CPE — see the section below. |

The table is about a distribution's own packages. A Linux host's snaps and
Flatpaks are matched against NVD on any distribution, Fedora's included
([what each install is matched as](#what-each-install-is-matched-as)).

**Red Hat, SUSE and openSUSE hosts are matched against their own release.** OSV
files these three vendors' advisories under one family name per vendor, with every
release beneath it (`openSUSE:Leap 15.5` beside `openSUSE:Tumbleweed`; about twenty
SUSE products and modules per service pack; RHEL 8, 9 and 10, their EUS/AUS/E4S/TUS
streams, and other Red Hat products — JBoss, OpenShift, Satellite — under `Red Hat`).
The scan used to read every entry of the family, so a package was "affected" when it
sat below **any** release's fix. Measured on OSV's own archives, a host already
carrying its own release's fix for an advisory was still flagged on 439 of RHEL 9's
40,823 advisory/package pairs, 1,491 of RHEL 8's 63,286, 23 of SLES 15 SP5's and 18
of Leap 15.5's — RHEL 9's fixed `java-11-openjdk 1:11.0.24.0.8-2.el9` because RHEL
8's fix is `…-3.el8`. A host fully updated to its release's newest builds was flagged
by thousands of advisories that do not list its release at all (RHEL 10's newer
builds, OpenShift's `python-urllib3`, Leap 16.0's), and an unpatched RHEL 9 host was
told to install RHEL 8's build in 1,677 cases. Now an advisory's hit is checked
against the host's own release, read from its OS string (`Red Hat Enterprise Linux
9.4`, `SUSE Linux Enterprise Server 15 SP5`, `openSUSE Leap 15.5`), and the fix named
is that release's. An advisory with **no entry for the host's release does not
apply to it** — the same answer a release-keyed ecosystem gives an Ubuntu or Debian
host. The cost is the same as there: a host on a release that has reached its end of
life (openSUSE Leap 15.5) gets no finding for an advisory published after its last
update, because the advisory no longer names it. A RHEL host is read as mainline —
an EUS subscription is not visible in the OS string — and an OS string that names no
release this can read (`openSUSE Slowroll`) is matched against the whole family, as
before.

Application dependencies are matched on **any** operating system: the
lockfile's ecosystem (npm, PyPI, Maven, Go, RubyGems, Packagist, crates.io,
NuGet) is what OSV keys on, not the host's distribution. So a CentOS host still
gets dependency findings, and a host with findings is never marked "OS not
covered" — something did assess it. They are answered from the manager's own
mirror once it holds the ecosystem ([application dependencies from the mirror](#application-dependencies-from-the-mirror)),
from `api.osv.dev` until then.

## Alerting on new vulnerabilities

A scan that discovered a remotely exploitable 9.8 on a production host used to
change a row and do nothing else — no alert, no notification, no offense — so
the finding waited until somebody opened the Vulnerabilities page. The scanner
now raises an alert for the findings it has just **created**, one per host per
scan: forty new criticals after a missed patch window is one thing to act on,
not forty pages.

| Variable | Default | Description |
|---|---|---|
| `VULN_ALERT_ENABLED` | `true` | Set `false` to record findings without alerting. The scan itself is unaffected. |
| `VULN_ALERT_MIN_SEVERITY` | `high` | The least severe finding worth an alert: `critical`, `high`, `medium` or `low`. Anything below is recorded and reported, never alerted. An unrecognised value falls back to `high` rather than alerting on everything. |

What it deliberately does not do:

- **Alert twice for the same thing.** Only rows a scan creates are considered,
  and the same vulnerability on the same host is suppressed for 24 hours, so a
  package that keeps being re-inventoried, or a finding that resolves and
  returns, does not page anyone repeatedly. The suppression is in memory, so a
  restart or a second worker can repeat one alert — it fails toward telling you
  twice rather than not at all.
- **Claim an attack.** The alert body says the vulnerability is present on the
  host and that this is not evidence anything exploited it, and it carries **no
  MITRE technique**: mapping an unexploited finding to "Exploit Public-Facing
  Application" would put it into technique coverage it did not earn.

The alert lands in triage like any other, with `metadata.source` set to
`vulnerability-scan`, the host, the identifiers (capped, with a count when
truncated), the top CVSS score and how many findings have a published fix.

## The local vulnerability data mirror

A scan of a Linux host used to put every package to `api.osv.dev`, one query
at a time, so an air-gapped manager assessed nothing and a connected one asked
the same questions every day. The manager now keeps OSV's distribution
advisories in its own database and answers from them. This is the same idea as
Wazuh's downloaded vulnerability database, built on OSV's published bulk files
rather than a vendor service: each ecosystem is one archive,
`<base>/<Ecosystem>/all.zip`, plus a `modified_id.csv` that says what changed
since.

**An install fetches a database worth of it without being asked.** `install.sh`
and both Compose stacks (and the Helm chart) set `OSV_MIRROR_ECOSYSTEMS=auto,starter`:
about 45 seconds after the manager starts it begins downloading the *starter
set* — the supported releases of the mainstream distributions, about a gigabyte
on the wire, mostly Ubuntu (the sizes are below) — smallest archives first, so
Alpine, Rocky Linux and AlmaLinux (a few MB each) answer locally first and Ubuntu
follows. The Vulnerability Overview's **Vulnerability data** card says how far it
has got ("Not ready yet. Downloading Ubuntu — 3 of 8 archives ready. Scans for the
ready distributions are already answered locally." → "Ready. All 8 archives
downloaded and current…"), and the
setup checklist carries the same verdict as an optional condition, **The
vulnerability database is downloaded**. Until an archive has finished, scans of
hosts in that family go to `api.osv.dev` as before, so nothing is *worse* while it
downloads. `OSV_MIRROR_ENABLED=false` in `.env` is the off switch, and
an install that writes `EXSIEM_OFFLINE=true` (`install.sh --offline`, or `--no-phone-home`) fetches nothing and tells you where to put the archives.

| Variable | Default | Description |
|---|---|---|
| `OSV_MIRROR_ENABLED` | `true` | `false` stops all downloading, importing and local answering; every Linux scan goes to `api.osv.dev` as before. |
| `OSV_MIRROR_ECOSYSTEMS` | `auto` (the code's own default); `auto,starter` as every install writes it | What to mirror, as a comma-separated list of keywords and prefixes. `auto` is the releases your registered hosts actually run (a host on Ubuntu 22.04 adds `Ubuntu:22.04`), so a manager with no Linux hosts downloads nothing. `starter` adds the **starter set**: every release of Debian, Alpine, Rocky Linux, AlmaLinux, Red Hat, SUSE and openSUSE, plus Ubuntu 22.04, 24.04 and 26.04 (an older Ubuntu release is added by `auto` when a registered host runs it, or name it yourself). Prefixes — `Ubuntu:22.04,Ubuntu:24.04,Debian:12,Alpine:v3.20,Rocky Linux:9,AlmaLinux:9,SUSE,Red Hat` — are taken literally and combine with the keywords (`auto,starter,Ubuntu:20.04`). A prefix covers itself and what extends it past a colon: `Ubuntu:22.04` covers `Ubuntu:22.04:LTS`, not `Ubuntu:24.04` and not the `Ubuntu:Pro:…` streams; a bare family (`Debian`) covers every release. The code defaults to plain `auto` so that a development server or a test run never starts a gigabyte download; **the install is what opts in**, and a value you set is never overwritten — re-running `install.sh` keeps it, and writes `auto,starter` only where `.env` has no line. An existing install adopts the starter set only where it is *re-installed* (`install.sh` re-run over it) or its Compose stack is recreated on a new version, and then only if `.env` has no `OSV_MIRROR_ECOSYSTEMS` line and does not say `OSV_MIRROR_ENABLED=false`; `exsiem-update` does not touch `.env`, so a manager installed before the starter set existed keeps `auto` until you add `auto,starter` to its `.env` yourself. A Compose recreate is a gigabyte-scale download an upgrade can start — set `OSV_MIRROR_ECOSYSTEMS=auto` first if you do not want it. Removing a prefix gives its rows back at the next sync. |
| `OSV_MIRROR_MAX_AGE_HOURS` | `72` | An archive that last finished a sync longer ago than this stops answering scans on a connected manager (they go online instead, and the Vulnerability Overview says so). Clamped to 1–8760. |
| `OSV_MIRROR_SYNC_HOURS` | `24` | How often the scheduler refreshes an archive. Clamped to 1–720. |
| `OSV_MIRROR_BASE_URL` | `https://storage.googleapis.com/osv-vulnerabilities` | Where the archives come from. Point it at an internal mirror of that bucket on a network with no route to the internet. |
| `OSV_MIRROR_IMPORT_DIR` | `/var/lib/exsiem/osv-import` | Zip archives dropped here are ingested at the next scheduler tick — the air-gapped path, below. A directory that does not exist means no imports. |
| `OSV_MIRROR_MAX_SKIPPED` | `50` | How many records in one archive may be unreadable before that archive's sync FAILS rather than stamping itself current (EXSIEM-106-003). A record that does not parse, or that parses and names no package this manager can read, is counted and **never deleted** — an entry we could not read says nothing about whether that package is vulnerable, and deleting it would make the mirror answer "no known vulnerability". Past the limit the archive keeps its previous `synced_at` and its previous data, and the reason appears on the mirror status screen. Both this and `OSV_MIRROR_MAX_SKIPPED_FRACTION` must be exceeded. |
| `OSV_MIRROR_MAX_SKIPPED_FRACTION` | `0.01` | The other half of that limit, as a fraction of the records the archive carried. Two numbers because neither works alone: a handful of bad records in a 90,000-entry archive is upstream noise and must not stop an upgrade, while 1% of a 200-record archive is two records and would stop on noise. |

`EXSIEM_OFFLINE=true` stops the two network paths and leaves the import
directory working.

### How a sync works

1. **First sync of an archive** downloads `all.zip` to the system temp
   directory, checks the MD5 the storage service publishes for it, reads it one
   record at a time, stores only the entries for the ecosystems in force, and
   deletes the file. Plan for the archive's size in temporary space: about 770
   MB for Ubuntu (every release), 75 MB Debian, 47 MB SUSE, 27 MB Red Hat, 6 MB
   AlmaLinux, 5 MB Rocky Linux, 4 MB Alpine.
2. **Every later sync** fetches `modified_id.csv` and only the advisories newer
   than the stored watermark: a day's change is a few hundred small files. More
   than 20,000 changes falls back to one archive download.
3. **Adding a release** to the set forces a full download of its archive, because
   a delta cannot supply old advisories for a release the mirror never held.
4. **A failed attempt changes nothing it should not.** A bad checksum, a short
   download, a damaged archive or a record that will not download leaves the
   previous data in place, records the error where the status screen shows it,
   and does not advance the "synced at" time or the watermark — the next run
   re-reads the same window.

What it keeps is deliberately small. A record becomes, per package and release,
its version ranges and the CVE, severity and a short excerpt; withdrawn records
are removed; a distribution entry's explicit `versions` list is dropped when it has ranges
(OSV generates the list *from* the ranges — Debian's carries 6.5 million
strings restating 188,000 ranges). All of Ubuntu is 7.8 GB expanded and 3.2
million package entries, and the starter set keeps three of its releases.

**The starter set, measured.** All eight archives of the starter set were read
from the real files on 7 October 2026 into an empty database (`OSV_MIRROR_ECOSYSTEMS=starter`,
`EXSIEM_OFFLINE=true` so the archives came from the import directory):

| Archive | Download | Advisories | Package entries |
|---|---:|---:|---:|
| Alpine (every release) | 4 MB | 4,656 | 43,784 |
| Rocky Linux | 5 MB | 4,362 | 15,004 |
| AlmaLinux | 6.5 MB | 6,021 | 73,903 |
| openSUSE | 22 MB | 14,658 | 22,092 |
| Red Hat (every product) | 27 MB | 23,557 | 627,684 |
| SUSE (every product) | 47 MB | 23,494 | 134,400 |
| Debian (every release) | 75 MB | 69,415 | 186,907 |
| Ubuntu 22.04, 24.04, 26.04 | 770 MB | 38,905 | 1,428,375 |
| **Starter set** | **about 957 MB** | **185,068** | **2,532,149 — about 757 MB of PostgreSQL, indexes included** |

(The Ubuntu archive holds every release, so its download is the same whichever
releases are kept; only the three starter releases are stored. An advisory that
OSV publishes in two archives — about 4,100 records in `SUSE` and `openSUSE` —
is stored once per archive, with that archive's own entries.) That is about
**300 bytes an entry**: budget roughly 0.5 GB for the three Ubuntu releases and
under 0.3 GB for everything else, plus up to 770 MB of temporary space while
Ubuntu downloads (the archive is deleted when it has been read; point `TMPDIR` at
a larger volume if `/tmp` is small — a sync that finds too little free space
says so and downloads nothing). The import of all eight took 5 to 6 minutes on
one core with a reader that stayed under 480 MB of memory; a real download is
bound by the network, which was not timed.

### Application dependencies from the mirror

The same mirror answers an agent's **application dependencies** — the lockfiles,
installed packages and Java archives its dependency scan reads — for npm, PyPI, Maven, Go, RubyGems, Packagist,
crates.io and NuGet, so a manager that cannot reach `api.osv.dev` (air-gapped,
offline, or an egress policy that does not allow it) still assesses them.
`auto` adds every one of those ecosystems an agent's dependency scan has
reported; name them yourself (`OSV_MIRROR_ECOSYSTEMS=auto,starter,npm,PyPI`) to
download them before any agent reports one. Until an ecosystem's archive has
finished, its dependencies are asked online as before.

What makes this different from a distribution, and why it was not answered
before:

- **Each ecosystem has its own version order**, and a wrong order is a wrong
  verdict: PyPI reads `3.2.0` as `3.2` (PEP 440), Maven puts `1.0-rc1` before
  `1.0` and `7.4.0-ga1` after it, Composer reads `v5.4.21` as `5.4.21.0`,
  RubyGems reads `1.0.0-rc1` as `1.0.0.pre.rc1`. Each is implemented from its
  reference (`server/osvAppVersion.ts`) and checked against it — Python's
  `packaging`, RubyGems' `Gem::Version`, Maven's `ComparableVersion`, Composer's
  normaliser with PHP's `version_compare` — on version pairs from OSV's real
  archives (`tests/osv-app-version.test.ts`); npm, Go and crates.io use SemVer
  and NuGet its four-part SemVer, checked against their specifications and
  OSV's own lists.
- **A version is affected when it is listed or inside a range.** npm, Go and
  crates.io type their ranges `SEMVER`, which the distribution rule did not
  keep. PyPI, Maven, RubyGems, NuGet and Packagist list the affected versions
  OSV enumerated from the package *registry*, not from the ranges — 27 % of
  PyPI's range entries carry no list, and OSV lists versions outside its own
  ranges (1,816 readable PyPI versions, 2,467 Packagist betas) — so for these
  ecosystems both are kept and either is enough. "Listed" means equal in the
  ecosystem's own order: a lockfile's `3.2.0` matches a listed `3.2`.
- **Names are compared in canonical form**: PyPI by PEP 503 (`PyYAML`,
  `pyyaml` and `py_yaml` are one name to PyPI, and OSV files them lower-case),
  NuGet and Packagist without case. A Gemfile.lock's platform build
  (`1.13.10-x86_64-linux`) is matched as the version it builds.

A mirror holding these archives from before this release re-reads each of them
once in full (its stored rows record which trimming rules made them); the
distribution archives are not re-read.

Measured on OSV's archives of 25 October 2026 (npm and PyPI as stored by a real
sync; the others by the same trimming code over their files):

| Archive | Download | Advisories | Package entries |
|---|---:|---:|---:|
| npm | 219 MB | 230,042 | 232,905 |
| PyPI | 37 MB | 25,978 | 31,104 |
| Go | 12.6 MB | 9,597 | 14,776 |
| Packagist | 11 MB | 7,185 | 13,436 |
| Maven | 10.4 MB | 7,086 | 13,014 |
| RubyGems | 5.2 MB | 5,397 | 6,093 |
| crates.io | 3.7 MB | 2,845 | 3,755 |
| NuGet | 2.7 MB | 1,924 | 8,029 |

npm's count is mostly OSV's malicious-package records (`MAL-…`), each of which
affects every version of a package that should not be installed at all. npm and
PyPI together came to 304 MB of PostgreSQL, indexes included.

`auto` mirrors Red Hat, SUSE and openSUSE as whole families, which is most of the
entries above. To keep only the releases you run, set `OSV_MIRROR_ECOSYSTEMS`
yourself: `Red Hat:enterprise_linux:9` (or `:8`, `:7`) answers RHEL 9 hosts, and
`openSUSE:Leap 15.6` Leap 15.6 hosts. There is no narrower prefix for SUSE or RHEL
10 — a SUSE service pack spans about twenty products and modules, and RHEL 10 files
every minor release apart (`Red Hat:enterprise_linux:10.0`, `10.1`, …) — so a SLES
or RHEL 10 host is answered from the mirror only when it holds the whole `SUSE` or
`Red Hat` family, and online otherwise. This advice used not to work: a RHEL host's
scan asked whether the mirror held all of `Red Hat`, so a mirror narrowed to RHEL 9
never answered one, and an offline manager assessed nothing on it.

### What answers a scan

A host's scan is answered from the mirror when **all** of these hold, and goes to
`api.osv.dev` otherwise:

- the mirror is enabled;
- the host's release (`Ubuntu:22.04`, `Debian:12`) was part of the last
  *completed* sync of its archive — a release added to the configuration is not
  trusted until it has been downloaded, so an empty table is never read as "no
  vulnerabilities". A Red Hat or openSUSE host's release is its family (`Red Hat`,
  `openSUSE`) or the release's own prefix (`Red Hat:enterprise_linux:9`,
  `openSUSE:Leap 15.5`); a SUSE or RHEL 10 host's is the family;
- the archive finished its sync within `OSV_MIRROR_MAX_AGE_HOURS` — or the manager
  is offline, where an old archive beats none and the log names its age.

A match is made on the **source package** and its full version (epoch included)
using the distribution's own ordering — dpkg for Debian and Ubuntu, RPM for Rocky,
AlmaLinux, Red Hat and SUSE, apk for Alpine — against the advisory's ranges, so
`2.46-4` is below the fix `2.46-4+deb12u1` and `3.4.4-5ubuntu0.10` is above
`3.4.4-5ubuntu0.9`. The finding's fixed-in version is the one for the host's own
release. Findings from the mirror and from `api.osv.dev` carry the CVE named in
the record's `upstream` and `related` lists as well as `aliases`; distribution
records such as `DEBIAN-CVE-…` name their CVE only there.

How far to trust the version comparison: the three orderings (`server/osvVersion.ts`)
are ports of dpkg, rpm and apk-tools, and are held to what the reference tools
say. dpkg's was compared with the real `dpkg --compare-versions` on 16,248 pairs of
real Debian and Ubuntu versions with no disagreement, and rpm's against the real
rpm 4.18.2. **apk's has no such check**: there was no apk binary to run, so it is
held to apk-tools' published test vectors and to a Go port of its source, with one
deliberate deviation — `1.0_rc1` sorts *below* `1.0`, where the reference
machine, as read, ranks it above — and an Alpine fixed-in version is therefore the
least-verified of the three.

What the mirror does not cover: CentOS, Oracle Linux, Amazon Linux and Fedora
(OSV does not publish them — see the next section), Ubuntu Pro / ESM streams
(a plain `Ubuntu:22.04` host is matched against the release's own advisories),
and Windows and macOS, which are matched against NVD.

### The air-gapped path

On a machine that can reach the internet, download the archives for the
ecosystems you mirror:

```bash
curl -fLo Ubuntu.zip      https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip
curl -fLo Debian.zip      https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip
curl -fLo Alpine.zip      https://storage.googleapis.com/osv-vulnerabilities/Alpine/all.zip
curl -fLo Rocky.zip       "https://storage.googleapis.com/osv-vulnerabilities/Rocky%20Linux/all.zip"
```

Carry the files across and put them in `OSV_MIRROR_IMPORT_DIR` (on a Docker
install, mount a volume there; the file names do not matter — the archive is
recognised from its contents). The manager ingests them at its next tick, or
straight away on **Sync now**. An archive is read in full, so repeat the
procedure to refresh it. An imported archive is stamped with its **newest
advisory**, not with the day you imported it: a six-month-old archive is
reported as six months old, and once it passes the freshness window a connected
manager stops answering from it (an offline one keeps answering, with the age
shown). Only regular files are read — a symlink is refused — and a file that is
not an OSV archive, or is damaged, is reported with its reason and skipped
without stopping the others.

### Where to see it

The **Vulnerability Overview** carries a *Vulnerability data* card: each
archive's advisories, entries, age and last error, a running sync's progress,
and — for each kind of host in the fleet — whether its scans are answered
locally or online and why. Admins also get **Sync now** (`POST
/api/vulnerabilities/mirror/sync`); the status is `GET
/api/vulnerabilities/mirror`.

## Windows missing updates → CVEs (MSRC)

A Windows host's vulnerability findings start as the security updates the
Windows Update Agent says are missing: a KB number and Microsoft's severity
label. The scanner maps each KB to the CVEs that update fixes, and the highest
CVSS base score among them, from Microsoft's monthly security-release
documents (the MSRC CVRF API — public, no key), so a Windows row in the
vulnerability report reads like a Linux one: CVE ids, a score, and the update
as its fix. The mapping only ever adds: a KB the feed does not know keeps its
label and an empty CVE list, and a later scan whose lookup fails keeps what an
earlier one attached. A host behind on updates is offered only the latest
cumulative update; when its agent reports the full build, that update's
finding also carries every CVE of the window whose fix (MSRC's `FixedBuild`
for the host's product) is in a build the host lacks — recomputed only by a
scan that read the build and every month of the window
([agent/README.md](../agent/README.md#windows-missing-security-updates-kb--cve-through-msrc)).

| Variable | Default | Description |
|---|---|---|
| `MSRC_LOOKBACK_MONTHS` | `6` | How many monthly release documents to index, newest first (1–24). Each is fetched once a day and cached; a month MSRC has not published yet (the current one before Patch Tuesday) is skipped. A KB older than the window keeps its Microsoft severity label but no CVE ids or CVSS score. It is also how far back a host behind on updates is matched: every month of the window is read for it, and a CVE fixed before the window is not attached. |
| `MSRC_CVRF_BASE_URL` | `https://api.msrc.microsoft.com/cvrf/v3.0` | Where the documents come from (`<base>/cvrf/<YYYY-Mon>`). Point it at an internal mirror on a network that cannot reach Microsoft. `EXSIEM_OFFLINE=true` skips the lookup unless this names a mirror: a configured mirror is still read, so an air-gapped fleet's Windows updates keep their CVEs. |

The report's *Coverage and method* section states the window in force.

## Agents and the server's certificate

The agent runs on Node, and Node verifies TLS against the certificate list
compiled into it — **never the Windows certificate store, the macOS keychain or
`/etc/ssl`**. So a server using `install.sh`'s default self-signed certificate,
the Docker TLS overlay's Caddy internal CA, or any private CA was refused by
every agent on its first handshake, and importing the certificate into the
operating system did nothing. On a Mac or Linux host it failed even earlier:
the installer script downloads the agent with `curl` (or `wget`), which refused
the certificate too, so the install stopped at the first file — curl exit 60,
wget exit 5 — with nothing installed. The agent always supported the two
settings that fix it (`serverCaPath`, `serverFingerprint`); no installer filled
them in.

**Every installer whose agent runs on Node now carries what the agent must
trust** — `ExSIEMAgent.exe`, the MSI, the PowerShell script, `ExSIEMAgent.pkg`,
the macOS `.command`, the Linux `.sh`, the one-line `install-agent.sh` and the
`.deb` —
decided by the server from a TLS handshake with the same address the installer
bakes in (`server/lib/serverTrustAnchor.ts`, cached five minutes). The Docker
compose file is configured by environment and does not carry it yet: there,
mount the CA and set `SERVER_CA_PATH` to it, or set `SERVER_FINGERPRINT` with
`TLS_VERIFY: "false"` (the agent checks a pin only with verification off).

| What the server presents | What the installer carries |
|---|---|
| A certificate from a public CA | Nothing extra — full verification against the built-in list, as before. |
| A self-signed certificate (install.sh's default) | That certificate, as a CA the agent verifies the server against — chain **and** hostname. |
| A chain ending in a private root it sends | That root. |
| A chain whose root it does not send, with the root published at `/.well-known/exsiem/server-ca.pem` (the Docker TLS overlay's Caddy does this) | That root — only after the server's own chain verifies against it for the baked address. |
| A self-signed certificate that does not name the baked address | Its sha256 fingerprint, pinned (identity without the name check). |
| Anything else (a missing intermediate, a private root the server cannot see, its own address unreachable) | Nothing — and the Agents page says what to set. |

A leaf issued **by** a CA is never pinned: it is re-issued on renewal (Caddy's
live twelve hours), and a pin that works today and cuts off the fleet at the
next renewal is worse than an honest failure now.

**The server only connects to itself.** The baked address can come from the
request — the address typed in the install dialog, or the `Host` /
`X-Forwarded-Host` the page was loaded through — so the handshake is made only
when that address is this server:

- exactly `PUBLIC_BASE_URL`; or
- an address this host holds (one of its interfaces, or loopback), or a name
  that resolves **on this host** only to such addresses, on a port the server
  serves: 443, `PORT` (default 5000), or `PUBLIC_BASE_URL`'s port. The name is
  looked up once and the handshake goes to the address that was checked.

Any other address gets **no connection at all**: the installer carries no
certificate, and the dialog (amber) and `X-ExSIEM-Installer-Trust` say the server
did not connect and what to set. Through 2.1400.0 the handshake went to whatever
address the request named, so a content developer — and, through the install
dialog's capability call and a forged `X-Forwarded-Host`, any signed-in user —
could make the server open a TLS connection to any host and port and read back
what answered (EXSIEM-109-012). If agents reach this server at an address it
cannot see as its own — NAT, a load balancer, or the **Docker TLS overlay**,
where the app runs in its own container and Caddy answers on the host — set
`PUBLIC_BASE_URL` to that address (for the overlay, `https://<EXSIEM_DOMAIN>`),
or set `AGENT_SERVER_CA_FILE`, which needs no handshake.

| Variable | Default | Description |
|---|---|---|
| `AGENT_SERVER_CA_FILE` | _(unset)_ | A PEM file holding the CA (or self-signed certificate) agent installers should carry, instead of the one the server works out from its own handshake. Set it when the server cannot see the right root — a private CA whose root is neither sent nor published, or a server that cannot reach its own public address. Every certificate in the file is carried. If the file cannot be read, the Agents page says so and the server falls back to its handshake. |

The install dialog shows the decision beside the address (**Server
certificate: …**, amber when nothing could be carried), and each download that
carries it says so in an `X-ExSIEM-Installer-Trust` response header.

**On a Mac or Linux host** the script holds its own downloads from the server to
the carried certificate (`curl --cacert`, `wget --ca-certificate`; a pinned
server's public key with `curl --pinnedpubkey`, so a pin needs curl), and
downloads Node from nodejs.org against the system's own CAs as before. It then
writes `server-ca.pem` into `/opt/exsiem-agent` — the carried CA followed by
Node's own roots, root-owned and `0644` — and points `serverCaPath` at it, or
writes `serverFingerprint` with `tlsVerify: false` for a pinned server. A
refused certificate ends the script with what to do, not curl's message: on a
carried certificate, download the installer again (the server's certificate has
changed, or `--url` points elsewhere); with nothing carried, set
`AGENT_SERVER_CA_FILE` on the server. The `.deb` is built on the server, so it
ships `server-ca.pem` and the config already filled in. The one-line
`install-agent.sh` is unauthenticated, so it carries the certificate only for
the address in `PUBLIC_BASE_URL` — never one taken from the request.

**On Windows** the CA is written to `server-ca.pem` in the agent's install
directory — inside its SYSTEM+Administrators-only DACL, since a CA there decides
who the agent believes is its server — followed by the agent's built-in roots,
so an agent installed against a self-signed server keeps working when that
server later moves to a public certificate. `agent-config.json` points
`serverCaPath` at it; a pinned server gets `serverFingerprint` and
`tlsVerify: false` instead. `ExSIEMAgent.exe --ca-file <pem>` overrides the
carried CA on one machine. If the certificate is still refused and a
TLS-inspecting proxy is the reason — it re-signs every connection with a
corporate CA that Windows trusts — the installer retries with the machine's
Windows root store added, and keeps that only if it is what made the
connection work.

Two consequences to know about:

- **The server trusts what answers at its own address at download time.**
  That is the same certificate its own users are clicking through in the
  browser, read from the server's side rather than the endpoint's.
- **Replacing the server certificate cuts off the agents that carry the old
  one** (a fresh self-signed certificate, or a different private CA). Moving to
  a public certificate does not: the carried file includes the public roots.
  `install.sh` reuses its self-signed certificate across re-runs for this reason.

## macOS Installer Package

The **macOS** option — the one the Agents page starts on in a Mac browser —
hands a Mac user `ExSIEMAgent.pkg`, built by this server for that agent
(`server/agentPkg.ts`) — no Mac, no CI and no download from the private
repository is involved. It is the standard layout
Apple's `productbuild` produces: a Distribution (title, `hostArchitectures`
`x86_64,arm64` so an Apple Silicon Mac does not ask for Rosetta, the startup disk
only) around one component package, `com.exsiem.agent`, whose payload creates
`/opt/exsiem-agent` and whose postinstall runs the same generated
`exsiem-agent-install-macos.command` the **macOS (Terminal script)** option
serves — carrying the
agent's address, key and the server's certificate. Installer records a receipt
(`pkgutil --pkg-info com.exsiem.agent`), which is what MDM tools check.

**It is not signed by Apple.** The first time it is opened, Gatekeeper says it
"could not verify" the package: on macOS 15, click **Done**, then **System
Settings → Privacy & Security → Open Anyway**; on macOS 14 and earlier,
Control-click → **Open**. `sudo installer -pkg ExSIEMAgent.pkg -target /` (or an
MDM) installs it with no prompt. Signing and notarising it needs an Apple
Developer ID and is not done.

The install's output goes to `/var/log/install.log` (Console → Log Reports). It
needs no setting on the server.

## Windows Agent Executable

The Windows option the Agents page leads with is `ExSIEMAgent.exe`: one
self-contained file carrying the agent, its Node runtime, and that agent's server
URL and credential. Double-click, approve UAC, and it copies itself into
`%ProgramFiles%\\ExSIEM Agent`, writes `agent-config.json` (SYSTEM +
Administrators only), and registers the SYSTEM scheduled task.

**This server builds it** (`server/agentExe.ts`), from the official Windows
`node.exe` — public, unauthenticated, and verified against the release's
published `SHASUMS256.txt` before use. Nothing else is involved: no Windows
runner, no `msitools`, no GitHub Release asset, no credential. The base binary is
cached after the first build, so the first download takes about 15 seconds and
later ones about 12.

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_NODE_DIST_DIR` | `./node-dist` | Where the Node base binaries are cached. Shared with `tools/fetch-node-dist.sh`, which serves `/downloads/node/` for air-gapped **endpoints** — so seeding that cache also lets an air-gapped **server** build the `.exe` with no internet at all. A `SHASUMS256.txt` in this directory is used in preference to fetching one. |
| `EXSIEM_NODE_DIST_URL` | `https://nodejs.org/dist` | Where those binaries are fetched from. Point it at an internal mirror that serves the same layout (`<version>/SHASUMS256.txt` and `<version>/node-<version>-win-x64.zip`). |

Verification **fails closed**, for the same reason the agent installers do: these
bytes become an executable that runs as SYSTEM on every Windows endpoint they
reach. A checksum file that cannot be fetched, or that carries no line for the
archive, aborts the build — it never falls through to using the bytes unverified,
and a mismatch leaves nothing in the cache.

**It refuses to install against a server it cannot reach.** Before writing
anything, the installer calls `/api/health` and then makes an authenticated call
with the agent's own key. DNS failure, connection refused, timeout, an untrusted
certificate and a rejected key are reported as five different sentences, and the
endpoint is left untouched. `--force` overrides this for a machine being imaged
before it can see the server; it then says plainly that the server was not
reached and does not claim the endpoint is talking to ExSIEM.

**It asks for Administrator rights itself.** Double-clicking runs it without
them, and it used to stop there with a message to start over from a right-click.
An interactive run now asks Windows to relaunch it elevated (the usual UAC
prompt) and continues in the new window; declining says what happened. A
`--silent` or non-interactive run never prompts — a deployment tool already
runs it elevated and must not be left waiting on a dialog nobody can see.

**Command line.** `ExSIEMAgent.exe` with no arguments installs. `--status` reports
what is installed — the task's state read back from Windows, how the agent
verifies the server, its proxy, a live reachability and credential check, and
the last lines of the agent's own log; `--uninstall` removes the task;
`--version` prints the agent version; `--force` installs despite an unreachable
server; `--url <addr>` overrides the baked address; `--ca-file <pem>` overrides
the carried server certificate (see above); `--proxy <url>` sets the proxy and
skips discovery; `--silent` (also `/S`, `/quiet`, `/qn`) suppresses the
held-open window for unattended deployment; `--run` is what the scheduled task
invokes and is not meant to be run by hand. Every run appends to `install.log`
beside the agent, falling back to `%TEMP%\\ExSIEMAgent-install.log` when the
install directory could not be created. A failure exits non-zero and says what
went wrong; the registration is **verified** with `Get-ScheduledTask` afterwards
rather than assumed from the register call.

**The agent's own output is kept.** The scheduled task has no console, so
everything the agent said about why it was not connecting — a rejected key, a
certificate, a proxy — went nowhere. It is now written to `agent.log` in the
install directory, one timestamp per line, rotated to `agent.log.1` at 5 MB.

Two notes on the artifact itself:

- **It is ~80 MB**, because the Node runtime is inside it. That is the trade for
  an endpoint that needs nothing pre-installed.
- **It is unsigned.** The official `node.exe` ships Authenticode-signed, and
  injecting the agent invalidates that signature, so the certificate table is
  removed and the result is cleanly unsigned rather than corruptly signed. Sign
  it with your own certificate if your fleet requires that — the same step the
  MSI needs. Unsigned, Windows SmartScreen may show **"Windows protected your
  PC"** on the first run: **More info → Run anyway**. The Agents page says so in
  its install steps.

If the build cannot run, the Agents page says so before you download (an amber
notice naming the missing piece) and the download itself answers `503` with the
reason rather than a generic failure.

**x64 only.** Windows on ARM endpoints use the PowerShell installer, which
detects the architecture and fetches a matching runtime.

## Certificates and installer signing

**System → Certificates** (superadmins; `server/certificates.ts`) issues and
installs the HTTPS certificate and signs the Windows agent installers. Nothing
here is configured through the environment except the optional timestamp
server; the certificates themselves are set on the screen and stored in
`system_settings`, encrypted with `FIELD_ENCRYPTION_KEY` (rows named
`certificates_private_*`, which `GET /api/system/settings` redacts).

The **Let's Encrypt** option (ACME, `server/acme.ts`) reaches the certificate
authority through `HTTPS_PROXY` when one is set, and is refused while
`EXSIEM_OFFLINE=true`. Renewals install themselves only where `install.sh
--enable-cert-ui` set up the root-owned install helper (or the service can write
`SSL_CERT_PATH`/`SSL_KEY_PATH`); elsewhere nothing is ordered and the screen says why.

| Variable | Default | What it does |
|---|---|---|
| `EXSIEM_CODE_SIGNING_TIMESTAMP_URL` | _(unset)_ | An RFC 3161 timestamp server (for example your CA's, or a commercial one) that `osslsigncode` asks to countersign each installer signature. **Unset:** a signature stops validating when the signing certificate expires — the internal CA's code-signing certificate lasts 3 years, so installers signed in its last weeks have weeks left. **Set:** signatures stay valid after expiry, and signing needs that server reachable (through `HTTPS_PROXY` when one is set) — when it is not, the download is refused with the reason rather than served unsigned. `http://` or `https://` only. |

What is issued, and how:

- **Internal CA** — RSA 3072, 10 years, `pathLen:0`. Its certificate is the one
  file to deploy to endpoints (Group Policy → Trusted Root Certification
  Authorities, an Intune *Trusted certificate* profile, or
  `Import-Certificate … -CertStoreLocation Cert:\LocalMachine\Root`).
  Replacing it un-trusts everything it issued, so the screen asks first.
- **HTTPS from the internal CA** — RSA 2048, 825 days (what Apple platforms accept
  from any CA), for the names you list. Installed as a **full chain** (leaf, then
  the CA): agents anchor on the root the server sends
  ([Agents and the server's certificate](#agents-and-the-servers-certificate)),
  so a renewal from the same CA needs nothing on the endpoints.
- **HTTPS from your CA** — the server generates the key and a CSR; the key waits
  encrypted until the signed certificate is pasted back, then moves into nginx's
  key file and the waiting copy is deleted.
- **Code signing** — issued from the internal CA (RSA 3072, 3 years,
  `extendedKeyUsage=codeSigning`), or uploaded as a PFX. An upload is unpacked
  with `openssl` (retrying with `-legacy` for the RC2 files Windows exports),
  refused when its certificate is a CA, lacks the Code Signing usage, or has
  expired, and re-packed with a password the server generates.

What gets signed: the per-agent and fleet MSI (after its properties are baked),
the per-agent and fleet `.exe`, the generic MSI at
`/downloads/agent/ExSIEMAgent.msi` (whose `.sha256` then describes the signed
copy), and the generic `ExSIEMAgent.exe` that `.exe` agents upgrade to. That last
file is named after the signing certificate, so configuring or changing it makes
each `.exe` agent upgrade once onto the newly signed build. A signature already on
the file (CI's, on the generic MSI) is replaced, not nested. A signed download
carries `X-ExSIEM-Authenticode: signed`.

Changing the HTTPS certificate to one with a **different root** — for example
from the installer's self-signed certificate to the internal CA — cuts off every
agent installed against the old one until it is reinstalled; the screen states
this and asks for confirmation before installing.

## Password reset from the server (`exsiem-reset-password`)

`sudo exsiem-reset-password <email>` resets one local account's password when
nobody can sign in. The steps are in DEPLOYMENT.md ("Locked out of an admin
account"). The command has no settings of its own. It reads:

| Variable | What it is for |
|---|---|
| `DATABASE_URL` | The database to change. Taken from the environment if set (Docker), otherwise from the install's `.env`. |
| `EXSIEM_INSTALL_DIR` | Where that `.env` is. The root-only command sets it to the install directory, `/opt/exsiem` by default. |
| `SUDO_USER` / `USER` | Not settings: the operating-system account that ran the command, recorded in the `password_reset` security audit event. |

## Windows Agent MSI

The **Windows (MSI, for GPO)** option hands a Windows user `ExSIEMAgent.msi` with that agent's server
with that agent's server URL and key already inside. Use it where a rollout
requires a Windows Installer package — GPO, SCCM, some Intune configurations.
Everywhere else the `.exe` above is the simpler path, because the MSI depends on
two things a server can be missing.

The package is built by CI on a Windows runner (nothing on a Linux server can
build it), attached to each GitHub Release and copied to the public release
repository (below); the server **customises** a cached
copy per download by writing the values into the MSI's Property table with
`msitools`.

| Variable | Default | Description |
|---|---|---|
| `EXSIEM_AGENT_DIST_DIR` | `./agent-dist` | Directory holding `ExSIEMAgent-<agent version>.msi` (+ `.sha256`). Populate it with `bash tools/fetch-agent-msi.sh`, which downloads the package for this checkout's agent version from the **public release repository** (below) and verifies it, or `--from <file>` on an air-gapped host. `install.sh` and `exsiem-update` run the fetch best-effort. |
| `EXSIEM_RELEASE_REPO` | `Arkus626/EXSIEM-Agents` (`BRAND_RELEASE_REPO_*` in `shared/brand.ts`) | `owner/repo` whose GitHub Releases the fetch script downloads from. The default is the public release repository, which needs no credential. Set it only for a fork or a mirror of your own. |
| `EXSIEM_RELEASE_TOKEN` | _(unset)_ | GitHub token for a **private** mirror named by `EXSIEM_RELEASE_REPO`: a private repo's release assets are not served from the public `/releases/download/` URL — GitHub answers 404 for an asset that exists. Falls back to `GITHUB_TOKEN`, then to the git credential this host clones with. Not needed for the default public repository. Passed as an `Authorization` header, never in a URL. |
| `EXSIEM_RELEASE_DOWNLOADS` | `on` (`BRAND_RELEASE_DOWNLOADS` in `shared/brand.ts`) | Whether this server downloads anything from the public release repository at all — the MSI fetch above and the Update Center's "newer version" check (`latest.json`, every six hours). `off` for an air-gapped server or a policy that forbids it: `tools/fetch-agent-msi.sh` then makes no request and exits 3 (reported as *skipped*), and the Update Center says the check is off. Nothing is ever downloaded from ExSIEM's source repository's releases or API. |
| `EXSIEM_MSI_EXPECTED_SIGNER` | _(unset)_ | The **CN** of the code-signing certificate the MSI must be Authenticode-signed with. The `.sha256` sidecar comes from the same release as the package, so it proves the bytes arrived intact and nothing about who produced them; a signature from your own certificate is a second trust domain that release authority does not hold. Set this when CI signs the package (see below) and `tools/fetch-agent-msi.sh` caches it only if `osslsigncode verify` accepts the signature **and** that CN is the signer — fail-closed once set: a missing `osslsigncode` (`apt install osslsigncode`), an unsigned package or any other signer aborts, and nothing is cached. **Required on the `--from` path** (2.1339.0 audit, M-07): a file handed to the script has no release behind it, so it must name a publisher as well as match a checksum. On the release-fetch path it stays optional; unset, the sidecar check alone applies and the Agents page reports `publisherVerified: false` with the reason. |
| `EXSIEM_MSI_ALLOW_UNVERIFIED` | _(unset)_ | **Development only, and inert unless set to exactly `yes-i-am-developing-exsiem`.** The one way past the `--from` requirements above: with it, `tools/fetch-agent-msi.sh` caches a locally supplied MSI that has no `.sha256` sidecar and no `EXSIEM_MSI_EXPECTED_SIGNER`, printing `UNVERIFIED` as it does. A truthy value (`1`, `true`, `yes`) is **not** the token and changes nothing. Never set it on a server: the package it waves through installs a SYSTEM-level scheduled task on every Windows endpoint it reaches. |

Two things can be missing on a server and the Agents page reports which:

- **No cached MSI** — Windows downloads fall back to the PowerShell installer
  (`exsiem-agent-install-windows.ps1`) under its own name, with the reason in an
  `X-ExSIEM-Installer-Fallback` response header. Fix: run the fetch script, restart.
- **No `msitools`** — the generic MSI is still served for `msiexec`/GPO use, but
  per-agent downloads fall back to the script. It is in `install.sh`'s base tools,
  in the Docker image, and `exsiem-update` installs it on an upgrade if the host
  predates that — so this should self-heal. If it did not (no network at update
  time, apt held back): `apt install msitools`, restart.

**Signing.** The generic package is Authenticode-signed and RFC 3161-timestamped
in CI **only when the repository owner supplies the organisation's own
certificate**: the repository secrets `MSI_SIGNING_PFX_BASE64` (the certificate
and key as a base64-encoded PKCS#12) and `MSI_SIGNING_PFX_PASSWORD`, plus the
repository variable `MSI_SIGNING_SUBJECT` — the exact signer subject the build
must find on the result, or it fails (`.github/workflows/agent-msi.yml` explains
each, and why no throwaway certificate is generated). They must be **repository
(or organisation) secrets**: `release.yml` forwards exactly those two to the MSI
workflow it calls (a called workflow sees no secret it is not passed), and the
build job names no deployment environment, so secrets scoped to the `release`
environment are not visible to it. Before 2.1402.0 nothing forwarded them, so an
automatic release could never sign and published no MSI (audit RG-01).

Since 2.1339.0 (audit M-07) those three are **required to publish an MSI at
all**. A push or pull-request build with no certificate is still built, verified
and marked **unsigned** in its job summary — that lane exists to prove the
`.wxs` compiles, and nobody installs its output. A run that would attach the
package to a GitHub Release refuses instead: the MSI installs a SYSTEM-level
scheduled task, and a `.sha256` from the same release authenticates nobody.
**Until the signing material is configured, releases therefore publish with no
MSI asset**, and `tools/fetch-agent-msi.sh` reports it as *not published yet* (exit 4).
That is the intended failure: no MSI rather than an unattributable one.

Then set `EXSIEM_MSI_EXPECTED_SIGNER` above on each server, so it refuses
anything else.

A baked MSI is unsigned by construction either way: baking modifies the file.
Use the **generic** package (`/downloads/agent/ExSIEMAgent.msi`) for fleet
rollouts, and pass `EXSIEM_URL` / `EXSIEM_ENROLL_TOKEN` on the `msiexec` line. Add `EXSIEM_SERVER_SIGNING_KEY=<publicKey from GET /api/agents/signing-key>` so the agent verifies manifests and actions from its first poll instead of pinning on first contact; the copies the Agents page bakes carry it already.

For a server whose certificate a stock agent does not trust (see **Windows
agents and the server's certificate**), the package takes two more properties,
which baked copies carry already: `EXSIEM_SERVER_CA` — the CA or self-signed
certificate as base64 DER, comma-separated (`openssl x509 -in ca.pem -outform der | base64 -w0`)
— or `EXSIEM_SERVER_FINGERPRINT`, the sha256 of a self-signed certificate to
pin. A cached package built before these existed would accept them and ignore
them, so the server checks the package's custom action first: when it does not
pass them through, a Windows download that needs them falls back to the
PowerShell installer (which carries the certificate), with the reason in
`X-ExSIEM-Installer-Fallback`.

## The public release repository

What a running server downloads from GitHub — the signed MSI, the signed add-ons,
`latest.json` — comes from a separate **public release repository**,
[`Arkus626/EXSIEM-Agents`](https://github.com/Arkus626/EXSIEM-Agents), not from the
source repository `ExSIEM/ExSIEM`. It is named once in `shared/brand.ts`
(`BRAND_RELEASE_REPO_OWNER` / `BRAND_RELEASE_REPO_NAME`).
It holds release **files**, never source:

| File | Read by |
|---|---|
| `ExSIEMAgent-<agent>.msi` + `.sha256` | `tools/fetch-agent-msi.sh` (install, `exsiem-update`) — only ever the signed package |
| `exsiem-ktel-*`, `SHA256SUMS(.sig/.pem)`, `addons-manifest.json(.sig/.pem)` | the signed kernel-telemetry add-ons |
| `latest.json` | the Update Center's "newer version" check |

What does **not** come from it: agents install and update from their own ExSIEM
server (the Windows `.exe` is built there; Linux/macOS installers and agent
updates are served from `/downloads/agent/` and a signed manifest), the iPhone
app is the PWA the server serves, and the server itself is installed and updated
from the source repository (`sudo exsiem-update` clones `main`; an offline host
passes a copy with `--source <clone>`).

**How releases get there.** `release.yml` calls
`.github/workflows/publish-public-release.yml` after each release. It re-proves
the release's provenance, copies an **allow-list** of its files (a file added to
the release later is not published until it is named there; release notes are
not copied, since a CHANGELOG entry can describe a fix in detail before servers
have it), writes `latest.json`, and marks the release *latest* only when it is the
highest version there.

`latest.json` is written only when the release carries the **complete signed
add-on bundle** — every `exsiem-ktel-*` sidecar listed in and matching
`SHA256SUMS`, both cosign signature pairs, no empty file. Otherwise the publish
job fails and nothing reaches the public repository. The signed MSI is the one
optional file (it exists only once MSI signing is configured); its absence is
stated in the run summary.

**A release missing assets.** The release is cut first and its assets are
attached afterwards, so a failed signing or upload step can leave a published
release without them. Later automatic runs do not rebuild (that would retry on
every push) but warn, naming what is missing. To repair it, run **Actions →
Release → Run workflow** from `main`: it rebuilds the assets from the commit the
existing tag already points at (never re-tagging), re-proves that commit's
provenance, attaches them, and re-runs this publish. Every asset is built from
exactly that commit and refused at upload if it was not (audit RG-02).

**Setup — once, by the repository owner.** The workflow writes to the public
repository with its own token, never with the source repository's:

1. GitHub → Settings → Developer settings → *Fine-grained tokens* → **Generate
   new token**. Resource owner: the account that owns the public repository.
   Repository access: **Only select repositories** → `EXSIEM-Agents`.
   Permissions: **Contents: Read and write** (Metadata: read is added for you).
   Nothing else.
2. In the **private** ExSIEM repository: Settings → Secrets and variables →
   Actions → **New repository secret**, name `EXSIEM_RELEASES_TOKEN`, value the
   token.
3. The next release publishes. Until the secret exists, releases succeed and the
   run summary says *not published*; servers report *no release published yet*.

A release's tag points at the public repository's default branch, so that
branch needs a commit (a README is enough; `EXSIEM-Agents` has one). To move it — say to the
ExSIEM organisation — transfer it and change the two constants in
`shared/brand.ts`; nothing else names it.

---


## Text-search indexes on the log table

Every message search in ExSIEM is a substring match (`message ILIKE '%…%'`). On PostgreSQL that is fast only with a trigram index, and a trigram index on `message` is the most expensive thing an insert has to maintain — so it is **off by default** and the operator chooses.

| Variable | Default | What it does |
|---|---|---|
| `ENABLE_TRGM_INDEXES` | `false` | `true` creates trigram (GIN) indexes on `security_logs.message`, `source`, `category` and `user` at startup. Substring search then uses an index instead of reading the table. |
| `ENABLE_KEYWORD_SEARCH_INDEX` | on (see text) | The whole-event search index: one trigram (GIN) index over a single text per event that holds every place a bare keyword is matched. A bare-keyword search asks that index first and runs the exact test on what comes back. **Unset:** built at startup, without blocking writes — except on an install whose log table is already larger than `KEYWORD_SEARCH_INDEX_AUTO_MAX_GB`, which is told what the build needs instead. **`true`:** built whatever the size. **`false`:** not built; an index that already exists is left in place and still used (drop it yourself with `DROP INDEX CONCURRENTLY idx_security_logs_event_text_trgm`). Measurements and the insert cost are below. |
| `KEYWORD_SEARCH_INDEX_AUTO_MAX_GB` | `20` | With `ENABLE_KEYWORD_SEARCH_INDEX` unset, the largest log table (with its indexes) that gets the whole-event search index built automatically. The build writes an index about 40 % of the table's size on the database server, and the server process cannot see how much disk is free there; a database disk that fills up stops ingest. Above this size the startup log names the size and the room needed, and nothing is built until `ENABLE_KEYWORD_SEARCH_INDEX=true`. `0` means never automatically on a non-empty table. |
| `ENABLE_TIMESCALEDB_HYPERTABLE` | `false` | Convert `security_logs` to a TimescaleDB hypertable (one-day chunks, compressed after a day). Only acts when TimescaleDB is installed and in `shared_preload_libraries`. **Off unless set to `true`:** the conversion rewrites the log table, and it used to be attempted on every start wherever TimescaleDB was preloaded — it never took effect, through a bug, and is now a decision. Cannot be combined with native partitioning of the same table. Not exercised against a real TimescaleDB in the change that made it opt-in. |
| `TIMESCALEDB_RETENTION_DAYS` | unset | With the hypertable enabled, installs a TimescaleDB policy that **drops** events older than this many days, inside the database and independently of ExSIEM's own retention settings. **No default** (it used to be 365): unset means no such policy. A whole number of days; anything else is ignored rather than guessed. |

What it costs and buys, measured on a copy of `security_logs` (150,000 rows per insert run, 600,000 rows for the searches; one machine, so read the ratios, not the absolutes):

| | Without (default) | With `ENABLE_TRGM_INDEXES=true` |
|---|---|---|
| Insert, 150,000 rows | about 9.5 s | about 21 s — the `message` trigram index alone is roughly half of all insert time |
| `count(*)` of a substring match over 600,000 rows | about 390 ms, growing in step with the table | a few ms for a selective term |
| Newest 50 matches of a common term | fast either way — read newest-first off the time index | same |

Turn it on when analysts search for rare strings across a large table and ingest has headroom; leave it off when ingest rate is the constraint, or when ClickHouse holds the searchable copy. The indexes are built `CONCURRENTLY`, so enabling it on a large table takes time but does not block ingest. Setting it back to `false` stops creating them; it does not drop them.

**Bare keywords (`ENABLE_KEYWORD_SEARCH_INDEX`).** A word with no field in front of it — `dropper.exe`, `fin-db-07` — matches an event when it appears *anywhere* in it: the message, source, user, either address, category, action, or any value of the normalized document or the raw record. The column indexes above cannot answer that, so without this index the search reads every event of the tenant in the time range.

By default ExSIEM maintains one index over one text per event (`exsiem_event_text_v1`: all of those places, joined). A keyword search asks the index which events contain the characters, then runs the exact test on those. The indexed text is a superset of what the exact test reads — it also contains the documents' field names, which the exact test then rejects — so the index can never hide an event the search would have found: results are identical with and without it (`tests/keyword-search-index-is-a-superset.test.ts` compares them term by term against a real PostgreSQL, negation included).

Measured with `tools/bench-keyword-search.ts` on 500,000 events built by the real parser and normaliser (one 2-core machine; read the ratios, not the absolutes):

| | Without (`ENABLE_KEYWORD_SEARCH_INDEX=false`) | With the index (default) |
|---|---|---|
| A rare word, wherever it is in the event | 8–9 s | 8–31 ms |
| A word on about 1 event in 200 | about 4.5 s | about 75–86 ms |
| A word that is not there | about 7.7 s | 6–14 ms |
| A common word (1 event in 5) | about 2.9 s | about 1.4 s |
| Events found | — | the same, for every question |
| Insert, 50,000 rows (database time) | 10.7 s — 214 µs a row | 20.4–22.1 s — 408–441 µs a row, about **twice** |
| Index size | — | 216 MB against a 558 MB table (39 %); built in about 83 s |

It is on by default because the search is what an analyst waits on. Turn it off (`ENABLE_KEYWORD_SEARCH_INDEX=false`) when ingest rate is the constraint: it roughly halves the rate one writer can sustain. It never trades away stored events — an insert that is slower is still written. The index is built `CONCURRENTLY`, so enabling it on a large table takes time but does not block ingest, and search keeps using the exact path until PostgreSQL reports the index valid. Setting it back to `false` stops creating it; it does not drop it (`DROP INDEX CONCURRENTLY idx_security_logs_event_text_trgm` does), and an index that exists is used whatever the setting says. Terms of one or two characters, and terms containing a quote or a backslash, always take the exact path.

A third text index used to exist: a word (tsvector) index on `message`, created on every install. No query ever used it, and it cost about a third of insert time on a default install (14.4–15.2 s against 9.4–9.5 s for the same 150,000 rows). It is no longer created, and an existing install drops it at the next start.

## Performance Tuning Summary

For a dedicated 500K+ EPS deployment:

```bash
# .env on Ubuntu
DATABASE_URL=postgresql://exsiem:strongpass@localhost/exsiem_db
SESSION_SECRET=<64-char random hex>
NODE_ENV=production
PORT=5000
SYSLOG_PORT=5514

# Database pool (4 batch lanes + API + AI = ~40 concurrent queries)
DB_POOL_MAX=100
DB_POOL_MIN=20
DB_IDLE_TIMEOUT=60000

# Local AI (GPU recommended)
OLLAMA_BASE_URL=http://localhost:11434
```

**OS tuning for high UDP/TCP throughput:**
```bash
# /etc/sysctl.conf
net.core.rmem_max=134217728
net.core.wmem_max=134217728
net.core.rmem_default=1048576
net.core.netdev_max_backlog=65536
net.ipv4.udp_mem=102400 873800 16777216

# Apply
sudo sysctl -p
```

**SystemD limits for ExSIEM service:**
```ini
# /etc/systemd/system/exsiem.service
[Service]
LimitNOFILE=1000000
LimitNPROC=65536
TasksMax=infinity
```

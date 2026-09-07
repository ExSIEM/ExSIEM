# Full codebase review — September 2026 (2.1251.0)

A read-everything review of the server, ExQL/query layer, ingest surfaces, detection and
SOAR engines, integrations and crypto, the React client, the endpoint agent, and the
deployment / supply-chain surface. Nine parallel reviewers, each re-verifying claims
against source; every item below marked **fixed** was reproduced (or traced end to end)
before it was changed, and every fix carries a gate that was shown to fail with the
defect reintroduced.

**What ran here:** `tsc`, the full security-regression gate (10 916 checks), every gate
named below, the 20+ neighbouring gates that read the changed files, the esbuild server
bundle, `vite build`, `npm ci` and `pnpm install --frozen-lockfile` on clean extracts,
and the release-age audit. **What did not:** Docker, a live PostgreSQL / ClickHouse, a
real IdP or provider key. Findings that need those are marked as verified by reading.

---

## Fixed in this round

| ID | Sev | Area | Finding | Gate |
|----|-----|------|---------|------|
| R-01 | High | AuthZ | Twenty-six admin handlers in `routes.ts` authorised on the caller's **stored home role** (`storage.getUser(...).role`), so the MSSP grant clamp (`X-Selected-Tenant` → role ≤ analyst) never reached them. A home-tenant admin with a *view-only* grant could create/promote/reset-password/delete the customer's users, lock the customer out, or run log cleanup on their data. Now `roleAtLeast(effectiveRoleFor(req), …)`. | `tenant-switch-authorization-order` (extended; was pinning one spelling only) |
| R-02 | High | Ingest | `isSafeRegex` reset its adjacency chain at every `(` `)` `|`, so `\d+(?:\d+)x` — identical backtracking to the refused `\d+\d+x` — was accepted. Measured 3.3–4.6 s per 3 000-char line. A Log Source **multiline start pattern** runs on the main event loop with no CPU budget. Detector now treats groups as transparent and repeated groups as wide atoms. | `custom-parser-redos` (+6 bypass cases) |
| R-03 | High | Ingest | Syslog TCP reassembly did `buf.split(/\r?\n/)` on the whole retained buffer per chunk: O(n²), 2.2 s of main-loop CPU per connection at 16-byte segments, unauthenticated, 100 conns/IP. Now scans only the new bytes. | `syslog-tcp-line-split` (timing + wiring) |
| R-04 | Med-High | Ingest | HEC mapped every line/event into a log object *before* the 10 000-event cap: a 20 MB "a\n" body cost ~10 s and ~380 MB before the 413. Count first, map second, both handlers. | `hec-event-cap-before-map` |
| R-05 | Med | Ingest | OTLP capped records and bytes but not attribute width: 1.9 M KeyValues on one record = 600 ms + 255 MB per request. 200 000-attribute budget per decode. | `otlp-attribute-cap` |
| R-06 | High | Agent | Self-upgrade accepted an **unsigned** manifest whenever no verify token was set (the default), while `enableAutoUpgrade` is server-pushable — a compromised or impersonating server could push "on" and ship root JavaScript fleet-wide. Same class the sidecar closed in 2.617.0. Agent now fails closed; local-only `allowUnsignedUpgrade` waiver. | `agent-selfupdate` (+7 cases) |
| R-07 | High | Secrets | `agent/README.md` told operators to copy `FIELD_ENCRYPTION_KEY` / `SESSION_SECRET` onto every endpoint as the verify token — the at-rest master key, audit-seal key and action-signing key. New `AGENT_MANIFEST_SIGNING_KEY` (dedicated; falls back with a logged warning). | `agent-manifest-signing-key` |
| R-08 | High | Config | `.env.example`'s `CHANGEME_run_openssl_rand_base64_*` values passed **both** boot guards and `install.sh` preserved them, so a copied template booted production on published secrets. One shared `PLACEHOLDER_CREDENTIAL_RE`, applied to `SESSION_SECRET` too; `install.sh` regenerates a placeholder. | `env-example-placeholders-refused` |
| R-09 | High | Audit | The 365-day audit log stored `x-cluster-key`, `x-node-secret`, `x-webhook-token`, `x-enrollment-token`, `x-auth-access-token` and raw `?token=` query strings verbatim. Header list extended plus a name-shape rule; every query capture sanitised. | `audit-log-header-redaction` |
| R-10 | High | Deploy | The root `Dockerfile` image (README quick start) could not boot: `server/index.ts` statically imported `./vite` → `vite` (a devDependency) at the top of `dist/index.js`; `npm ci --production` → `ERR_MODULE_NOT_FOUND`. `deploy/Dockerfile` masked it by reinstalling the dev tree. Static serving moved to `server/staticServe.ts`; the dev server is a runtime-resolved dynamic import. | `production-bundle-dev-imports` (runs the real bundler, reads the metafile) |
| R-11 | High | Deploy | `release.yml` (`workflow_run` + `branches: [main]`, `contents: write`) matched a fork PR whose branch was named `main` and would release the fork's commit. Job now requires `event == push`, `head_branch == main`, `head_repository == this repo`. | `deploy-surface-hardening` |
| R-12 | High | DB | `dbOptimize` ran `CREATE INDEX CONCURRENTLY` on the main pool (`statement_timeout` 30 s): any build over 30 s was cancelled, left INVALID, dropped and retried on every boot, never converging. Dedicated `ddlPool` with no statement timeout and a lock timeout. | `ddl-executor-no-statement-timeout` |
| R-13 | Med | SOAR | `create_ticket` `assignTo` resolved users across **all tenants** (email / display-name oracle, foreign-tenant `assigned_to`). Tenant predicate added. | `soar-tenant-scope-and-script-env` |
| R-14 | Med | SOAR | `run_script` children inherited the whole server environment (`DATABASE_URL`, `FIELD_ENCRYPTION_KEY`, provider keys), invocable by any tenant admin with log-derived operands. Allow-listed environment plus `SOAR_TENANT_ID`. | same |
| R-15 | Med | Response | `block_ip` located the agent **by the target address** — the host to be blocked — and queued "block your own IP"; the agent refused, enqueue counted as effected, the step reported success and the perimeter tier never ran. Locator is now `hostHint`; queued params are validated before signing. | `containment-block-ip-dispatch` |
| R-16 | High | AI | `/api/ai-models/:id/test` on a loopback endpoint accepted `/x?y=/chat/completions`, POSTed it as-is with custom headers, and echoed the whole upstream body — a request/response oracle against any loopback service. Query/fragment refused on loopback, path check on `URL.pathname`, only assistant text returned. | `ai-model-test-hardening` |
| R-17 | Med | Auth | `POST /api/auth/mfa-backup-codes` needed only a session: a hijacked tab minted a persistent second factor. Requires a current TOTP with lockout / replay claim, like `mfa-disable`. | `mfa-backup-codes-step-up` |
| R-18 | Low | Auth | WebSocket auth read `session.user` — a field nothing writes — so every OIDC/SAML session got 401 on upgrade and no live feed. Reads `session.passport.user` now. | `websocket-sso-session` |
| R-19 | Med | Client | Six client-side CSV exports (ExQL rows, security-audit events, compliance evidence, IOCs, billing, breach) had no formula defang; IOC export left cells unquoted. One `client/src/lib/csv.ts`. | `client-csv-formula-defang` |
| R-20 | Med | Client | The service worker was registered twice (`main.tsx` by app version, `register-sw.js` by bundle hash) for one scope; each activation purged the other's cache on every load. | security-regression #543 (extended) |
| R-21 | Med | Deploy | Root `Dockerfile` ran as `node` owning nothing: `/var/log/exsiem`, `/app/logs` and the durable ingest spool were unwritable (fallback error swallowed). `deploy/docker-compose.yml` never passed `FIELD_ENCRYPTION_KEY` (fell back to `SESSION_SECRET`). ART compose healthchecked with `curl` the image lacks. | `deploy-surface-hardening` |
| R-22 | Med | Docs | `GETTING_STARTED.md` pointed at a `setup.sh` that does not exist, a manual-Docker path that cannot start (wrong variables), and Node 20 while the npm scripts need 22.9 (`--env-file-if-exists`). `engines.node` and both Dockerfiles now say 22; `CLUSTER_LEADER_ELECTION` and `AGENT_MANIFEST_SIGNING_KEY` documented in the reference and `.env.example`. | `first-run-docs-coverage` |
| R-23 | Med | Deps | `qs`/`body-parser`/`express` and `@xmldom/xmldom` (SAML path) advisories. Both lockfiles regenerated under the 7-day window; `npm ci` and `pnpm --frozen-lockfile` verified on clean extracts. `qs` GHSA-x5fp / GHSA-4mjr remain: the fixed release is younger than the window — re-run `npm run lock:npm` after **2026-09-08**. | `npm-install-contract`, `audit:age` |

## Found and NOT fixed here (deferred with a recommendation)

| ID | Sev | Area | Finding | Recommendation |
|----|-----|------|---------|----------------|
| D-01 | High | DB | `migrations/0019_compression_format_honesty.sql` runs `ALTER TABLE security_logs … DROP DEFAULT` and a full-table `UPDATE` in **one transaction**: ACCESS EXCLUSIVE on the hot table for the whole rewrite; a mid-way failure rolls back and re-runs. Not changed: the applier keys on file checksum, so editing a shipped migration re-runs it everywhere. | New migration that does nothing; treat `'zstd'` + `storage_tier='hot'` as legacy in the reader; add a gate that refuses unbatched DML on `security_logs`/`alerts` in `migrations/`. |
| D-02 | Med | DB | `0010_alerts_trgm_description.sql` builds a GIN index without `CONCURRENTLY` (SHARE lock on `alerts` for the build). | Same caveat as D-01; fix forward in `dbOptimize` (already CONCURRENTLY) and gate new migrations. |
| D-03 | Med-High | ExQL | Pooled fetches pull up to 50 000 full rows (both JSONB payloads) with no per-user/per-process in-flight cap; `/api/exql/execute` is any-role at 300/min. Slow scans (`=~`, `np.*`) run on the main pool with no default time bound and an unconditional `count(*)`. | In-flight semaphore (per user + per worker), project only referenced columns, default `last 24h` when no time expression, run on the interactive pool. |
| D-04 | Med | Retention | `retentionEngine` DELETEs for `alerts`, `ai_insights`, `login_events`, `ueba_anomalies`, `soar_playbook_executions` are unbatched under the 30 s timeout: a large backlog is cancelled hourly and everything after it never runs for that tenant. | Same `id IN (SELECT … LIMIT 5000)` loop already used for `security_logs`/`offenses`. |
| D-05 | Med | Audit | `auditSeal` silently re-roots after `DELETE FROM audit_checkpoints`; `verifyAuditLog` accepts the fresh chain. | Out-of-database anchor (latest seq + signature hash in a file / syslog); refuse seq ≤ anchor without an operator reset. |
| D-06 | Med | Auth | SAML email auto-link binds onto any same-tenant **passwordless** account regardless of role (an OIDC-provisioned superadmin colocated with a tenant admin's IdP). | Refuse auto-link above the SSO config's provisionable ceiling; bind existing accounts by (entityId, NameID). |
| D-07 | Med-Low | Engine | The regex execution budget uses `process.cpuUsage()` (process-wide, counts worker threads) and now persists `is_enabled=false` cluster-wide on a busy worker. | Measure in an isolated worker thread, or require two consecutive refusals before persisting. |
| D-08 | Low-Med | SOAR | Auto-trigger `continue`s past `requiresApproval` playbooks instead of queueing `waiting_approval`. | Insert the row as `waiting_approval` inside the dedup transaction. |
| D-09 | Low-Med | Engine | Threshold recount hydrates up to 20 000 rows synchronously with no `yieldIfSliceExpired()`. | Chunk with yields; SQL superset prefilter for exact-match first conditions. |
| D-10 | Low | Crypto | `encryptField` has no AAD, and the integration PATCH accepts raw ciphertext (skipping the webhook-URL check). | AAD = `table.column:tenantId`; accept only the mask sentinel on PATCH. |
| D-11 | Low | Client | Cross-origin reachability probes in `mobile-install.tsx` / `federated-search.tsx` are blocked by the app's own CSP (`connect-src 'self'`) and always report "unreachable"; WebSocket ignores a superadmin's selected tenant (home-tenant toasts over the customer view); CSP `connect-src wss: ws:` / `img-src https:` allow any host. | Probe server-side behind the SSRF policy; `?tenantId=` on `/ws` validated like `enforceTenantIsolation`; name the host in CSP. |
| D-12 | Low | Deploy | `install.sh` re-install / `exsiem-update` `rsync --delete` excludes miss `.ingest-spool`, `.exsiem-state`, `.cluster-node`, `data/geoip`; `go-processor` strips `?secure=true` and never enables ClickHouse TLS, no Kafka TLS/SASL, Go 1.22; support-bundle redaction misses `exs_<hex>` keys and user-less `redis://:pw@` URLs; `deploy/Dockerfile`'s stray `npm install drizzle-kit`. | Add the paths to both exclude lists; wire `clickhouse.Options.TLS` from the DSN; bump Go; `\b` → `(?<![A-Za-z0-9_])` in the redactor; delete the npm install line. |
| D-13 | Low | Ingest | Custom-parser CPU budget is a 200-sample windowed average (evadable); the multiline / logGate paths have no runtime budget at all. | Per-evaluation ceiling in addition to the average; apply to the multiline start pattern. |
| D-14 | Info | AI | No DLP scrubbing of log content before it is sent to a cloud model; `FIELD_ENCRYPTION_KEY` unset falls back to `SESSION_SECRET` without refusing production. | State it in docs; refuse production without a dedicated key in a future release. |

## Checked and sound (so the next reviewer can skip it)

ExQL → SQL compilation (identifier allow-lists, parameterised literals, un-overridable
tenant predicate, function/system-table reach); ClickHouse parameter binding and
guardrails; cold-tier queries; session fixation, cookies, CSRF posture, API-key hashing
and scoping, login throttling, SAML signature policy, OIDC `email_verified`; SSRF guard
usage across every poller, connector and notification channel; secrets at rest
(AES-256-GCM, fresh salt/IV; cold tier with AAD); backup/restore; agent active-response
allow-list, live query, mTLS, TLS defaults, spool, memory bounds, Windows installer ACL;
Beats/Lumberjack, OTLP gRPC, batch writer and staging drains; prototype-pollution guards;
SOAR templating, approvals, storm controls, outbound dispatch; correlation dedup and
offense locking; leader election; all three `dangerouslySetInnerHTML` sites; WebSocket
server auth and caps; static caching; compose port binding and secrets; install.sh
entropy and permissions; CI permissions; logger rotation and support-bundle redaction.

---

# Round two (same day)

A second pass over the areas round one only sampled: `storage.ts` method by method,
cases and reports, SSO/LDAP and cluster trust, the detection content layer (feeds,
parsers, Sigma), the remaining agent modules and the generated installers, the
client/server contract, schema and tooling, and process lifecycle. Same method, same
rules: every fix below has a gate (`tests/review-round2-deferred-fixes.test.ts`,
`tests/review-round2-findings.test.ts`, plus extended existing gates) shown red with the
defect reintroduced.

**What ran here:** `tsc`, the security-regression gate (10 916), both new gates, every
existing gate that reads a changed file, `go build` / `go vet` / `go test` for the Go lane,
and `vite build`. **Not exercised:** Docker, a live PostgreSQL/ClickHouse, LDAP, an IdP, a
multi-node cluster, Windows PowerShell, dpkg.

## Fixed in round two

| ID | Sev | Area | Finding |
|----|-----|------|---------|
| R2-01 | High | LDAP | `POST /api/ldap/sync` merged a caller-supplied host/port/bindDn over the env while still falling back to `LDAP_BIND_PASSWORD`: a tenant admin bound the directory service account to a host of their choosing (simple bind, password on the wire). The env password now binds only to the env target; a sync never lowers a superadmin. |
| R2-02 | High | Update | `/api/system/update` and `/cluster-update` accepted a stored *admin* role (restart the shared SIEM, pull `main`); the cluster-key branch let any collector update the manager. Superadmin on the effective role; key-initiated updates on ingest nodes only; the auth promise no longer leaks on 401. |
| R2-03 | Med | Cluster | `/api/cluster/alerts` and `node-stats` answered the shared key on the manager with every tenant's alert titles; "deleting" a node set it `offline` and its next heartbeat set it back. Ingest-node-only reads; delete revokes the secret. mTLS with no pinned CA now refuses to start. |
| R2-04 | Med | Crypto | Direct cold-tier blobs consulted only the primary key, so a documented key rotation made every pre-envelope object unreadable. The ring is tried on an auth failure. |
| R2-05 | Med | Cases | Case access kept the pre-B50 superadmin rule (any workspace, any tenant). Attachment uploads gained the per-user limiter and 400/413 mapping; PATCH `tags` is a string array and `resolutionNotes` is capped; `deleteSoarPlaybook` proves ownership before deleting history. `/api/security-logs` clamps `page` and defaults to 24 h. Mail links get `PUBLIC_BASE_URL` (`server/lib/publicUrl.ts`). |
| R2-06 | High | Feeds | No private/bogon filter on the feed path (`0.0.0.0 evil.example` hosts files ingested the sinkhole and dropped the domain → "IOC Match: high" on every loopback event); CIDR indicators stored as `IP` with `/nn` could never match (two catalogue feeds were dead content); IPv6 indicators were dropped; `999.1.1.1` was an IP. Poison filter on every path, hosts-file convention, `/32` collapsed, prefix matching in the cache, IPv6 classified, bounded octets. |
| R2-07 | High | Parsers | `safeIp` dropped `::ffff:a.b.c.d` (every dual-stack source lost its address); ISO-header auth lines (rsyslog ForwardFormat, no PRI) never reached `parseAuthLog` — no `login_failed`, brute-force rules blind; CEF `\|` header escapes shifted every field; Zeek ISO `ts` and any parser returning Invalid Date were stamped with ingest time. |
| R2-08 | Med | Sigma | `Field: ''` / `null` compiled to `contains ""` — an enabled-by-default rule that matched every event. The importer fails loud; the engine treats an empty `contains` needle as never-matching. |
| R2-09 | High | Agent | Windows installer wrote `agent-config.json` with a BOM the agent could not parse (no Windows host ever registered); a supervised post-upgrade exit 0 was not restarted by `Restart=on-failure` / `-RestartCount` (fleet stopped after an auto-upgrade); `.deb` embedded the API key in a world-readable postinst; installers adopted a user-writable PATH `node` into a root/SYSTEM service; the agent-side log-pipeline ReDoS guard had round one's group bypass (1 s per 2 KB message); FIM read whole files into memory with no cap and a truncated walk reported evicted files as deleted; a pushed non-array list key crash-looped the agent. |
| R2-10 | High | Client | The MSSP grant clamp was invisible to the client (full admin UI, every page 403). `/api/auth/user` reports `effectiveRole`; `useRole` prefers it and fails closed to viewer. Security Dashboard was analyst-visible with an admin-only data source; the operations health card rendered fabricated zeros for analysts; `datetime-local` values were sent zone-less and read as UTC (searches and SLA deadlines off by the browser offset). |
| R2-11 | High | DB | `db:push` (drizzle-kit) drops every index `shared/schema.ts` does not declare — 42 migration indexes on the second run, 13 never rebuilt. `tools/db-push.cjs` snapshots `pg_indexes` before the push and re-creates what vanished. |
| R2-12 | Med | Go | CEF/LEEF records were stamped with receive time (Node used `rt`/`end`/`devTime`); `/health` was a literal `ok` while every batch was dropped. Device time parsed; health is 503 `degraded` on recent drops or a stalled writer; Kafka read errors counted. |
| R2-13 | High | Lifecycle | The cluster primary had no signal handler: SIGTERM killed it and Node's cluster child code `exit(0)`'d every worker mid-flush (reproduced on Node 22). The heap-recycle path exited without flushing. The pinned leader connection had no `error` listener (a PG restart killed the worker). Syslog stop left sessions open and drained into a destroyed pool. All four fixed; buffered lanes are spilled on any process exit. |
| R2-14 | Med | Tooling | `verify:e2e` deleted alerts/offenses by title across tenants with no guard; a test `TRUNCATE`d the durable ingest queue without the disposable-DB guard; the support-bundle redactor missed `exs_<hex>` keys and user-less `redis://:pw@` URLs. |
| R2-15 | Med | Deferred items from round one | D-03 ExQL in-flight cap (per user + per worker, 429), D-04 batched retention deletes, D-08 approval-required playbooks queued as `waiting_approval`, D-09 threshold recount yields, D-11 error boundary above the shell, D-12 install excludes / logrotate path, D-13 per-evaluation parser ceiling, WebSocket flood reply through the backpressure cap. |

## Still deferred after round two

| ID | Sev | Finding | Recommendation |
|----|-----|---------|----------------|
| D2-01 | Med | The API self-update spawns the root-only `exsiem-update` without `sudo`, so it fails on every installer deployment; a successful in-process update exits 0 and the slot is not respawned. | Scoped sudoers entry + `sudo -n`, or a marker a root path unit acts on; exit with a respawn code. |
| D2-02 | Med-Low | `authLimiter` / `apiLimiter` use a per-worker MemoryStore (effective limits × worker count). | A `Store` over `ClusterRateLimiter`. |
| D2-03 | Low-Med | Lumberjack frames inflate synchronously (up to 64 MB, ~70–100 ms each); `POST /api/attack-paths` fans out one INSERT per user-supplied node. | Async inflate with the same cap; length cap + batched insert. |
| D2-04 | Low | LEEF `devTimeFormat` ignored; Sigma numeric values on message-flattened fields are 1–2 char substring matches; syslog envelope hostname dropped when a vendor parser claims the payload; Windows 4625 `action` vocabulary differs by transport. | Per finding in the round-two parser report. |
| D2-05 | Low | Compliance scheduled-report `email_recipients` is never written (feature is dead); analysts may set executive-report recipients; case route reads still bypass `assertTenantAccess` by helper (now equivalent). | Add the field to the schema; consider admin for recipients. |
| D2-06 | Low | Cleanup tools decide "test tenant" by name heuristics; `cleanup-test-users` treats `@test.com` as disposable. | Explicit id lists / `--yes` and a production check. |
| D2-07 | Info | `ai_model_status.model_id` is an `ON CONFLICT` target; the unique index comes from `dbOptimize` at boot, not the schema — verify on a live DB. AI-client collector reads only the service account's home. Agent `http://` base URL yields a plaintext runtime download. | Declare the unique index in `shared/schema.ts`; enumerate user homes; refuse non-loopback `http://` without an override. |

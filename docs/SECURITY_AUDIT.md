# ExSIEM Security & Reliability Audit

Full-system audit (server, Go processor, installer, Docker, CI) run with a fleet
of parallel review agents, then re-scanned with the `claude-fable-5` model. Each
finding below was verified against source. This file tracks what was fixed and
what remains.

Severity: **CRITICAL** (data loss / auth bypass / RCE-class), **HIGH**,
**MEDIUM**, **LOW**.

---

## ✅ Fixed (landed on `main`)

| Area | Finding | Commit |
|---|---|---|
| Access control | `PATCH /api/users/:id` let an admin grant `superadmin` (cross-tenant takeover) | `f055fd6` |
| Access control | `threatHunting` / `socGamification` / `zeroTrust` / `/api/enterprise` missing `enforceTenantIsolation` | `f055fd6` |
| IDOR | `ai-task-assignment` + `system-security` mutations scoped by `id` alone | `f055fd6` |
| IDOR | `threat-hunts` PATCH read-back returned another tenant's record | `622fce3` |
| Pipeline | Per-worker alert-number counter → duplicate/non-monotonic numbers | `6eda80e` |
| Pipeline | Dedup fingerprint bucketed on processing time, not log time | `6eda80e` |
| Durability | ClickHouse `wait_for_async_insert:0` acked before durable flush (silent log loss) | `6eda80e` |
| Durability | `batchLogWriter` requeue `unshift(...spread)` → RangeError drops batch | `622fce3` |
| Durability | `ingestForwarder` negative-slice silently dropped all retried logs | `7ff9aa4` |
| Ingest | `syslogWorker` RFC-3164 bad date threw → dropped whole batch | `622fce3` |
| SSRF | MISP / cloud-poller / SOAR / webPush guards bypassable; centralized + DNS-resolving guard (`lib/ssrfGuard.ts`) | `fa1dcd0`, `622fce3` |
| ReDoS | Suppression + correlation condition regexes compiled raw | `622fce3` |
| Detection | Suppression rule with zero conditions suppressed every alert | `622fce3` |
| Detection | Breach engine reported "minimal" (all-clear) on DB outage | `7ff9aa4` |
| Detection | `assetRiskEngine` array literal crash on hostile IP | `7ff9aa4` |
| Auth | SAML `wantAssertionsSigned: false` (accepted unsigned assertions) | `7ff9aa4` |
| Cluster | `workerId()` used auto-incrementing `worker.id` → worker-1 crash stopped all engines forever; crash-loop guard never tripped | `622fce3` |
| Cluster | No `pool.on('error')` → one DB restart could exit every worker | `622fce3` |
| Installer | `--mode database` re-run unconditionally `DROP DATABASE` (data loss) | `2490062` |
| Installer | No `umask` → secrets world-readable in a TOCTOU window | `f4c2377` |
| Docker | Compose shipped known `SESSION_SECRET`/`FIELD_ENCRYPTION_KEY`/passwords; datastores on `0.0.0.0`; CH `::/0`; passwordless Redis | `f4c2377`, `2490062` |
| Go | `clickhouse.go` `w.timer`/`lastFlush` data race | `2490062` |
| Go | `PROCESSOR_WORKERS` parse error → 0 workers (silent zero-ingest) | `f4c2377` |
| Go | RFC-3164 `AddDate(year,…)` → year-4050 timestamps | `f4c2377` |
| CI | No top-level `permissions`; non-root Go image | `f4c2377` |
| Secrets | Integration POST/PATCH/toggle echoed `apiKey`/`botToken` in clear (GET sanitized, mutations didn't) | re-scan |
| Export | CSV formula injection in `backupService.ts` `exportTableData` (other CSV paths already defanged) | re-scan |
| Info-leak | 3 endpoints returned raw `err.message` on 5xx (`routes.ts` dashboards/top, dashboards/distinct, reports/executive) | re-scan |

A second `claude-fable-5` re-scan (frontend, AI/LLM, uploads/exports, error-leak/rate-limits) confirmed: client bundle has no leaked secrets; XSS sinks safe; auth is server-authoritative; rate-limiting comprehensive; login/register/MFA safe from user-enumeration; uploads (multer mem-storage, mime+ext whitelist, safe YAML, ReDoS-guarded regex), downloads (tenant-scoped, filename-sanitized), and backup encryption (AES-256-GCM + PBKDF2 600k) are sound.

| AI keys | `aiModelProvider` SDK-client cache keyed on an 8-char key PREFIX — all Anthropic keys share `sk-ant-a`, so one tenant's authenticated client was served to every tenant (credential bleed). Now keyed on a SHA-256 of the full key. | re-scan |
| Secrets | `/api/siem/integrations` GET/POST/PATCH (`productionSiem`) returned connector `config` secrets in clear, viewer-reachable — now masked. | re-scan |
| Tenant iso | `huntWorkbenchRoutes` (`/api/hunts*`, incl. an ExQL-exec route) was missed by the earlier isolation pass — now applies `enforceTenantIsolation`. | re-scan |
| Data loss | `ingestForwarder` deleted a tenant's whole forward buffer on any successful fresh-batch send, discarding the never-forwarded backlog — now only deletes when empty. | re-scan |

### Full E2E feature run (boots the server + mock AI, drives ~105 endpoints)

Fixed (all surfaced by `tests/e2e-full.ts`, now 105/105 green):
- `dbOptimize.ts`: 13 `ALTER DATABASE CURRENT_DATABASE() SET …` statements were
  invalid SQL (a function can't name the database) and silently failed, so NONE
  of the DB performance tuning ever applied. Now resolves and quotes the real
  database name, logs skips. Also removed the DB-wide `synchronous_commit=off`
  (kept COPY-pool-scoped — see HIGH #11), the non-per-database `wal_buffers` /
  `checkpoint_completion_target`, two indexes on non-existent columns
  (`alerts.rule_id`→`correlation_rule_id`, `log_ingestion_sources.is_active`→
  `is_enabled`), and a stale index on the non-existent `deception_tokens` table.
- `supplyChainRoutes` / `zeroTrustRoutes` / `threatIntelHub`: feature tables
  defined in service files (not `shared/schema.ts`) were created only by a
  staggered, leader-only background start ~4–40s after boot, so the endpoints
  500'd until then (and `drizzle-kit push` never made them). Now created at
  route registration / self-healed in the data accessor.
- `routes.ts` `GET /api/tenants/:id`: superadmin exemption checked a
  never-set `req.user.isSystemAdmin` → superadmins got 403 on every tenant.
  Now uses `req.isSuperAdmin`.
- `edrCollectors.ts`: a raw-SQL INSERT interpolated `${data.platform}` without
  `?? null`; an undefined value made drizzle emit a malformed VALUES list
  (doubled comma → syntax error). All interpolations now null-safe.
- `savedSearches.ts`: `createSavedSearch` didn't default `isEnabled` /
  `alertOnResults`, so a partial payload hit a NOT NULL violation (500). Now
  defaulted.

Known-minor (self-healing, not user-facing) — left as backlog:
- Transient startup deadlock between concurrent `DROP INDEX CONCURRENTLY` /
  `CREATE INDEX CONCURRENTLY` on `security_logs` in `optimizeDatabase`; the
  failed op retries on the next boot. Fix: serialize index DDL or leader-gate it.
- `attack_chains` is created lazily by the staggered analyzer; `getActiveChains`
  already returns `[]` until then, so the GET is graceful (only a logged PG
  notice + a missing index until the analyzer's first cycle).

### Attacker-perspective scan (external surface, auth/session, secret exposure)

Fixed this pass:
- **Credential-leaking API responses (HIGH — lateral credential theft):** EDR
  collector create/get/update returned decrypted `clientSecret`/`apiToken`;
  `GET/POST/PATCH /api/notification-channels` returned Slack/Discord/Telegram
  tokens, SMTP passwords and secret-bearing webhook URLs (read path had no admin
  gate — any tenant user); `POST /api/siem/integrations` and
  `GET /api/data-export/webhooks` (HMAC signing secret) leaked too. All now
  masked before responding (and before caching); the channel PATCH rejects the
  masked placeholder so a round-trip can't overwrite the real secret;
  `webhookUrl`/`token` added to the connector maskers.
- **Cluster/update/license endpoints had NO rate limiting** (registered before
  the global `/api` limiter) — `apiLimiter` added to `register`/`heartbeat`/
  `logs/forward`/`system/update`/`license/activate`.
- **Heartbeat node-secret bypass** — the legacy `body.nodeId` fallback let any
  `CLUSTER_KEY` holder overwrite any node's row without the per-node secret;
  now the secret is mandatory (mirrors `logs/forward`).
- **SAML session fixation** — the callback now regenerates the session on login
  (mirrors native/OIDC).
- **X-Forwarded-For spoofing (direct-exposure misconfig):** `trust proxy` is now
  env-configurable (`TRUSTED_PROXY_HOPS`, default 1 for the nginx install) and
  the rate-limiter loopback exemption keys on the unspoofable TCP socket peer,
  not `req.ip`, so `X-Forwarded-For: 127.0.0.1` can't disable the limiter.
- **Unauth Fluent Bit → LLM cost/DoS:** the raw 10 MB body is now truncated to
  32 KB before the model call (matching the authenticated ingest ceiling).
- **change-password** now revokes the user's other sessions (so it actually
  evicts a hijacked session), keeping the caller logged in.
- **`vite.ts` static serve:** added a `distPath` containment check before the
  `existsSync`/static delegation — closes a `*.gz` file-existence oracle from
  crafted `../` paths.
- **`full-setup.sh`:** removed the committed `FreshInstall2024!` DB password
  (now reads `DATABASE_URL`).

Verified clean: no real committed secrets (only placeholders/canaries/test
creds); no unguarded path-traversal sink; `CLUSTER_KEY` timing-safe + fails
closed when unset; SQL injection none (ExQL allowlist + parameterized); body
limits 10 MB; session cookie flags, bcrypt-12, AES-256-GCM, API-key hashing,
and SAML signing all sound.

Remaining (lower priority, noted): TOTP replay within the ~90s window (needs
code interception); MFA has no per-account failure throttle (IP-bounded only);
cluster node `ip_address` not validated against private ranges (SSRF needs
CLUSTER_KEY + an admin-triggered update); `productionSiem` integration-test
returns the raw fetch error (non-secret host/port info disclosure);
`deploy/.env.production` is tracked-but-gitignored (placeholders only).

### Re-scan #2 — additional OPEN items (newly found, not yet fixed)

**HIGH** — cross-worker scheduling (same per-worker-state class as the WebSocket item):
- `edrCollectors.ts:206-242` — create/enable runs on the request worker but the poller lives on the leader, so new/re-enabled collectors never poll until restart. Fix: leader-side periodic reconcile or primary IPC.
- `reportScheduler.ts` (+ `routes.ts:13418/13457/13480`) — schedule create/update/delete run on the request worker, not the leader that owns the cron tasks → duplicated/stale/lost schedules. Make it leader-DB-driven.
- `reportScheduler.ts:96-171` — scheduled/on-demand report execution is a STUB: updates `last_run_at` and logs "completed" but never calls `generateReport` or delivers anything.

**MEDIUM:**
- SSRF on two more sinks using the non-DNS guard: `federatedSearch.ts:20-33` (auto-fetches on a timer) and `dataExportRoutes.ts:27` (webhook/HEC). Route through `isPublicFetchUrlSafe`.
- `logGate.ts:346-359` dedup map cap not enforced (only TTL sweep) → unbounded growth + O(n) scan per event at high unique-EPS.
- `savedSearches.ts:321-327` cron parser only handles hourly — daily/weekly schedules silently never run; `:331-361` scheduler overlap double-runs.
- `netflowCollector.ts:549-576` flows ingested before the lazy tenant lookup resolves are written with `tenant_id: null` (invisible to tenant queries).
- AI prompt-injection / cost: `agenticAI.investigate` auto-executes the LLM-planned actions incl. `block_ip`/`run_playbook` (analyst-gated; plan sees only the analyst query, so bounded — but destructive actions should be opt-in/admin, not auto-run); `aiLoadBalancer` token budget only enforced when explicitly set (no default), and `aiAnalysisSampler` has no hard max rate cap.

**LOW:** `rbac.ts:28,35,49` defaults unknown/missing role to `analyst` (fail-open) — default to `viewer`; `auth.ts:517` API-key tenant fallback to user UUID; CSV/error-leak siblings; `index.ts` shutdown doesn't call `wsManager.shutdown()`/`stopIngestForwarder()`.

**Confirmed clean (no action):** SQL injection (parameterized + allowlisted
identifiers throughout), command injection (`execFile`/allowlists), path
traversal (resolve+containment guards), crypto (bcrypt-12, AES-256-GCM, CSPRNG),
client XSS (all sinks escape-then-format), prototype pollution (global
sanitizer), secrets (fail-fast, no hardcoded fallbacks).

---

## 🔴 OPEN — CRITICAL

- **Warm→cold migration loses data for S3/GCS/MinIO buckets** —
  `server/storageTieringEngine.ts:520-533`. The non-local branch of
  `writeToBucket()` calls `writeLogBatchToBucket({ logs: [] })` — never passes
  `objectKey`/`data`; it throws "empty batch", the bare `catch` falls back to
  local disk, `data.toString()` corrupts binary (parquet/encrypted), the
  reference records `storageBackend: s3` (wrong location), then the source rows
  are deleted. Permanent silent loss for any remote cold bucket.
  **Fix:** real `putObject(objectKey, data)`; remove the silent local fallback
  (fail the batch so the DELETE never runs); record `storageBackend:"local"`
  when a local fallback is genuinely used.

## 🟠 OPEN — HIGH

- **Cold-tier compression mismatch** — `storageTieringEngine.ts:509-517` writes
  local cold files uncompressed but records `compressionFormat:"gzip"` and names
  the key `*.ndjson.gz`; readers gunzip and fail after source rows are deleted.
- **Cold→frozen relabels references without moving bytes** —
  `storageTieringEngine.ts:397-425,455-459`; with no frozen bucket the key is
  rewritten `cold/→frozen/` though the file never moves, and `purgeFrozenData`
  then unlinks the wrong path (DB ref dropped, file leaks).
- **Dual-write loss** — `batchLogWriter.ts:255-264`: ClickHouse-success +
  Postgres-failure logs a warning and drops the batch from PG; correlation
  threshold counting and PG-backed search/UI then miss those events.
  **Fix:** requeue the failed `pgBatch` with a `pgOnly` marker.
- **WebSocket / SSE broadcasts are per-worker** — `websocket.ts:35,326-363`,
  `liveLogBus.ts`: a connected client misses ~(N-1)/N of realtime
  alert/offense/UEBA/live-log events (and everything from worker-1-only engines).
  **Fix:** relay broadcasts through the primary (reuse the existing
  `LICENSE_CACHE_INVALIDATE` IPC) or Redis pub/sub.
- **Second alert-number bug** — `routes/productionSiem.ts:204-211,1328-1336`:
  `getNextAlertNumber` does `SELECT max()+1` then INSERT (non-atomic dup) and
  fights the `serial` sequence the ~10 other insert sites use.
  **Fix:** delete it; let `serial` assign everywhere (as `realtimePipeline` now
  does), with a unique `(tenant_id, alert_number)` index if per-tenant numbering
  is required.
- **EDR collector SSRF** — `edrCollectors.ts` (`base_url` from DB, fetched on a
  schedule with no guard). **Fix:** validate with `isPublicFetchUrlSafe` at
  create/update and before each poll.

## 🟡 OPEN — MEDIUM

- **SOAR concurrency/cooldown** — `soarEngine.ts:516-540` non-atomic
  `maxConcurrentExecutions`; `:770-772` cooldown bypassed by bursts (stamped
  only after finish); `:786-801` dedup advisory lock releases before the exec
  row exists. **Fix:** atomic conditional insert / advisory lock + `pending` row.
- **UEBA concurrency** — `uebaEngine.ts:1440-1459` SELECT-then-INSERT dedup;
  `:1517-1526` absolute risk-score write loses concurrent increments (runnable
  on any worker via `featureRoutes.ts:54`). **Fix:** `LEAST(100, risk_score+Δ)`
  SQL increment; unique partial index / advisory lock.
- **Causality** — `causalityEngine.ts:345-363` attack-path inserted outside the
  nodes/edges transaction (orphan paths on failure); `:556-562` `analyzeOffense`
  skips the dedup `runCausalityAnalysis` uses → duplicate paths on offense bursts.
- **Asset risk** — `assetRiskEngine.ts:168-179` paginated fetch with no
  `ORDER BY` (skips/dupes assets >500); `:199` `CROSS JOIN LATERAL (src),(dst)`
  double-counts `src==dst`.
- **Storage tiering cycles overlap** — `storageTieringEngine.ts:677` `setInterval`
  with no in-flight guard → concurrent runs duplicate cold objects.
- **Correlation threshold/cooldown** — `realtimePipeline.ts:376-379` window count
  always uses the `message` column regardless of the first condition's field;
  `:412-429` rule-global `last_triggered` cooldown suppresses other groups of a
  groupBy rule; `:894-916` `createOffenseFromAlert` `FOR UPDATE` doesn't prevent
  the no-existing-row duplicate.
- **Per-worker rate limits** — `syslogServer.ts:385,396-417` (EPS) & `:475-480`
  (conns), `sourceRateLimiter.ts:40`: per-process counters → effective cap is
  N× configured. **Fix:** divide by `RESOLVED_WORKER_COUNT` or shared store.
- **Kafka dead code** — `kafkaClient.ts:110-123` `connect()` is never called, so
  with `KAFKA_BROKERS` set publishes silently no-op. **Fix:** connect at boot.
- **EventQueueService never wired** — `eventQueueService.ts:205,212` processors
  never registered; `enterpriseRoutes.ts:51` enqueue returns success while events
  pile in per-worker memory forever; `:140-151` critical queue grows unbounded;
  `:442-453` `flush()` busy-loops when the breaker is open.
- **breachLikelihood per-worker state** — `breachLikelihoodEngine.ts:49-50,
  689-694`: leader-only scheduler + per-process Maps → `/history` empty on other
  workers. **Fix:** persist to DB; routes read from DB.
- **`invalidateTenantCache` one-worker only** — `cacheService.ts:333-341`:
  broadcast via the primary IPC like the license cache.
- **Non-DNS SSRF guards** — `aiModelProvider.ts:79-106` (`getBaseUrl`) and
  `integrationService.ts:27` (`isAllowedWebhookUrl`) block literal IPs but do no
  DNS resolution (DNS-rebind). **Fix:** also `await isPublicFetchUrlSafe(url)`
  before the fetch.
- **productionSiem alert dedupe** — `productionSiem.ts:1289-1311` check-then-act
  + non-atomic `duplicateCount` read-modify-write.
- **nodeRegistry trusts caller `tenantId`** — `nodeRegistry.ts:82` (cross-tenant
  log attribution under the shared cluster key).
- **flushAll skips lanes on shutdown** — `batchLogWriter.ts:406-410` honors the
  adaptive gate, losing up to ~1000 buffered events/worker on shutdown.
  **Fix:** `force` flag bypassing the gate.
- **Ori config / system-security stubs** — `storage.ts:3528-3557` `DatabaseStorage`
  no-ops accept config and report success but persist nothing.

## 🟢 OPEN — LOW (selected)

- `lib/log-management.ts:141,144` `exec` with an interpolated dir → use
  `execFile` (latent command injection if the dir ever becomes configurable).
- `sourceRateLimiter.ts:84-99` `block` tier never actually blocks (count resets
  each 1s window).
- `uebaEngine.ts:1553` cross-tenant `totalAnomalies` in WS broadcast; `:594`
  scaled baseline scales mean but not stddev (deflated z-scores).
- `alertStitchingEngine.ts:413-417` SmartScore re-selects every open offense each
  cycle (churn); `suppressionEngine.ts:243` `recordSuppressionHit` thrashes the
  rule cache.
- `productionSiem.ts:1490-1505` `escalationLevel` read-modify-write.
- `security.ts:202` `assertTenantAccess` treats null `resourceTenantId` as
  global — confirm no tenant-owned table allows null `tenant_id`.
- `routes.ts:6376` offense-artifacts PATCH lacks the direct `assertTenantAccess`
  its DELETE sibling has.
- `securityHardening.ts:57-87` body sanitizer passes objects past depth 10 and
  doesn't cover `req.query`/`req.params`.
- **uninstall.sh:** no `umask` (final backup dir + DB dump world-readable);
  `:818-822` `sed -i "/…$INSTALL_DIR…/d" /etc/crontab` with an unescaped path
  regex (`--dir /` wipes crontab); over-broad `pkill -f "node.*exsiem"` /
  `pkill -u $SERVICE_USER`; backup `rm -rf` skips the system-path guard.
- **install.sh:** DB password on `psql -c` ALTER fallbacks (argv-visible);
  `curl | bash` as root for NodeSource (default path); predictable root `/tmp`
  paths (use `mktemp`; move update/rollback state to `/var/lib/exsiem`).
- **Go:** `AISampleRate` parse error ignored; `main.go` `ListenAndServe`/encode
  errors ignored and `/health` always "ok" even at 100% drop; `classifyWithOllama`
  is dead code; DSN parser breaks on `@`/`/` in passwords (use `net/url`).
- **CI:** pin actions by commit SHA (currently mutable tags); pass
  `release.yml` dispatch input via `env:` rather than inline interpolation.

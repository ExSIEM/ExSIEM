/**
 * Round-five review findings (September 2026) — one gate per fix.
 *
 * Areas: consolidated API surfaces, deception/compliance/reports, background
 * jobs and realtime, retention and tiering, the storage layer and schema, the
 * React client, the Go processor, and the installer. Each block names the
 * defect; a block going red means that defect is back.
 */
import { readFileSync } from "fs";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");
const strip = (s: string) => s.replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
const between = (s: string, a: string, b: string) => { const i = s.indexOf(a); const j = s.indexOf(b, i + 1); return s.slice(i, j < 0 ? undefined : j); };

async function main() {
  process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";

  console.log("\n── One implementation per surface ──");
  {
    const rt = strip(readRouteSource()), ps = strip(read("server/routes/productionSiem.ts")), mr = strip(read("server/routes/missingRoutes.ts"));
    // `rt` is the whole route corpus, which INCLUDES productionSiem.ts — so the
    // shared helper appears twice there (the /api route and the /api/siem twin)
    // and exactly once in productionSiem alone.
    // Three writers now, one implementation: the two /feedback routes and —
    // since the Alerts page's own Resolve / Mark-as-false-positive verdict was
    // found to reach neither metadata.feedback nor the rule's counter —
    // POST /api/siem/alerts/:id/resolve as well (tests/rule-efficacy-from-
    // dispositions). Two of the three live in productionSiem.ts.
    ok((rt.match(/recordAlertFeedback\(/g) ?? []).length === 3 && (ps.match(/recordAlertFeedback\(/g) ?? []).length === 2, "every alert-verdict route (both /feedback routes and /resolve) calls the shared recordAlertFeedback");
    ok(!/jsonb_set\(COALESCE\(metadata, '\{\}' ::jsonb\), '\{feedback\}'/.test(rt), "routes.ts no longer keeps its own metadata-only feedback write");
    ok((rt.match(/correlationRuleStats\(/g) ?? []).length === 2 && (ps.match(/correlationRuleStats\(/g) ?? []).length === 1, "both rule-stats routes return the shared correlationRuleStats object");
    // The /api/siem saved-rule backtest route moved from productionSiem.ts into
    // server/routes/ruleEvaluationRoutes.ts (with the unsaved-body backtest and
    // the dry-run tester); rt reads every server/routes/*.ts, so the shared call
    // is counted there and productionSiem keeps none.
    ok((rt.match(/backtestCorrelationRule\(/g) ?? []).length === 2 && (ps.match(/backtestCorrelationRule\(/g) ?? []).length === 0
       && (strip(read("server/routes/ruleEvaluationRoutes.ts")).match(/backtestCorrelationRule\(/g) ?? []).length === 1,
      "both backtest routes run the shared in-process backtest");
    ok(!/router\.get\("\/sla-configs"/.test(mr), "the stale /api/sla-configs copy in missingRoutes is gone");
    ok(/router\.get\("\/data-fields", isAuthenticated, enforceTenantIsolation/.test(mr) && /from\(dataFields\)/.test(mr) && !/field: "tenantId",\s*name: "Tenant ID"/.test(mr), "/api/data-fields serves the real catalogue (tenant-scoped), not a hard-coded 15-field list");
    const af = strip(read("server/alertFeedback.ts"));
    ok(/db\.transaction\(/.test(af) && /SET status = \$\{status\}/.test(af) && /'\{feedback\}'/.test(af) && /false_positive_count = COALESCE/.test(af) && /INSERT INTO alert_notes/.test(af), "recordAlertFeedback moves status, metadata, the rule counter and the note together");
    const cl = read("client/src/pages/ai-task-assignments.tsx");
    ok(/queryKey: \["\/api\/ai-models"\]/.test(cl) && !/\/api\/siem\/ai-models/.test(cl), "the task-assignments page reads the canonical /api/ai-models");
  }

  console.log("\n── Deception, compliance, reports ──");
  {
    const ps = strip(read("server/routes/productionSiem.ts"));
    ok(/FROM correlation_rules\s+WHERE tenant_id = \$\{effectiveTenant\}\s+GROUP BY is_enabled/.test(ps) && !/FROM detection_rules\s+WHERE tenant_id = \$\{effectiveTenant\}/.test(ps), "the compliance attestation counts correlation_rules (evaluated), not the inert detection_rules table");
    ok(/emailRecipients: z\.array\(z\.string\(\)\.email\(\)\.max\(254\)\)\.max\(50\)\.optional\(\)/.test(ps), "compliance reports accept emailRecipients (the scheduler mailed a column nothing could set)");
    ok(/router\.patch\("\/compliance-reports\/:id", isAuthenticated, requireContentDev, enforceTenantIsolation/.test(ps) && /emailRecipients !== undefined && role !== "superadmin" && role !== "admin"/.test(ps), "PATCH /compliance-reports/:id exists and recipients are admin-only");
    const cs = strip(read("server/complianceReportScheduler.ts"));
    ok(/let sweepInFlight = false;/.test(cs) && /if \(sweepInFlight\)/.test(cs) && /sweepInFlight = false;/.test(cs), "the compliance sweep has an in-flight guard");
    ok(/next_scheduled_run = NOW\(\) \+ INTERVAL '1 hour'/.test(cs) && /generation_count   = GREATEST/.test(cs), "…and a failed generation is retried in an hour, not stamped as generated");
    ok(/publicUrlFor\(`\/compliance\?report=/.test(cs) && /publicUrlFor\(`\/api\/reports\//.test(strip(read("server/reportScheduler.ts"))), "report and compliance mail links are absolute (PUBLIC_BASE_URL) and point at pages that exist");
    const de = strip(read("server/deceptionEngine.ts"));
    ok(/export function decoyAlertBudgetAllows\(/.test(de) && /const budget = isTest \? \{ allowed: true, firstOverBudget: false \} : decoyAlertBudgetAllows\(honeypot\.tenantId\)/.test(de) && /Honeypot alert storm/.test(de), "decoy hits have a per-tenant per-minute alert budget with one storm alert past it");
    ok(/decoyHitSeen\(String\(logEntry\.sourceIp \|\| "unknown"\), `token:\$\{tenant\}:/.test(de), "honey-token hits are deduped per (source, token) like HTTP traps");
    ok(/NOT LIKE 'agent:\/\/%' AND \$\{honeypots\.path\} NOT LIKE 'agent-canary:\/\/%'/.test(read("server/deceptionEngine.ts")) && /\.orderBy\(honeypots\.createdAt\)/.test(de), "agent-planted decoys never consume the HTTP trap quota, and the load is ordered");
    ok(/CREATE UNIQUE INDEX IF NOT EXISTS honeypots_tenant_path_uq ON honeypots \(tenant_id, path\)/.test(de), "honeypots (tenant_id, path) is unique — the find-or-create the agent path relies on");
    const rt = strip(readRouteSource());
    ok(/async function recipientsOutsideTenant\(/.test(rt) && (rt.match(/await recipientsOutsideTenant\(req, tenantId,/g) ?? []).length === 2, "scheduled-report recipients outside the tenant's users need an admin (create and update)");
    ok((rt.match(/from\(reportsTable\)[\s\S]{0,120}\$\{reportsTable\.id\} = \$\{id\} AND \$\{reportsTable\.tenantId\} = \$\{tenantId\}/g) ?? []).length === 2 && !/storage\.getRecentReports\(500, tenantId\)/.test(rt), "report download looks the report up by id (no 'newest 500' window)");
    ok(/const reportPdfCache = new Map<string, \{ buf: Buffer; at: number \}>\(\);/.test(rt) && /reportPdfCache\.get\(pdfKey\)/.test(rt), "report PDFs are cached per (tenant, report) instead of re-rendered per download");
    const ix = strip(read("server/index.ts"));
    ok(/onLoseLeader\(\(\) => stopReportScheduler\(\)\)/.test(ix) && /export function stopReportScheduler\(\)/.test(strip(read("server/reportScheduler.ts"))), "the report scheduler stops on leadership loss");
  }

  console.log("\n── Jobs and realtime ──");
  {
    const ix = strip(read("server/index.ts"));
    const leaderBlock = ix.slice(ix.indexOf("onBecomeLeader("));
    ok(/initWebPush\(\);/.test(ix) && ix.indexOf("initWebPush();") < ix.indexOf("onBecomeLeader(") && !/onBecomeLeader\(\(\) =>[^;]*initWebPush/.test(leaderBlock), "web push is initialised on every worker, not only the leader");
    ok(/await stopSingletonEngines\(\);[\s\S]{0,400}stopLeaderElection\(\);/.test(ix), "shutdown stops the leader-gated singletons BEFORE releasing the leader lock");
    ok(/if \(primaryShuttingDown\) \{ clusterLog\.info\(`\[Cluster\] Not respawning slot/.test(strip(read("server/cluster.ts"))), "the primary does not fork a worker during its own shutdown");
    const us = strip(read("server/updateService.ts"));
    ok(/res\.flushHeaders\?\.\(\);/.test(us) && /const heartbeat = setInterval\(/.test(us) && /res\.on\("close", cleanup\);/.test(us), "the update SSE stream flushes headers, heartbeats and cleans up on res close");
    const rp = strip(read("server/realtimePipeline.ts")), dr = strip(read("server/ingestQueueDrain.ts"));
    ok(/export async function correlateDrainedRows\(/.test(rp) && /await processFlushBatch\(entries, "medium"\)/.test(rp), "drained ingest-queue rows reach the correlation engine");
    // The hand-over now goes through `_correlate` (defaults to correlateDrainedRows;
    // a test seam can swap it) so the correlation-outbox gate can make it fail.
    ok(/json_agg\(claimed\)[\s\S]{0,40}AS moved_rows/.test(dr) && /await (?:_correlate|correlateDrainedRows)\(movedRows\)/.test(dr) && /let _correlate: typeof correlateDrainedRows = correlateDrainedRows;/.test(dr), "…because the drain returns the rows it moved and hands them over");
    ok(/CREATE TABLE IF NOT EXISTS ingest_queue_dead/.test(dr) && /async function quarantinePoisonRows\(/.test(dr) && /moved \+= await quarantinePoisonRows\(client, laneId\)/.test(dr), "a poison row is parked in ingest_queue_dead instead of wedging every lane forever");
  }

  console.log("\n── Retention and tiering ──");
  {
    const re = strip(read("server/retentionEngine.ts"));
    // The definition moved to one module that tiering reads too (tests/tiering-keeps-open-offense-evidence.test.ts drives it).
    const oo = strip(read("server/lib/openOffenseEvidence.ts"));
    ok(/AND NOT \$\{isOpenOffenseEvidence\(sql`l\.id`\)\}/.test(re) && /JOIN offenses o ON o\.id = m\.offense_id\s+WHERE m\.log_id = \$\{logId\} AND o\.status IN/.test(oo) && /\["open", "investigating", "escalated"\]/.test(oo), "log retention keeps evidence of open offenses");
    ok(/o\.id = alerts\.offense_id AND o\.status IN/.test(re) && /o\.id = ueba_anomalies\.linked_offense_id AND o\.status IN/.test(re), "…and so do the alert and anomaly purges");
    const te = strip(read("server/storageTieringEngine.ts"));
    // Since OPS-21 (2.1403.0) writeLocalVerified delegates to the shared durable writer.
    const dw = strip(read("server/lib/durableWrite.ts"));
    ok(/async function writeLocalVerified\(/.test(te) && /await writeFileDurable\(fullPath, data,/.test(te)
      && /await fh\.sync\(\);/.test(dw) && /await fs\.rename\(tmp, fullPath\);/.test(dw) && /st\.size !== buf\.length/.test(dw), "local cold writes are tmp → fsync → rename → size-verified before the hot rows go");
    ok(/const back: Buffer = await service\.getRawObject\(bucket, objectKey\);/.test(te) && /!back\.equals\(data\)/.test(te), "remote cold writes are read back and compared");
  }

  console.log("\n── Storage layer and schema ──");
  {
    const st = strip(read("server/storage.ts"));
    ok(/childRows\("offense_notes"\), childRows\("note_attachments"\), childRows\("offense_artifacts"\), childRows\("offense_activities"\)/.test(st) && /notes, attachments, artifacts, activities \}/.test(st), "the offense recycle bin snapshots notes, attachments, artifacts and the timeline");
    ok(/await restoreChildren\("offense_notes", snap\.notes \?\? \[\]\);/.test(st) && /await restoreChildren\("offense_activities", snap\.activities \?\? \[\]\);/.test(st), "…and restore brings them back");
    ok(/UPDATE users SET locked_until = NULL, login_attempts = 0/.test(st), "(round three) unlockAccount still clears users.locked_until");
    const sc = strip(read("shared/schema.ts"));
    ok(/index\("idx_security_events_tenant_created"\)\.on\(table\.tenantId, table\.createdAt, table\.id\)/.test(sc), "security_audit_events has the tenant-leading list index in the schema");
    ok(/uniqueIndex\("idx_ai_model_status_model_id"\)\.on\(table\.modelId\)/.test(sc), "ai_model_status.model_id is unique in the schema (the ON CONFLICT target)");
    ok(/CREATE \$\{u \|\| ""\}INDEX CONCURRENTLY IF NOT EXISTS/.test(read("tools/db-push.cjs")), "db:push re-creates dropped indexes CONCURRENTLY");
    ok(/export function invalidateOffenseListCache\(/.test(strip(read("server/cacheService.ts"))) && ["server/alertStitchingEngine.ts", "server/uebaEngine.ts", "server/offenseTitleStitch.ts"].every((f) => /invalidateOffenseListCache\(/.test(strip(read(f)))), "engines that create offenses invalidate the list cache");
    const rt = strip(readRouteSource());
    ok(/Select a tenant before creating an offense/.test(rt), "POST /api/offenses refuses the tenant-less aggregate view");
    // The detail response also carries slaDeadline since tests/one-sla-policy.test.ts; sourceIp is still derived and sent.
    ok(/FROM log_offense_mapping m JOIN security_logs l ON l\.id = m\.log_id[\s\S]{0,200}GROUP BY l\.source_ip ORDER BY n DESC LIMIT 1/.test(rt) && /res\.json\(\{ \.\.\.offense, sourceIp, slaDeadline: await offenseSlaDeadline\(offense\.tenantId, offense\) \}\)/.test(rt), "GET /api/offenses/:id derives sourceIp for the SOAR panel's default target");
  }

  console.log("\n── Client ──");
  {
    const qc = read("client/src/lib/queryClient.ts");
    ok(/export function clearSelectedTenant\(\)/.test(qc) && /clearSelectedTenant\(\);\s*clearPerUserLocalState\(\);\s*queryClient\.clear\(\);/.test(qc), "an identity change forgets the tenant selection and per-user local state");
    ok(/queryClient\.removeQueries\(\{ predicate: \(q\) => String\(q\.queryKey\[0\] \?\? ""\) !== "\/api\/auth\/user" \}\);/.test(qc), "a tenant switch keeps the auth query (no full-app unmount)");
    ok(/clearSelectedTenant\(\);\s*window\.location\.href = "\/";/.test(read("client/src/components/AppShell.tsx")) && /clearSelectedTenant\(\);\s*queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/auth\/user"\] \}\);/.test(read("client/src/pages/login.tsx")), "logout and login both clear the selection");
    ok(/viewer:\s*\{[^}]*label: "VIEWER"/.test(read("client/src/components/AppShell.tsx")) && /ROLE_CHIP\[role\] \?\? ROLE_CHIP\.viewer/.test(read("client/src/components/AppShell.tsx")), "a viewer's badge says VIEWER (and unknown roles fall back to it)");
    ok(/lazy\(\(\) => import\("@\/components\/LiveEpsWidget"\)/.test(read("client/src/components/AppShell.tsx")), "LiveEpsWidget (recharts + framer-motion) is lazy-loaded");
    ok(/globalWs\.close\(\);/.test(read("client/src/hooks/use-websocket.tsx")) && /lastUserRef/.test(read("client/src/hooks/use-websocket.tsx")), "the WebSocket is closed when the signed-in identity changes");
    const bc = read("client/src/pages/breach-calculator.tsx");
    ok(/localInputToIso\(e\.target\.value\)/.test(bc) && /value=\{isoToLocalInput\(form\.breachDiscoveredAt\)\}/.test(bc), "breach dates round-trip through local time");
    const db = read("client/src/pages/dashboard.tsx");
    ok(/topSourcesError \?/.test(db) && /distinctUsersError \?/.test(db) && /distinctIpsError \?/.test(db), "rollup widgets render an error state instead of an eternal spinner");
    ok(/statsError && !stats \? "—"/.test(read("client/src/pages/cases.tsx")) && /metricsError && !metrics \? "—"/.test(read("client/src/pages/siem-alerts.tsx")), "case and alert stat tiles show a dash on failure, not a fabricated zero");
  }

  console.log("\n── Go processor ──");
  {
    const pg = read("go-processor/internal/parser/parser.go");
    ok(/maxKVInputBytes = 64 \* 1024/.test(pg) && /reKV\.FindAllStringSubmatchIndex\(s, maxKVPairs\)/.test(pg) && /s = capUTF8\(s, maxKVInputBytes\)/.test(pg), "extractKV is bounded in input bytes and pairs");
    ok(/func Parse\(line string\) \*ParsedLog \{\s*p := parseUncapped\(line\)/.test(pg) && /len\(p\.Message\) > maxMessageBytes/.test(read("go-processor/internal/parser/custom.go")), "ParsedLog.Message is capped on both parse entry points");
    const ch = read("go-processor/internal/writer/clickhouse.go");
    ok(/func \(w \*BatchWriter\) spill\(rows \[\]LogRow, cause error\) bool/.test(ch) && /if w\.spill\(rows, err\) \{/.test(ch) && /func \(w \*BatchWriter\) replaySpool\(\) int/.test(ch), "a batch that exhausts its retries is spooled to disk and replayed, not dropped");
    ok(/TLS:\s*tlsCfg,/.test(ch) && /func dsnSecure\(dsn string\) bool/.test(ch), "ClickHouse honours ?secure=true / CLICKHOUSE_SECURE");
    const mg = read("go-processor/main.go");
    // Since AGT-17 (2.1403.0) the decision is writerStalled(): nothing in flight is never a stall.
    ok(/stalled := writerStalled\(stats, now\)/.test(mg) && /func writerStalled\(stats map\[string\]int64, now time\.Time\) bool \{\s*if stats\["inflight"\] <= 0 \{\s*return false/.test(mg),
      "/health reports writer_stalled only when rows are actually waiting");
    ok(/StartOffset:\s*startOffsetFor\(cfg\.KafkaStartOffset\)/.test(mg) && /func kafkaDialer\(cfg \*config\.Config\)/.test(mg) && /Transport:\s*&kafka\.Transport\{TLS: dialer\.TLS, SASL: dialer\.SASLMechanism\}/.test(mg), "Kafka start offset is configurable and TLS/SASL apply to readers and the producer");
    ok(/statDetectionPublishErrors\.Add\(1\)/.test(mg) && /statSkipped\.Add\(1\)/.test(mg), "dropped detections and skipped empty messages are counted");
  }

  console.log("\n── Installer and operations ──");
  {
    const inst = read("install.sh");
    ok(/PathExists=\/var\/lib\/exsiem\/update\.request/.test(inst) && /exsiem-update\.service/.test(inst) && /\[UPDATE\] EXIT/.test(inst), "self-update runs through a root-owned path unit (NoNewPrivileges makes sudo impossible)");
    ok(/PathExists=\$\{INSTALL_DIR\}\/tls-staging\/apply\.request/.test(inst) && !/cat > \/etc\/sudoers\.d\/exsiem-cert/.test(inst), "the cert UI uses a path unit, not a sudoers entry");
    // EXSIEM-106-001. This assertion used to require the OPPOSITE — that
    // exsiem-update ran `git config --global --add safe.directory "$INSTALL_DIR"`
    // — and its own message said what that meant: "exsiem-update trusts the
    // service-user-owned checkout for root's git". $INSTALL_DIR is chowned to
    // the service account, so root git operations there execute whatever that
    // account put in .git/hooks/*, .git/config (core.fsmonitor,
    // credential.helper, core.pager) and .gitattributes filter/diff drivers.
    // The gate was pinning the vulnerability. Root now reads the HEAD commit as
    // TEXT and clones into a root-owned staging area with hooks and helpers
    // disabled; tests/update-root-git-hook-refusal.test.ts owns the behaviour,
    // planting real post-merge/post-checkout hooks and proving they do not run.
    ok(!/git config --global --add safe\.directory/.test(inst),
      "root never adds the service-user-owned checkout to git's safe.directory");
    ok(/core\.hooksPath=\/dev\/null/.test(inst) && /credential\.helper=/.test(inst) && /protocol\.ext\.allow=never/.test(inst),
      "…and every root git invocation runs with hooks, credential helpers and ext transports disabled");
    ok(/if \[\[ -L "\$INSTALL_DIR\/\.env" \]\]; then die/.test(inst) && /cp -P "\$INSTALL_DIR\/\.env"/.test(inst), "the update snapshot never copies .env through a symlink");
    ok(/existing_cluster_key=\$\(grep '\^CLUSTER_KEY='/.test(inst) && /CLUSTER_KEY="\$existing_cluster_key"/.test(inst) && /\.env\.bak\.\$\(date/.test(inst), "a manager re-install keeps CLUSTER_KEY and backs the old .env up");
    ok(!/^\/var\/log\/exsiem\/\*\.log \{/m.test(inst), "logrotate no longer double-rotates winston's /var/log/exsiem files");
    ok(/client_max_body_size 32M;/.test(inst) && !/client_max_body_size 100M;/.test(inst) && /ECDHE-ECDSA-AES128-GCM-SHA256/.test(inst), "nginx body cap matches the app and the cipher list is forward-secret");
    ok(!/\/tmp\/nodesource\.key/.test(inst) && !/\/tmp\/exsiem-nginx-test\.log/.test(inst) && !/_nm_bak="\/tmp\/exsiem-nm-backup"/.test(inst) && !/\/tmp\/exsiem-update-validate\.log/.test(inst), "no fixed root-written /tmp paths remain in the installer");
    ok(!/"\/tmp\/exsiem-update\.log",/.test(strip(read("server/updateService.ts"))) && /triggerViaPathUnit\(onProgress\)/.test(strip(read("server/updateService.ts"))), "the app requests updates via the marker and never shows a /tmp log to admins");
    ok(/applyViaPathUnit\(stageDir\)/.test(strip(read("server/tlsCert.ts"))) && !/sudo -n \/usr\/local\/sbin\/exsiem-apply-cert/.test(strip(read("server/tlsCert.ts"))), "cert apply uses the path unit");
    const pt = read("scripts/pg-tune.sh");
    ok(/shared_preload_libraries = '\$\{PRELOAD_LIBS\}'/.test(pt) && /PRELOAD_LIBS="\$\{_lib\},\$\{PRELOAD_LIBS\}"/.test(pt) && /PG_BAK="\$\{PG_CONF\}\.bak\.\$\(date \+%Y%m%d%H%M%S\)"/.test(pt), "pg-tune merges into shared_preload_libraries (TimescaleDB survives) and backs up per run");
    const uo = read("scripts/ubuntu-optimization.sh");
    ok(!/chmod -R 755 \/opt\/exsiem/.test(uo) && /chmod 750 \/opt\/exsiem/.test(uo) && /98-exsiem-optimization\.conf/.test(uo) && /grep -q '\^# ExSIEM optimizations'/.test(uo), "ubuntu-optimization keeps secrets private, is idempotent and does not clobber the installer's sysctl");
    ok(/if \[\[ -L "\$ENV" \]\]; then fail/.test(read("tools/validate-install.sh")), "validate-install --fix refuses to append through a symlink");
    const ep = read("deploy/.env.production"), dc = read("deploy/docker-compose.yml");
    ok(/^DB_PASSWORD=/m.test(ep) && /^FIELD_ENCRYPTION_KEY=/m.test(ep) && /^PUBLIC_BASE_URL=/m.test(ep) && /^BACKUP_DIR=/m.test(ep), "the compose env template declares every variable the compose file requires plus the first-run settings");
    ok(/- PUBLIC_BASE_URL=\$\{PUBLIC_BASE_URL:-\}/.test(dc) && /- BACKUP_DIR=\$\{BACKUP_DIR/.test(dc) && /- TRUSTED_PROXY_HOPS=\$\{TRUSTED_PROXY_HOPS/.test(dc), "…and the app service passes them through");
    ok(/exsiem-update\.path exsiem-update\.service exsiem-apply-cert\.path exsiem-apply-cert\.service/.test(read("uninstall.sh")), "uninstall removes the new units");
  }

  console.log(`\nReview round-5 findings: ${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });

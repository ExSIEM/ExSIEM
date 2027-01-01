/**
 * Review round six — eight audits (websocket/live, SOAR, cases/uploads,
 * endpoint agent, ingest receivers, threat intel, search/parsers, authz).
 *
 * Every check reads ground truth from source (or exercises the real function),
 * so a fix that is deleted goes red here. Run: npx tsx tests/review-round6-findings.test.ts
 */
import { readFileSync } from "fs";
import { resolve } from "path";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };
const read = (p: string) => readFileSync(resolve(process.cwd(), p), "utf8");
const strip = (s: string) => s.replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");

async function main() {
  process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
  process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "round6-test-master-key-0123456789abcdef";

  console.log("\n── Cases, evidence, uploads ──");
  {
    const os = strip(read("server/objectStorage.ts"));
    ok(/export async function pipeObjectToResponse\(/.test(os) && /stream\.on\("error"/.test(os) && /res\.on\("close", cleanup\)/.test(os), "object downloads have an error handler and tear the source down on client abort");
    const rt = strip(readRouteSource()); const cr = strip(read("server/caseRoutes.ts"));
    ok(/await pipeObjectToResponse\(file, res, routeLog\)/.test(rt) && /await pipeObjectToResponse\(file, res, caseLog\)/.test(cr) && !/file\.createReadStream\(\)\.pipe\(res\)/.test(cr) && !/'Content-Length': attachment\.fileSize/.test(rt), "both attachment download routes use it (no bare pipe, no Content-Length from the DB row)");
    ok(/export async function deleteStoredObjects\(/.test(os) && /const orphaned = await storage\.getNoteAttachments\(id\);[\s\S]{0,300}deleteStoredObjects\(orphaned\.map/.test(rt), "deleting a note deletes its attachment objects");
    const re = strip(read("server/retentionEngine.ts"));
    ok(/export async function purgeDeletionArchives\(/.test(re) && /for \(const table of \["offense_deletions", "case_deletions"\] as const\)/.test(re) && /deleteStoredObjects\(paths, rlog\)/.test(re) && /await purgeDeletionArchives\(\)/.test(re), "the recycle bins are purged past DELETION_ARCHIVE_RETENTION_DAYS, objects included");
    const fe = strip(read("server/forensicExporter.ts"));
    ok(/export const FORENSIC_COLLECTION_CAP = 5_000;/.test(fe) && (fe.match(/\.limit\(FORENSIC_COLLECTION_CAP \+ 1\)/g) ?? []).length === 4 && /truncated: \{ artifacts: artifactsC\.truncated/.test(fe), "forensic bundles cap every collection and sign the truncation flag");
    ok(/SELECT to_jsonb\(r\) AS j FROM case_info_requests r WHERE r\.case_id = \$\{id\}/.test(cr) && /jsonb_populate_record\(NULL::case_info_requests/.test(cr), "case delete snapshots info requests and restore rehydrates them");
    ok(/CREATE INDEX IF NOT EXISTS idx_cases_sla_open ON cases\(sla_deadline\) WHERE sla_breached = false/.test(cr), "the SLA predicate has a partial index");
    const hw = strip(read("server/huntWorkbenchRoutes.ts"));
    ok(/await runHunt\(hunt\);/.test(hw) && !/runHunt\(hunt\)\.catch/.test(hw) && /"\/api\/hunts\/:id\/run", isAuthenticated, exqlSearchLimiter/.test(hw), "scheduled hunts run sequentially and manual runs are rate-limited");
    ok(/const caseOwnershipGate = async/.test(cr) && /enforceTenantIsolation, caseOwnershipGate, caseAttachmentSingle/.test(cr) && /const noteOwnershipGate = async/.test(rt) && /enforceTenantIsolation, noteOwnershipGate, noteAttachmentUpload\.single/.test(rt), "attachment ownership is checked before multer buffers the body (cases and notes)");
    const de = strip(read("server/dataExportRoutes.ts"));
    ok((de.match(/exportSecretStrongEnough\(secret\)/g) ?? []).length === 2, "the export-secret floor applies on PUT as well as POST");
    ok(/'\/api\/objects\/upload', uploadLimiter, isAuthenticated, apiLimiter, requireAdmin/.test(rt), "signed upload URLs are admin-only");
    ok(/const NOTE_ATTACHMENT_TYPES = new Set\(\["document", "image", "log", "screenshot"\]\)/.test(rt) && /String\(req\.body\.description \?\? ''\)\.slice\(0, 2000\)/.test(rt), "note attachment fileType is allowlisted and description capped");
    ok(/AND count\(DISTINCT offense_id\) <> max\(coalesce\(linked_offense_count, 0\)\)/.test(strip(read("server/artifactLifecycle.ts"))), "cross-case correlation only revisits groups with new links (no starved tail)");
  }

  console.log("\n── WebSocket, SSE, push, health ──");
  {
    const ws = read("server/websocket.ts"); // raw: the placeholder URL contains "//"
    ok(/try \{\s*url = new URL\(request\.url \|\| "", "http:\/\/placeholder\.invalid"\);\s*\} catch \{\s*socket\.write\("HTTP\/1\.1 400 Bad Request/.test(ws), "a malformed Host on a /ws upgrade is a 400, not an uncaught exception");
    const lb = strip(read("server/liveLogBus.ts")); const rt = strip(readRouteSource());
    ok(/export function sessionUserId\(data: any\)/.test(lb) && /const uid = sess && sessionUserId\(sess\);/.test(lb) && (rt.match(/userId: sessionUserId\(req\.session as any\),/g) ?? []).length === 2, "SSE revalidation sees passport (SSO) sessions");
    ok(/export const MAX_SSE_PER_USER/.test(lb) && /sseCountByUser\.set\(sseUser, perUser \+ 1\)/.test(lb), "SSE streams are capped per user as well as per tenant");
    ok(/String\(req\.query\.search\)\.slice\(0, 256\)/.test(rt) && /terms\.length > 20 \|\| terms\.some\(\(t\) => t\.length > 64\)/.test(rt), "live-tail filter vocabulary is bounded");
    const wp = strip(read("server/webPushService.ts")); const pr = strip(read("server/pushRoutes.ts"));
    ok(/JOIN users u ON u\.id = ps\.user_id/.test(wp) && /u\.is_active IS NOT FALSE/.test(wp) && /user_tenant_grants g WHERE g\.user_id = u\.id AND g\.tenant_id = ps\.tenant_id/.test(wp), "push goes only to active users who still belong to (or hold a grant on) the tenant");
    ok(/const PUSH_CONCURRENCY = 20;/.test(wp) && /const MAX_PUSH_SUBSCRIPTIONS_PER_USER = 10;/.test(pr) && /OFFSET \$\{MAX_PUSH_SUBSCRIPTIONS_PER_USER\}/.test(pr), "push fan-out is bounded and subscriptions are capped per user");
    const he = strip(read("server/routes/health.ts"));
    ok(/status: 'not_ready',\s*reason: `ingest_\$\{state\}`,\s*timestamp: new Date\(\)\.toISOString\(\),\s*\}\)/.test(he) && /export async function livenessCheck\(req: Request, res: Response\) \{\s*res\.status\(200\)\.json\(\{\s*status: 'alive',\s*timestamp: new Date\(\)\.toISOString\(\),\s*\}\);/.test(he) && /function memoisedHealthData\(\)/.test(he), "public probes carry status + reason only and share one memoised build");
    ok(/notifyOffenseCreated\(alert\.tenantId \|\| DEFAULT_TENANT_ID, offense\)/.test(strip(read("server/alertStitchingEngine.ts"))), "stitched offenses broadcast to the default tenant, never to \"\"");
    const cw = read("client/src/hooks/use-websocket.tsx");
    ok(/let manualClose = false;/.test(cw) && /if \(manualClose\) \{ manualClose = false; notifyStateChange\(\); return; \}/.test(cw), "a deliberately closed socket does not reconnect forever");
    ok(/deviceToken: z\.string\(\)\.min\(1\)\.max\(4096\)/.test(read("server/mobileRoutes.ts")) && /err\.code = "DEVICE_TOKEN_CONFLICT"/.test(strip(read("server/storage.ts"))), "a device token registered to another user is not re-pointed");
    ok(/private laneBusy: Set<EventPriority>/.test(strip(read("server/eventQueueService.ts"))), "event-queue lanes have an in-flight guard");
    const er = strip(read("server/enterpriseRoutes.ts"));
    ok((er.match(/isAuthenticated, requireSuperAdmin, async/g) ?? []).length === 6, "process-global enterprise telemetry is superadmin-only");
  }

  console.log("\n── SOAR ──");
  {
    const ed = strip(read("server/edrResponseActions.ts"));
    ok(/export function isValidHostTarget\(host: string\)/.test(ed) && /if \(isUser \? !isValidUserTarget\(target\) : !isValidHostTarget\(target\)\)/.test(ed), "EDR targets are validated before any vendor filter is spliced");
    const cd = strip(read("server/containmentDispatch.ts"));
    ok(/export async function protectedTargetReason\(/.test(cd) && /const verdict = await protectedTargetVerdict\(tenantId, verb, target\);/.test(cd) && /const reason = await protectedTargetReason\(tenantId, verb, target\);/.test(cd) && /criticality = 'critical'/.test(cd) && /role IN \('admin', 'superadmin'\)/.test(cd), "isolate_host / disable_user refuse protected targets (through the verdict, which adds whether a person may approve it)");
    const ob = strip(read("server/outOfBoxPlaybooks.ts"));
    ok(/export const CONTAINMENT_ACTIONS = new Set\(\["isolate_host", "block_ip", "disable_user", "run_script", "rate_limit"\]\)/.test(ob) && /requiresApproval: containment \? true : /.test(ob), "shipped containment playbooks are seeded approval-gated");
    const se = strip(read("server/soarEngine.ts")); const rt = strip(readRouteSource());
    ok(/export function playbookStepsHash\(steps: any\[\]\)/.test(se) && /_approval: \{ stepsHash: playbookStepsHash\(steps\) \}/.test(se) && /_approval: \{ stepsHash: playbookStepsHash\(steps\) \}/.test(rt) && /approvedHash !== playbookStepsHash\(steps\)/.test(se), "an approval binds the step set; a changed playbook is refused at resume");
    ok(/const bounded = \(v: any, min: number, max: number\)/.test(rt) && /bounded\(maxConcurrentExecutions, 1, 100\)/.test(rt) && (rt.match(/actionType === "run_script"\) && !roleAtLeast\(effectiveRoleFor\(req\), "admin"\)/g) ?? []).length === 2, "PATCH validates governance numerics; run_script gates and approvals need an admin");
    ok(/status IN \('completed', 'completed_with_errors', 'failed', 'cancelled', 'rejected', 'expired'\)/.test(strip(read("server/retentionEngine.ts"))), "execution retention covers every terminal status");
    ok(/AND status IN \('waiting_approval', 'approved', 'running', 'completed'/.test(se), "queued approvals count toward the cooldown");
    ok(/const authoredCondition = \(authoredConfig as any\)\?\.condition;/.test(se) && /evaluateConditionExpr\(conditionExpr, context\)/.test(se), "condition DSL is parsed from the authored string, not the interpolated one");
    ok(/const authoredConfig = normalizeActionConfig\(/.test(se) && /const authoredName = String\(authoredConfig\.scriptName \|\| authoredConfig\.target \|\| ""\);/.test(se) && /if \(authoredName\.includes\("\{\{"\)\) throw/.test(se) && /\.filter\(\(a: string\) => !a\.startsWith\("\{\{"\)\)/.test(se), "run_script name is a literal (read from the alias-normalised authored config, so `script:` still works) and unresolved array args are dropped");
    ok(/export function triggerProjection\(td: any\)/.test(se) && /\.\.\.triggerProjection\(context\.triggerData\),/.test(se) && /JSON\.stringify\(config\.body \|\| triggerProjection\(context\.triggerData\)\)/.test(se), "outbound defaults carry a projection of the trigger, not the whole entity");
    ok(/export function maskUrlSecrets\(v: string\)/.test(se) && /for \(const k of \["apiUrl", "url", "endpoint", "baseUrl"\]\)/.test(se), "URL-embedded credentials are masked on read");
    ok(/pg_advisory_xact_lock\(hashtext\(\$\{playbookId\}\)\)/.test(strip(read("server/soarPlaybookVersions.ts"))), "version numbering is serialised per playbook");
    const st = strip(read("server/storage.ts"));
    ok(/filter\(\(\[k\]\) => k !== "executionLog" && k !== "outputData"\)/.test(st) && /GROUP BY status`\)/.test(rt), "execution lists omit the JSONB blobs and metrics use GROUP BY");
  }

  console.log("\n── Authorization ──");
  {
    const ak = strip(read("server/apiKeyRoutes.ts"));
    ok(/if \(owner\?\.role && !roleAtLeast\(caller, owner\.role as any\)\) return null;/.test(ak) && /if \(issued && !roleAtLeast\(caller, issued as any\)\) return null;/.test(ak), "a key owned by (or issued at) a higher role is not the tenant admin's to rotate");
    const rb = strip(read("server/rbac.ts")); const rt = strip(readRouteSource());
    ok(/const user = stored \? \{ role: effectiveRoleFor\(req\), tenantId: tenantForPerms \} : undefined;/.test(rb) && !/requirePermission\("playbooks:(create|execute)"\), enforceTenantIsolation,/.test(rt) && (rt.match(/enforceTenantIsolation, requirePermission\("playbooks:(create|execute)"\)/g) ?? []).length === 10 /* 9 + the retry route (server/routes/soarRetryRoute.ts) */, "requirePermission authorises the effective role against the selected tenant, and runs after isolation");
    const ks = strip(read("server/apiKeyService.ts"));
    const writeRules = ks.slice(ks.indexOf("const WRITE_PATH_RULES"), ks.indexOf("\n];", ks.indexOf("const WRITE_PATH_RULES")));
    ok(/"\/api\/ip-access-rules"[\s\S]{0,600}scopes: \["manage:config"\] \}/.test(writeRules) && /"\/api\/ldap"/.test(writeRules) && /"\/api\/branding"/.test(writeRules), "admin-config namespaces need manage:config to write");
    const ld = strip(read("server/ldapSync.ts"));
    ok((ld.match(/await ldapTargetAllowed\(/g) ?? []).length === 2 && !/result\.errors\.push\(err\.message\)/.test(ld) && /\.returning\(\{ id: users\.id \}\)/.test(ld), "LDAP sync honours the target policy, hides raw connection errors and counts real inserts");
    const bc = read("server/brandingCss.ts"); // raw: the URL regex literal contains "//"
    ok(/image-set\\s\*\\\(/.test(bc) && /@font-face/.test(bc) && /https\?:\\\/\\\//.test(bc), "branding CSS refuses image-set(), @font-face and external URLs");
    const hs = strip(read("server/hsts.ts"));
    ok(/export const HSTS_PRELOAD = /.test(hs) && /\$\{HSTS_PRELOAD \? "; preload" : ""\}/.test(hs), "HSTS preload is an explicit opt-in");
    ok(/type: "SESSION_POLICY_INVALIDATE", tenantId/.test(strip(read("server/sessionPolicy.ts"))) && /msg\?\.type === "SESSION_POLICY_INVALIDATE"/.test(strip(read("server/cluster.ts"))), "session-policy invalidation fans out to every worker");
    ok(/if \(!expiresAt \|\| Date\.now\(\) > expiresAt\.getTime\(\)\)/.test(strip(read("server/licenseService.ts"))), "a support key without a finite expiry is refused");
    ok(/const demoPurgeDone = new Set<string>\(\);/.test(strip(read("server/socGamificationRoutes.ts"))), "the demo-row purge runs once per tenant per process");
  }

  console.log("\n── Endpoint agent ──");
  {
    const rt = strip(readRouteSource()); const ag = read("agent/exsiem-agent.js");
    ok(/"\/api\/agents\/:id\/config", isAuthenticated, apiLimiter, requireAdmin/.test(rt) && /"\/api\/agent-groups\/:id", apiLimiter, isAuthenticated, requireAdmin/.test(rt), "pushed agent config is admin-only");
    ok(!/"enableSelfProtection", "selfProtectionIntervalSecs",/.test(ag) && /const SECURITY_ENABLE_KEYS = new Set\(/.test(ag) && /category: "agent-tamper",[\s\S]{0,80}event: "remote-disable"/.test(ag), "self-protection is local-only and remote disables of security controls are tamper events");
    const ar = strip(read("server/activeResponse.ts"));
    ok(/export function derivedManifestKey\(\)/.test(ar) && /hkdfSync\("sha256", signKey\(\), "", MANIFEST_KEY_INFO, 32\)/.test(ar) && !/return agentSecretHmac\(payload\);\s*\}/.test(ar.slice(ar.indexOf("export function agentManifestHmac"), ar.indexOf("export function agentManifestHmac") + 900)), "the manifest fallback key is derived from the master, never the master");
    const { agentManifestHmac, agentSecretHmac } = await import("../server/activeResponse");
    ok(agentManifestHmac("v1\na:b") !== agentSecretHmac("v1\na:b"), "…exercised: without a dedicated key the manifest HMAC is not the master-key HMAC");
    ok(/"\/api\/agents\/manifest-key", apiLimiter, isAuthenticated, requireSuperAdmin/.test(rt), "superadmins can read the verify token agents need");
    const pdj = read("agent/exsiem-predetect.js"); const pds = read("server/predetect.ts"); const cg = read("agent/exsiem-credguard.js");
    const poly = /\.length >= 3/;
    ok(poly.test(pdj.slice(pdj.indexOf("function isCatastrophicRegex"), pdj.indexOf("function isCatastrophicRegex") + 700)) && poly.test(pds.slice(pds.indexOf("function isCatastrophicRegex"), pds.indexOf("function isCatastrophicRegex") + 700)) && poly.test(cg), "polynomial-degree regexes are rejected on both sides (predetect + credguard)");
    const { isCatastrophicRegex } = await import("../agent/exsiem-predetect.js");
    ok(isCatastrophicRegex(".*a.*a.*a.*Z") === true && isCatastrophicRegex(".*.*x") === true && isCatastrophicRegex("python[^\\n]{0,128}-c[^\\n]{0,128}import") === false, "…exercised: .*a.*a.*Z rejected, bounded gaps accepted");
    ok(/if \(typeof raw === "string"\) \{/.test(cg) && /pattern: src, sub: "T1003"/.test(cg), "server-pushed credSignatures (strings) are compiled");
    ok(/const registered = await withinStartup\("registration", register\(\), false\);/.test(ag) && /if \(registered && configPulled !== false\) \{/.test(ag) && /function hasPendingUpgrade\(\)/.test(read("agent/exsiem-selfupdate.js")), "an upgrade is confirmed only when the control plane answered");
    // These are now written through writeFileAtomic, whose default mode is 0600
    // (the-agent-replaces-its-state-files-whole runs it against a real disk).
    ok(/function writeFileAtomic\(file, data, \{ mode = 0o600,/.test(read("agent/exsiem-hostfiles.js")) && /writeFileAtomic\(RUNTIME_CONFIG_PATH, /.test(ag) && /writeFileAtomic\(FIM_BASELINE_PATH, /.test(ag) && /writeFileAtomic\(p, c\)/.test(read("agent/exsiem-selfprotect.js")), "runtime config, FIM and self-protect baselines are 0600");
    ok(/\{ mode: 0o644, flag: "wx" \}/.test(read("agent/exsiem-decoy.js")), "canary files are created exclusively (a dangling symlink cannot redirect the write)");
    ok(/let upgradeInProgress = false;/.test(ag) && /fs\.createWriteStream\(destPath, \{ mode: 0o600 \}\)/.test(ag), "upgrade checks do not overlap and downloads stream to disk");
    ok(/capabilities\.filter\(\(c: any\) => typeof c === "string"\)\.map\(\(c: string\) => c\.slice\(0, 64\)\)\.slice\(0, 50\)/.test(rt), "reported capabilities are bounded");
    ok(/const AGENT_ACTIVITY_VERBOSE = /.test(rt) && (rt.match(/if \(AGENT_ACTIVITY_VERBOSE\) await storage\.recordAgentActivity\(/g) ?? []).length === 2 && /export async function pruneAgentActivity\(\)/.test(strip(read("server/retentionEngine.ts"))), "agent_activity is not written per heartbeat/upload and is pruned");
    ok(/RETURNING id, node_secret, tenant_id/.test(read("server/nodeRegistry.ts")) && /already bound to a different tenant/.test(read("server/nodeRegistry.ts")), "enrolling a node already bound elsewhere is a 409, not a silent no-op");
  }

  console.log("\n── Ingest receivers ──");
  {
    const sc = strip(read("server/sourceConfigCache.ts"));
    ok(/export const SOURCE_CIDR_MIN_PREFIX/.test(sc) && /if \(bits < SOURCE_CIDR_MIN_PREFIX && cfg\.tenantId !== DEFAULT_TENANT_ID\)/.test(sc) && /cidrs\.sort\(\(a, b\) => b\.mask - a\.mask/.test(sc), "wide Log Source CIDRs cannot claim other tenants' senders; longest prefix wins");
    const rt = strip(readRouteSource()); const ix = strip(read("server/index.ts"));
    ok((rt.match(/otlpAuthGate,\s*express\.raw\(\{ type: OTLP_PROTOBUF_TYPES/g) ?? []).length === 3 && /app\.use\(OTLP_HTTP_PREFIXES, (?:asyncMiddleware\()?otlpAuthBeforeBody\)?\);/.test(ix) && /\[OTLP_HTTP_PREFIXES, "16mb"\]/.test(ix), "OTLP logs/metrics/traces authenticate from headers before any body is buffered, at 16mb on every alias");
    const og = strip(read("server/otlpGrpc.ts"));
    ok(/stream\.pause\(\);/.test(og) && /deps\.resolveTenant\(pseudoReq\)\.catch\(\(\) => null\)/.test(og) && /const tenantId = authedTenant && authedTenant !== "n\/a" \? authedTenant : null;/.test(og), "gRPC authenticates from metadata before retaining body bytes");
    const op = strip(read("server/otlpProtobuf.ts"));
    ok(/function spend\(what: string\)/.test(op) && /spend\("log records"\)/.test(op) && /spend\("spans"\)/.test(op) && /spend\("data points"\)/.test(op) && /spend\("array elements"\)/.test(op), "the protobuf decode budget covers records, spans, data points and arrays");
    ok(/export function clampEventTimestamp\(/.test(strip(read("server/batchLogWriter.ts"))) && /return clampEventTimestamp\(t\);/.test(strip(read("server/ingestQueue.ts"))), "queue-mode timestamps are clamped like the writer's");
    const kc = strip(read("server/kafkaClient.ts")); const pc = strip(read("server/puntConsumer.ts"));
    ok(/eachBatchAutoResolve: false/.test(kc) && /resolveOffset\(message\.offset\)/.test(kc) && /return r\.accepted > 0 \|\| r\.dropped === 0;/.test(pc), "the punt consumer resolves offsets only after the write was accepted");
    ok(/if \(pendingCursor && !scanStoppedEarly && res\.chatsSkippedByCap === 0\) res\.chatCursor = pendingCursor;/.test(strip(read("server/complianceApiPoller.ts"))), "the compliance chat cursor advances only over scanned chats");
    ok(/DELETE FROM security_logs_staging s WHERE NOT EXISTS \(SELECT 1 FROM tenants t WHERE t\.id = s\.tenant_id\)/.test(strip(read("server/stagingFlusher.ts"))), "poison staging rows (deleted tenant) are dropped instead of wedging every lane");
    ok(/if \(req\.method !== "POST"\) return next\(\);\s*return hecRawCapture\(req, res, next\);/.test(strip(read("server/hecReceiver.ts"))), "HEC buffers a body only for POST");
    ok(/const TCP_BUF_MAX_BYTES = MAX_MSG_BYTES \+ 4096;/.test(strip(read("server/syslogServer.ts"))), "the retained syslog TCP partial never exceeds one message plus slack");
    const ia = strip(read("server/ingestAuthCache.ts"));
    ok(/const negatives = new Map<string, number>\(\);/.test(ia) && /negatives\.set\(`\$\{kind\}:\$\{hash\}`, now \+ NEG_TTL_MS\)/.test(ia), "negative auth entries live in their own map");
    ok(/if \(b\.verdict === 'allow' \|\| \+\+scanned > 64\) sourceBuckets\.delete\(k\);/.test(strip(read("server/sourceRateLimiter.ts"))), "eviction prefers allowed buckets over blocked ones");
  }

  console.log("\n── Threat intel ──");
  {
    const dc = strip(read("server/detectionContentHub.ts"));
    ok(/if \(trusted\.has\(origin\)\) headers\.Authorization = `Bearer \$\{apiKey\}`;/.test(dc) && /let _cycleRunning = false;/.test(dc), "a source's token stays on its own origin and the sweep has an in-flight guard");
    const ti = strip(read("server/threatIntelHub.ts"));
    ok(/let _cycleRunning = false;/.test(ti) && /const feedBodyMemo = new Map<string, Promise<string>>\(\);/.test(ti) && /if \(typeof ind\?\.indicator !== "string"\) continue;/.test(ti), "the TI cycle has an in-flight guard, memoises feed bodies and guards non-string fields");
    ok(/SELECT DISTINCT ON \(tenant_id, source_ip\) tenant_id, source_ip, timestamp/.test(strip(read("server/iocEnrichmentService.ts"))), "the enrichment worker is tenant-aware so its results are reachable");
    const mm = strip(read("server/maxmindService.ts"));
    ok(/CREATE TABLE geoip_networks_new \(LIKE geoip_networks INCLUDING ALL\)/.test(mm) && /ALTER TABLE geoip_networks_new RENAME TO geoip_networks/.test(mm) && /const reader = resp\.body\?\.getReader\(\);/.test(mm), "GeoIP loads into a shadow table and downloads stream under the cap");
    ok(/inArray\(sql`\$\{correlationRules\.ruleLogic\}->>'sigmaId'`, sigmaIds\)/.test(strip(read("server/sigmaImporter.ts"))), "the Sigma duplicate lookup binds ids instead of hand-building an array literal");
    const vs = strip(read("server/vulnScanner.ts"));
    ok(/const OSV_TIMEOUT_MS = 15_000;/.test(vs) && (vs.match(/AbortSignal\.timeout\(OSV_TIMEOUT_MS\)/g) ?? []).length === 2 && /OSV_MAX_DETAIL_FETCHES/.test(vs), "OSV calls time out and detail fan-out is capped");
    ok(/if \(privateOutboundAllowed\(\)\) return !isMetadataHost\(h\);/.test(strip(read("server/mispService.ts"))), "the MISP URL guard honours the private-outbound policy");
  }

  console.log("\n── Search and parsers ──");
  {
    const { isSafeRegex, isSafeRegexShape } = await import("../server/customParserEngine");
    ok(isSafeRegex("^(a?a?)+$") === false && isSafeRegexShape("^(a?a?)+$") === false && isSafeRegex("^(\\w?\\w?)+$") === false && isSafeRegex("(a?)+") === false, "the ReDoS gate rejects (a?a?)+ (measured 11 s at 20 chars)");
    ok(isSafeRegex("(https?://)?") === true && isSafeRegex("(\\d{1,3}\\.?){3}") === true && isSafeRegex("colou?r") === true, "…and still accepts the legitimate optional-atom shapes");
    const sp = strip(read("server/suppressionEngine.ts")); const ex = strip(read("server/exqlEngine.ts"));
    ok(/regexTest\(cond\._regex, val\.slice\(0, 4096\)\)/.test(sp) && (ex.match(/regexMayMatch\(regex, fieldVal\.slice\(0, 4096\)\)/g) ?? []).length === 4 && /regexTest\(f\._userRegex, rowStr\.slice\(0, 4096\)\)/.test(ex), "suppression and ExQL in-memory regexes go through the prefilter on a bounded slice");
    ok(/q\.columns\.filter\(\(c\) => ALL_COLUMNS\.has\(c\)\)/.test(read("server/parquetColdReader.ts")) && /q\.columns\.filter\(\(c\) => ALL_COLUMNS\.has\(c\)\)/.test(read("server/parquetWorker.cjs")), "unknown parquet projection columns are dropped");
    ok(/h2 = Math\.imul\(h2, 0x01000193\);/.test(read("server/messageBloom.ts")), "the bloom filter's second hash stream uses a real prime");
    const ch = strip(read("server/clickhouseClient.ts"));
    ok(/if \(!CH_GROUP_COLS\.has\(opts\.groupColumn\)\)/.test(ch) && /if \(!\/\^\\d\{6\}\$\/\.test\(p\)\)/.test(ch), "countBy is allowlisted and partition names are validated before MOVE PARTITION");
    ok(/const TEXT_ENCODER = new TextEncoder\(\);/.test(read("server/hyperloglog.ts")), "one TextEncoder per module");
  }

  console.log(`\nReview round-6 findings: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });

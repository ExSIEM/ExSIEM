/**
 * Round-three review findings (September 2026) — one gate per fix.
 *
 * Areas: the AI layer (model credentials, policy scope, inference path), auth
 * (lockout, MFA enrolment, OIDC tenancy, SSO host routing, key rotation),
 * secondary route scoping, query cost/semantics, outbound credentials,
 * filesystem/backup handling, long-running engines and the ingest receivers.
 * Each block names the defect; a block going red means that defect is back.
 *
 * Usage: npx tsx tests/review-round3-findings.test.ts
 */
import { readFileSync, readdirSync, mkdtempSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { pbkdf2Sync, hkdfSync, createHmac, randomBytes, createHash } from "crypto";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");
// Route handlers are being extracted from server/routes.ts into server/routes/*.ts
// a domain at a time. A pin that reads routes.ts alone goes silently red the
// moment its handler moves (five did: ai-models, ai-agent, misp-configs), so
// route-level assertions read the whole corpus — the same reader
// security-regression uses.
let _routeSrc: string | null = null;
const readRouteSource = () => (_routeSrc ??= ["server/routes.ts",
  ...readdirSync(new URL("../server/routes/", import.meta.url)).filter((f) => f.endsWith(".ts")).sort()
    .map((f) => "server/routes/" + f)].map(read).join("\n"));
const strip = (s: string) => s.replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
const between = (s: string, from: string, to: string) => { const i = s.indexOf(from); return i < 0 ? "" : s.slice(i, s.indexOf(to, i + 1) < 0 ? undefined : s.indexOf(to, i + 1)); };

async function main() {
  process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
  process.env.SESSION_SECRET = process.env.SESSION_SECRET || "ci-only-0123456789abcdef0123456789abcdef";
  process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "f".repeat(64);

  console.log("\n── AI models: custom headers are credentials on every surface, and reach the real inference path ──");
  {
    const { maskModel, maskModelHeaders, unmaskModelHeadersInto, AI_MODEL_MASK } = await import("../server/lib/aiModelMask");
    const m = maskModel({ id: "x", apiKey: "sk-real", headers: { Authorization: "Bearer gw-token", "X-Trace": "" } } as any);
    ok(m.apiKey === AI_MODEL_MASK && (m.headers as any).Authorization === AI_MODEL_MASK && (m.headers as any)["X-Trace"] === "",
      "maskModel masks apiKey and every non-empty header value");
    const inc: any = { Authorization: AI_MODEL_MASK, "X-New": "fresh" };
    unmaskModelHeadersInto(inc, { Authorization: "Bearer gw-token" });
    ok(inc.Authorization === "Bearer gw-token" && inc["X-New"] === "fresh", "a round-tripped placeholder restores the stored secret, a new value is kept");
    ok(maskModelHeaders("not-an-object") === "not-an-object", "non-object headers pass through untouched");
    const ps = strip(read("server/routes/productionSiem.ts"));
    const list = between(ps, 'router.get("/ai-models"', 'router.post("/ai-models/:id/test"');
    ok(/\.map\(maskModel\)/.test(list) && !/apiKey: m\.apiKey \? "\*\*\*hidden\*\*\*"/.test(list), "/api/siem/ai-models uses the shared maskModel (headers were returned verbatim)");
    const routes = strip(readRouteSource());
    ok(/from "\.\.?\/lib\/aiModelMask"/.test(routes) && !/const maskModel = \(m: any\)/.test(routes), "the AI-model routes import the shared helper instead of an inline copy");
    const test = between(ps, 'router.post("/ai-models/:id/test"', "router.");
    ok(/storage\.getAiModel\(id\)/.test(test) && /aiModelProvider\.testModel\(model\)/.test(test) && !/taskType: 'log_search'/.test(test),
      "/api/siem/ai-models/:id/test tests the model in the URL (it tested the log_search assignment's model)");
    // A platform-global (NULL-tenant) model is readable by every tenant but its
    // TEST spends shared credentials: superadmin only, uniform 404 otherwise.
    ok(/model\.tenantId == null \? !isSuperAdmin : model\.tenantId !== tenantId[\s\S]{0,60}404/.test(test), "…and refuses another tenant's model id — and a global model for a non-superadmin — with a uniform 404");
    const prov = strip(read("server/aiModelProvider.ts"));
    ok(/private buildClient\(apiKey[^)]*headers\?: unknown\)/.test(prov) && /defaultHeaders: headers/.test(prov), "buildClient threads the model's headers into the SDK client (defaultHeaders)");
    ok((prov.match(/this\.buildClient\([^)]*\.headers\)/g) ?? []).length === 3, "all three buildClient call sites pass model.headers");
    ok(/FORBIDDEN_CUSTOM_HEADERS = new Set\(\['host', 'content-length'/.test(prov) && /headersCacheDigest\(headers\)/.test(prov), "request-framing headers are refused and headers are part of the client cache key");
    ok(/const models = tenantId\s*\? await storage\.getAiModels\(tenantId\)\s*: \(await storage\.getAiModels\(\)\)\.filter\(m => m\.tenantId == null\)/.test(prov),
      "getFallbackClient with no tenant considers PLATFORM-WIDE models only (it picked the first tenant's private key)");
    ok(/if \(modelType !== 'openai' && modelType !== 'google' && modelType !== 'anthropic'\) \{\s*throw new Error/.test(prov),
      "a guard-rejected endpoint on a local/custom model type throws instead of falling to api.openai.com with the row's key");
  }

  console.log("\n── AI agent policy and revocation are platform-scoped ──");
  {
    const routes = strip(readRouteSource());
    const policy = between(routes, 'app.put("/api/ai-agent/policy"', 'app.');
    ok(/effectiveRoleFor\(req\) !== "superadmin"[\s\S]{0,80}403/.test(policy), "PUT /api/ai-agent/policy (process-wide rule set) is superadmin on the effective role");
    const revoke = between(routes, 'app.post("/api/ai-agent/revocations"', 'app.delete("/api/ai-agent/revocations/:id"');
    ok(/scope === "agent_type"[\s\S]{0,120}403/.test(revoke), "a tenant admin cannot post an agent_type (every tenant) revocation");
    ok(/scope === "principal"[\s\S]{0,300}principal\.tenantId !== \(req as any\)\.tenantId[\s\S]{0,80}404/.test(revoke), "a principal revocation must name a member of the acting tenant (uniform 404 otherwise)");
    const hunt = strip(read("server/threatHuntingRoutes.ts"));
    ok(/"\/api\/threat-hunts\/:id\/analyze", aiSearchLimiter, isAuthenticated/.test(hunt), "POST /api/threat-hunts/:id/analyze carries the AI limiter");
    const ag = strip(read("server/agenticAI.ts"));
    ok(/const PLANNER_LIMIT_MAX = 500;/.test(ag) && (ag.match(/\.limit\(plannerLimit\(params\.limit\)\)/g) ?? []).length === 2 && !/\.limit\(params\.limit \|\| 20\)/.test(ag),
      "planner-supplied limit is clamped before LIMIT");
    ok((ag.match(/plannerHours\(params\.timeRange\)/g) ?? []).length >= 4 && !/params\.timeRange \* 3600000/.test(ag), "planner-supplied timeRange is clamped before the window");
  }

  console.log("\n── Auth: lockout unlock, MFA enrolment, OIDC tenancy, SSO host routing, key rotation, SAML session ──");
  {
    const st = strip(read("server/storage.ts"));
    const unlock = between(st, "async unlockAccount(", "async resetFailedAttempts(");
    ok(/UPDATE users SET locked_until = NULL, login_attempts = 0/.test(unlock), "unlockAccount clears users.locked_until — the column the login path enforces (it wrote account_lockouts only)");
    const up = between(st, "async upsertUser(", "async getUserByEmail(");
    ok(/\.\.\.\(\(userData as any\)\.tenantId \? \{ tenantId: resolvedTenant \} : \{\}\)/.test(up) && !/set: \{\s*\.\.\.userData,\s*tenantId: resolvedTenant,/.test(up),
      "upsertUser's by-id conflict branch moves a user's tenant only when the caller named one (OIDC re-login re-homed admin-provisioned users)");
    const routes = strip(readRouteSource());
    // One shared guard (server/middleware/interactiveSession.ts), used
    // by the MFA routes here and the passkey routes in passkeys.ts.
    const guard = strip(readFileSync("server/middleware/interactiveSession.ts", "utf8"));
    ok(/const requireInteractiveSession = requireInteractiveSessionFor\(/.test(routes) &&
       /if \(req\.authMethod === "api_key"\)\s*\{\s*return res\.status\(403\)/.test(guard), "requireInteractiveSession refuses API-key auth");
    for (const r of ["mfa-generate", "mfa-enable", "mfa-disable", "mfa-backup-codes"]) {
      ok(new RegExp(`app\\.post\\('/api/auth/${r}', authLimiter, isAuthenticated, requireInteractiveSession,`).test(routes), `/api/auth/${r} cannot be driven by a bearer key`);
    }
    ok(/'\/api\/auth\/mfa-enterprise-setup', apiLimiter, isAuthenticated, requireInteractiveSession, requireAdmin/.test(routes), "…nor can enterprise MFA setup");
    const sso = strip(read("server/ssoConfig.ts"));
    ok(/export function reservedSsoHostHints\(\)/.test(sso) && /if \(reservedSsoHostHints\(\)\.has\(host\)\) \{\s*throw new SsoConfigConflictError/.test(sso),
      "a tenant cannot claim the platform's own hostname (PUBLIC_BASE_URL) or its first label as host_hint");
    const ak = strip(read("server/apiKeyRoutes.ts"));
    ok(/issuedRole: \(row as any\)\.issuedRole \?\? null,\s*isActive: true, rotatedFromId: row\.id/.test(ak), "rotation carries the issuedRole ceiling to the successor key");
    const saml = strip(read("server/samlAuth.ts"));
    ok(/const \{ passwordHash: _ph, mfaSecret: _ms, backupCodes: _bc, \.\.\.principal \} = row as any;[\s\S]{0,80}done\(null, \{\s*\.\.\.principal,/.test(saml),
      "the SAML principal serialized into the session store carries no password hash / MFA secret / backup codes");
  }

  console.log("\n── Secondary routes: tenant context resolved before it is read ──");
  {
    const mr = strip(read("server/routes/missingRoutes.ts"));
    const src = between(mr, 'router.get("/metrics/sources"', "router.");
    ok(/router\.get\("\/metrics\/sources", isAuthenticated, enforceTenantIsolation,/.test(src), "GET /api/metrics/sources runs enforceTenantIsolation (req.tenantId was undefined → 1=1 across tenants)");
    ok(/isSuperAdmin \? sql`1=1` : sql`1=0`/.test(src), "…and a null tenant is platform-wide for a superadmin only");
    const bc = strip(read("server/breachCalculator.ts"));
    for (const r of ['app.post("/api/breach-assessments", ', 'app.patch("/api/breach-assessments/:id", ', 'app.post("/api/breach-assessments/:id/recalculate", ', 'app.post("/api/breach-assessments/auto-detect/:offenseId", ']) {
      ok(bc.includes(r + "isAuthenticated, requireAnalyst, enforceTenantIsolation, async"), `${r.trim()} resolves the tenant (create/edit answered 400/404 for everyone)`);
    }
    const ps = strip(read("server/routes/productionSiem.ts"));
    const seed = between(ps, 'router.post("/data-fields/seed"', "router.");
    ok(/const tenantId: string \| null = \(req as any\)\.tenantId \?\? null;/.test(seed) && !/req\.session as any\)\.user/.test(seed), "data-fields seed writes into the caller's tenant (req.session.user never existed → every seed was global)");
    const cats = between(ps, 'router.get("/data-fields/categories/summary"', "router.");
    ok(/enforceTenantIsolation/.test(cats) && /isNull\(dataFields\.tenantId\)/.test(cats), "category summary is tenant-scoped");
    const post = between(ps, 'router.post("/data-fields", ', 'router.get("/data-fields/');
    ok(/if \(!existingTenant\) \{\s*return res\.status\(400\)/.test(post), "a tenant that does not resolve is a 400, not a GLOBAL insert");
  }

  console.log("\n── Query cost and semantics: bounded offset/count, escaped LIKE, IPv6 tokens, no SQL in error text ──");
  {
    const fr = strip(read("server/routes/featureRoutes.ts"));
    ok(/const EXQL_MAX_OFFSET = 100_000;/.test(fr) && /if \(!Number\.isInteger\(n\) \|\| n < 0 \|\| n > EXQL_MAX_OFFSET\) return null;/.test(fr), "ExQL offset must be a bounded integer");
    ok((fr.match(/const pageOffset = exqlOffset\(offset\);/g) ?? []).length === 2 && !/Math\.max\(0, Number\(offset\)\)/.test(fr), "both ExQL routes use it (Infinity/NaN/1e12 reached Postgres)");
    const ex = strip(read("server/exqlEngine.ts"));
    ok(/error: clientSafeExqlError\(err\),/.test(ex) && /if \(!\/\^Failed query\/i\.test\(msg\)\) return msg;/.test(ex), "a failed Drizzle query's compiled SQL + params no longer reach the client");
    const ps = strip(read("server/routes/productionSiem.ts"));
    const logsStart = ps.indexOf('router.get("/logs", isAuthenticated');
    const logs = ps.slice(logsStart, ps.indexOf("\nrouter.", logsStart + 1));
    ok((logs.match(/escapeLike\(/g) ?? []).length === 3, "/api/siem/logs escapes LIKE metacharacters in source, category and search");
    ok(/\.from\(db\.select\(\{ one: sql`1` \}\)\.from\(securityLogs\)\.where\(where\)\.limit\(LOG_COUNT_CAP\)\.as\("bounded_count"\)\)/.test(logs), "…and its count(*) is bounded");
    const ai = between(ps, 'router.post("/ai-log-search"', 'router.get("/ai-log-search');
    ok(/const colon = token\.indexOf\(":"\);/.test(ai) && !/const \[field, value\] = token\.split\(":"\);/.test(ai), "structured tokens split on the FIRST colon (ip:2001:db8::1 searched for \"2001\")");
    ok((ai.match(/escapeLike\(/g) ?? []).length >= 3 && /limit\(LOG_COUNT_CAP\)/.test(ai), "…with escaped LIKE and a bounded count");
    const fed = strip(read("server/federatedSearch.ts"));
    ok((fed.match(/ILIKE \$\{"%" \+ escapeLike\(q\) \+ "%"\}/g) ?? []).length === 4 && !/ILIKE \$\{"%" \+ q \+ "%"\}/.test(fed), "federated external search escapes the remote caller's pattern");
  }

  console.log("\n── Outbound credentials stay with the host they were entered for ──");
  {
    const routes = strip(readRouteSource());
    const misp = between(routes, 'app.patch("/api/misp-configs/:id"', 'app.delete("/api/misp-configs/:id"');
    ok(/urlChanged = String\(url\) !== String\(\(existingConfig as any\)\.url \?\? ""\)/.test(misp) && /if \(urlChanged && !newKeySupplied && \(existingConfig as any\)\.apiKey\) \{\s*updateData\.apiKey = null;/.test(misp),
      "repointing a MISP config without a new key clears the stored key (content_dev + /test read it off their own host)");
    const soar = strip(read("server/soarEngine.ts"));
    ok(/const targetMoved = SOAR_TARGET_KEYS\.some\(/.test(soar) && /if \(targetMoved\) \{[\s\S]{0,400}return out;/.test(soar), "mergeActionConfigSecrets does not restore a masked token onto a moved apiUrl");
    const g = strip(read("server/lib/ssrfGuard.ts"));
    ok(/const totalTimeoutMs = opts\.totalTimeoutMs \?\? Math\.max\(timeoutMs \* 4, 60_000\);/.test(g) && /const deadline = setTimeout\(\(\) => req\.destroy\(/.test(g), "safeFetchJson has a hard total deadline, not only an idle timer (slow-drip held sockets and serialized alert dispatch)");
    const de = strip(read("server/dataExportRoutes.ts"));
    ok(/const EXPORT_SECRET_MIN_LENGTH = 16;/.test(de) && (de.match(/exportSecretStrongEnough\(secret\)/g) ?? []).length >= 1, "export webhook HMAC secrets have a minimum length");
  }

  console.log("\n── Filesystem: own logs are never a source; archives, probes and cold files are owner-only ──");
  {
    const ft = strip(read("server/fileTailer.ts"));
    ok(/const OWN_LOG_DIRS = Array\.from\(new Set\(\[\s*"\/var\/log\/exsiem",/.test(ft) && /if \(OWN_LOG_DIRS\.some\(\(d\) => norm === d \|\| norm\.startsWith\(d \+ path\.sep\)\)\) return false;\s*if \(ALLOW_ANY_PATH\) return true;/.test(ft),
      "the SIEM's own log directory is excluded from file-watch roots BEFORE the allow-any check (tenant admin ingested every tenant's audit log)");
    const routes = strip(readRouteSource());
    const arch = between(routes, 'app.post("/api/logs/archive"', "app.");
    ok(/effectiveRoleFor\(req\) !== "superadmin"/.test(arch) && /ALLOWED_PREFIXES = \['\/var\/log', '\/app\/logs', '\/var\/backups'\]/.test(arch), "/api/logs/archive is superadmin and /tmp is not an archive root");
    const lm = strip(read("server/lib/log-management.ts"));
    ok(/mkdir\(archivePath, \{ recursive: true, mode: 0o700 \}\)/.test(lm) && /COPYFILE_EXCL\)/.test(lm) && /chmod\(archiveFilePath, 0o600\)/.test(lm) && /\{ mode: 0o600 \}/.test(lm) && /isSymbolicLink\(\)/.test(lm),
      "archived audit logs are written 0700/0600, never through a pre-planted file or symlink");
    const dt = strip(read("server/storageDiskTiers.ts"));
    ok(/randomBytes\(8\)\.toString\("hex"\)/.test(dt) && /fs\.open\(tmp, "wx", 0o600\)/.test(dt) && !/fs\.writeFile\(tmp, Buffer\.alloc/.test(dt), "the IOPS probe file is unpredictable and created O_EXCL 0600");
    const { localStoragePathProblem } = await import("../server/lib/localStoragePath");
    ok(localStoragePathProblem("/srv/exsiem/cold") === null, "an ordinary absolute path is accepted");
    ok(localStoragePathProblem("relative/cold") !== null && localStoragePathProblem("/srv/../etc/cold") !== null && localStoragePathProblem("/tmp/cold") !== null && localStoragePathProblem("/etc") !== null && localStoragePathProblem("/") !== null,
      "relative, traversing, /tmp, /etc and / base paths are refused");
    ok((routes.match(/tenantLocalStoragePathProblem\(/g) ?? []).length === 3, "all three basePath write sites validate it (inside the tenant's own storage area since the tenant-admin basePath fix)");
    const te = strip(read("server/storageTieringEngine.ts")); const ls = strip(read("server/logStorageService.ts"));
    // Since OPS-21 the exclusive 0600 tmp create lives in lib/durableWrite.ts
    // (writeFileDurable); writeLocalVerified hands it mode 0o600.
    const dw = strip(read("server/lib/durableWrite.ts"));
    ok((te.match(/mode: 0o700/g) ?? []).length >= 2 && /await writeFileDurable\(fullPath, data, \{ mode: 0o600\b/.test(te) && /fs\.open\(tmp, "wx", opts\.mode \?\? 0o600\)/.test(dw) && (te.match(/await writeLocalVerified\(fullPath, /g) ?? []).length === 2 && (ls.match(/mode: 0o700/g) ?? []).length === 2 && (ls.match(/mode: 0o600/g) ?? []).length === 2,
      "cold-tier exports are written 0700/0600 on every local path");
  }

  console.log("\n── Secure backups are authenticated (format 3), forensic bundles use a derived key ──");
  {
    const src = strip(read("server/secureBackupService.ts"));
    ok(/const BACKUP_FORMAT_VERSION = "4\.0"/.test(src) && /hkdfSync\("sha256", master, "", info, KEY_LENGTH\)/.test(src), "format 3 derives enc/mac/verifier keys with HKDF from the PBKDF2 master");
    ok(/if \(!hexEqual\(expected, String\(parsed\.mac \?\? ""\)\)\)/.test(src), "…and restore/verify check the whole-file HMAC");
    // Behavioural: build a format-3 file with the same schedule and drive verifyBackupPassphrase.
    const { verifyBackupPassphrase } = await import("../server/secureBackupService");
    const dir = mkdtempSync(join(tmpdir(), "r3-backup-"));
    try {
      const pass = "correct horse battery staple";
      const salt = randomBytes(32);
      const master = pbkdf2Sync(pass, salt, 600_000, 32, "sha256");
      const hk = (info: string) => Buffer.from(hkdfSync("sha256", master, "", info, 32));
      const verifier = hk("exsiem-backup-verify-v3").toString("hex");
      const body = { metadata: { backupId: "b1", timestamp: "t", tables: ["users"], totalRecords: 1, sensitiveRecords: 0, encryption: { salt: salt.toString("hex"), verificationHash: verifier, version: 3 } }, data: { users: [{ id: "u1", role: "viewer" }] } };
      const mac = createHmac("sha256", hk("exsiem-backup-mac-v3")).update(JSON.stringify(body)).digest("hex");
      const good = join(dir, "good.json"); writeFileSync(good, JSON.stringify({ ...body, mac }));
      const v = await verifyBackupPassphrase(good, pass);
      // Format 3 files are HMAC-authenticated but PLAINTEXT-BEARING (only credential
      // columns encrypted): since format 4 sealed the whole file, verifying one is
      // still valid and now says so — and must NOT carry the "not authenticated"
      // warning reserved for format 2.
      ok(v.valid === true && /plaintext-bearing/.test(v.warning ?? "") && !/NOT authenticated/.test(v.warning ?? ""),
        `a genuine format-3 file verifies, flagged plaintext-bearing but authenticated (${v.error ?? v.warning ?? "ok"})`);
      const tampered = { ...body, data: { users: [{ id: "u1", role: "superadmin" }] } };
      const bad = join(dir, "bad.json"); writeFileSync(bad, JSON.stringify({ ...tampered, mac }));
      const t = await verifyBackupPassphrase(bad, pass);
      ok(t.valid === false && /HMAC/.test(t.error ?? ""), `an edited row (role → superadmin) with the salt/hash intact is refused (${t.error})`);
      const wrong = await verifyBackupPassphrase(good, "not the passphrase at all");
      ok(wrong.valid === false && /passphrase/i.test(wrong.error ?? ""), "a wrong passphrase is still 'Incorrect passphrase'");
      const legacyBody = { metadata: { backupId: "b0", encryption: { salt: salt.toString("hex"), verificationHash: createHash("sha256").update(master).digest("hex") } }, data: {} };
      const legacy = join(dir, "legacy.json"); writeFileSync(legacy, JSON.stringify(legacyBody));
      const l = await verifyBackupPassphrase(legacy, pass);
      ok(l.valid === true && /NOT authenticated/.test(l.warning ?? "") && /plaintext-bearing/.test(l.warning ?? ""), "a pre-format-3 file still verifies but carries BOTH warnings: unauthenticated and plaintext-bearing");
    } finally { rmSync(dir, { recursive: true, force: true }); }
    const fx = strip(read("server/forensicExporter.ts"));
    ok(/const SIGN_KEY: Buffer = Buffer\.from\(crypto\.hkdfSync\("sha256", _rawSignKey, "", FORENSIC_SIGNING_KEY_INFO, 32\)\);/.test(fx), "forensic bundles are signed with an HKDF-derived key, never FIELD_ENCRYPTION_KEY itself");
    ok(!/SIGNING_KEY = the ExSIEM install's FIELD_ENCRYPTION_KEY/.test(read("server/forensicExporter.ts")) && /hkdfSync\('sha256', FIELD_ENCRYPTION_KEY, '', '\$\{FORENSIC_SIGNING_KEY_INFO\}', 32\)/.test(read("server/forensicExporter.ts")),
      "the printed verification procedure no longer hands the master key to bundle recipients");
  }

  console.log("\n── Engines: no duplicate chains, retained metrics, bounded sweeps, durable truncation record ──");
  {
    const ce = strip(read("server/causalityEngine.ts"));
    ok((ce.match(/interval '24 hours'/g) ?? []).length === 2 && !/interval '1 hour'/.test(ce), "attack-chain dedup window matches the 24 h event window (the same chain was re-inserted hourly)");
    const pm = strip(read("server/middleware/performance-monitoring.ts"));
    ok(/async function pruneSystemMetrics\(\)/.test(pm) && /DELETE FROM system_metrics WHERE id IN/.test(pm) && /DELETE FROM system_health_metrics WHERE id IN/.test(pm) && /_smpPruneInterval = setInterval/.test(pm),
      "system_metrics / system_health_metrics are pruned (they had no retention at all)");
    ok(!/setInterval\(\(\) => \{\s*PerformanceMonitor\.detectPerformanceRegressions\(\);/.test(pm), "the no-op regression sweep interval is gone");
    const ue = strip(read("server/uebaEngine.ts"));
    ok(/const UEBA_MAX_TENANTS_PER_CYCLE = 300;/.test(ue) && /takeCapped\(\s*await db\.select\(\{ id: tenants\.id \}\)\.from\(tenants\)\.limit\(probe\(UEBA_MAX_TENANTS_PER_CYCLE\)\)/.test(ue), "the UEBA tenant sweep is capped and its gap reported");
    const sc = strip(read("server/supplyChainMonitor.ts"));
    ok(/const ALERT_CREATE_CONCURRENCY = 8;/.test(sc) && !/await Promise\.all\(dedupedRisks\.map\(/.test(sc), "supply-chain alert creation is batched, not one unbounded Promise.all");
    const zt = strip(read("server/zeroTrustEngine.ts"));
    ok(/const ZT_RECENT_LOG_CAP = 50_000;/.test(zt) && /LIMIT \$\{ZT_RECENT_LOG_CAP\}\s*\) _zt_recent/.test(zt), "countRecentLogs is bounded like its siblings");
    const as = strip(read("server/auditSeal.ts"));
    ok(/INSERT INTO security_audit_events[\s\S]{0,200}'audit_chain_truncated', 'critical', 'audit-seal'/.test(as), "a checkpoint-chain truncation writes a durable audit row inside the chain being re-sealed");
  }

  console.log("\n── Ingest: retained bytes, PG-retry growth, template state and timestamps are bounded ──");
  {
    const br = strip(read("server/beatsReceiver.ts"));
    ok(/const MAX_RAW_PAYLOAD_CHARS = /.test(br) && /if \(raw\.length > MAX_RAW_PAYLOAD_CHARS\) \{\s*beatsStats\.oversizedDocuments\+\+;/.test(br) && /rawPayload: \(doc as any\)\[OVERSIZED_MARK\]/.test(br),
      "Beats keeps only first-class fields of an oversized document (whole 16 MiB docs were retained as rawPayload)");
    const bw = strip(read("server/batchLogWriter.ts"));
    ok(/const headroom = Math\.max\(0, lane\.maxSize - lane\.buffer\.length\);\s*if \(retryEntries\.length > headroom\)/.test(bw) && /pgMetadataRetriesReleased \+= released/.test(bw),
      "the PG-fail-after-CH-success prepend is capped at the lane's headroom (it grew by a whole lane per failed cycle)");
    ok(/const MIN_PLAUSIBLE_EVENT_MS = Date\.UTC\(1990, 0, 1\);/.test(bw) && /if \(ms < MIN_PLAUSIBLE_EVENT_MS \|\| ms > now \+ MAX_FUTURE_SKEW_MS\) \{\s*this\.stats\.implausibleTimestampsClamped\+\+;/.test(bw),
      "implausible event timestamps are clamped at the one point every receiver converges");
    const nf = strip(read("server/netflowCollector.ts"));
    ok(/const MAX_TEMPLATE_FIELDS = 512;/.test(nf) && /if \(fieldCount > MAX_TEMPLATE_FIELDS\) \{\s*templatesRejected\+\+;\s*break;/.test(nf), "a NetFlow/IPFIX template field count is capped before allocation");
    ok(/const MAX_TEMPLATES_TOTAL = 16_384;/.test(nf) && /while \(templateTotal >= MAX_TEMPLATES_TOTAL && templateCache\.size > 1\) evictOldestExporter\(cacheKey\);/.test(nf), "…and total template state has a global ceiling (sourceId is attacker-chosen)");
  }

  console.log(`\nReview round-3 findings: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });

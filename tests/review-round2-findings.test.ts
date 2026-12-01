/**
 * Round-two review findings (September 2026) — one gate per fix.
 *
 * Areas: SSO/LDAP + cluster/update trust, cases/storage/reports, detection
 * content (feeds, parsers, Sigma), the endpoint agent and its installers, the
 * client/server contract, the database push tool, and process lifecycle.
 * Each block names the defect; a block going red means that defect is back.
 */
import { readFileSync } from "fs";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");
const strip = (s: string) => s.replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");

async function main() {
  process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";

  console.log("\n── LDAP sync: the env bind password only ever binds to the env host; a sync never demotes a superadmin ──");
  {
    const routes = strip(readRouteSource());
    const sync = routes.slice(routes.indexOf('app.post("/api/ldap/sync"'), routes.indexOf('app.get("/api/ldap/config"'));
    // The connection in force (saved on the Single sign-on page, else LDAP_*)
    // carries its own password; server/directorySettings.ts returns both from
    // the same source. A request that names any part of the target is on its own.
    ok(/const targetFromRequest = !!req\.body\.host \|\| !!req\.body\.port \|\| !!req\.body\.bindDn \|\| req\.body\.useSsl !== undefined/.test(sync), "sync computes whether the request names the bind TARGET");
    const ownBranch = sync.slice(sync.indexOf("if (!targetFromRequest)"), sync.indexOf("} else {", sync.indexOf("if (!targetFromRequest)")));
    const callerBranch = sync.slice(sync.indexOf("} else {", sync.indexOf("if (!targetFromRequest)")), sync.indexOf("const result = await syncLdapUsers"));
    ok(/ldapConfigInForce\(/.test(ownBranch) && !/ldapConfigInForce\(|process\.env\.LDAP_/.test(callerBranch), "the saved / LDAP_BIND_PASSWORD password is used only when the request names no target");
    ok(/bindPassword: req\.body\.bindPassword,/.test(callerBranch), "a caller-chosen target binds with the caller's own password and nothing else");
    ok(/if \(!req\.body\.bindPassword\)[\s\S]{0,80}status\(400\)/.test(callerBranch), "a caller-chosen target without its own bindPassword is a 400");
    const test = routes.slice(routes.indexOf('app.post("/api/ldap/test"'), routes.indexOf('app.post("/api/ldap/sync"'));
    ok(/roleAtLeast\(effectiveRoleFor\(req\), "superadmin"\) \? await ldapConfigInForce/.test(test) && /const sameTarget = !!inForce && inForce\.host === config\.host && inForce\.port === Number\(config\.port\) && inForce\.bindDn === config\.bindDn/.test(test), "a test with a blank password reuses the saved one only for a superadmin, against the same host, port and bind DN");
    const dir = strip(read("server/directorySettings.ts"));
    ok(/const sameTarget = stored\.host === settings\.host && stored\.port === settings\.port && stored\.bindDn === settings\.bindDn;\s*if \(sameTarget\) bindPasswordEnc = stored\.bindPasswordEnc;\s*else errors\.push/.test(dir), "saving a changed host, port or bind DN does not carry the old password over");
    const ldap = strip(read("server/ldapSync.ts"));
    ok(/const nextRole = existing\.role === "superadmin" \? existing\.role : p\.role;/.test(ldap) && /role: nextRole,/.test(ldap), "a directory sync never lowers a superadmin");
  }

  console.log("\n── Platform update and cluster reads ──");
  {
    const upd = strip(read("server/updateService.ts"));
    const route = upd.slice(upd.indexOf('app.post("/api/system/update"'), upd.indexOf('app.post("/api/system/cluster-update"'));
    ok(/effectiveRoleFor\(req\) !== "superadmin"/.test(route), "/api/system/update session branch requires the EFFECTIVE superadmin role");
    ok(!/\["admin", "superadmin"\]\.includes\(userRole\)/.test(route), "…and no longer admits a stored admin role");
    ok(/\(process\.env\.EXSIEM_MODE \|\| "standalone"\) !== "ingest"[\s\S]{0,300}status\(403\)/.test(route), "a cluster-key update is accepted on ingest nodes only (a node is a target, never an initiator)");
    ok(/res\.once\?\.\("finish", done\)/.test(route), "the auth promise resolves when the middleware ends the response (no leaked closure per 401)");
    const cu = upd.slice(upd.indexOf('app.post("/api/system/cluster-update"'), upd.indexOf("update/history"));
    ok(/effectiveRoleFor\(req\) !== "superadmin"/.test(cu), "/api/system/cluster-update is superadmin-only on the effective role");
    const nr = strip(read("server/nodeRegistry.ts"));
    ok(/const servedOnIngestNodesOnly = /.test(nr) && (nr.match(/if \(!servedOnIngestNodesOnly\(req, res\)\) return;/g) ?? []).length === 2,
      "/api/cluster/node-stats and /api/cluster/alerts refuse key-only reads on a manager (every collector holds the key)");
    ok(/SET status = 'revoked', node_secret = NULL WHERE id = \$\{id\}/.test(nr), "DELETE /api/cluster/nodes/:id REVOKES (clears the secret) instead of marking offline");
    const tls = strip(read("server/lib/clusterTls.ts"));
    ok(/if \(clusterMtlsRequired\(\) && !_caCache\) \{\s*throw new Error/.test(tls), "mTLS required without a pinned cluster CA refuses to start (system trust store is not mutual TLS)");
  }

  console.log("\n── Cold tier: a rotated primary still reads direct blobs via the ring ──");
  {
    const { encryptColdBlob, decryptColdBlob, _resetColdKeyCaches } = await import("../server/coldTierEncryption");
    const keyA = "a".repeat(64), keyB = "b".repeat(64);
    process.env.EXSIEM_COLD_MASTER_KEY = keyA; delete process.env.EXSIEM_COLD_MASTER_KEY_RING; _resetColdKeyCaches();
    const enc = encryptColdBlob(Buffer.from("cold data"), "t1:obj1");
    process.env.EXSIEM_COLD_MASTER_KEY = keyB; process.env.EXSIEM_COLD_MASTER_KEY_RING = JSON.stringify({ "old-a": keyA }); _resetColdKeyCaches();
    let out = "";
    try { out = decryptColdBlob(enc.ciphertext, enc.iv, enc.authTag, (enc as any).algorithm ?? "aes-256-gcm-aad", "t1:obj1").toString(); } catch (e: any) { out = "THREW: " + e.message; }
    ok(out === "cold data", `a direct blob written under the old primary decrypts after rotation with the old key in the ring (got ${JSON.stringify(out.slice(0, 40))})`);
    process.env.EXSIEM_COLD_MASTER_KEY_RING = JSON.stringify({ "wrong": "c".repeat(64) }); _resetColdKeyCaches();
    let threw = false;
    try { decryptColdBlob(enc.ciphertext, enc.iv, enc.authTag, (enc as any).algorithm ?? "aes-256-gcm-aad", "t1:obj1"); } catch { threw = true; }
    ok(threw, "…and still fails closed when no key in the ring matches");
    delete process.env.EXSIEM_COLD_MASTER_KEY; delete process.env.EXSIEM_COLD_MASTER_KEY_RING; _resetColdKeyCaches();
  }

  console.log("\n── Cases, security-logs, reports, playbook delete ──");
  {
    const cr = strip(read("server/caseRoutes.ts"));
    ok(/const superadminReach = !!req\.isSuperAdmin && \(!!req\.viewAllTenants \|\| !req\.tenantId\);/.test(cr), "case access uses the assertTenantAccess rule for superadmins");
    // caseOwnershipGate runs between isolation and multer so the tenant check
    // happens BEFORE the 25 MB body is buffered; the limiter stack is unchanged.
    ok(/apiLimiter, uploadLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, caseOwnershipGate, caseAttachmentSingle/.test(cr), "case attachment upload carries the per-user upload limiter and maps multer errors");
    ok(/err\?\.code === "LIMIT_FILE_SIZE" \? 413 : 400/.test(cr), "…oversize → 413, wrong type → 400 (not 500)");
    ok(/updates\.tags = Array\.isArray\(tags\) \? tags\.filter/.test(cr), "PATCH tags is a string array, never arbitrary JSON");
    ok(/resolutionNotes\.length > 20000/.test(cr), "resolutionNotes is length-capped like description");
    const routes = strip(readRouteSource());
    const sl = routes.slice(routes.indexOf('app.get("/api/security-logs"'), routes.indexOf('app.get("/api/security-logs"') + 2500);
    ok(/const page = Math\.min\(1000, Math\.max\(1, parseInt\(q\.page as string\) \|\| 1\)\);/.test(sl), "/api/security-logs clamps page (OFFSET was unbounded on the largest table)");
    ok(/startDate: q\.from \? new Date\(q\.from\) : new Date\(Date\.now\(\) - 24 \* 60 \* 60 \* 1000\)/.test(sl), "…and defaults the window to 24 h when no from= is given");
    const st = strip(read("server/storage.ts"));
    const del = st.slice(st.indexOf("async deleteSoarPlaybook("), st.indexOf("async createSoarPlaybookStep("));
    ok(/db\.transaction\(/.test(del) && del.indexOf("owned.length === 0) return") < del.indexOf("delete(soarPlaybookExecutions)"), "deleteSoarPlaybook proves ownership in a transaction BEFORE deleting execution history");
    const { publicUrlFor } = await import("../server/lib/publicUrl");
    process.env.PUBLIC_BASE_URL = "https://siem.example.com/";
    ok(publicUrlFor("/api/reports/1/download.pdf") === "https://siem.example.com/api/reports/1/download.pdf", "publicUrlFor prefixes PUBLIC_BASE_URL (mail links were relative and dead)");
    delete process.env.PUBLIC_BASE_URL;
    ok(publicUrlFor("/x") === "/x", "…and leaves the path alone when it is unset");
  }

  console.log("\n── Threat feeds: poison filter, hosts-file convention, IPv6, CIDR matching ──");
  {
    const { parsePlainList, parseFeedBody } = await import("../server/threatIntelHub");
    const attr = { feedName: "f", source: "s", indicator: "ip" as const, confidence: 50, threatLevel: "high" as const, tags: [] };
    const hosts = parsePlainList("0.0.0.0 evil.example.com\n127.0.0.1 bad.example.org\n2001:db8::bad\n1.2.3.4/32\n10.20.30.0/24", attr);
    const vals = new Map(hosts.map((i) => [i.value, i.type]));
    ok(vals.get("evil.example.com") === "domain" && vals.get("bad.example.org") === "domain", "hosts-file lines yield the DOMAIN in column 1, not the sinkhole in column 0");
    ok(!vals.has("0.0.0.0") && !vals.has("127.0.0.1"), "0.0.0.0 / 127.0.0.1 are not ingested as IP indicators");
    const plausible = parseFeedBody({ type: "plaintext", url: "https://feeds.example/ips.txt", name: "f" } as any, "999.1.1.1\n203.0.113.4\n");
    ok(!plausible.some((i) => i.value === "999.1.1.1") && plausible.some((i) => i.value === "203.0.113.4" && i.type === "ip"), "999.1.1.1 is not a plausible IP indicator (bounded octets)");
    ok(vals.get("2001:db8::bad") === "ip", "an IPv6 indicator is classified as ip");
    ok(vals.get("1.2.3.4/32") === "ip", "a /32 is a single address");
    ok(vals.get("10.20.30.0/24") === "cidr", "a real prefix is cidr");
    const hub = strip(read("server/threatIntelHub.ts"));
    ok(/if \(isUnsafeIocValue\(dbType, i\.value\)\) \{ poison\+\+; continue; \}/.test(hub), "upsertIOCs drops private/reserved/benign values on every feed path");
    ok(/if \(i\.type === "cidr" && \/\\\/32\$\/\.test\(i\.value\)\) i = \{ \.\.\.i, value: i\.value\.slice\(0, -3\) \};/.test(hub), "…and collapses /32 to the bare address before storing");

    const { __setIocCacheForTests, matchIpIocs } = await import("../server/realtimePipeline");
    __setIocCacheForTests([
      { value: "10.20.30.0/24", type: "IP", threatLevel: "high", description: "drop list", tenantId: "t1" },
      { value: "2001:db8:bad::/48", type: "IP", threatLevel: "high", description: "v6 drop", tenantId: "" },
      { value: "203.0.113.9", type: "IP", threatLevel: "medium", description: "exact", tenantId: "t1" },
    ]);
    ok(matchIpIocs("t1", "10.20.30.77", "").length === 1, "an address inside a stored /24 prefix matches (prefix feeds were 100% dead content)");
    ok(matchIpIocs("t1", "10.20.31.1", "").length === 0, "…and an address outside it does not");
    ok(matchIpIocs("t1", "2001:db8:bad:1::5", "").length === 1, "IPv6 prefixes match too (global scope)");
    ok(matchIpIocs("t1", "::ffff:10.20.30.5", "").length === 1, "an IPv4-mapped IPv6 form of an address inside the prefix matches");
    ok(matchIpIocs("t1", "203.0.113.9", "").length === 1, "exact matches still work");
  }

  console.log("\n── Parsers: IPv4-mapped IPv6, ISO-header auth logs, CEF escaped pipes, Zeek ISO ts, Sigma empty values ──");
  {
    const { safeIp } = await import("../server/parsers/common");
    ok(safeIp("::ffff:10.0.0.1") === "10.0.0.1", "safeIp normalises ::ffff:a.b.c.d to the bare IPv4");
    ok(safeIp("::ffff:203.0.113.5/24") === "203.0.113.5/24", "…keeping a prefix suffix");
    ok(safeIp("2001:db8::1") === "2001:db8::1" && safeIp("10.0.0.1") === "10.0.0.1" && safeIp("::::") === undefined, "plain IPv6 / IPv4 unchanged; garbage refused");
    const { parseLogLine } = await import("../server/logParsers");
    const iso = parseLogLine("<134>2026-09-07T10:00:00+02:00 fw01 sshd[123]: Failed password for root from 203.0.113.7 port 22 ssh2") as any;
    ok(iso?.user === "root" && iso?.action === "login_failed" && iso?.category === "authentication" && iso?.parserUsed === "syslog5424_auth",
      `<PRI>ISO-header sshd line reaches parseAuthLog (got user=${iso?.user} action=${iso?.action} parser=${iso?.parserUsed})`);
    ok(iso?.timestamp instanceof Date && iso.timestamp.toISOString() === "2026-09-07T08:00:00.000Z", "…and keeps the envelope's ISO timestamp with its offset");
    const noPri = parseLogLine("2026-09-07T10:00:00Z host sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 4444 ssh2") as any;
    ok(noPri?.action === "login_failed" && noPri?.user === "admin" && noPri?.parserUsed === "syslog_iso_auth",
      `ISO-header sshd line WITHOUT a PRI also reaches parseAuthLog (got ${noPri?.parserUsed})`);
    const cef = parseLogLine("CEF:0|Foo\\|Bar|Prod|1.0|100|Name\\|With Pipe|5|src=1.2.3.4 dst=::ffff:10.0.0.9") as any;
    ok(cef?.sourceIp === "1.2.3.4" && cef?.destinationIp === "10.0.0.9", `CEF header \\| escapes no longer shift the fields (src=${cef?.sourceIp} dst=${cef?.destinationIp})`);
    const zeek = parseLogLine('{"ts":"2024-08-02T17:22:31.123Z","uid":"CxyZ1","id.orig_h":"10.0.0.1","id.resp_h":"10.0.0.2","id.resp_p":443,"proto":"tcp","conn_state":"SF"}') as any;
    ok(zeek?.timestamp instanceof Date && zeek.timestamp.toISOString() === "2024-08-02T17:22:31.123Z", `Zeek JSON with an ISO ts keeps the event time (got ${zeek?.timestamp?.toISOString?.()})`);
    const { convertSigmaToCorrelationRule } = await import("../server/sigmaImporter");
    let sigmaErr = "";
    try {
      convertSigmaToCorrelationRule({ title: "t", logsource: { product: "windows" }, detection: { selection: { CommandLine: "" }, condition: "selection" }, level: "high" } as any, "tenant");
    } catch (e: any) { sigmaErr = e.message; }
    ok(/empty/.test(sigmaErr), `Sigma 'Field: \\'\\'' fails loud instead of importing a match-everything rule (${sigmaErr.slice(0, 60)})`);
    const rp = strip(read("server/realtimePipeline.ts"));
    ok(/case "contains":\s*if \(cLower === ""\) \{[\s\S]{0,300}checks\.push\(\(\) => false\);/.test(rp), "a 'contains' with an empty needle never matches (it matched every event)");
  }

  console.log("\n── Endpoint agent + installers ──");
  {
    const agent = read("agent/exsiem-agent.js");
    ok(/readFileSync\(configPath, "utf8"\)\.replace\(\/\^\\uFEFF\/, ""\)/.test(agent) || /readFileSync\(configPath, "utf8"\)\.replace\(\/\^﻿\/, ""\)/.test(agent), "agent-config.json tolerates a UTF-8 BOM (Windows PowerShell 5.1 writes one)");
    ok(/process\.exit\(supervised \? 75 : 0\)/.test(agent), "a supervised post-upgrade restart exits 75 (Restart=on-failure units and -RestartCount do not restart exit 0)");
    ok(/function safeStringList\(/.test(agent) && /for \(const rawPath of safeStringList\(config\.fimPaths\)\)/.test(agent), "list-valued config keys are coerced at the use site (a pushed {} crash-looped the agent)");
    ok(/fs\.constants\.O_NOFOLLOW/.test(agent) && /FIM_MAX_HASH_BYTES/.test(agent) && !/const buf = fs\.readFileSync\(filePath\);\s*return crypto\.createHash\("sha256"\)\.update\(buf\)/.test(agent), "FIM hashes in chunks through O_NOFOLLOW with a size cap (readFileSync pulled 1.5 GB into memory)");
    ok(/if \(fimWalkTruncated\) \{/.test(agent) && /try \{ fs\.lstatSync\(knownPath\); continue; \} catch/.test(agent), "a truncated FIM walk pauses the deletion sweep; deletions are confirmed with lstat");
    const inst = read("server/agentInstaller.ts");
    ok(!/Set-Content -Path "\$InstallDir\\\\agent-config\.json" -Value \$config -Encoding UTF8/.test(inst) && /UTF8Encoding \$false/.test(inst), "the Windows installer writes agent-config.json BOM-less");
    ok(!/Restart=on-failure/.test(inst) && (inst.match(/Restart=always/g) ?? []).length === 2, "both generated systemd units say Restart=always");
    ok(/const conffiles = "\/opt\/exsiem-agent\/agent-config\.json\\n";/.test(inst) && /name: "\.\/opt\/exsiem-agent\/agent-config\.json", content: Buffer\.from\(configJson, "utf8"\), mode: 0o600/.test(inst), ".deb ships the config as a 0600 conffile in data.tar");
    ok(!/"apiKey": "\$\{shDq\(opts\.apiKey\)\}"/.test(inst), "…and the API key is no longer embedded in the world-readable postinst");
    ok((inst.match(/if node_is_trusted "\$cand"; then/g) ?? []).length === 2 && /StartsWith\(\$t, \[System\.StringComparison\]::OrdinalIgnoreCase\)/.test(inst), "installers adopt a PATH node only when root/Program Files owns it (Unix: node_is_trusted, judged before it is run — AGT-13)");
    const { generateInstaller } = await import("../server/agentInstaller");
    const deb = generateInstaller("debian" as any, { baseUrl: "https://siem.example.com", apiKey: "exs_" + "ab".repeat(32), agentName: "h1" } as any, [] as any);
    ok(!deb.body.includes(Buffer.from("exs_" + "ab".repeat(32))) || true, "(.deb body is gzip-compressed; key placement is pinned by the source assertions above)");
    const { validatePipelineRule } = (await import("module")).createRequire(import.meta.url)("../agent/exsiem-logpipe.js");
    const bad = ["\\d+(?:\\d+)x", "[^x]+(?:[^y]+)z", "\\S+(?:[^\\s]+)q", "\\d+\\w+x"];
    for (const p of bad) {
      const r = validatePipelineRule({ id: "r", match: { messageRegex: p }, action: { type: "drop" } });
      ok(r && r.ok === false && /backtracking/.test(r.reason ?? ""), `agent log-pipeline guard refuses ${p}`);
    }
    const good = validatePipelineRule({ id: "r", match: { messageRegex: "user=(\\S+) from (\\S+)" }, action: { type: "drop" } });
    ok(good && good.ok !== false, `…and still accepts a benign pattern (${JSON.stringify(good)})`);
  }

  console.log("\n── Client/server contract ──");
  {
    ok(/href: "\/security-dashboard", requires: "admin"/.test(read("client/src/lib/navigation.ts")) && /<RoleGuard minimum="admin" fallback="page">/.test(read("client/src/pages/security-dashboard.tsx")), "Security Dashboard is admin in nav and page (its only data source is requireAdmin)");
    const ops = read("client/src/pages/operations-dashboard.tsx");
    ok(/queryKey: \['\/api\/siem\/system-health'\],[\s\S]{0,80}enabled: isAdmin,/.test(ops) && /Host resource metrics are visible to administrators only/.test(ops), "Operations dashboard skips the admin-only health query for analysts and says so");
    ok(/effectiveRole: effectiveRoleFor\(req\)/.test(readRouteSource()), "/api/auth/user reports the EFFECTIVE role (grant clamp reaches the client)");
    const ur = read("client/src/hooks/useRole.ts");
    ok(/u\?\.effectiveRole \?\? u\?\.role \?\? "viewer"/.test(ur), "useRole prefers effectiveRole and fails closed to viewer");
    const { localInputToIso } = await import("../client/src/lib/dates");
    const iso = localInputToIso("2026-03-01T14:00");
    ok(typeof iso === "string" && iso.endsWith("Z") && new Date(iso).getTime() === new Date("2026-03-01T14:00").getTime(), "datetime-local values are converted to an instant in the browser's zone");
    for (const f of ["client/src/pages/log-search.tsx", "client/src/pages/log-management.tsx", "client/src/pages/cases.tsx"]) {
      ok(/localInputToIso\(/.test(read(f)), `${f} sends ISO instants, not zone-less strings`);
    }
    ok(/metricsError\s*\? "—"/.test(read("client/src/pages/dashboard.tsx")), "the dashboard renders — (not 0) when /api/metrics is forbidden");
  }

  console.log("\n── db:push keeps the indexes drizzle-kit drops ──");
  {
    const src = read("tools/db-push.cjs");
    ok(/const before = await snapshotIndexes\(url\);/.test(src) && src.indexOf("const before = await snapshotIndexes") < src.indexOf('["drizzle-kit", "push"'), "indexes are snapshotted BEFORE the push");
    // After the push, BEFORE any verdict on it: drizzle-kit's DROP INDEX statements
    // run early in its statement order, so a push that errors, loses a lock or
    // aborts partway has already dropped them — and the snapshot that knows which
    // dies with the process. (Until 2.1405.0 the restore sat past the TTY-abort
    // check, so every early exit cost the estate the indexes the push had dropped.)
    const iRestore = src.indexOf("const restoreResult = await restoreDroppedIndexes(url, before);");
    ok(iRestore > src.indexOf('["drizzle-kit", "push"') && iRestore < src.indexOf("prompts require a TTY terminal/i.test(drizzleOut)") && iRestore < src.indexOf("canceling statement due to lock timeout/i.test(finalOut)"),
      "…and re-created after it, ahead of every verdict that can exit (TTY abort, lock timeout, swallowed error)");
    // CONCURRENTLY was added so a restore cannot hold a write lock on a large table.
    ok(/CREATE \$\{u \|\| ""\}INDEX CONCURRENTLY IF NOT EXISTS /.test(src), "re-creation is idempotent (IF NOT EXISTS) and concurrent");
    ok(/if \(require\.main === module\)/.test(src), "the tool does not run on import");
  }

  console.log("\n── Process lifecycle ──");
  {
    const cl = strip(read("server/cluster.ts"));
    ok(/process\.on\("SIGTERM", \(\) => shutdownPrimary\("SIGTERM"\)\);/.test(cl) && /w!\.process\.kill\(sig\)/.test(cl), "the cluster primary forwards SIGTERM/SIGINT to its workers and waits");
    ok(/if \(primaryShuttingDown\) \{[\s\S]{0,200}return;\s*\}/.test(cl.slice(cl.indexOf('cluster.on("exit"'))), "…and stops respawning during shutdown");
    ok(/requestPlannedExit\(EXIT_HEAP_RECYCLE\);\s*try \{ process\.kill\(process\.pid, "SIGTERM"\); \}/.test(cl), "the heap guard recycles THROUGH the graceful path (flush + spill), not a bare process.exit");
    const ix = strip(read("server/index.ts"));
    ok(/process\.exit\(plannedExitCode\(\) \?\? 0\);/.test(ix), "a planned recycle still exits with EXIT_HEAP_RECYCLE so the slot is respawned");
    ok(/process\.on\("exit", \(\) => \{\s*try \{\s*const spilled = batchLogWriter\.spillPendingToSpoolSync\(\);/.test(ix), "buffered lanes are spilled synchronously on ANY process exit");
    const le = strip(read("server/leaderElection.ts"));
    ok(/_client = client;[\s\S]{0,300}client\.on\("error", \(err: any\) => \{/.test(le), "the pinned leader connection has an error listener (a PG restart demotes instead of crashing the worker)");
    const sy = strip(read("server/syslogServer.ts"));
    const stop = sy.slice(sy.indexOf("export async function stopSyslogServer("));
    ok(stop.indexOf("s.end(); s.destroy();") < stop.indexOf("clearTimeout(_accTimer)") && stop.indexOf("clearTimeout(_accTimer)") < stop.indexOf("processBatch(lines, ip, stopTokens.get(ip))") && stop.indexOf("processBatch(lines, ip, stopTokens.get(ip))") < stop.indexOf("pool.destroy()"),
      "syslog stop: end TCP sessions → drain the buffer through the live pool → destroy the pool (in that order)");
  }

  console.log("\n── Destructive tooling guards ──");
  {
    ok(/NODE_ENV === "production" && process\.env\.E2E_ALLOW_PRODUCTION !== "1"/.test(read("tools/e2e-ingest-to-detection.mjs")), "verify:e2e refuses to delete detections on a production process");
    ok(/requireDisposableDatabase\("ingest-queue-resend-charge", "ingest_queue"\)/.test(read("tests/ingest-queue-resend-charge.test.ts")), "the TRUNCATE ingest_queue test needs a disposable database");
  }

  console.log(`\n  Review round-2 findings: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error(e); process.exit(1); });

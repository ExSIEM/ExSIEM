/** ExSIEM — release regression test. */
/**
 * Log Search suggests the host and user names this tenant has seen, as you type.
 *
 * Asked for 2026-10-22: "Hostname searches make it easy also and have it give
 * suggestions of hostnames its seen before in the drop down etc as you type
 * them in." Until now the search bar completed field NAMES only; a host had to
 * be typed exactly as the logs spell it, from memory.
 *
 * What is pinned:
 *   1. which names a log contributes (server/observedValues.ts): its source
 *      unless it is one of ExSIEM's own placeholders, normalized host.name /
 *      host.hostname, its user and normalized user.name — trimmed, bounded;
 *   2. the client's reading of the cursor (client/src/lib/searchSuggestions.ts):
 *      `host:`/`hostname:`/`user:` and a bare word ask for names; a pipe, a
 *      connective, a field's value do not; a pick writes `host:<name>`, or a
 *      quoted keyword for a name with a space;
 *   3. live: logs through the real POST /api/logs/ingest, the recorder's write,
 *      then the real GET /api/logs/suggest — prefix matches first, then the most
 *      recently seen; users; a registered agent that never logged; nothing from
 *      another tenant; ExSIEM's placeholder sources never offered; names stored
 *      before the recorder existed found by the seed; bad input refused;
 *   4. the page: the search bar's dropdown, the Host and User quick filters, and
 *      the Host filter compiling to `host:<name>`;
 *   5. docs and CI wiring.
 *
 * Needs a live PostgreSQL with the schema applied (DATABASE_URL):
 *   npx tsx tests/search-suggests-hostnames-it-has-seen.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import fs from "node:fs";

process.env.SESSION_SECRET ||= "test-session-secret-at-least-32-chars-long";
process.env.FIELD_ENCRYPTION_KEY ||= "k".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string): string => fs.readFileSync(new URL(`../${p}`, import.meta.url), "utf8");

if (!process.env.DATABASE_URL) {
  console.error("✗ FAIL: DATABASE_URL is not set — this gate needs a live PostgreSQL with the schema applied");
  process.exit(1);
}

const OV = await import("../server/observedValues");
const SS = await import("../client/src/lib/searchSuggestions");

// ── 1. Which names a log contributes ──────────────────────────────────────────
console.log("\n=== 1. the names a stored log carries ===");
{
  const a = OV.observedNamesOf({ source: "fin-db-07.corp.example", user: "jsmith", normalizedPayload: { host: { name: "FIN-DB-07", hostname: "fin-db-07.corp.example" }, user: { name: "CORP\\jsmith" } } });
  ok(a.host.join("|") === "fin-db-07.corp.example|FIN-DB-07" && a.user.join("|") === "CORP\\jsmith|jsmith",
    `source, host.name and host.hostname are hosts (once each); user and user.name are users  [${JSON.stringify(a)}]`);
  for (const p of ["http-ingest", "unknown", "soc-api", "HTTP-INGEST"]) {
    ok(OV.observedNamesOf({ source: p }).host.length === 0, `ExSIEM's own placeholder source "${p}" is not a host`);
  }
  ok(OV.observedNamesOf({ source: "  web-01  " }).host[0] === "web-01", "names are trimmed");
  ok(OV.observedNamesOf({ source: "x".repeat(300) }).host.length === 0 && OV.observedNamesOf({ source: "" }).host.length === 0, "empty and over-long values are not kept");
  ok(OV.observedNamesOf({ source: 42, user: { name: "x" } } as any).host.length === 0 && OV.observedNamesOf({ user: { name: "x" } } as any).user.length === 0, "non-string values are not kept");
}

// ── 2. The client's reading of the cursor ─────────────────────────────────────
console.log("\n=== 2. when the search bar asks for names ===");
{
  const at = (t: string) => SS.valueContextAt(t, t.length);
  const h = at("level:error host:fin");
  ok(h?.kind === "host" && h.partial === "fin" && h.field === "host", `after host: → hosts  [${JSON.stringify(h)}]`);
  ok(at("hostname:fi")?.field === "hostname", "after hostname: → hosts, keeping the field as typed");
  ok(at("user:js")?.kind === "user" && at("user:js")?.partial === "js", "after user: → users");
  const b = at("failed fin-d");
  ok(b?.kind === "host" && b.field === null && b.partial === "fin-d", `a bare word → hosts it could be the start of  [${JSON.stringify(b)}]`);
  ok(at("logs | where host = fin") === null, "not inside a pipe command");
  ok(at("fin-db-07 AND") === null && at("x OR") === null, "not for a connective");
  ok(at("f") === null, `not for a single character (needs ${SS.BARE_WORD_MIN})`);
  ok(at("sourceip 10.0") === null && at("last 24h") === null, "not for an address, a number or a time");
  ok(at("src:10.1") === null, "not after a field that is not host or user");
  const ctx = at("failed fin-d")!;
  const sug = SS.seenNameSuggestions(ctx, [{ value: "fin-db-07.corp.example", lastSeen: new Date(Date.now() - 5 * 60000).toISOString(), origins: ["agent", "logs"] }]);
  const applied = SS.applySearchSuggestion("failed fin-d", sug[0]);
  ok(applied.text === "failed host:fin-db-07.corp.example " && sug[0].kind === "host-value", `picking a host for a bare word writes host:<name>  [${applied.text}]`);
  ok(/host · seen 5m ago · agent/.test(sug[0].detail ?? ""), `the entry says what it is, when it was last seen and where else it is known from  [${sug[0].detail}]`);
  const uctx = at("user:js")!;
  ok(SS.applySearchSuggestion("user:js", SS.seenNameSuggestions(uctx, [{ value: "jsmith", lastSeen: null, origins: ["logs"] }])[0]).text === "user:jsmith ", "picking a user writes user:<name>");
  ok(SS.nameToken(ctx, "My Laptop") === '"My Laptop"', "a name with a space becomes a quoted keyword (a shortcut's value cannot hold a space)");
  ok(SS.seenAgo(new Date(Date.now() - 3 * 3600_000).toISOString()) === "3h ago" && SS.seenAgo(null) === "", "last seen reads as 3h ago");
}

// ── 3. Live ───────────────────────────────────────────────────────────────────
console.log("\n=== 3. live: ingest, record, suggest ===");
const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tA = randomUUID(), tB = randomUUID(), tSeed = randomUUID();
const uA = randomUUID(), uSeed = randomUUID();
const keyA = `exs_${randomUUID().replace(/-/g, "")}`, keyB = `exs_${randomUUID().replace(/-/g, "")}`;
const { hashApiKey } = await import("../server/apiKeyService");
const { batchLogWriter } = await import("../server/batchLogWriter");
const { registerRoutes } = await import("../server/routes");
const { registerSearchSuggestionRoutes } = await import("../server/routes/searchSuggestions");
let server: any;
try {
  batchLogWriter.start();
  const app = express();
  app.use(express.json({ limit: "5mb" }));
  let SESSION: any = null;
  app.use((req: any, _res, next) => { req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() }; next(); });
  await registerRoutes(app as any);
  registerSearchSuggestionRoutes(app as any);
  server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;

  for (const [t, u] of [[tA, uA], [tB, randomUUID()], [tSeed, uSeed]] as const) {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `sugg-${S}-${t.slice(0, 4)}`, `sugg-${S}-${t.slice(0, 4)}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'S','G',$3,'admin',true)`, [u, `sugg-${S}-${u.slice(0, 6)}@example.test`, t]);
  }
  const [uB] = (await pool.query(`SELECT id FROM users WHERE tenant_id=$1`, [tB])).rows.map((r: any) => r.id);
  await pool.query(`INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active) VALUES ($1,$2,'s',$3,$4,ARRAY['write:logs'],true), ($5,$6,'s',$7,$8,ARRAY['write:logs'],true)`,
    [tA, uA, await hashApiKey(keyA), keyA.slice(0, 12), tB, uB, await hashApiKey(keyB), keyB.slice(0, 12)]);
  // A registered agent that has not logged anything yet.
  await pool.query(`INSERT INTO agents (tenant_id, name, type, api_key_hash, hostname, last_seen) VALUES ($1, 'wks-agent', 'windows', $2, 'FIN-WKS-0042', now())`, [tA, `h-${S}`]);

  const ingest = async (key: string, body: any) => {
    const r = await fetch(`${base}/api/logs/ingest`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": key }, body: JSON.stringify(body) });
    return (await r.json().catch(() => ({}))).accepted === 1;
  };
  const now = Date.now();
  const at = (minAgo: number) => new Date(now - minAgo * 60000).toISOString();
  const okIngest = [
    await ingest(keyA, { timestamp: at(30), message: "An account failed to log on. Failure reason: unknown user name or bad password", host: { name: "fin-db-07.corp.example" }, user: { name: "jsmith" }, event: { code: "4625" } }),
    await ingest(keyA, { timestamp: at(2), message: "Suspicious process created: rundll32 loading a script from a temp folder", source: "winlogbeat", host: { name: "fin-app-01" }, user: { name: "jdoe" } }),
    await ingest(keyA, { timestamp: at(10), message: "Suspicious command line executed by svc_admin on the finance file server", host: { name: "corp-fin-fs" } }),
    await ingest(keyA, { timestamp: at(5), message: "Proxy blocked request: category=phishing threat detected", url: { original: "https://evil-login.example/portal" } }),
    await ingest(keyB, { timestamp: at(1), message: "An account failed to log on. Failure reason: unknown user name or bad password", host: { name: "fin-other-tenant-01" }, user: { name: "otheruser" } }),
  ];
  ok(okIngest.every(Boolean), `all five events accepted by POST /api/logs/ingest  [${okIngest.join(",")}]`);
  for (let i = 0; i < 80; i++) {
    const c = await pool.query(`SELECT count(*)::int n FROM security_logs WHERE tenant_id = ANY($1)`, [[tA, tB]]);
    if (c.rows[0].n >= 5) break;
    await new Promise((r) => setTimeout(r, 250));
  }
  // Names not seen for OBSERVED_RETENTION_DAYS go at the first write of a process.
  await pool.query(`INSERT INTO observed_values (tenant_id, kind, value, first_seen, last_seen, seen_count)
    VALUES ($1,'host','gone-host-200d', now() - interval '200 days', now() - interval '200 days', 1),
           ($1,'host','kept-host-100d', now() - interval '100 days', now() - interval '100 days', 1)`, [tA]);
  // The recorder writes on its own interval; ask it to write now.
  const w = await OV.flushObservedValues();
  ok(w.written > 0, `the recorder wrote the names it noted (${w.written} row(s))`);
  const reg = (await pool.query(`SELECT kind, value FROM observed_values WHERE tenant_id=$1 ORDER BY kind, value`, [tA])).rows.map((r: any) => `${r.kind}:${r.value}`);
  ok(reg.includes("host:fin-db-07.corp.example") && reg.includes("host:fin-app-01") && reg.includes("host:winlogbeat") && reg.includes("user:jsmith") && reg.includes("user:jdoe"),
    `stored logs put their hosts and users on the tenant's list  [${reg.join(", ")}]`);
  ok(!reg.some((r) => /http-ingest/.test(r)), "the placeholder source the ingest route writes for a log with no host is not on it");
  ok(!reg.includes("host:gone-host-200d") && reg.includes("host:kept-host-100d"), `a name not seen for ${OV.OBSERVED_RETENTION_DAYS} days is dropped; one seen 100 days ago is kept`);

  // An awaited flush (what the graceful shutdown does) must not return while a
  // write already under way still holds names: it waits for that write.
  OV.noteStoredLogs([{ tenantId: tA, source: "race-host-01", timestamp: new Date(Date.now() - 2 * 86_400_000) }]);
  const first = OV.flushObservedValues();
  await OV.flushObservedValues();
  const raced = (await pool.query(`SELECT 1 FROM observed_values WHERE tenant_id=$1 AND value='race-host-01'`, [tA])).rowCount;
  await first;
  ok(raced === 1, "an awaited flush waits for a write already under way (the shutdown's flush cannot return early)");

  const suggest = async (kind: string, q: string, extra = "") => {
    const r = await fetch(`${base}/api/logs/suggest?kind=${kind}&q=${encodeURIComponent(q)}${extra}`);
    const b: any = await r.json().catch(() => ({}));
    return { status: r.status, values: (b.suggestions ?? []).map((s: any) => s.value as string), body: b };
  };
  SESSION = null;
  ok((await suggest("host", "fin")).status === 401, "signed out: 401");
  SESSION = { nativeUserId: uA, loginAt: Date.now() };
  const fin = await suggest("host", "fin");
  ok(fin.status === 200 && fin.values.length >= 3, `GET /api/logs/suggest?kind=host&q=fin answers  [${fin.values.join(", ")}]`);
  ok(fin.values.indexOf("corp-fin-fs") > fin.values.indexOf("fin-app-01") && fin.values.indexOf("corp-fin-fs") > fin.values.indexOf("fin-db-07.corp.example"),
    `names that START with what was typed come before names that merely contain it  [${fin.values.join(", ")}]`);
  ok(fin.values.indexOf("fin-app-01") < fin.values.indexOf("fin-db-07.corp.example"), "among those, the most recently seen first (fin-app-01 2m ago, fin-db-07 30m ago)");
  ok(fin.values.some((v) => v.toLowerCase() === "fin-wks-0042"), `a registered agent that has not logged yet is offered  [${fin.values.join(", ")}]`);
  const agentRow = fin.body.suggestions?.find((s: any) => s.value.toLowerCase() === "fin-wks-0042");
  ok(agentRow?.origins?.includes("agent"), "…and says it is known as an agent");
  ok(!fin.values.includes("fin-other-tenant-01"), "another tenant's host is never offered");
  // Asking for the other tenant by name — a header and a parameter — changes nothing for a tenant user.
  const spoofQ = await suggest("host", "fin-other", `&tenantId=${tB}`);
  const spoofH = await fetch(`${base}/api/logs/suggest?kind=host&q=fin-other`, { headers: { "X-Selected-Tenant": tB } });
  const spoofHb: any = await spoofH.json().catch(() => ({}));
  ok(spoofQ.values.length === 0 && !(spoofHb.suggestions ?? []).length,
    `naming another tenant (?tenantId=, X-Selected-Tenant) does not reach its names  [${spoofQ.values.join(",")}|${(spoofHb.suggestions ?? []).map((x: any) => x.value).join(",")}|${spoofH.status}]`);
  ok((await suggest("host", "FIN-DB")).values[0] === "fin-db-07.corp.example", "case does not matter");
  ok((await suggest("host", "http-ing")).values.length === 0, "a placeholder source is never offered");
  ok((await suggest("user", "j")).values.sort().join(",") === "jdoe,jsmith", "users are offered for user:");
  ok(!(await suggest("user", "other")).values.length, "another tenant's user is never offered");
  const recent = await suggest("host", "");
  // The agent row was last seen at insert time (now), fin-app-01 two minutes
  // ago, corp-fin-fs ten, fin-db-07 thirty.
  const ix = (v: string) => recent.values.findIndex((x) => x.toLowerCase() === v.toLowerCase());
  ok(recent.status === 200 && ix("fin-wks-0042") === 0 && ix("fin-app-01") < ix("corp-fin-fs") && ix("corp-fin-fs") < ix("fin-db-07.corp.example"),
    `an empty box lists the most recently seen first  [${recent.values.join(", ")}]`);
  ok((await suggest("host", "fin", "&limit=2")).values.length === 2, "limit is honoured");
  ok((await suggest("ip", "10")).status === 400 && (await suggest("host", "x".repeat(300))).status === 400, "an unknown kind and an over-long q are refused (400)");
  ok((await suggest("host", "%")).values.length === 0 && (await suggest("host", "_")).values.length === 0, "% and _ are literal characters, not wildcards");

  // Names stored before the recorder existed: logs inserted straight into the
  // table, never seen by it. The first ask for that tenant seeds from them.
  await pool.query(`INSERT INTO security_logs (tenant_id, timestamp, source, level, message, category, "user", normalized_payload)
    VALUES ($1, now() - interval '3 hours', 'legacy-dc-01', 'info', 'old event', 'general', 'olduser', '{"host":{"name":"legacy-dc-01.corp"}}'::jsonb),
           ($1, now() - interval '2 hours', 'http-ingest', 'info', 'old event 2', 'general', NULL, NULL)`, [tSeed]);
  SESSION = { nativeUserId: uSeed, loginAt: Date.now() };
  const seeded = await suggest("host", "legacy");
  ok(seeded.values.includes("legacy-dc-01") && seeded.values.includes("legacy-dc-01.corp"), `names already in the tenant's logs are found by the seed on first ask  [${seeded.values.join(", ")}]`);
  ok((await suggest("user", "old")).values.includes("olduser") && (await suggest("host", "http")).values.length === 0, "…users too, and the seed skips placeholders as well");
} finally {
  for (const t of [tA, tB, tSeed]) {
    for (const q of [`DELETE FROM observed_values WHERE tenant_id=$1`, `DELETE FROM security_logs WHERE tenant_id=$1`, `DELETE FROM agents WHERE tenant_id=$1`, `DELETE FROM api_keys WHERE tenant_id=$1`, `DELETE FROM users WHERE tenant_id=$1`, `DELETE FROM tenants WHERE id=$1`]) {
      try { await pool.query(q, [t]); } catch { /* best effort */ }
    }
  }
  try { server?.close(); } catch { /* */ }
}

// ── 4. The page ───────────────────────────────────────────────────────────────
console.log("\n=== 4. the page ===");
{
  const page = read("client/src/pages/log-search.tsx");
  ok(/useSeenNames\(exqlValueCtx\?\.kind \?\? null, exqlValueCtx\?\.partial \?\? "", exqlValueCtx !== null\)/.test(page) && /setExqlValueCtx\(valueContextAt\(value, cursorPos\)\)/.test(page),
    "the search bar asks for seen names for the word at the cursor");
  ok(/const seen = seenNameSuggestions\(exqlValueCtx, exqlSeenNames\);\s*setExqlSuggestions\(\[\.\.\.seen, \.\.\.exqlLocalSuggestionsRef\.current\]\);/.test(page),
    "…and lists them in the dropdown ahead of the field completions");
  ok(/className="absolute left-0 right-0 top-full z-50[^"]*"\s*data-testid="exql-suggestions"/.test(page) && /e\.key === "Enter" && !e\.shiftKey/.test(page),
    "the suggestions are a dropdown under the bar, and Enter takes the highlighted one");
  ok(/<SeenNameInput kind="host" id="f-host"[^>]*testId="filter-host"/.test(page) && /<SeenNameInput kind="user" id="f-user"[^>]*testId="filter-user"/.test(page),
    "the Host and User quick filters drop down seen names");
  ok(/const host = fHost\.trim\(\);\s*if \(host\) parts\.push\(nameToken\(/.test(page), "the Host quick filter compiles to host:<name>");
  const input = read("client/src/components/SeenNameInput.tsx");
  ok(/role="combobox"/.test(input) && /role="listbox"/.test(input) && /e\.key === "ArrowDown"/.test(input) && /e\.key === "Escape"/.test(input),
    "the quick-filter dropdown is a keyboard-operable combobox");
  const hook = read("client/src/hooks/useSeenNames.ts");
  ok(/setTimeout\(\(\) => setDebounced\(partial\), SEEN_NAMES_DEBOUNCE_MS\)/.test(hook), "requests are debounced, not one per keystroke");
  const idx = read("server/index.ts");
  const gs = idx.slice(idx.indexOf("const gracefulShutdown = async"));
  ok(/const \{ flushObservedValues \} = await import\("\.\/observedValues"\);\s*await flushObservedValues\(\);/.test(gs)
      && gs.indexOf("await flushObservedValues()") > gs.indexOf("await batchLogWriter.flushAll()"),
    "the graceful shutdown awaits the names flush, after the last batch flush");
  const bw = read("server/batchLogWriter.ts");
  ok(/publishBatchToLiveTail\(batch\);[\s\S]{0,400}noteStoredLogs\(batch\);/.test(bw) && /startObservedValuesWriter\(\);/.test(bw),
    "the batch writer notes the names of what it stored, and the recorder writes on its own timer");
}

// ── 5. Docs and wiring ────────────────────────────────────────────────────────
console.log("\n=== 5. documentation and CI ===");
{
  const readme = read("README.md");
  ok(/hosts this tenant has seen/i.test(readme), "README describes the hostname suggestions");
  const api = read("docs/API.md");
  ok(/GET \/api\/logs\/suggest/.test(api), "docs/API.md documents GET /api/logs/suggest");
  const ref = read("docs/EXQL_REFERENCE.md");
  ok(/observed_values/.test(ref) && /180 days/.test(ref), "docs/EXQL_REFERENCE.md says where the names come from and how long they are kept");
  const ci = read(".github/workflows/ci.yml");
  const it = ci.slice(ci.indexOf("\n  http-integration:"), ci.indexOf("\n  backup-restore:"));
  ok(/npx tsx tests\/search-suggests-hostnames-it-has-seen\.test\.ts/.test(it), "wired into ci.yml's http-integration job");
}

await pool.end().catch(() => {});
try { batchLogWriter.stop(); } catch { /* */ }
console.log(`\n=== search-suggests-hostnames-it-has-seen: ${passed} passed, ${failed} failed ===`);
if (failed > 0) {
  console.log("FAILURES:");
  for (const f of failures) console.log(` - ${f}`);
}
process.exit(failed > 0 ? 1 : 0);

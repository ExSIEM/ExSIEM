/** ExSIEM — release regression test. */
/**
 * A keyword finds the events it appears in — anywhere in them, with no AI.
 *
 * Reported 2026-10-22: "Without even having AI enabled ExSIEM needs to be able
 * to just search key words like "Firewall" — payload contains a hostname, you
 * get the idea." Reproduced against a live database through the real ingest
 * and search routes, with no model configured:
 *   • a bare word matched the `message` column and nothing else, so a host name
 *     carried in the event's source and payload (`fin-db-07`), a URL in the
 *     payload (`evil-login.example`), a user (`jsmith`) or a value under a key
 *     the normalizer does not map (`ZX-4411`) returned no rows at all;
 *   • `Firewall` found the pfSense block but not "The Windows Firewall has
 *     blocked…", whose category is only "network";
 *   • `Firewall blocked` dropped `blocked`, `failed OR refused` was read as AND,
 *     `Connection refused` and `jsmith failed` as OR, `user jsmith` searched
 *     the user directory, `blocked` became `action=block` alone;
 *   • after ten plain-English searches in five minutes the default mode
 *     answered 429 "Too many AI search requests" on a server with no AI.
 *
 * The rule now (server/lib/keywordText.ts): a keyword matches when it occurs in
 * the message, source, user, either IP, category or action, or in any string
 * VALUE of the normalized document or raw record — never a key name, never the
 * raw record's bookkeeping. Several keywords must all appear; a word that also
 * names a log family matches the family OR the word.
 *
 * Sections:
 *   1. the parser — what each query shape becomes, and what it must not;
 *   2. the translator and classifier — plain English to keywords;
 *   3. the rate budget — AI only when a model would answer;
 *   4. live: real ingest, real search route, both modes, no model, no 429;
 *   5. every tier agrees — Postgres, the ClickHouse pre-filter, and both cold
 *      readers (in-process and worker) over one Parquet file, term by term;
 *   6. a keyword COUNT is never pushed to ClickHouse as a message search;
 *   7. documentation and CI wiring.
 *
 * Needs a live PostgreSQL with the schema applied (DATABASE_URL). Run:
 *   npx tsx tests/keyword-search-finds-a-word-anywhere.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

process.env.SESSION_SECRET ||= "test-session-secret-at-least-32-chars-long";
process.env.FIELD_ENCRYPTION_KEY ||= "k".repeat(64);
// No AI anywhere: the environment fallback is the one model a fresh server
// could still resolve.
delete process.env.ANTHROPIC_API_KEY;
delete process.env.OPENAI_API_KEY;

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

const { parseExQLQuery, filterTierRows, extractPushableCountFilters } = await import("../server/exqlEngine");
const { translateNaturalLanguageToExQL } = await import("../server/nlHeuristicTranslator");
const { looksLikeExQL } = await import("../server/exqlGenerator");
const { chargesAiBudget } = await import("../server/lib/searchRateBudget");
const { keywordTextCondition } = await import("../server/exqlKeywordSearch");
const { coldRowHasKeywords } = await import("../server/lib/keywordText");
const { keywordRowPredicate } = await import("../server/clickhouseClient");
const { writeParquet } = await import("../server/parquetColdWriter");
const { readParquetFile, searchParquetFiles, FAST_COLUMNS } = await import("../server/parquetColdReader");
const { db } = await import("../server/db");
const { securityLogs } = await import("@shared/schema");
const { and, eq } = await import("drizzle-orm");

const filtersOf = (q: string): any[] => (parseExQLQuery(q) as any).filters;
const kw = (q: string) => filtersOf(q).filter((f) => f.field === "message" && f.anywhere === true);

// ── 1. The parser ─────────────────────────────────────────────────────────────
console.log("\n=== 1. what a query becomes ===");
{
  const f1 = filtersOf("fin-db-07 last 24h");
  ok(f1.length === 1 && f1[0].field === "message" && f1[0].operator === "contains" && f1[0].value === "fin-db-07" && f1[0].anywhere === true,
    `a bare word is a keyword matched across the event  [${JSON.stringify(f1)}]`);
  const fw = filtersOf("Firewall last 24h");
  ok(fw.length === 1 && fw[0].field === "_virtual_firewall" && fw[0].value === "firewall" && fw[0].keywordText === "Firewall" && !fw[0].keywordOrGroup,
    `a family word stays its family filter and carries the word, so both match  [${JSON.stringify(fw)}]`);
  const fb = filtersOf("Firewall blocked last 24h");
  ok(fb.length === 2 && fb.some((f) => f.field === "_virtual_firewall" && f.keywordText) && fb.some((f) => f.field === "_virtual_blocked" && f.keywordText) && fb.every((f) => !f.keywordOrGroup),
    `every family word applies, AND-ed — "blocked" is no longer dropped  [${JSON.stringify(fb)}]`);
  const fo = filtersOf("failed OR refused");
  ok(fo.length === 1 && fo[0].operator === "in" && fo[0].value === "failed|refused" && fo[0].anywhere && fo[0].keywordVirtual?.failed === "_virtual_failed",
    `"a OR b" is one either-or, with the family word still its family  [${JSON.stringify(fo)}]`);
  const fbo = filtersOf("blocked OR failed");
  ok(fbo.length === 2 && fbo.every((f) => f.field.startsWith("_virtual_") && f.keywordOrGroup && f.keywordText),
    `an OR of family words keeps the OR-chain of families, each with its word  [${JSON.stringify(fbo)}]`);
  const fn = filtersOf("fin-db-07 NOT jsmith");
  ok(fn.length === 2 && fn.some((f) => f.operator === "contains" && f.value === "fin-db-07") && fn.some((f) => f.operator === "not_contains" && f.value === "jsmith" && f.anywhere),
    `NOT excludes the word wherever it is  [${JSON.stringify(fn)}]`);
  const fnf = filtersOf("fin-db-07 NOT firewall");
  ok(fnf.some((f) => f.field === "_virtual_firewall" && f.operator === "!=" && f.keywordText === "firewall"),
    `NOT on a family word excludes the family and the word  [${JSON.stringify(fnf)}]`);
  const fmix = filtersOf("host:fin-db-07 jsmith 4625 last 24h");
  ok(kw("host:fin-db-07 jsmith 4625 last 24h").map((f) => f.value).sort().join(",") === "4625,jsmith" && fmix.some((f) => f.field === "_hostname"),
    `next to a shortcut, each leftover word is its own keyword — not one phrase "jsmith 4625"  [${JSON.stringify(fmix)}]`);
  const fq = filtersOf('user:jsmith "powershell encoded"');
  ok(fq.some((f) => f.field === "message" && f.anywhere && f.value === "powershell encoded"),
    `a quoted phrase keeps its routing words — it searched for "encoded" before  [${JSON.stringify(fq)}]`);
  const fmk = filtersOf("message:fail WIN-7HJKL2");
  ok(fmk.some((f) => f.field === "message" && !f.anywhere && f.value === "fail") && fmk.some((f) => f.anywhere && f.value === "WIN-7HJKL2"),
    `an explicit message:x does not swallow the keyword beside it — it searched for "fail" alone  [${JSON.stringify(fmk)}]`);
  // Parenthesised since one Boolean grammar reads the base (EXSIEM-110-R01/R02):
  // AND binds tighter than OR, so the unparenthesised form is refused instead.
  const fmo = filtersOf("message:fail (foo OR bar)");
  ok(fmo.some((f) => f.anywhere && f.operator === "in" && f.value === "foo|bar"),
    `…nor an OR of keywords beside it  [${JSON.stringify(fmo)}]`);
  const fm = filtersOf("message:fin-db-07");
  ok(fm.length === 1 && fm[0].field === "message" && !fm[0].anywhere, "`message:x` still looks only at the message");
  for (const q of ["message in 4625", 'sourceIp in_referenceset "Bad IPs"', 'search message contains "powershell"', "port in 22,3389"]) {
    const fs_ = filtersOf(q);
    ok(fs_.length > 0 && !fs_.some((f) => f.anywhere), `structured words are not read as keywords: ${q}  [${JSON.stringify(fs_)}]`);
  }
  ok(!filtersOf("10.1.2.3").some((f) => f.anywhere), "a bare IP address is not turned into a substring keyword");
  const fs1 = filtersOf("search fin-db-07");
  ok(fs1.length === 1 && fs1[0].value === "fin-db-07", `a leading "search" is the command word, not a keyword  [${JSON.stringify(fs1)}]`);
}

// ── 2. The translator and the classifier ──────────────────────────────────────
console.log("\n=== 2. plain English to keywords (no model) ===");
{
  const t = (q: string) => translateNaturalLanguageToExQL(q, { timeRange: "24h" } as any);
  ok(t("fin-db-07") === '"fin-db-07" last 24h', `an identifier is a keyword, not message:x  (${t("fin-db-07")})`);
  ok(/"ZX-4411"/.test(t("payload contains ZX-4411")) && !/payload|contains/.test(t("payload contains ZX-4411")), `"payload contains X" searches for X  (${t("payload contains ZX-4411")})`);
  ok(/"evil-login\.example"/.test(t("logs containing evil-login.example")), `"logs containing X" searches for X  (${t("logs containing evil-login.example")})`);
  ok(t("Connection refused") === "Connection refused last 24h", `keywords typed as keywords are AND-ed, not OR-ed  (${t("Connection refused")})`);
  ok(t("jsmith failed") === "jsmith failed last 24h", `…including next to a family word  (${t("jsmith failed")})`);
  ok(!looksLikeExQL("user jsmith") && /\buser:jsmith\b/.test(t("user jsmith")), `"user jsmith" asks for that user's events, not the user directory  (${t("user jsmith")})`);
  ok(/^host:fin-db-07\b/.test(t("hostname fin-db-07")), `"hostname X" is the host  (${t("hostname fin-db-07")})`);
  ok(/^blocked last 24h$/.test(t("blocked")), `"blocked" with no family named is the family, not action=block alone  (${t("blocked")})`);
  ok(/action=block/.test(t("firewall blocked connections")), `…while under a named family the action column refines it  (${t("firewall blocked connections")})`);
  const fl = t("failed logins for WIN-7HJKL2");
  ok(filtersOf(fl).some((f) => f.anywhere && f.value === "WIN-7HJKL2"), `"failed logins for WIN-7HJKL2" keeps the host next to message:fail  (${fl})`);
  ok(/"mimikatz"/.test(t("anything about mimikatz")) && !/message:mimikatz/.test(t("anything about mimikatz")), `a tool name is a keyword too  (${t("anything about mimikatz")})`);
}

// ── 3. The rate budget ────────────────────────────────────────────────────────
console.log("\n=== 3. the AI budget is for requests a model would answer ===");
{
  const req = (query: string, executionMode?: string) => ({ body: { query, ...(executionMode ? { executionMode } : {}) } }) as any;
  const deps = (modelWouldAnswer: () => Promise<boolean>) => ({ looksLikeExQL, modelWouldAnswer });
  ok(await chargesAiBudget(req("show me failed logins"), deps(async () => false)) === false, "prose with no model to answer it is charged to the structured budget");
  ok(await chargesAiBudget(req("show me failed logins"), deps(async () => true)) === true, "prose a model would answer stays on the AI budget");
  ok(await chargesAiBudget(req("show me failed logins"), deps(async () => { throw new Error("db down"); })) === true, "when it cannot be told, the AI budget (a model call nobody metered is the worse mistake)");
  ok(await chargesAiBudget(req("show me failed logins", "deterministic"), deps(async () => true)) === false, "the Search tab never calls a model");
  ok(await chargesAiBudget(req("logs last 1h | count by source"), deps(async () => true)) === false, "typed ExQL never calls a model");
}

// ── 4. Live: ingest, search, both modes ───────────────────────────────────────
console.log("\n=== 4. live: the real ingest and search routes, no model configured ===");
const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenantId = randomUUID(), userId = randomUUID();
const apiKey = `exs_${randomUUID().replace(/-/g, "")}`;
const { hashApiKey } = await import("../server/apiKeyService");
const { batchLogWriter } = await import("../server/batchLogWriter");
const { registerRoutes } = await import("../server/routes");
let server: any;
try {
  batchLogWriter.start();
  const app = express();
  app.use(express.json({ limit: "5mb" }));
  let SESSION: any = null;
  app.use((req: any, _res, next) => { req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() }; next(); });
  await registerRoutes(app as any);
  server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = server.address().port;

  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, `kwgate-${S}`, `kwgate-${S}@example.test`]);
  await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'K','W',$3,'admin',true)`, [userId, `kwgate-${S}@example.test`, tenantId]);
  await pool.query(`INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active) VALUES ($1,$2,'kw',$3,$4,ARRAY['write:logs'],true)`,
    [tenantId, userId, await hashApiKey(apiKey), apiKey.slice(0, 12)]);

  const now = new Date().toISOString();
  const events = [
    { tag: "winfw", body: { timestamp: now, message: "The Windows Firewall has blocked an inbound connection on port 445", host: { name: "WIN-7HJKL2" }, event: { code: "5157" } } },
    { tag: "pfsense", body: { timestamp: now, message: "filterlog: 5,,,1000000103,em0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,198.51.100.7,10.0.0.5,51515,22,0,S", source: "pfsense" } },
    { tag: "logon", body: { timestamp: now, message: "An account failed to log on. Failure reason: unknown user name or bad password", host: { name: "fin-db-07.corp.example" }, user: { name: "jsmith" }, event: { code: "4625" } } },
    { tag: "proxy", body: { timestamp: now, message: "Proxy blocked request: category=phishing threat detected", url: { original: "https://evil-login.example/portal" }, source: { ip: "10.1.2.3" } } },
    { tag: "refused", body: { timestamp: now, message: "connect() to 10.9.9.9:5432 failed: Connection refused", host: { name: "app-02" } } },
    { tag: "sudo", body: { timestamp: now, message: "sudo: pam_unix(sudo:auth): authentication failure; logname=bob uid=1000", host: { name: "ops-01" } } },
    { tag: "order", body: { timestamp: now, message: "Suspicious export: 4000 records downloaded by svc_report", customer_ref: "ZX-4411", deep: { thing: "QQ-77" }, host: { name: "erp-03" } } },
    { tag: "agent", body: { timestamp: now, message: "Suspicious process created: rundll32 loading a script from a temp folder", source: "winlogbeat", host: { name: "WKS-0042" } } },
    { tag: "cmdline", body: { timestamp: now, message: "Suspicious command line executed by svc_admin", process: { command_line: 'C:\\Windows\\System32\\cmd.exe /c "whoami /all"' } } },
  ] as const;
  for (const e of events) {
    const res = await fetch(`http://127.0.0.1:${port}/api/logs/ingest`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": apiKey }, body: JSON.stringify(e.body) });
    const body: any = await res.json().catch(() => ({}));
    ok(res.status === 200 && body.accepted === 1, `ingest ${e.tag}: accepted (status ${res.status}, ${JSON.stringify({ accepted: body.accepted, policyDropped: body.policyDropped })})`);
  }
  for (let i = 0; i < 80; i++) {
    const c = await pool.query(`SELECT count(*)::int n FROM security_logs WHERE tenant_id=$1`, [tenantId]);
    if (c.rows[0].n >= events.length) break;
    await new Promise((r) => setTimeout(r, 250));
  }
  const stored = (await pool.query(`SELECT id, message, source, "user", source_ip, destination_ip, category, action, normalized_payload, raw_payload FROM security_logs WHERE tenant_id=$1`, [tenantId])).rows;
  ok(stored.length === events.length, `every event is stored (${stored.length}/${events.length})`);
  const tagOf = (msg: string): string => events.find((e) => msg.includes(String(e.body.message).slice(0, 24)))?.tag
    // A header-less auth line is stored the way the headed form is: the program
    // name becomes the source and the message is what follows it.
    ?? (/em0|filterlog|198\.51\.100\.7/.test(msg) ? "pfsense" : /pam_unix\(sudo:auth\)/.test(msg) ? "sudo" : "?");
  const tagById = new Map(stored.map((r: any) => [r.id, tagOf(r.message)]));

  SESSION = { nativeUserId: userId, loginAt: Date.now() };
  const queries: Array<[string, string[]]> = [
    ["Firewall", ["winfw", "pfsense"]],
    ["fin-db-07", ["logon"]],
    ["fin-db-07.corp.example", ["logon"]],
    ["payload contains fin-db-07", ["logon"]],
    ["hostname fin-db-07", ["logon"]],
    ["logs containing fin-db-07", ["logon"]],
    ["events with fin-db-07", ["logon"]],
    ["evil-login.example", ["proxy"]],
    ["WIN-7HJKL2", ["winfw"]],
    ["jsmith", ["logon"]],
    ["user jsmith", ["logon"]],
    ["Connection refused", ["refused"]],
    ['"connection refused"', ["refused"]],
    ["failed", ["logon", "refused", "sudo"]],
    ["blocked", ["winfw", "proxy", "pfsense"]],
    ["Firewall blocked", ["winfw", "pfsense"]],
    ["ZX-4411", ["order"]],
    ["payload contains QQ-77", ["order"]],
    ["erp-03", ["order"]],
    ["failed OR refused", ["logon", "refused", "sudo"]],
    ["jsmith failed", ["logon"]],
    ["fin-db-07 NOT jsmith", []],
    ["logs fin-db-07", ["logon"]],
    ["host:WKS-0042", ["agent"]],
    ["gateReason", []],
    ["kv-generic", []],
    ["customer_ref", []],
  ];
  const search = async (q: string, mode?: string) => {
    const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ query: q, timeRange: "24h", ...(mode ? { executionMode: mode } : {}) }),
    });
    const b: any = await res.json().catch(() => ({}));
    // A zero-result answer may be served from the route's marked fallback;
    // those rows are not the search's answer and are not counted here.
    const rows = b.fallbackServed || b.queryRewrite ? [] : (b.logs ?? b.results ?? []);
    return { status: res.status, tags: [...new Set(rows.map((r: any) => tagOf(String(r.message ?? ""))))].sort() as string[], exql: b.exqlQuery ?? "" };
  };
  for (const mode of ["deterministic", undefined]) {
    console.log(`  -- executionMode=${mode ?? "(default; no model configured)"}`);
    for (const [q, want] of queries) {
      const r = await search(q, mode);
      const exp = [...want].sort();
      ok(r.status === 200 && JSON.stringify(r.tags) === JSON.stringify(exp),
        `${JSON.stringify(q)} → [${r.tags.join(",")}] (want [${exp.join(",")}], ${r.status}, ran ${JSON.stringify(r.exql)})`);
    }
  }
  // The default mode, after all of the above: well past ten prose searches in
  // five minutes, with no model, and still answering.
  let throttled = 0;
  for (let i = 0; i < 12; i++) if ((await search(`fin-db-07 burst ${i}`)).status === 429) throttled++;
  ok(throttled === 0, `prose with no model configured is not throttled as AI (${throttled} of 12 more answered 429)`);

  // ── 5. Every tier agrees ──────────────────────────────────────────────────
  console.log("\n=== 5. one rule on every tier, term by term ===");
  // logon-failed and windows.security exist only in the normalized document
  // (event.action, event.dataset); ZX-4411 and QQ-77 only in the raw record.
  const TERMS = ["fin-db-07", "jsmith", "JSMITH", "ZX-4411", "QQ-77", "erp-03", "evil-login.example", "WIN-7HJKL2", "WKS-0042",
    "logon-failed", "windows.security",
    "refused", "10.1.2.3", "Firewall", "\\System32\\cmd.exe", 'cmd.exe /c "whoami', "whoami /all",
    "gateReason", "parserUsed", "kv-generic", "parsed:score", "host", "customer_ref", "deep", "url", "original"];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-kw-tier-"));
  const file = path.join(dir, "rows.parquet");
  try {
    await writeParquet(stored.map((r: any) => ({
      id: r.id, tenantId, timestamp: new Date(), source: r.source, level: "info", category: r.category, message: r.message,
      user: r.user, sourceIp: r.source_ip, destinationIp: r.destination_ip, action: r.action,
      normalizedPayload: r.normalized_payload, rawPayload: r.raw_payload,
    })), { outputPath: file, compression: "UNCOMPRESSED" });
    const tierRow = (r: any) => ({ id: r.id, message: r.message, source: r.source, user: r.user, sourceIp: r.source_ip, destinationIp: r.destination_ip,
      category: r.category, action: r.action, normalizedPayload: r.normalized_payload, rawPayload: r.raw_payload });
    const chText = (r: any) => [r.message, r.source, r.user ?? "", r.source_ip ?? "", r.destination_ip ?? "", r.category, r.action ?? "",
      r.normalized_payload ? JSON.stringify(r.normalized_payload) : "", JSON.stringify(r.raw_payload ?? {})].join(" ").toLowerCase();
    const names = (ids: Iterable<string>) => [...new Set([...ids].map((id) => tagById.get(id) ?? id))].sort().join(",");
    for (const term of TERMS) {
      const pgIds = new Set((await db.select({ id: securityLogs.id }).from(securityLogs)
        .where(and(eq(securityLogs.tenantId, tenantId), keywordTextCondition(term)))).map((x: any) => x.id as string));
      // ClickHouse and cold rows are re-filtered by filterTierRows after their own engine has narrowed them.
      const memIds = new Set(filterTierRows(stored.map(tierRow), [{ field: "message", operator: "contains", value: term, anywhere: true } as any]).map((r: any) => r.id as string));
      const coldIds = new Set(stored.filter((r: any) => coldRowHasKeywords(r, [term])).map((r: any) => r.id));
      const pqIds = new Set((await readParquetFile(file, { tenantId, keywords: [term] })).map((r: any) => r.id));
      const pwIds = new Set((await searchParquetFiles([file], { tenantId, keywords: [term] }, { useWorkerPool: true })).map((r: any) => r.id));
      const same = (s: Set<string>) => s.size === pgIds.size && [...s].every((id) => pgIds.has(id));
      ok(same(memIds) && same(coldIds) && same(pqIds) && same(pwIds),
        `${JSON.stringify(term)}: Postgres [${names(pgIds)}] = ClickHouse/cold rows [${names(memIds)}] = cold row check [${names(coldIds)}] = Parquet [${names(pqIds)}] = Parquet worker [${names(pwIds)}]`);
      if (keywordRowPredicate(term, "kw0")) {
        const pre = new Set(stored.filter((r: any) => chText(r).includes(term.toLowerCase())).map((r: any) => r.id));
        ok([...pgIds].every((id) => pre.has(id)), `${JSON.stringify(term)}: the ClickHouse pre-filter (text over columns, document and raw line) keeps every row the rule keeps`);
      } else {
        ok(/["\\]/.test(term), `${JSON.stringify(term)}: not pushed to ClickHouse — JSON escaping changes it, so only the exact pass decides`);
      }
    }
    // The worker reader names the writer's column. It said `normalized`, so a
    // document asked for on the worker path never came back.
    const pwDoc = await searchParquetFiles([file], { tenantId, columns: [...FAST_COLUMNS, "normalized_payload"] }, { useWorkerPool: true });
    ok(pwDoc.length === stored.length && pwDoc.some((r: any) => typeof r.normalized_payload === "string" && r.normalized_payload.includes("logon-failed")),
      "the worker decodes the normalized document when asked for it (it named a column no file has)");
    // The cases the rule exists for, by name.
    const pgOf = async (term: string) => names((await db.select({ id: securityLogs.id }).from(securityLogs)
      .where(and(eq(securityLogs.tenantId, tenantId), keywordTextCondition(term)))).map((x: any) => x.id));
    ok(await pgOf("ZX-4411") === "order", "a value under a key the normalizer does not map is found (the raw record)");
    ok(await pgOf("evil-login.example") === "proxy", "a URL carried only in the payload is found (the normalized document)");
    ok(await pgOf("gateReason") === "" && await pgOf("customer_ref") === "" && await pgOf("host") === "", "a key NAME matches nothing");
    ok(await pgOf("kv-generic") === "" && await pgOf("parsed:score") === "", "ExSIEM's own bookkeeping values match nothing");
    ok(await pgOf('cmd.exe /c "whoami') === "cmdline" && await pgOf("\\System32\\cmd.exe") === "cmdline", "a term with a quote or a backslash is found in the value it is in");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
} finally {
  try { await pool.query(`DELETE FROM security_logs WHERE tenant_id=$1`, [tenantId]); } catch { /* best effort */ }
  try { await pool.query(`DELETE FROM api_keys WHERE tenant_id=$1`, [tenantId]); } catch { /* best effort */ }
  try { await pool.query(`DELETE FROM users WHERE id=$1`, [userId]); } catch { /* best effort */ }
  try { await pool.query(`DELETE FROM tenants WHERE id=$1`, [tenantId]); } catch { /* best effort */ }
  try { server?.close(); } catch { /* */ }
}

// ── 6. ClickHouse ─────────────────────────────────────────────────────────────
// Not run against a ClickHouse here — the pre-filter's SQL and its wiring are
// read, and section 5 proved the superset property of that text.
console.log("\n=== 6. ClickHouse: the pre-filter reads every column the rule does; counts are not pushed ===");
{
  const pre = keywordRowPredicate("x", "kw0")?.sql ?? "";
  const cols = ["message", "source", "user", "source_ip", "dest_ip", "category", "action", "normalized_payload", "raw_line"];
  ok(cols.every((c) => new RegExp(`[(,]\\s*${c}\\s*[,)]`).test(pre)), `the ClickHouse pre-filter reads ${cols.join(", ")}  [${pre}]`);
  const chSrc = read("server/clickhouseClient.ts");
  ok(/\(opts\.keywords \?\? \[\]\)\.forEach\(\(term, i\) => \{\s*const kp = keywordRowPredicate\(term, `kw\$\{i\}`\);/.test(chSrc) && /\$\{opts\.withRaw \? ", raw_line" : ""\}/.test(chSrc),
    "queryLogs applies each keyword and returns the raw line when asked");
  const eng = read("server/exqlEngine.ts");
  ok((eng.match(/f\.field === "message" && f\.operator === "contains" && !f\.anywhere\)\?\.value/g) ?? []).length === 3,
    "the three message search push-downs (ClickHouse, the cold gap fill, the cold tier) skip keywords — a keyword is not a message search");

  ok(extractPushableCountFilters(parseExQLQuery("fin-db-07 last 60d | stats count") as any).ok === false,
    "a keyword is refused for the count push-down (ClickHouse can only over-approximate it — an over-count)");
  const m = extractPushableCountFilters(parseExQLQuery("message:fin-db-07 last 60d | stats count") as any);
  ok(m.ok === true && m.search === "fin-db-07", "`message:x` is still pushed as the message search it is");
}

// ── 7. Docs and wiring ────────────────────────────────────────────────────────
console.log("\n=== 7. documentation and CI ===");
{
  const readme = read("README.md");
  ok(/anywhere in the event/i.test(readme) && /no\s+AI/i.test(readme.slice(readme.search(/anywhere in the event/i) - 600, readme.search(/anywhere in the event/i) + 600)),
    "README says a keyword matches anywhere in the event, without AI");
  const ref = read("docs/EXQL_REFERENCE.md");
  const sec = ref.slice(ref.indexOf("### Keyword search"), ref.indexOf("### Boolean OR / AND / NOT"));
  ok(sec.length > 0 && /gateReason/.test(sec) && /message:fin-db-07/.test(sec) && /Firewall blocked/.test(sec),
    "docs/EXQL_REFERENCE.md § Keyword search documents the rule, what never matches, family words and message:x");
  const ci = read(".github/workflows/ci.yml");
  const it = ci.slice(ci.indexOf("\n  http-integration:"), ci.indexOf("\n  backup-restore:"));
  ok(/npx tsx tests\/keyword-search-finds-a-word-anywhere\.test\.ts/.test(it), "wired into ci.yml's http-integration job (fresh Postgres, the real routes)");
}

await pool.end().catch(() => {});
try { await (batchLogWriter as any).stop?.(); } catch { /* */ }
console.log(`\n=== keyword-search-finds-a-word-anywhere: ${passed} passed, ${failed} failed ===`);
if (failed > 0) {
  console.log("FAILURES:");
  for (const f of failures) console.log(` - ${f}`);
}
process.exit(failed > 0 ? 1 : 0);

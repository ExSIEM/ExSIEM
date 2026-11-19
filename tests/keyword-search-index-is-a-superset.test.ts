/** ExSIEM — release regression test. */
/**
 * The whole-event search index changes how fast a bare keyword is found, and
 * nothing about WHICH events are found.
 *
 * With ENABLE_KEYWORD_SEARCH_INDEX=true a keyword search first asks a trigram
 * index over one text per event, then runs the exact test on what comes back
 * (server/lib/keywordSearchIndex.ts). That is only sound if the indexed text
 * holds every place the exact test reads. If it ever stopped doing so — a
 * column added to the keyword rule and not to the function, a document left
 * out — a search would silently return fewer events with the index on than
 * with it off: evidence present in the store and absent from the answer.
 *
 * Against a real PostgreSQL, with events built to put a needle in each place
 * a keyword can be found (and in places it must NOT be found), every term is
 * searched three ways and the three must agree:
 *   - the exact path (index not used),
 *   - the indexed path,
 *   - lib/keywordText.ts's own matcher, row by row, which no SQL touches.
 * The negation (`NOT word`) is compared the same way. Then: the index really is
 * usable for the expression the query emits, it is skipped where it cannot be
 * trusted or cannot help, and it is off unless asked for.
 *
 * Run: npx tsx tests/keyword-search-index-is-a-superset.test.ts   (needs DATABASE_URL)
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";

process.env.SESSION_SECRET ||= "test-session-secret-at-least-16-chars-long";
process.env.FIELD_ENCRYPTION_KEY ||= "x".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const { pool, db } = await import("../server/db");
const { securityLogs } = await import("../shared/schema");
const { and, eq } = await import("drizzle-orm");
const { keywordTextCondition, keywordFilterCondition } = await import("../server/exqlKeywordSearch");
const { keywordTermMatches } = await import("../server/lib/keywordText");
const kwi = await import("../server/lib/keywordSearchIndex");
const { execIndexStatement } = await import("../server/dbOptimize");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

const TENANT = `kwidx-${randomUUID().slice(0, 8)}`;
type Row = { id: string; message: string; source: string; user: string | null; sourceIp: string | null; destinationIp: string | null;
  category: string; action: string | null; np: unknown; rp: unknown; what: string };
const base = (what: string, over: Partial<Row>): Row => ({
  id: randomUUID(), message: "routine heartbeat", source: "srv-01", user: null, sourceIp: null, destinationIp: null,
  category: "system", action: null, np: { host: { name: "srv-01" } }, rp: { raw: "routine heartbeat", parserUsed: "generic", gateReason: "ok" }, what, ...over,
});
// One needle per place a keyword may be found — and three places it must not be.
const rows: Row[] = [
  base("message", { message: "process started: C:\\Users\\Public\\Dropper.EXE -q" }),
  base("source", { source: "Needle-Source-Host" }),
  base("user", { user: "svc_needleuser" }),
  base("source ip", { sourceIp: "203.0.113.77" }),
  base("destination ip", { destinationIp: "198.51.100.99" }),
  base("category", { category: "needlecategory" }),
  base("action", { action: "needleaction-blocked" }),
  base("normalized value, nested", { np: { process: { command_line: "powershell -enc NEEDLEnp==" }, host: { name: "srv-02" } } }),
  base("normalized value, in an array", { np: { tags: ["alpha", "needlearray", "omega"] } }),
  base("raw value only", { rp: { raw: "routine heartbeat", vendor_extra: "needle-rawonly-7731", parserUsed: "generic" } }),
  base("raw value that is a string, not an object", { rp: "a bare raw string with needlerawstring inside" }),
  base("unicode value", { message: "utilisateur connecté: Zoë Ünïcode-needle" }),
  base("term with LIKE wildcards in the data", { message: "disk 100%_full on needle_pct volume" }),
  base("a quote inside the value", { np: { note: "said \"needlequote\" twice" } }),
  base("a backslash inside the value", { rp: { raw: "path C:\\needleslash\\bin", parserUsed: "generic" } }),
  // Must NOT match: the word is only a KEY name, or only in ExSIEM's own bookkeeping keys.
  base("key name only (normalized)", { np: { needlekeyonly: "value" } }),
  base("key name only (raw)", { rp: { raw: "routine heartbeat", needlerawkey: 1, parserUsed: "generic" } }),
  base("bookkeeping value only", { rp: { raw: "routine heartbeat", parserUsed: "needlebookkeeping", gateReason: "needlebookkeeping" } }),
  // NULL everywhere it can be.
  base("every optional column NULL", { source: "srv-null", user: null, action: null, sourceIp: null, destinationIp: null, np: null, rp: null, message: "bare event" }),
  ...Array.from({ length: 12 }, (_, i) => base(`filler ${i}`, { message: `filler line ${i} nothing to see`, source: `srv-${10 + i}` })),
];
const TERMS = [
  "dropper.exe", "DROPPER", "needle-source", "needleuser", "203.0.113.77", "198.51.100", "needlecategory", "needleaction",
  "needlenp", "needlearray", "needle-rawonly-7731", "needlerawstring", "ünïcode-needle", "100%_full", "needle_pct",
  "needlekeyonly", "needlerawkey", "needlebookkeeping", "heartbeat", "srv-0", "zzz-not-anywhere", "bare event",
  // Terms the index must be SKIPPED for, and still agree:
  "ne", "0%", 'said "needlequote"', "needleslash\\bin",
];

const one = async (q: string, p: unknown[] = []) => (await pool.query(q, p)).rows;
let createdIndex = false;
try {
  await one(`INSERT INTO tenants (id, name, contact_email) VALUES ($1::text, $1::text, 'kwidx@example.invalid') ON CONFLICT (id) DO NOTHING`, [TENANT]);
  for (const r of rows) {
    await one(
      `INSERT INTO security_logs (id, timestamp, source, level, message, source_ip, destination_ip, "user", category, action, tenant_id, raw_payload, normalized_payload)
       VALUES ($1, now(), $2, 'info', $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::jsonb)`,
      [r.id, r.source, r.message, r.sourceIp, r.destinationIp, r.user, r.category, r.action, TENANT,
        r.rp == null ? null : JSON.stringify(r.rp), r.np == null ? null : JSON.stringify(r.np)]);
  }
  const whatOf = new Map(rows.map((r) => [r.id, r.what]));

  console.log("\n── 1. the index is built from the shipped definition and PostgreSQL calls it valid ──");
  const before = await one(`SELECT 1 FROM pg_class WHERE relname = $1`, [kwi.KEYWORD_INDEX_NAME]);
  await one(`CREATE EXTENSION IF NOT EXISTS pg_trgm`);
  await pool.query(kwi.KEYWORD_TEXT_FUNCTION_SQL);
  await execIndexStatement(kwi.KEYWORD_INDEX_SQL);
  createdIndex = before.length === 0;
  ok(await kwi.refreshKeywordIndexState((q) => pool.query(q)), "the index exists and is valid after the shipped statements run");
  ok(kwi.keywordIndexUsable() === true, "…and keyword search is told so");

  const ids = async (cond: any) => {
    const r = await db.select({ id: securityLogs.id }).from(securityLogs).where(and(eq(securityLogs.tenantId, TENANT), cond));
    return r.map((x: any) => String(x.id)).sort();
  };
  const sqlOf = (cond: any) => db.select({ id: securityLogs.id }).from(securityLogs).where(cond).toSQL().sql;
  const truth = (term: string) => rows.filter((r) => keywordTermMatches(
    { message: r.message, source: r.source, user: r.user, sourceIp: r.sourceIp, destinationIp: r.destinationIp, category: r.category, action: r.action },
    r.np ?? undefined, r.rp ?? undefined, term)).map((r) => r.id).sort();
  const show = (list: string[]) => list.map((i) => whatOf.get(i) ?? i).join("; ") || "none";

  console.log("\n── 2. every term: exact path = indexed path = the row-by-row matcher ──");
  let usedIndex = 0;
  for (const term of TERMS) {
    kwi._setKeywordIndexUsableForTest(false);
    const exact = await ids(keywordTextCondition(term));
    kwi._setKeywordIndexUsableForTest(true);
    const cond = keywordTextCondition(term);
    const indexed = await ids(cond);
    if (sqlOf(cond).includes(kwi.KEYWORD_TEXT_FUNCTION)) usedIndex++;
    const want = truth(term);
    ok(JSON.stringify(indexed) === JSON.stringify(exact) && JSON.stringify(exact) === JSON.stringify(want),
      `${JSON.stringify(term)} → ${want.length} event(s), the same three ways (${show(want)})` +
      (JSON.stringify(indexed) === JSON.stringify(exact) ? "" : `  INDEXED GAVE: ${show(indexed)}`) +
      (JSON.stringify(exact) === JSON.stringify(want) ? "" : `  EXACT GAVE: ${show(exact)}`));
  }
  ok(usedIndex >= 20, `the indexed path really was in the SQL for the terms it applies to (${usedIndex} of ${TERMS.length})`);

  console.log("\n── 3. the things the fixture exists to pin ──");
  const found = (term: string) => truth(term).map((i) => whatOf.get(i));
  ok(found("needle-rawonly-7731").join() === "raw value only", "a value that exists only in the raw record is found");
  ok(found("needlenp").join() === "normalized value, nested", "a value that exists only in the normalized document is found, whatever its case");
  ok(found("needlekeyonly").length === 0 && found("needlerawkey").length === 0, "a word that is only a field NAME matches nothing — though the indexed text contains it");
  ok(found("needlebookkeeping").length === 0, "ExSIEM's own bookkeeping keys are not evidence");
  ok(found("100%_full").join() === "term with LIKE wildcards in the data", "% and _ in a term are characters, not wildcards");

  console.log("\n── 4. NOT word: the complement, identical on both paths, and no row lost to a NULL ──");
  for (const term of ["dropper.exe", "needle-rawonly-7731", "heartbeat", "needlekeyonly", "zzz-not-anywhere"]) {
    const f = { field: "message", operator: "not_contains", value: term, anywhere: true };
    kwi._setKeywordIndexUsableForTest(false);
    const exact = await ids(keywordFilterCondition(f));
    kwi._setKeywordIndexUsableForTest(true);
    const indexed = await ids(keywordFilterCondition(f));
    const want = rows.map((r) => r.id).filter((i) => !truth(term).includes(i)).sort();
    ok(JSON.stringify(indexed) === JSON.stringify(exact) && JSON.stringify(exact) === JSON.stringify(want),
      `NOT ${JSON.stringify(term)} → ${want.length} of ${rows.length} events on both paths (the all-NULL event included: ${want.includes(rows.find((r) => r.what === "every optional column NULL")!.id)})`);
  }

  console.log("\n── 5. the index is used where it helps and skipped where it cannot be trusted ──");
  kwi._setKeywordIndexUsableForTest(true);
  const uses = (term: string) => sqlOf(keywordTextCondition(term)).includes(`${kwi.KEYWORD_TEXT_FUNCTION}(`);
  ok(uses("dropper.exe"), "an ordinary term goes through the index");
  ok(!uses("ne"), "a two-character term does not — a trigram index cannot narrow it");
  ok(!uses('said "needlequote"') && !uses("needleslash\\bin"), "a term with a quote or a backslash does not — it reads differently inside JSON text, so the superset would not hold");
  kwi._setKeywordIndexUsableForTest(false);
  ok(!uses("dropper.exe"), "with no usable index the SQL is the exact test alone");
  kwi._setKeywordIndexUsableForTest(true);
  // The expression the query emits is the expression the index was built on: PostgreSQL can pick it.
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SET LOCAL enable_seqscan = off");
    const q = db.select({ id: securityLogs.id }).from(securityLogs).where(keywordTextCondition("dropper.exe")).toSQL();
    const plan = (await client.query(`EXPLAIN ${q.sql}`, q.params as any[])).rows.map((r: any) => r["QUERY PLAN"]).join("\n");
    await client.query("ROLLBACK");
    ok(plan.includes(kwi.KEYWORD_INDEX_NAME), `PostgreSQL plans the search through ${kwi.KEYWORD_INDEX_NAME}`);
  } finally { client.release(); }
  // An index that is not valid (still building, or a failed build) must not be used.
  await one(`UPDATE pg_index SET indisvalid = false WHERE indexrelid = $1::regclass`, [kwi.KEYWORD_INDEX_NAME]).catch(() => null);
  const invalidSeen = (await one(`SELECT indisvalid FROM pg_index WHERE indexrelid = $1::regclass`, [kwi.KEYWORD_INDEX_NAME]))[0]?.indisvalid === false;
  if (invalidSeen) {
    ok((await kwi.refreshKeywordIndexState((q) => pool.query(q))) === false, "an index PostgreSQL marks invalid is not used");
    await one(`UPDATE pg_index SET indisvalid = true WHERE indexrelid = $1::regclass`, [kwi.KEYWORD_INDEX_NAME]);
    ok((await kwi.refreshKeywordIndexState((q) => pool.query(q))) === true, "…and is used again once it is valid");
  } else {
    console.log("  - not checked here: the invalid-index case (this role may not edit pg_index)");
  }

  console.log("\n── 6. it is on unless the operator says otherwise — except on a table that is already large ──");
  const idxSrc = fs.readFileSync(path.join(ROOT, "server/lib/keywordSearchIndex.ts"), "utf8");
  const optSrc = fs.readFileSync(path.join(ROOT, "server/dbOptimize.ts"), "utf8");
  const GB = 1024 ** 3;
  const mode = kwi.keywordIndexMode, decide = kwi.decideKeywordIndexBuild;
  ok(mode(undefined) === "auto" && mode("") === "auto" && mode("yes") === "auto", "unset (or anything that is not true/false) is the default, \"auto\"");
  ok(mode("true") === "on" && mode(" TRUE ") === "on" && mode("false") === "off", "true and false are the two explicit answers");
  ok(decide({ mode: "auto", indexExists: false, tableBytes: 0, autoMaxGb: 20 }).build, "default, new install (empty table): built");
  ok(decide({ mode: "auto", indexExists: false, tableBytes: 19 * GB, autoMaxGb: 20 }).build, "default, an existing 19 GB table: built");
  const big = decide({ mode: "auto", indexExists: false, tableBytes: 300 * GB, autoMaxGb: 20 });
  ok(!big.build, "default, an existing 300 GB table: NOT built unasked — the build needs disk this process cannot see");
  ok(/300\.0 GB/.test(big.reason) && /roughly 120 GB free/.test(big.reason) && /ENABLE_KEYWORD_SEARCH_INDEX=true/.test(big.reason), `…and the operator is told the size, the room it needs and what to set`);
  ok(decide({ mode: "auto", indexExists: true, tableBytes: 300 * GB, autoMaxGb: 20 }).build, "default, the index is already there on a large table: kept current (CREATE IF NOT EXISTS is a no-op)");
  ok(decide({ mode: "on", indexExists: false, tableBytes: 300 * GB, autoMaxGb: 20 }).build, "=true builds it whatever the size — the operator has said there is room");
  ok(!decide({ mode: "off", indexExists: false, tableBytes: 0, autoMaxGb: 20 }).build, "=false never builds it");
  const offKept = decide({ mode: "off", indexExists: true, tableBytes: GB, autoMaxGb: 20 });
  ok(!offKept.build && /left in place/.test(offKept.reason) && /DROP INDEX CONCURRENTLY/.test(offKept.reason), "=false with the index present: nothing is dropped, and the message says how to");
  ok(/decideKeywordIndexBuild\(\{ mode: keywordIndexMode\(\)[\s\S]{0,600}KEYWORD_TEXT_FUNCTION_SQL[\s\S]{0,200}stmts\.push\(KEYWORD_INDEX_SQL\)/.test(optSrc), "the boot-time index pass asks that decision, creates the function first, and builds CONCURRENTLY like every other index there");
  ok(/pg_total_relation_size\('security_logs'\)/.test(optSrc), "…from the table's real size");
  ok(/CREATE INDEX CONCURRENTLY IF NOT EXISTS/.test(kwi.KEYWORD_INDEX_SQL), "…without blocking ingest while it builds");
  ok(!/(execute|sql\.raw|stmts\.push)\([^\n]*DROP INDEX[^\n]*(event_text|KEYWORD_INDEX_NAME)/i.test(optSrc + idxSrc), "nothing drops it when the setting is turned off — that is the operator's to do");
  const cfg = fs.readFileSync(path.join(ROOT, "docs/CONFIGURATION.md"), "utf8");
  const env = fs.readFileSync(path.join(ROOT, ".env.example"), "utf8");
  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  ok(/\| `ENABLE_KEYWORD_SEARCH_INDEX` \| on \(see text\) \|/.test(cfg), "docs/CONFIGURATION.md has the setting, on by default");
  ok(/\| `KEYWORD_SEARCH_INDEX_AUTO_MAX_GB` \| `20` \|/.test(cfg), "…and the size above which an existing table is asked first");
  ok(/^# ENABLE_KEYWORD_SEARCH_INDEX=false$/m.test(env) && /^# KEYWORD_SEARCH_INDEX_AUTO_MAX_GB=20$/m.test(env), ".env.example carries both");
  ok(readme.includes("ENABLE_KEYWORD_SEARCH_INDEX=false") && readme.includes("KEYWORD_SEARCH_INDEX_AUTO_MAX_GB"), "README names both and says how to opt out");
  ok(/about \*\*twice\*\*/.test(cfg) && /µs a row/.test(cfg) && /the same, for every question/.test(cfg), "…and the reference states the insert cost and that the events found are the same");
} finally {
  kwi._setKeywordIndexUsableForTest(false);
  await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [TENANT]).catch(() => null);
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => null);
  // Leave the database as it was found: the index is removed only if this run created it.
  if (createdIndex) await pool.query(`DROP INDEX IF EXISTS ${kwi.KEYWORD_INDEX_NAME}`).catch(() => null);
  await pool.end().catch(() => null);
}

console.log(`\n  Keyword search index: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
console.log("✅ the whole-event index finds exactly the events the exact search finds.");
process.exit(0);

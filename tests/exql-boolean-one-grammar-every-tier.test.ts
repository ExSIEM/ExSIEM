/** ExSIEM — release regression test. */
/**
 * One Boolean grammar for the base query and `| where`, with exact event sets
 * on every tier (Assessment 110: EXSIEM-110-R01, R02, R03; Q04, Q05, Q06, Q09).
 *
 * The assessor's controlled matrix (comprehensive report §4,
 * evidence/live/ExSIEM_Analyst_Search_Assessment.json): four events share one
 * marker — three failed-login messages (alpha, beta, gamma) and a firewall deny
 * (delta). Through the production API, in deterministic mode:
 *
 *   message:"M" AND message:"alpha"                                → 4 (want 1)
 *   message:"M" AND (sourceIp:"198.51.100.44" OR sourceIp:"…45")   → 4 (want 2)
 *   logs | where sourceIp = "198.51.100.99" and message:"M"        → 4 fallback rows (want an exact 0)
 *
 * all reported `reliability: "direct"` except the last. The base query had no
 * Boolean grammar: the AND became `message contains M OR alpha`, the grouped OR
 * vanished (a quoted `sourceIp:"…"` parsed to nothing), and the typed-IP zero
 * was replaced by text matches of the address.
 *
 * Sections:
 *   1. DB-free — what each expression parses to (exact filters), operator
 *      preservation in OR (Q04), BETWEEN (Q09), De Morgan, refusals.
 *   2. Live — the same four events hot (security_logs), cold (a real Parquet
 *      object) and ClickHouse (client enabled against a closed port, queryLogs
 *      answered by a stand-in that applies exactly what is pushed): exact
 *      event-ID sets per tier, with negative controls, for the base shorthand
 *      and the pipe `where` alike.
 *   3. Live — R03: a typed query's zero stays an exact zero; broadening is an
 *      explicit opt-in and comes back marked as fallback.
 *
 * NOT exercised: a real ClickHouse server; the HTTP route end to end (its
 * wiring is pinned from source in §3).
 *
 * Run: npx tsx tests/exql-boolean-one-grammar-every-tier.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ??= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ??= "ab".repeat(32);
process.env.EXSIEM_OFFLINE ??= "true";
process.env.CLICKHOUSE_URL = "http://127.0.0.1:59993";
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-bool-gate-"));
process.env.COLD_STORAGE_PATH = COLD;
const LIVE = requireLiveDb("the Boolean grammar on every tier");
process.env.DATABASE_URL ??= "postgresql://test:test@localhost:5432/test";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => fs.readFileSync(path.join(process.cwd(), p), "utf8");
const sorted = (xs: Iterable<string>) => [...xs].sort().join(",");

const { parseExQLCached } = await import("../server/exqlEngine");
const M = "exsiem110analystmarker";
const shape = (q: string) => {
  const p: any = parseExQLCached(q);
  const strip = (f: any) => `${f.field} ${f.operator} ${f.value}${f.value2 !== undefined ? `..${f.value2}` : ""}${f.anywhere ? " (anywhere)" : ""}`;
  return {
    filters: p.filters.filter((f: any) => !f.field.startsWith("_virtual_")).map(strip),
    wheres: p.pipes.filter((x: any) => x.type === "where").map((x: any) => strip(x.args)),
    ors: p.pipes.filter((x: any) => x.type === "where_or").map((x: any) => x.args.orGroups.map((g: any[]) => g.map(strip).join(" & ")).join(" | ")),
    errors: p.parseErrors ?? [],
  };
};

console.log("\n── 1. what the expressions parse to (no database) ──");
{
  let s = shape(`message:"${M}" AND message:"alpha"`);
  ok(sorted(s.filters) === sorted([`message contains ${M}`, "message contains alpha"]) && s.ors.length === 0,
    `R01: message:"M" AND message:"alpha" is two AND-ed contains filters  [${JSON.stringify(s)}]`);
  s = shape(`message:"${M}" AND (sourceIp:"198.51.100.44" OR sourceIp:"198.51.100.45")`);
  // An OR of `=` on one column is that column's IN list — exact, one predicate.
  ok(sorted(s.filters) === sorted([`message contains ${M}`, "sourceIp in 198.51.100.44,198.51.100.45"]) && s.ors.length === 0,
    `R02: the grouped OR survives, the quoted typed IPs compare exact  [${JSON.stringify(s)}]`);
  const w = shape(`logs | where message:"${M}" and (sourceIp = "198.51.100.44" or sourceIp = "198.51.100.45")`);
  ok(sorted(w.wheres) === sorted(s.filters) && w.ors.length === 0,
    `…and the pipe \`where\` reads the same expression to the same filters  [${JSON.stringify(w)}]`);
  s = shape("action=deny OR port=22");
  ok(s.ors.join() === "action = deny | port = 22" && s.filters.length === 0, `Q04: action=deny OR port=22 stays an OR (was AND)  [${s.ors}]`);
  s = shape("user!=alice OR user=bob");
  ok(s.ors.join() === "user != alice | user = bob", `Q04: user!=alice OR user=bob keeps both operators (was IN alice,bob)  [${s.ors}]`);
  s = shape("port>100 OR port<22");
  ok(s.ors.join() === "port > 100 | port < 22", `Q04: port>100 OR port<22 keeps the ranges (was IN 100,22)  [${s.ors}]`);
  s = shape("logs | where port between 1 and 10 AND action=deny");
  ok(sorted(s.wheres) === sorted(["port between 1..10", "action = deny"]), `Q09: BETWEEN inside AND keeps its own upper bound  [${s.wheres}]`);
  s = shape("logs | where NOT (port between 1 and 10)");
  ok(s.wheres.join() === "port not_between 1..10" && s.errors.length === 0, `Q09: NOT (port between 1 and 10) parses  [${JSON.stringify(s)}]`);
  s = shape("logs | where NOT (user = a OR port = 22)");
  ok(sorted(s.wheres) === sorted(["user != a", "port != 22"]), `De Morgan: NOT (A OR B) is NOT A AND NOT B  [${s.wheres}]`);
  s = shape("logs | where (a=1 OR b=2) AND NOT (c=3 AND d=4)");
  ok(s.ors.join() === "a = 1 & c != 3 | a = 1 & d != 4 | b = 2 & c != 3 | b = 2 & d != 4", `nested groups distribute exactly  [${s.ors}]`);
  s = shape("logs | where message contains password spray | count by user");
  ok(s.wheres.join() === "message contains password spray", `an unquoted multi-word value stays one value  [${s.wheres}]`);
  s = shape(`logs | where message contains "a AND b"`);
  ok(s.wheres.join() === "message contains a AND b", `a connective inside quotes is text  [${s.wheres}]`);
  s = shape(`message:"${M}" AND (user:alpha OR destinationIp:"203.0.113.55")`);
  ok(s.ors.join() === "user = alpha | destinationIp = 203.0.113.55", `heterogeneous alternatives keep their own fields  [${s.ors}]`);
  s = shape("NOT (user:bob OR ip:1.2.3.4)");
  ok(sorted(s.filters) === sorted(["user != bob", "sourceIp != 1.2.3.4", "destinationIp != 1.2.3.4"]), `NOT over ip: excludes either side  [${s.filters}]`);
  s = shape("message:fail (foo OR bar)");
  ok(s.filters.includes("message in foo|bar (anywhere)") && s.filters.includes("message contains fail"), `an OR of bare keywords stays the keyword search  [${s.filters}]`);
  // Q05: one computed leg leaves the whole OR to the pipes on the historical tiers too.
  const { whereOrResidual } = await import("../server/exqlTierResidual");
  const res: any = whereOrResidual([[{ field: "marker", operator: "=", value: "1" }], [{ field: "port", operator: "=", value: "22" }]] as any, (f: any) => (f.field === "marker" ? null : f));
  ok(Array.isArray(res.orGroups) && res.orGroups.length === 0, `Q05: an OR with a computed leg pushes no partial residual (was \`port=22\` alone)  [${JSON.stringify(res.orGroups)}]`);
  // Q24: a SQL OFFSET is refused with the way to page, never validated and dropped.
  ok(shape("SELECT * FROM logs LIMIT 2 OFFSET 10").errors.length === 1 && shape("SELECT * FROM logs LIMIT 2 OFFSET 0").errors.length === 0,
    `Q24: SELECT … LIMIT 2 OFFSET 10 is refused (OFFSET 0 is not)  [${shape("SELECT * FROM logs LIMIT 2 OFFSET 10").errors}]`);
  const { validateExQL } = await import("../server/exqlEngine");
  ok(validateExQL("SELECT * FROM logs LIMIT 2 OFFSET 10").valid === false, "…and the validator does not call it valid");
  // Refusals: never run without a clause.
  s = shape("message:fail foo OR bar");
  ok(s.errors.length === 1, `a keyword as one alternative of an OR is refused with a reason, not run wider  [${s.errors}]`);
  s = shape(`message:"${M}" AND (sourceIp:"1.2.3.4" OR`);
  ok(s.errors.length === 1, `a dangling OR / unclosed parenthesis is refused  [${s.errors}]`);
  s = shape("logs | where labels.build-id = x");
  ok(s.errors.length === 1, `an unreadable leaf is refused  [${s.errors}]`);
  // Q06 — the routing word is not a search term.
  s = shape("logs user:alpha OR port:22");
  ok(s.ors.join() === "user = alpha | port = 22" && s.filters.length === 0, `the \`logs\` routing word does not poison the first alternative  [${JSON.stringify(s)}]`);
  s = shape("logs needle OR other");
  ok(s.filters.join() === "message in needle|other (anywhere)", `Q06: \`logs needle OR other\` searches needle|other, not "logs needle"  [${s.filters}]`);
  s = shape("logs (needle OR other) third");
  ok(sorted(s.filters) === sorted(["message contains third (anywhere)", "message in needle|other (anywhere)"]), `Q06: a grouped keyword OR keeps its own words  [${s.filters}]`);
}

if (!LIVE) {
  console.log(`\n  Boolean grammar: ${passed} passed, ${failed} failed (database half skipped)`);
  fs.rmSync(COLD, { recursive: true, force: true });
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `bool-gate-${randomUUID().slice(0, 8)}`;

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [TENANT, "bool gate", `${TENANT}@example.test`]);
  // The assessor's four events (evidence/ExSIEM_Analyst_Search_Assessment.mjs).
  const EV: Record<string, { message: string; src: string; dst: string | null; user: string | null; level: string }> = {
    alpha: { message: `Failed password for invalid user alpha from 198.51.100.99 port 22 ssh2 ${M} alpha`, src: "198.51.100.44", dst: "203.0.113.55", user: "alpha", level: "warn" },
    beta: { message: `Failed password for invalid user beta from 198.51.100.45 port 22 ssh2 ${M} beta`, src: "198.51.100.45", dst: null, user: "beta", level: "warn" },
    gamma: { message: `Failed password for invalid user gamma from 198.51.100.46 port 22 ssh2 ${M} gamma`, src: "198.51.100.46", dst: null, user: "gamma", level: "info" },
    delta: { message: `%ASA-4-106023: Deny tcp src outside:198.51.100.47/55000 dst inside:203.0.113.55/443 by access-group outside_in ${M} delta`, src: "198.51.100.47", dst: "203.0.113.55", user: null, level: "error" },
  };
  const names = Object.keys(EV);
  const now = Date.now();
  for (const [k, n] of names.entries()) {
    const e = EV[n];
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, destination_ip, "user")
       VALUES ($1,$2,$3,'bool-gate',$4,'authentication',$5,$6,$7,$8)`,
      [`${TENANT}-hot-${n}`, TENANT, new Date(now - (k + 1) * 60_000).toISOString(), e.level, e.message, e.src, e.dst, e.user],
    );
  }
  const { writeParquet } = await import("../server/parquetColdWriter");
  const t0 = now - 60 * 864e5;
  const coldRows = names.map((n, k) => ({ id: `${TENANT}-cold-${n}`, tenantId: TENANT, timestamp: new Date(t0 - k * 60_000), source: "bool-gate",
    level: EV[n].level, category: "authentication", message: EV[n].message, sourceIp: EV[n].src, destinationIp: EV[n].dst ?? undefined, user: EV[n].user ?? undefined }));
  const key = `bool-gate/${TENANT}.parquet`;
  fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
  await writeParquet(coldRows as any, { outputPath: path.join(COLD, key), compression: "UNCOMPRESSED" });
  await pool.query(
    `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
     VALUES ($1,$2,'cold','local','local',$3,$4,$5,$4,'parquet','none',$6,false)`,
    [TENANT, key, coldRows.length, coldRows[coldRows.length - 1].timestamp.toISOString(), coldRows[0].timestamp.toISOString(), fs.statSync(path.join(COLD, key)).size],
  );
  const chRows = names.map((n, k) => ({ id: `${TENANT}-ch-${n}`, timestamp: new Date(now - 20 * 864e5 - k * 60_000).toISOString(), tenant_id: TENANT, source: "bool-gate",
    level: EV[n].level, category: "authentication", message: EV[n].message, action: "", port: 0, user: EV[n].user ?? "", protocol: "",
    source_ip: EV[n].src, dest_ip: EV[n].dst ?? "", normalized_payload: "" }));

  const { executeExQL } = await import("../server/exqlEngine");
  const { clickhouse } = await import("../server/clickhouseClient") as any;
  const tierOf = (id: string) => id.slice(TENANT.length + 1).split("-")[0];
  const nameOf = (id: string) => id.split("-").pop()!;
  const namesOn = (rows: any[], tier: string) => sorted(rows.filter((r) => tierOf(String(r.id)) === tier).map((r) => nameOf(String(r.id))));

  // [query (a `{T}` marks where the time token goes), expected event names]
  const MATRIX: Array<[string, string]> = [
    [`message:"${M}" {T}`, "alpha,beta,delta,gamma"],
    [`message:"${M}" AND message:"alpha" {T}`, "alpha"],                                                    // R01
    [`message:"${M}" AND (sourceIp:"198.51.100.44" OR sourceIp:"198.51.100.45") {T}`, "alpha,beta"],         // R02
    [`logs {T} | where message:"${M}" and (sourceIp = "198.51.100.44" or sourceIp = "198.51.100.45")`, "alpha,beta"],
    [`message:"${M}" AND NOT (sourceIp:"198.51.100.44" OR sourceIp:"198.51.100.45") {T}`, "delta,gamma"],
    [`logs {T} | where message:"${M}" AND NOT (sourceIp = "198.51.100.44" OR sourceIp = "198.51.100.45")`, "delta,gamma"],
    [`message:"${M}" AND (user:alpha OR destinationIp:"203.0.113.55") {T}`, "alpha,delta"],
    [`message:"${M}" AND (level=error OR user=gamma) {T}`, "delta,gamma"],
    [`message:"${M}" (sourceIp:"198.51.100.46" OR user:beta) NOT message:"beta" {T}`, "gamma"],
    // Q05: an OR with a computed leg is decided after the computation, on every tier.
    [`logs {T} | where message:"${M}" | eval marker=1 | where marker=1 OR sourceIp="198.51.100.44"`, "alpha,beta,delta,gamma"],
    [`logs {T} | where message:"${M}" | eval marker=0 | where marker=1 OR sourceIp="198.51.100.44"`, "alpha"],
    // Q07: `contains` is a substring on every tier ("passw" is inside "password").
    [`logs {T} | where message:"${M}" AND message contains passw`, "alpha,beta,gamma"],
    [`logs {T} | where message:"${M}" AND message not_contains passw`, "delta"],
    // Q11: a negative severity list normalizes to stored levels (high→error, medium→warn).
    [`logs {T} | where message:"${M}" AND NOT severity in (high, medium)`, "gamma"],
    [`logs {T} | where message:"${M}" AND severity not_in (high, medium)`, "gamma"],
    // Negative controls: the text mentions .99 but no event carries it as sourceIp.
    [`logs {T} | where sourceIp = "198.51.100.99" and message:"${M}"`, ""],
    [`message:"${M}" AND sourceIp:"198.51.100.99" {T}`, ""],
    [`message:"${M}" AND message:"nomatchzzz" {T}`, ""],
  ];
  const run = async (label: string, tier: "cold" | "ch") => {
    for (const [q, want] of MATRIX) {
      const hotQ = q.replace("{T}", "last 24h");
      const r: any = await executeExQL(hotQ, TENANT);
      ok(r.success && namesOn(r.rows, "hot") === want && r.rows.length === (want ? want.split(",").length : 0) && r.totalCount === r.rows.length,
        `${label} hot \`${hotQ}\` → [${namesOn(r.rows, "hot")}] total ${r.totalCount} (want [${want}])${r.error ? ` ERROR ${r.error}` : ""}`);
      const histQ = q.replace("{T}", "last 95d");
      const h: any = await executeExQL(histQ, TENANT);
      ok(h.success && namesOn(h.rows, "hot") === want && namesOn(h.rows, tier) === want && h.totalCount === h.rows.length,
        `${label} hot+${tier} \`${histQ}\` → hot [${namesOn(h.rows, "hot")}] ${tier} [${namesOn(h.rows, tier)}] total ${h.totalCount} (want [${want}] on each)${h.error ? ` ERROR ${h.error}` : ""}`);
    }
  };

  console.log("\n── 2a. hot + cold archive (ClickHouse off) ──");
  const realEnabled = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(clickhouse), "isEnabled")!;
  Object.defineProperty(clickhouse, "isEnabled", { get: () => false, configurable: true });
  await run("cold", "cold");

  console.log("\n── 2b. hot + ClickHouse (enabled; queryLogs answered by a stand-in) ──");
  Object.defineProperty(clickhouse, "isEnabled", { get: realEnabled.get!.bind(clickhouse), configurable: true });
  const realQueryLogs = clickhouse.queryLogs;
  // What server/clickhouseClient.ts queryLogs applies: the pushed exact columns,
  // a case-insensitive message substring, the asked order and limit. Nothing
  // else — a predicate the engine does not push must be re-applied by it.
  clickhouse.queryLogs = async (o: any) => {
    const EQ: Array<[string, string]> = [["level", "level"], ["source", "source"], ["sourceIp", "source_ip"], ["destIp", "dest_ip"], ["category", "category"], ["action", "action"], ["protocol", "protocol"], ["user", "user"]];
    const rows = chRows.filter((r: any) => r.tenant_id === o.tenantId
      && (!o.since || Date.parse(r.timestamp) >= o.since.getTime()) && (!o.until || Date.parse(r.timestamp) <= o.until.getTime())
      && EQ.every(([k, c]) => !o[k] || r[c] === o[k]) && (o.port == null || r.port === o.port)
      && (!o.search || r.message.toLowerCase().includes(String(o.search).toLowerCase())))
      .sort((a, b) => (o.orderDir === "ASC" ? 1 : -1) * (Date.parse(a.timestamp) - Date.parse(b.timestamp)))
      .slice(o.offset ?? 0, (o.offset ?? 0) + (o.limit ?? 100));
    return { rows, total: rows.length, totalIsLowerBound: false };
  };
  try { await run("ClickHouse", "ch"); } finally { clickhouse.queryLogs = realQueryLogs; }

  console.log("\n── 3. EXSIEM-110-R03: a typed zero stays exact; broadening is opt-in ──");
  {
    const { zeroResultPolicy } = await import("../server/searchConsistency");
    const q = `logs last 24h | where sourceIp = "198.51.100.99" and message:"${M}"`;
    const fresh = async () => { const r: any = await executeExQL(q, TENANT); ok(r.success && r.totalCount === 0, `the executed query's own answer is 0  [${r.totalCount}]`); return r; };
    let r = await fresh();
    let p = await zeroResultPolicy({ result: r, originalQuery: q, exqlQuery: q, tenantId: TENANT, typed: true, broaden: false });
    ok(!p.fallbackServed && r.rows.length === 0 && r.totalCount === 0 && p.aggregateFallbackEvidence === null,
      `typed ExQL: no fallback rows replace the exact zero  [served ${p.fallbackServed}, rows ${r.rows.length}]`);
    ok(p.broadenAvailable?.total === 4 && /exact zero/.test(p.consistencyWarnings[0] ?? ""),
      `…the text-only evidence is counted as an offer to broaden (4), and the warning says the zero is exact  [${JSON.stringify(p.broadenAvailable)}; ${p.consistencyWarnings[0]}]`);
    r = await fresh();
    p = await zeroResultPolicy({ result: r, originalQuery: q, exqlQuery: q, tenantId: TENANT, typed: true, broaden: true });
    ok(p.fallbackServed && r.totalCount === 4 && sorted(r.rows.map((x: any) => nameOf(String(x.id)))) === "alpha,beta,delta,gamma" && p.broadenAvailable === null,
      `opt-in broadening serves the four raw-evidence rows, marked as fallback  [served ${p.fallbackServed}, ${r.totalCount}]`);
    // A typed aggregate zero is exact too: no "unverified-zero" verdict from a text probe.
    const agg: any = await executeExQL(`${q} | count by user`, TENANT);
    p = await zeroResultPolicy({ result: agg, originalQuery: q, exqlQuery: `${q} | count by user`, tenantId: TENANT, typed: true, broaden: false });
    ok(agg.success && p.aggregateFallbackEvidence === null && p.broadenAvailable?.total === 4, `a typed aggregate zero is not relabelled unverified  [${JSON.stringify(p.broadenAvailable)}]`);
    // Prose the platform translated keeps the marked fallback (the translation is the platform's, not the analyst's predicate).
    r = await fresh();
    p = await zeroResultPolicy({ result: r, originalQuery: q, exqlQuery: q, tenantId: TENANT, typed: false, broaden: false });
    ok(p.fallbackServed && r.totalCount === 4, `translated prose: the marked fallback is unchanged  [served ${p.fallbackServed}]`);
    // A true zero is still qualified.
    const z: any = await executeExQL(`message:"${M}zzznomatch" last 24h`, TENANT);
    p = await zeroResultPolicy({ result: z, originalQuery: `message:"${M}zzznomatch"`, exqlQuery: `message:"${M}zzznomatch" last 24h`, tenantId: TENANT, typed: true, broaden: false });
    ok(!p.fallbackServed && p.broadenAvailable === null && /true no-match/.test(p.consistencyWarnings[0] ?? ""), `a true zero is still a qualified true no-match  [${p.consistencyWarnings[0]}]`);

    const routes = read("server/routes.ts");
    ok(/zeroResultPolicy\(\{\s*result, originalQuery: query, exqlQuery, tenantId, typed: isExQL, broaden: filters\.broadenToRawEvidence === true,/.test(routes),
      "the route passes typed = the query was ExQL, and broaden only from the explicit request flag");
    ok(/broadenToRawEvidence: req\.body\?\.broadenToRawEvidence === true,/.test(routes) && /\.\.\.\(broadenAvailable \? \{ broadenAvailable \} : \{\}\),/.test(routes),
      "…the flag is read from the request body (strictly true) and the offer is returned");
    const page = read("client/src/pages/log-search.tsx");
    ok(/data-testid="button-broaden-raw-evidence"/.test(page) && /broadenToRawEvidence: true \}\);/.test(page),
      "the search page offers \"Broaden to raw evidence\" as a deliberate re-run");
  }
} finally {
  console.log("\n── cleanup ──");
  await pool.query(`DELETE FROM log_object_references WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
  await purgeTenant(pool as any, TENANT);
  const residue = await tenantResidue(pool as any, TENANT);
  ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
  await pool.end();
  fs.rmSync(COLD, { recursive: true, force: true });
}

console.log(`\n=== Boolean grammar on every tier: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0); // the engine import holds timers open

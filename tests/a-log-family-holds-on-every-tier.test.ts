/** ExSIEM — release regression test. */
/**
 * A log family holds on every tier (EXSIEM-109-008).
 *
 * `Firewall`, `blade:dns`, `blocked OR failed` — a log-family word becomes a
 * `_virtual_<family>` filter, and on Postgres that is SQL: the family's
 * source/category/protocol/message patterns, OR-ed with the word itself when
 * it was typed as a keyword. On the historical tiers it was nothing. The fan-out
 * pushes no family predicate down, and filterTierRows — the in-memory pass that
 * re-applies what the tiers could not — kept every row for a family filter "on
 * the benefit of the doubt". The assessor's probe: a firewall-family row and an
 * unrelated DNS row in one historical batch, `Firewall`, both returned. Every
 * 95-day family search returned the older window unfiltered while the hot
 * window was filtered.
 *
 * The fix makes the family table data (server/exqlVirtualSources.ts) evaluated
 * twice from the same entries — as SQL, and against a row — and composes the
 * families on a historical row exactly as the executor composes them in SQL
 * (exqlKeywordSearch.ts virtualFiltersMatch / familyKeywordMatches /
 * keywordFilterMatches).
 *
 * What this pins, against ground truth rather than a copy of it:
 *   1. DB-free — the assessor's exact probe; the LIKE reading of `%`, `_` and
 *      case; the executor wiring.
 *   2. PostgreSQL itself — for EVERY family in the table, a corpus built from
 *      the table's own terms (exact, wildcard-filled, near-miss, case-flipped)
 *      is inserted into security_logs, and the rows the family's SQL selects
 *      must be exactly the rows the in-memory reading selects.
 *   3. The real fan-out — the same event shapes seeded hot (security_logs),
 *      cold (a real Parquet object under a temporary COLD_STORAGE_PATH) and as
 *      ClickHouse rows (the client enabled against a closed port, its
 *      queryLogs replaced by a stand-in that returns the rows a ClickHouse
 *      would for a query that pushes no family predicate). Six family queries,
 *      exact IDs: cold == hot == ClickHouse == expected.
 *
 * NOT exercised here: a real ClickHouse server (the stand-in returns the rows;
 * the SQL ClickHouse would run is not involved because nothing family-shaped
 * is pushed to it — asserted below).
 *
 * Run: npx tsx tests/a-log-family-holds-on-every-tier.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
// The ClickHouse client reads CLICKHOUSE_URL at import: a closed port gives an
// ENABLED client whose queryLogs the ClickHouse section replaces.
process.env.CLICKHOUSE_URL = "http://127.0.0.1:59991";
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-family-gate-"));
process.env.COLD_STORAGE_PATH = COLD;
// Decided before the engine import below, which needs some URL to load
// (server/db.ts refuses without one; the DB-free half never connects).
const LIVE = requireLiveDb("the PostgreSQL parity and the tier fan-out");
process.env.DATABASE_URL ??= "postgresql://test:test@localhost:5432/test";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => fs.readFileSync(path.join(process.cwd(), p), "utf8");
const sorted = (xs: Iterable<string>) => [...xs].sort().join(",");

const eng: any = await import("../server/exqlEngine");
const { filterTierRows, parseExQLQuery } = eng;
const vs = await import("../server/exqlVirtualSources");
const { VIRTUAL_SOURCE_FAMILIES, virtualSourceCondition, virtualSourceMatches, likePatternRegExp } = vs;

console.log("\n── 1. the assessor's probe, and the executor's wiring (no database) ──");
{
  const parsed = parseExQLQuery("Firewall last 95d");
  const virtual = parsed.filters.find((f: any) => f.field === "_virtual_firewall");
  ok(virtual && virtual.keywordText === "Firewall", `"Firewall" parses to _virtual_firewall carrying the typed word  [${JSON.stringify(virtual)}]`);
  const history = [
    { id: "firewall-family-only", source: "pfsense", category: "network", message: "filterlog: block in tcp", rawPayload: {}, normalizedPayload: {} },
    { id: "unrelated", source: "dns", category: "network", message: "query allowed", rawPayload: {}, normalizedPayload: {} },
  ];
  const got = filterTierRows(history, [virtual]).map((r: any) => r.id);
  ok(sorted(got) === "firewall-family-only", `the assessor's batch: only the family row survives, the unrelated DNS row does not  [${got}]`);
  const plain = parseExQLQuery("blade:firewall last 95d").filters;
  ok(sorted(filterTierRows(history, plain).map((r: any) => r.id)) === "firewall-family-only", "a plain family filter (no typed word) filters too");
  const textOnly = [{ id: "t", source: "WinEventLog", category: "network", message: "Windows Firewall blocked a connection" }];
  ok(filterTierRows(textOnly, [virtual]).length === 1 && filterTierRows(textOnly, plain).length === 0,
    "the typed word is OR-ed with the family (`Firewall` finds the text-only row), the plain family is not");

  console.log("\n── LIKE, as PostgreSQL reads it ──");
  ok(likePatternRegExp("%s1_edr%").test("XS1-EDRx") && !likePatternRegExp("%s1_edr%").test("s1edr"), "`_` is exactly one character, any character; case-insensitive");
  ok(likePatternRegExp("%remote%desktop%").test("Remote Desktop Gateway") && !likePatternRegExp("smtp").test("smtps"), "`%` is any run; a pattern without `%` is anchored at both ends");
  ok(likePatternRegExp("%multiple.*fail%").test("multiple.*failures") && !likePatternRegExp("%multiple.*fail%").test("multiple attempts failed"), "regex metacharacters are literal in LIKE");
  ok(likePatternRegExp("100\\%").test("100%") && !likePatternRegExp("100\\%").test("1000"), "a backslash makes the next character literal");
  ok(virtualSourceMatches({ protocol: "DNS" }, "_virtual_dns") === false && virtualSourceMatches({ protocol: "dns" }, "_virtual_dns") === true,
    "an `=` term is exact and case-sensitive, as `=` on text is");
  ok(virtualSourceMatches({ source: null }, "_virtual_firewall") === false && virtualSourceMatches({}, "_virtual_nope") === undefined,
    "a missing column satisfies no term; a field the table does not define is undefined (the hot tier adds no condition for it either)");
  ok(virtualSourceCondition("constructor") === undefined && virtualSourceMatches({}, "__proto__") === undefined, "object-prototype names are not families");

  const src = read("server/exqlEngine.ts");
  ok(/const virtualFilters = filters\.filter\(f => f\.field\.startsWith\("_virtual_"\)\);/.test(src)
    && /if \(virtualFilters\.length > 0 && !virtualFiltersMatch\(r, virtualFilters\)\) return false;/.test(src),
    "filterTierRows evaluates the query's family filters on every historical row");
  ok(/for \(const kf of keywordFilters\) if \(!keywordFilterMatches\(r, kf\)\) return false;/.test(src) && !/benefit of the doubt \(over-included\)/.test(src),
    "a keyword that names a family is OR-ed with the family's own condition, not passed");
  ok(/const tierKeywordFilters = tierResidualFilters\.filter\(f => isAnywhereKeyword\(f\) \|\| f\.keywordText !== undefined\);/.test(src),
    "a family word typed as a keyword asks the historical tiers for both documents (the word is matched in them)");
  ok(read(".github/workflows/ci.yml").includes("tests/a-log-family-holds-on-every-tier.test.ts"), "wired into ci.yml");
}

if (!LIVE) {
  console.log(`\n  A log family holds on every tier: ${passed} passed, ${failed} failed (database half skipped)`);
  fs.rmSync(COLD, { recursive: true, force: true });
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const { db } = await import("../server/db");
const { securityLogs } = await import("@shared/schema");
const { and, eq } = await import("drizzle-orm");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `family-gate-${randomUUID().slice(0, 8)}`;

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [TENANT, "log-family gate", `${TENANT}@example.test`]);

  console.log("\n── 2. every family: the SQL and the row reading select the same rows, in PostgreSQL ──");
  {
    const mix = (s: string) => s.split("").map((c, i) => (i % 2 ? c.toUpperCase() : c.toLowerCase())).join("");
    type Col = "source" | "category" | "protocol" | "message" | "action" | "level" | "user";
    const corpus: Array<Partial<Record<Col, string>>> = [];
    for (const terms of Object.values(VIRTUAL_SOURCE_FAMILIES)) {
      for (const t of terms as any[]) {
        const vals = t.op === "eq"
          ? [t.value, t.value.toUpperCase(), `${t.value}x`]
          : [
              mix(t.value.replace(/%/g, "")),                                  // the literal text, case mixed
              mix(t.value.replace(/%/g, "Qz").replace(/_/g, "-")),             // `%` filled, `_` as a different character
              mix(t.value.replace(/%/g, "").slice(0, -1)),                     // a near miss
            ];
        for (const v of vals) corpus.push({ [t.column]: v });
      }
    }
    const COLS: Col[] = ["source", "category", "protocol", "message", "action", "level", "user"];
    const rowsIn = corpus.map((c, i) => ({
      id: `${TENANT}-c${i}`,
      source: c.source ?? "n0", category: c.category ?? "n0", message: c.message ?? "n0", level: c.level ?? "info",
      protocol: c.protocol ?? null, action: c.action ?? null, user: c.user ?? null,
    }));
    for (let i = 0; i < rowsIn.length; i += 400) {
      const chunk = rowsIn.slice(i, i + 400);
      const params: any[] = [];
      const values = chunk.map((r) => {
        params.push(r.id, TENANT, r.source, r.level, r.category, r.message, r.protocol, r.action, r.user);
        const b = params.length - 9;
        return `($${b + 1},$${b + 2},NOW(),$${b + 3},$${b + 4},$${b + 5},$${b + 6},$${b + 7},$${b + 8},$${b + 9})`;
      });
      await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, protocol, action, "user") VALUES ${values.join(",")}`, params);
    }
    const back = (await pool.query(`SELECT id, ${COLS.map((c) => `"${c}"`).join(", ")} FROM security_logs WHERE tenant_id = $1`, [TENANT])).rows;
    ok(back.length === rowsIn.length, `the corpus is in PostgreSQL: ${back.length} rows from the table's own terms`);
    let families = 0, agree = 0, vacuous = 0;
    const disagreements: string[] = [];
    for (const field of Object.keys(VIRTUAL_SOURCE_FAMILIES)) {
      families++;
      const sqlIds = new Set((await db.select({ id: securityLogs.id }).from(securityLogs)
        .where(and(eq(securityLogs.tenantId, TENANT), virtualSourceCondition(field)!))).map((x: any) => x.id as string));
      const memIds = new Set(back.filter((r: any) => virtualSourceMatches(r, field) === true).map((r: any) => r.id as string));
      if (sqlIds.size === 0) vacuous++;
      if (sqlIds.size === memIds.size && [...sqlIds].every((id) => memIds.has(id))) agree++;
      else disagreements.push(`${field}: SQL ${sqlIds.size} / memory ${memIds.size}`);
    }
    ok(families === Object.keys(VIRTUAL_SOURCE_FAMILIES).length && families >= 80, `the table carries every family (${families})`);
    ok(agree === families, `for all ${families} families the in-memory reading selects exactly the rows PostgreSQL's SQL does  [disagreeing: ${disagreements.join("; ") || "none"}]`);
    ok(vacuous === 0, `every family matched something in the corpus, so no agreement above is vacuous  [families with no SQL match: ${vacuous}]`);
    const wild = (await pool.query(`SELECT count(*)::int AS n FROM security_logs WHERE tenant_id = $1 AND source ILIKE '%s1_edr%' AND source NOT ILIKE '%s1\\_edr%'`, [TENANT])).rows[0].n;
    ok(wild > 0, `the corpus holds rows that match only because \`_\` is a wildcard (${wild}) — the parity covers it`);
    await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [TENANT]);
  }

  console.log("\n── 3. the real fan-out: hot, cold and ClickHouse rows of the same events ──");
  type Shape = { source: string; category: string; message: string; protocol?: string; action?: string; level?: string; doc?: any };
  const SHAPES: Record<string, Shape> = {
    fwfam:  { source: "pfsense", category: "network", message: "filterlog: match block in tcp 203.0.113.9", protocol: "tcp" },
    fwtext: { source: "WinEventLog", category: "network", message: "Windows Firewall blocked an inbound connection" },
    fwdoc:  { source: "edge-agent", category: "network", message: "connection dropped", doc: { rule: { name: "Windows Firewall rule 12" } } },
    dns:    { source: "dns", category: "network", message: "query allowed", protocol: "dns" },
    ssh:    { source: "sshd", category: "auth", message: "Accepted publickey for root", action: "allow" },
    denied: { source: "proxy-gw", category: "web", message: "request denied by policy", action: "deny" },
  };
  const now = Date.now();
  let i = 0;
  for (const [name, s] of Object.entries(SHAPES)) {
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, protocol, action, normalized_payload, raw_payload)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
      [`${TENANT}-hot-${name}`, TENANT, new Date(now - (i++) * 60_000).toISOString(), s.source, s.level ?? "info", s.category, s.message,
       s.protocol ?? null, s.action ?? null, s.doc ? JSON.stringify(s.doc) : null, JSON.stringify({ parserUsed: "test" })],
    );
  }
  const { writeParquet } = await import("../server/parquetColdWriter");
  const t0 = now - 60 * 864e5;
  const coldRows = Object.entries(SHAPES).map(([name, s], k) => ({
    id: `${TENANT}-cold-${name}`, tenantId: TENANT, timestamp: new Date(t0 + k * 60_000), source: s.source, level: s.level ?? "info",
    category: s.category, message: s.message, protocol: s.protocol, action: s.action, normalizedPayload: s.doc, rawPayload: { parserUsed: "test" },
  }));
  const key = `family-gate/${TENANT}.parquet`;
  fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
  await writeParquet(coldRows as any, { outputPath: path.join(COLD, key), compression: "UNCOMPRESSED" });
  await pool.query(
    `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
     VALUES ($1,$2,'cold','local','local',$3,$4,$5,$4,'parquet','none',$6,false)`,
    [TENANT, key, coldRows.length, coldRows[0].timestamp.toISOString(), coldRows[coldRows.length - 1].timestamp.toISOString(), fs.statSync(path.join(COLD, key)).size],
  );
  const chRows = Object.entries(SHAPES).map(([name, s], k) => ({
    id: `${TENANT}-ch-${name}`, timestamp: new Date(now - 20 * 864e5 + k * 60_000).toISOString(), tenant_id: TENANT, source: s.source, level: s.level ?? "info",
    category: s.category, message: s.message, protocol: s.protocol ?? "", action: s.action ?? "", user: "", source_ip: "", dest_ip: "",
    normalized_payload: s.doc ? JSON.stringify(s.doc) : "", raw_line: JSON.stringify({ parserUsed: "test" }),
  }));

  const { executeExQL } = await import("../server/exqlEngine");
  const { clickhouse } = await import("../server/clickhouseClient") as any;
  const tierOf = (id: string) => id.slice(TENANT.length + 1).split("-")[0];
  const shapesOf = (rows: any[], tier: string) => sorted(rows.filter((r) => tierOf(String(r.id)) === tier).map((r) => String(r.id).split("-").pop()!));
  const QUERIES: Array<[string, string]> = [
    ["Firewall", "fwdoc,fwfam,fwtext"],
    ["blade:firewall", "fwfam"],
    ["blocked OR dns", "denied,dns,fwtext"],
    ["Firewall blocked", "fwtext"],
    ["logs NOT firewall", "denied,dns,ssh"],
    ['"fin-db-07" OR firewall', "fwdoc,fwfam,fwtext"],
  ];

  // Cold-only: ClickHouse reported off.
  const realEnabled = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(clickhouse), "isEnabled")!;
  Object.defineProperty(clickhouse, "isEnabled", { get: () => false, configurable: true });
  for (const [q, want] of QUERIES) {
    const r: any = await executeExQL(`${q} last 95d`, TENANT);
    const hot = shapesOf(r.rows, "hot"), cold = shapesOf(r.rows, "cold");
    ok(r.success && r.plan?.tiers?.includes("cold_parquet"), `cold-only \`${q}\`: the cold tier answered  [tiers ${JSON.stringify(r.plan?.tiers)}]`);
    ok(hot === want && cold === want, `cold-only \`${q} last 95d\`: hot [${hot}] = cold [${cold}] = expected [${want}]`);
    ok(r.totalCount === want.split(",").length * 2, `…and the total counts those rows on both tiers (${r.totalCount})`);
  }

  // ClickHouse: enabled (closed port), queryLogs answered by the stand-in.
  Object.defineProperty(clickhouse, "isEnabled", { get: realEnabled.get!.bind(clickhouse), configurable: true });
  ok(clickhouse.isEnabled === true, "the ClickHouse client is enabled for the ClickHouse section");
  const calls: any[] = [];
  const realQueryLogs = clickhouse.queryLogs;
  clickhouse.queryLogs = async (opts: any) => {
    calls.push(opts);
    return {
      rows: chRows.map((r) => ({ ...r, normalized_payload: opts.withNormalized ? r.normalized_payload : undefined, raw_line: opts.withRaw ? r.raw_line : undefined })),
      total: chRows.length, totalIsLowerBound: false,
    };
  };
  try {
    for (const [q, want] of QUERIES) {
      calls.length = 0;
      const r: any = await executeExQL(`${q} last 95d`, TENANT);
      const hot = shapesOf(r.rows, "hot"), ch = shapesOf(r.rows, "ch");
      const pushed = calls[0] && ["level", "source", "sourceIp", "destIp", "action", "protocol", "user", "category", "port", "search", "keywords", "customFields"].filter((k) => calls[0][k] != null);
      ok(calls.length === 1 && pushed.length === 0, `ClickHouse \`${q}\`: the stand-in was asked once, with no predicate pushed (so all rows is what ClickHouse returns)  [pushed: ${JSON.stringify(pushed)}]`);
      ok(r.plan?.tiers?.includes("clickhouse") && !r.plan?.incomplete, `ClickHouse \`${q}\`: the plan lists ClickHouse and is complete  [${JSON.stringify(r.plan?.tiers)}]`);
      ok(hot === want && ch === want, `ClickHouse \`${q} last 95d\`: hot [${hot}] = ClickHouse [${ch}] = expected [${want}]`);
    }
  } finally {
    clickhouse.queryLogs = realQueryLogs;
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

console.log(`\n=== A log family holds on every tier: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0); // the engine import holds timers open

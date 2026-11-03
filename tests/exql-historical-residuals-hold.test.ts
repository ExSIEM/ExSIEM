/** ExSIEM — release regression test. */
/**
 * Every predicate the hot SQL evaluates holds on the historical tiers too, or
 * the row is refused and counted — never passed (Assessment 110: Q01, Q02,
 * Q03, Q08, Q10, Q25).
 *
 *   Q01  `rp.*`, `id`, the multi-column shortcuts (`host:`, `domain:` …) were
 *        outside filterTierRows' column allowlist, so a long-range
 *        `where rp.verdict = deny` returned deny AND allow from the historical
 *        tiers with a complete plan; the raw record was asked for by keyword
 *        searches only.
 *   Q02  `np.labels.x` other than `=` was decided only when ClickHouse happened
 *        to return the custom_fields map (it did only for a pushed `=`); a row
 *        without the map PASSED.
 *   Q03  the hot SQL for `rp.*` had a short operator switch whose default
 *        compiled not_regex / in / not_in / ilike / between … to a POSITIVE
 *        escaped equality.
 *   Q08  a right-hand side that happened to name a row key was read as that
 *        column (`user = "source"` compared user with the row's source), and
 *        `=` / `!=` on a column was case-insensitive in memory but exact in SQL.
 *   Q10  in-memory numeric comparisons read a missing value as 0.
 *   Q25  `| table id, rp.verdict` over history projected nothing for rp.
 *
 * Sections: 1. filterTierRows / applyInMemoryFilter on hand-made rows (no
 * database). 2. Live: the same rows hot (security_logs), cold (a real Parquet
 * object) and ClickHouse (closed port, queryLogs answered by a stand-in that
 * returns only the columns asked for): exact ID sets, hot = historical.
 *
 * NOT exercised: a real ClickHouse server.
 *
 * Run: npx tsx tests/exql-historical-residuals-hold.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ??= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ??= "ab".repeat(32);
process.env.EXSIEM_OFFLINE ??= "true";
process.env.CLICKHOUSE_URL = "http://127.0.0.1:59994";
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-residual-gate-"));
process.env.COLD_STORAGE_PATH = COLD;
const LIVE = requireLiveDb("historical residuals");
process.env.DATABASE_URL ??= "postgresql://test:test@localhost:5432/test";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const sorted = (xs: Iterable<string>) => [...xs].sort().join(",");

const eng: any = await import("../server/exqlEngine");
const { filterTierRows, noteDocumentRefusals, parseExQLCached } = eng;
const whereOf = (q: string) => (parseExQLCached(`logs last 95d | where ${q}`) as any).pipes.filter((p: any) => p.type === "where").map((p: any) => p.args);

console.log("\n── 1. historical rows in memory (no database) ──");
{
  const rows = [
    { id: "deny", user: "source", source: "fw", port: 22, rawPayload: { verdict: "deny", score: 7 }, customFields: { sessionId: "wanted-1" }, normalizedPayload: { host: { name: "web-01" } } },
    { id: "allow", user: "abc", source: "abc", port: null, rawPayload: { verdict: "allow", score: 2 }, customFields: { sessionId: "other" } },
    { id: "bare", user: "Alice", source: "x", port: undefined },
    { id: "lower", user: "alice", source: "y", port: "", normalizedPayload: { labels: { sessionId: "wanted-2" } } },
  ];
  const run = (q: string) => { const st: any = { refusedNoDocument: 0 }; return { ids: sorted(filterTierRows(rows, whereOf(q), st).map((r: any) => r.id)), st }; };
  let r = run("rp.verdict = deny");
  ok(r.ids === "deny" && r.st.refusedAndUnevaluated === 2, `Q01: rp.verdict = deny keeps deny; the rows with no raw record are refused and counted  [${r.ids}; ${r.st.refusedAndUnevaluated}]`);
  r = run("rp.verdict not_regex \"^de\"");
  ok(r.ids === "allow", `Q01/Q03: rp.verdict not_regex "^de" on history  [${r.ids}]`);
  r = run("rp.score between 5 and 10");
  ok(r.ids === "deny", `rp.score between 5 and 10  [${r.ids}]`);
  r = run("id = deny");
  ok(r.ids === "deny", `Q01: id = deny keeps one row (was every row)  [${r.ids}]`);
  r = run("np.labels.sessionId contains wanted");
  ok(r.ids === "deny,lower" && r.st.refusedAndUnevaluated === 1,
    `Q02: a label \`contains\` reads the custom_fields map or the document's labels; the row with neither is refused, not passed  [${r.ids}; ${r.st.refusedAndUnevaluated}]`);
  r = run("np.labels.sessionId != other");
  ok(r.ids === "deny,lower", `Q02: label != on history  [${r.ids}]`);
  const host = (parseExQLCached("logs host:web-01 last 95d") as any).filters;
  const hst: any = { refusedNoDocument: 0 };
  ok(sorted(filterTierRows(rows, host, hst).map((x: any) => x.id)) === "deny", `Q01: host:web-01 spans source, message and host.name on history  [${JSON.stringify(host)}]`);
  r = run("port >= 0");
  ok(r.ids === "deny", `Q10: port >= 0 excludes rows with no port (null, absent, empty)  [${r.ids}]`);
  r = run("port between 0 and 30");
  ok(r.ids === "deny", `Q10: between excludes a missing port  [${r.ids}]`);
  r = run("NOT (port between 0 and 30)");
  ok(r.ids === "allow,bare,lower", `…and NOT between keeps them (NULL-inclusive, as the SQL)  [${r.ids}]`);
  r = run(`user = "source"`);
  ok(r.ids === "deny", `Q08: a quoted right-hand side is a literal, never the row's own column  [${r.ids}]`);
  r = run("user = source");
  ok(r.ids === "deny", `Q08: an unquoted stored-column name is a literal too, as the SQL binds it  [${r.ids}]`);
  r = run("user != Alice");
  ok(r.ids === "allow,deny,lower", `Q08: != on a column is exact, as PostgreSQL and ClickHouse compare it  [${r.ids}]`);
  r = run("user = alice");
  ok(r.ids === "lower", `Q08: = on a column is exact  [${r.ids}]`);
  // Explicit equal-IP AND is an AND on history; only the `ip:X` shortcut pair means "either side".
  const ipRows = [{ id: "src-only", sourceIp: "198.51.100.1", destinationIp: "198.51.100.2" }, { id: "both", sourceIp: "198.51.100.1", destinationIp: "198.51.100.1" }];
  const andIds = sorted(filterTierRows(ipRows, whereOf("sourceIp=198.51.100.1 AND destinationIp=198.51.100.1")).map((x: any) => x.id));
  ok(andIds === "both", `where sourceIp=X AND destinationIp=X is an AND on history (was OR)  [${andIds}]`);
  const eitherIds = sorted(filterTierRows(ipRows, (parseExQLCached("logs ip:198.51.100.1 last 95d") as any).filters).map((x: any) => x.id));
  ok(eitherIds === "both,src-only", `…while ip:X still means either side  [${eitherIds}]`);
  const plan: any = { tiers: ["hot_warm", "cold_parquet"], reason: "long range", perTier: [] };
  noteDocumentRefusals(plan, { refusedNoDocument: 0, refusedAndUnevaluated: 3, andUnevaluatedFields: new Set(["rp.verdict"]) }, []);
  ok(plan.incomplete === true && /3 historical rows could not be evaluated against rp\.verdict/.test(plan.reason), `the plan names the refused rows and the field  [${plan.reason}]`);
}

if (!LIVE) {
  console.log(`\n  historical residuals: ${passed} passed, ${failed} failed (database half skipped)`);
  fs.rmSync(COLD, { recursive: true, force: true });
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `residual-gate-${randomUUID().slice(0, 8)}`;

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [TENANT, "residual gate", `${TENANT}@example.test`]);
  type Shape = { user: string; port: number | null; raw: any; labels: any };
  const SH: Record<string, Shape> = {
    deny: { user: "source", port: 22, raw: { verdict: "deny", score: 7 }, labels: { sessionId: "wanted-1" } },
    drop: { user: "Bob", port: 443, raw: { verdict: "drop", score: 9 }, labels: { sessionId: "other" } },
    allow: { user: "bob", port: null, raw: { verdict: "allow", score: 2 }, labels: { sessionId: "wanted-2" } },
  };
  const names = Object.keys(SH);
  const now = Date.now();
  for (const [k, n] of names.entries()) {
    const s = SH[n];
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, "user", port, raw_payload, normalized_payload)
       VALUES ($1,$2,$3,'residual-gate','info','network',$4,$5,$6,$7,$8)`,
      [`${TENANT}-hot-${n}`, TENANT, new Date(now - (k + 1) * 60_000).toISOString(), `hot ${n}`, s.user, s.port, JSON.stringify(s.raw), JSON.stringify({ labels: s.labels })],
    );
  }
  const { writeParquet } = await import("../server/parquetColdWriter");
  const t0 = now - 60 * 864e5;
  const coldRows = names.map((n, k) => ({ id: `${TENANT}-cold-${n}`, tenantId: TENANT, timestamp: new Date(t0 - k * 60_000), source: "residual-gate", level: "info",
    category: "network", message: `cold ${n}`, user: SH[n].user, port: SH[n].port ?? undefined, rawPayload: SH[n].raw, normalizedPayload: { labels: SH[n].labels } }));
  const key = `residual-gate/${TENANT}.parquet`;
  fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
  await writeParquet(coldRows as any, { outputPath: path.join(COLD, key), compression: "UNCOMPRESSED" });
  await pool.query(
    `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
     VALUES ($1,$2,'cold','local','local',$3,$4,$5,$4,'parquet','none',$6,false)`,
    [TENANT, key, coldRows.length, coldRows[coldRows.length - 1].timestamp.toISOString(), coldRows[0].timestamp.toISOString(), fs.statSync(path.join(COLD, key)).size],
  );
  const chRows = names.map((n, k) => ({ id: `${TENANT}-ch-${n}`, timestamp: new Date(now - 20 * 864e5 - k * 60_000).toISOString(), tenant_id: TENANT, source: "residual-gate",
    level: "info", category: "network", message: `ch ${n}`, action: "", user: SH[n].user, protocol: "", source_ip: "", dest_ip: "", port: SH[n].port,
    custom_fields: SH[n].labels, normalized_payload: JSON.stringify({ labels: SH[n].labels }), raw_line: JSON.stringify(SH[n].raw) }));

  const { executeExQL } = await import("../server/exqlEngine");
  const { clickhouse } = await import("../server/clickhouseClient") as any;
  const tierOf = (id: string) => id.slice(TENANT.length + 1).split("-")[0];
  const nameOf = (id: string) => id.split("-").pop()!;
  const namesOn = (rows: any[], tier: string) => sorted(rows.filter((r) => tierOf(String(r.id)) === tier).map((r) => nameOf(String(r.id))));
  const B = "logs source=residual-gate";
  const MATRIX: Array<[string, string]> = [
    ["| where rp.verdict = deny", "deny"],                               // Q01
    ["| where rp.verdict != deny", "allow,drop"],
    [`| where rp.verdict not_regex "^d"`, "allow"],                      // Q03
    ["| where rp.verdict in (deny, drop)", "deny,drop"],                 // Q03
    ["| where rp.verdict not_in (deny)", "allow,drop"],                  // Q03
    [`| where rp.verdict like "d%"`, "deny,drop"],                       // Q03
    [`| where rp.verdict not like "d%"`, "allow"],                       // Q03
    ["| where rp.score between 5 and 8", "deny"],                        // Q03
    ["| where NOT (rp.score between 5 and 8)", "allow,drop"],            // Q03
    ["| where np.labels.sessionId contains wanted", "allow,deny"],       // Q02
    ["| where np.labels.sessionId != other", "allow,deny"],              // Q02
    ["| where port >= 0", "deny,drop"],                                  // Q10
    [`| where user = "source"`, "deny"],                                 // Q08
    ["| where user = bob", "allow"],                                     // Q08 exact
    ["| where user != bob", "deny,drop"],                                // Q08 exact
  ];
  const run = async (label: string, tier: "cold" | "ch") => {
    for (const [q, want] of MATRIX) {
      const r: any = await executeExQL(`${B} last 95d ${q}`, TENANT);
      ok(r.success && namesOn(r.rows, "hot") === want && namesOn(r.rows, tier) === want && r.totalCount === r.rows.length && !r.plan?.incomplete,
        `${label} \`${q}\`: hot [${namesOn(r.rows, "hot")}] ${tier} [${namesOn(r.rows, tier)}] total ${r.totalCount} (want [${want}] on each)${r.error ? ` ERROR ${r.error}` : ""}${r.plan?.incomplete ? ` INCOMPLETE ${r.plan.reason}` : ""}`);
    }
    // Q25: a raw field projected over history carries its value.
    const t: any = await executeExQL(`${B} last 95d | where rp.verdict = deny | table id, rp.verdict`, TENANT);
    const hist = t.rows.filter((x: any) => tierOf(String(x.id)) === tier);
    ok(hist.length === 1 && hist[0]["rp.verdict"] === "deny", `${label} Q25: \`| table id, rp.verdict\` projects the raw value on the historical row  [${JSON.stringify(hist)}]`);
  };

  console.log("\n── 2a. hot + cold archive (ClickHouse off) ──");
  const realEnabled = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(clickhouse), "isEnabled")!;
  Object.defineProperty(clickhouse, "isEnabled", { get: () => false, configurable: true });
  await run("cold", "cold");

  console.log("\n── 2b. hot + ClickHouse (enabled; queryLogs answered by a stand-in) ──");
  Object.defineProperty(clickhouse, "isEnabled", { get: realEnabled.get!.bind(clickhouse), configurable: true });
  const realQueryLogs = clickhouse.queryLogs;
  const asked: any[] = [];
  clickhouse.queryLogs = async (o: any) => {
    asked.push(o);
    const EQ: Array<[string, string]> = [["level", "level"], ["source", "source"], ["category", "category"], ["user", "user"]];
    const rows = chRows.filter((r: any) => r.tenant_id === o.tenantId && EQ.every(([k, c]) => !o[k] || r[c] === o[k])
      && (o.port == null || r.port === o.port)
      && Object.entries(o.customFields ?? {}).every(([k, v]) => (r.custom_fields as any)[k] === v))
      .slice(0, o.limit ?? 100)
      // Only the columns asked for, as server/clickhouseClient.ts selects them.
      .map(({ custom_fields, normalized_payload, raw_line, ...rest }) => ({
        ...rest,
        ...(o.customFields || o.withCustomFields ? { custom_fields } : {}),
        ...(o.withNormalized ? { normalized_payload } : {}),
        ...(o.withRaw ? { raw_line } : {}),
      }));
    return { rows, total: rows.length, totalIsLowerBound: false };
  };
  try {
    await run("ClickHouse", "ch");
    ok(asked.some((o) => o.withRaw) && asked.some((o) => o.withCustomFields), "ClickHouse is asked for the raw record and the custom_fields map when a residual reads them");
  } finally { clickhouse.queryLogs = realQueryLogs; }

  console.log("\n── 2c. Q03: the hot SQL for rp.* has the document operator table ──");
  {
    const { _buildConditionForTests } = eng;
    const { PgDialect } = await import("drizzle-orm/pg-core");
    const dialect = new PgDialect();
    const sqlOf = (f: any) => dialect.sqlToQuery(_buildConditionForTests(f)).sql;
    for (const op of ["not_regex", "in", "not_in", "ilike", "not_ilike", "between", "not_between"]) {
      const text = sqlOf({ field: "rp.verdict", operator: op, value: op.includes("in") ? "a,b" : "d%", value2: "9" });
      ok(!/^"?raw_payload #>> '\{verdict\}' ILIKE \$1$/.test(text.trim()) && text.includes("raw_payload"), `rp.verdict ${op} is not compiled to positive equality  [${text.slice(0, 120)}]`);
    }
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

console.log(`\n=== historical residuals: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0); // the engine import holds timers open

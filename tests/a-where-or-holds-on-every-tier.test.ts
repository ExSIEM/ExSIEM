/** ExSIEM — release regression test. */
/**
 * `| where a OR b` holds on every tier (EXSIEM-109-009).
 *
 * On Postgres a `where … OR …` is SQL. On the historical tiers the fan-out
 * re-applies, in memory, the filters ClickHouse and the cold archive cannot
 * evaluate (filterTierRows) — and that list held the base filters and the AND
 * `where` pipes but deliberately left `where_or` out ("it over-includes rather
 * than wrongly excludes"). The pipe pass that runs later applies an OR only
 * when it names a computed field. So `logs last 95d | where action=deny OR
 * port=22` returned the hot week filtered and the other 88 days unfiltered,
 * with a total to match.
 *
 * Now the OR rides the residual list as one entry (exqlTierResidual.ts
 * whereOrResidual), its legs prepared exactly as the hot SQL prepares them
 * (normalizeSecLogFilter; IOC and computed legs left to the pipes), and each
 * historical row gets the hot tier's OR-of-ANDs. A leg the row cannot answer —
 * a column the historical tiers do not store, a document the row does not
 * carry — is never guessed: if the OR hangs on it the row is refused, counted,
 * and the plan says which fields and marks the answer incomplete.
 *
 * Sections:
 *   1. DB-free — the three-valued OR, the refusal accounting and the plan note,
 *      and the executor wiring.
 *   2. The real fan-out — the same event shapes hot (security_logs), cold (a
 *      real Parquet object) and ClickHouse (client enabled against a closed
 *      port, queryLogs answered by a stand-in): exact IDs per tier against the
 *      hot SQL as ground truth, totals, `head`, `tail` and offset paging across
 *      mixed hot/historical rows, and the refusal of an unanswerable leg.
 *
 * NOT exercised: a real ClickHouse server (the stand-in returns rows; asserted
 * below that no OR leg is pushed to it, so what it returns is what ClickHouse
 * would).
 *
 * Run: npx tsx tests/a-where-or-holds-on-every-tier.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
process.env.CLICKHOUSE_URL = "http://127.0.0.1:59992";
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-where-or-gate-"));
process.env.COLD_STORAGE_PATH = COLD;
// Decided before the engine import below, which needs some URL to load
// (server/db.ts refuses without one; the DB-free half never connects).
const LIVE = requireLiveDb("the where-OR tier fan-out");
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
const { filterTierRows, noteDocumentRefusals } = eng;
const { whereOrResidual, whereOrVerdict, residualLegs, WHERE_OR_RESIDUAL } = await import("../server/exqlTierResidual");

console.log("\n── 1. the OR on a historical row (no database) ──");
{
  const F = (field: string, operator: string, value: any) => ({ field, operator, value } as any);
  const OR = (...groups: any[][]) => whereOrResidual(groups, (f: any) => f);
  const rows = [
    { id: "deny443", action: "deny", port: 443, user: "alice" },
    { id: "allow22", action: "allow", port: 22, user: "root" },
    { id: "allow80", action: "allow", port: 80, user: "bob" },
  ];
  const run = (filters: any[]) => { const stats: any = { refusedNoDocument: 0 }; return { ids: sorted(filterTierRows(rows, filters, stats).map((r: any) => r.id)), stats }; };
  let r = run([OR([F("action", "=", "deny")], [F("port", "=", "22")])]);
  ok(r.ids === "allow22,deny443", `action=deny OR port=22 keeps exactly the two matching rows  [${r.ids}]`);
  r = run([OR([F("action", "=", "deny"), F("port", "=", "22")], [F("user", "=", "bob")])]);
  ok(r.ids === "allow80", `(action=deny AND port=22) OR user=bob — groups AND inside, OR across  [${r.ids}]`);
  r = run([F("action", "=", "allow"), OR([F("port", "=", "22")], [F("port", "=", "80")])]);
  ok(r.ids === "allow22,allow80", `an OR ANDs with the other residuals  [${r.ids}]`);
  r = run([OR([F("aiPriorityScore", ">", "0.5")], [F("port", "=", "22")])]);
  ok(r.ids === "allow22" && r.stats.refusedUnevaluated === 2 && sorted(r.stats.unevaluatedFields) === "aiPriorityScore",
    `a leg on a field historical rows do not carry is never guessed: the row the OR hangs on is refused and counted  [${r.ids}; refused ${r.stats.refusedUnevaluated} on ${[...(r.stats.unevaluatedFields ?? [])]}]`);
  r = run([OR([F("np.process.name", "=", "cmd.exe")], [F("port", "=", "22")])]);
  ok(r.ids === "allow22" && r.stats.refusedNoDocument === 2, `a document leg on a row with no document: refused and counted as a document refusal  [${r.ids}; ${r.stats.refusedNoDocument}]`);
  ok(sorted(filterTierRows([{ id: "d", port: 1, normalizedPayload: { process: { name: "CMD.EXE" } } }], [OR([F("np.process.name", "=", "cmd.exe")], [F("port", "=", "22")])]).map((x: any) => x.id)) === "d",
    "…and evaluated with the document semantics when the row has one");
  ok(run([OR()]).ids === "allow22,allow80,deny443", "an OR with no group left (every leg left to the pipes) is no condition, as in SQL");
  const undecided: string[] = [];
  ok(whereOrVerdict({}, OR([F("x", "=", "1")], [F("y", "=", "2")]), () => null, undecided) === null && sorted(undecided) === "x,y", "the verdict is three-valued: undecided names the legs it hung on");
  ok(whereOrVerdict({}, OR([F("x", "=", "1")], [F("y", "=", "2")]), (_r: any, f: any) => (f.field === "y" ? true : null), []) === true, "…and one group that holds decides the OR");
  ok(sorted(residualLegs([F("a", "=", 1), OR([F("np.b", "=", 1)], [F("c", "=", 1)])]).map((f: any) => f.field)) === "a,c,np.b", "residualLegs exposes the legs (the document is fetched for a document leg)");

  const plan: any = { tiers: ["hot_warm", "cold_parquet"], reason: "long range", perTier: [] };
  noteDocumentRefusals(plan, { refusedNoDocument: 0, refusedUnevaluated: 2, unevaluatedFields: new Set(["aiPriorityScore"]) }, []);
  ok(plan.incomplete === true && /2 historical rows matched no alternative of a `where … OR …`.*aiPriorityScore/.test(plan.reason),
    `the plan names the count and the fields, and the answer is incomplete  [${plan.reason}]`);

  const src = read("server/exqlEngine.ts");
  ok(/\.\.\.parsed\.pipes\.filter\(p => p\.type === "where_or"\)\.map\(p => whereOrResidual\(/.test(src), "the residual list carries every `where … OR …` pipe");
  ok(/const n = normalizeSecLogFilter\(f\);\s*return !IOC_VIRTUAL_FIELDS\.has\(n\.field\) && \(SECURITY_LOG_DB_FIELDS\.has\(n\.field\) \|\| \/\^\(\?:np\|rp\)\\\.\/\.test\(n\.field\)\) \? n : null;/.test(src)
    // Q05 (Assessment 110): the hot SQL pushes the OR only when EVERY leg is such a predicate.
    && /const pushable = legs\.every\(g => g\.every\(f => !IOC_VIRTUAL_FIELDS\.has\(f\.field\) && !computedFieldNames\.has\(f\.field\)\s*&& \(SECURITY_LOG_DB_FIELDS\.has\(f\.field\) \|\| f\.field\.startsWith\("np\."\) \|\| f\.field\.startsWith\("rp\."\)\)\)\);/.test(src),
    "…its legs prepared as the hot SQL prepares its own (same normalization, same legs left to the pipes)");
  ok(/const tierDocumentFilters = documentTierFilters\(residualLegs\(tierResidualFilters\)\);/.test(src), "a document leg inside an OR asks the tiers for the document");
  ok(/\.\.\.\[\.\.\.parsed\.filters, \.\.\.parsed\.pipes\.filter\(p => p\.type === "where"\)\.map\(p => p\.args as unknown as Filter\)\]\.map\(normalizeSecLogFilter\),/.test(src),
    "the base filters and AND `where` pipes are normalized for the historical tiers as the SQL normalizes them");
  ok(WHERE_OR_RESIDUAL === "_where_or" && !/where_or` \(OR\) can't be expressed/.test(src), "the old 'stays unhandled' carve-out is gone");
  ok(read(".github/workflows/ci.yml").includes("tests/a-where-or-holds-on-every-tier.test.ts"), "wired into ci.yml");
}

if (!LIVE) {
  console.log(`\n  where OR holds on every tier: ${passed} passed, ${failed} failed (database half skipped)`);
  fs.rmSync(COLD, { recursive: true, force: true });
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `where-or-gate-${randomUUID().slice(0, 8)}`;

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [TENANT, "where-or gate", `${TENANT}@example.test`]);
  type Shape = { action: string; port: number; user: string; level: string; doc?: any; aiPriorityScore?: number };
  const SHAPES: Record<string, Shape> = {
    deny443: { action: "deny", port: 443, user: "alice", level: "warn", aiPriorityScore: 0.9 },
    allow22: { action: "allow", port: 22, user: "root", level: "info" },
    allow80: { action: "allow", port: 80, user: "bob", level: "error" },
    cmd: { action: "allow", port: 8080, user: "carol", level: "info", doc: { process: { name: "cmd.exe" } } },
    plain: { action: "allow", port: 9090, user: "dave", level: "info" },
  };
  const names = Object.keys(SHAPES);
  const now = Date.now();
  for (const [k, name] of names.entries()) {
    const s = SHAPES[name];
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, action, port, "user", normalized_payload, ai_priority_score)
       VALUES ($1,$2,$3,'where-or-gate',$4,'network',$5,$6,$7,$8,$9,$10)`,
      [`${TENANT}-hot-${name}`, TENANT, new Date(now - k * 60_000).toISOString(), s.level, `hot ${name}`, s.action, s.port, s.user, s.doc ? JSON.stringify(s.doc) : null, s.aiPriorityScore ?? null],
    );
  }
  const { writeParquet } = await import("../server/parquetColdWriter");
  const t0 = now - 60 * 864e5;
  const coldRows = names.map((name, k) => {
    const s = SHAPES[name];
    return { id: `${TENANT}-cold-${name}`, tenantId: TENANT, timestamp: new Date(t0 - k * 60_000), source: "where-or-gate", level: s.level, category: "network",
      message: `cold ${name}`, action: s.action, port: s.port, user: s.user, normalizedPayload: s.doc };
  });
  const key = `where-or-gate/${TENANT}.parquet`;
  fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
  await writeParquet(coldRows as any, { outputPath: path.join(COLD, key), compression: "UNCOMPRESSED" });
  await pool.query(
    `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
     VALUES ($1,$2,'cold','local','local',$3,$4,$5,$4,'parquet','none',$6,false)`,
    [TENANT, key, coldRows.length, coldRows[coldRows.length - 1].timestamp.toISOString(), coldRows[0].timestamp.toISOString(), fs.statSync(path.join(COLD, key)).size],
  );
  const chRows = names.map((name, k) => {
    const s = SHAPES[name];
    return { id: `${TENANT}-ch-${name}`, timestamp: new Date(now - 20 * 864e5 - k * 60_000).toISOString(), tenant_id: TENANT, source: "where-or-gate", level: s.level,
      category: "network", message: `ch ${name}`, action: s.action, port: s.port, user: s.user, protocol: "", source_ip: "", dest_ip: "",
      normalized_payload: s.doc ? JSON.stringify(s.doc) : "" };
  });

  const { executeExQL } = await import("../server/exqlEngine");
  const { clickhouse } = await import("../server/clickhouseClient") as any;
  const tierOf = (id: string) => id.slice(TENANT.length + 1).split("-")[0];
  const shapeOf = (id: string) => id.split("-").pop()!;
  const shapesOf = (rows: any[], tier: string) => sorted(rows.filter((r) => tierOf(String(r.id)) === tier).map((r) => shapeOf(String(r.id))));
  const B = "logs source=where-or-gate last 95d";
  let currentQuery = "";
  const exec = (q: string, offset = 0): Promise<any> => { currentQuery = q; return executeExQL(q, TENANT, offset); };

  // [query suffix, expected shapes on every tier, expected shapes on the historical tier when it differs]
  const QUERIES: Array<[string, string, string?]> = [
    ["| where action=deny OR port=22", "allow22,deny443"],
    ["| where (action=deny AND port=443) OR user=root", "allow22,deny443"],
    ["| where action=deny AND port=22 OR user=bob", "allow80"],
    ["| where severity=high OR port=22", "allow22,allow80"],
    ["| where process.name=cmd.exe OR port=22", "allow22,cmd"],
    ["| where aiPriorityScore > 0.5 OR port=22", "allow22,deny443", "allow22"],
    // Found writing this gate: the AND residuals were not normalized either —
    // `severity=high` is level=error in the SQL and was skipped on these tiers.
    ["| where severity=high", "allow80"],
    ["| where level=high", "allow80"],
    // …and what is pushed to ClickHouse is pushed as the column holds it
    // (its `=` is exact; the hot SQL lower-cases these enum columns).
    ["| where action=DENY", "deny443"],
  ];
  const tiersRun = async (label: string, tier: "cold" | "ch") => {
    for (const [q, want, wantHist] of QUERIES) {
      const r: any = await exec(`${B} ${q}`);
      const hot = shapesOf(r.rows, "hot"), hist = shapesOf(r.rows, tier);
      ok(r.success && hot === want, `${label} \`${q}\`: the hot tier (ground truth, SQL) returns [${hot}]  (expected [${want}])`);
      ok(hist === (wantHist ?? want), `${label} \`${q}\`: the historical tier returns [${hist}]  (expected [${wantHist ?? want}])`);
      ok(r.totalCount === r.rows.length, `${label} \`${q}\`: the total counts exactly the rows (${r.totalCount} / ${r.rows.length})`);
      if (wantHist) {
        ok(r.plan?.incomplete === true && /could not be evaluated against aiPriorityScore/.test(r.plan?.reason ?? ""),
          `${label} \`${q}\`: the rows the OR could not decide are refused, counted, and the plan says so  [${r.plan?.reason}]`);
      } else if (q.includes("process.name")) {
        ok(/carried no normalized document and could not be evaluated against process\.name/.test(r.plan?.reason ?? ""),
          `${label} \`${q}\`: historical rows without a document are refused and named in the plan, as for an AND document predicate`);
      } else {
        ok(!r.plan?.incomplete, `${label} \`${q}\`: an OR every row can answer leaves the plan complete`);
      }
    }
    // The base shortcut too: `severity:high` parses to a `severity` filter the
    // historical tiers skipped, so every severity of the older window came back.
    const sev = await exec(`logs source=where-or-gate severity:high last 95d`);
    ok(shapesOf(sev.rows, "hot") === "allow80" && shapesOf(sev.rows, tier) === "allow80",
      `${label} \`severity:high\`: hot [${shapesOf(sev.rows, "hot")}] = historical [${shapesOf(sev.rows, tier)}] = [allow80]`);
    // Mixed hot/historical: head, tail and offset paging over the merged, filtered rows.
    const all = await exec(`${B} | where action=deny OR port=22`);
    const order = all.rows.map((x: any) => String(x.id));
    ok(order.length === 4 && order.slice(0, 2).every((id: string) => tierOf(id) === "hot") && order.slice(2).every((id: string) => tierOf(id) === tier),
      `${label}: four matches, newest first — the two hot, then the two historical  [${order.map((id: string) => `${tierOf(id)}-${shapeOf(id)}`)}]`);
    const page2 = await exec(`${B} | where action=deny OR port=22`, 2);
    ok(page2.rows.map((x: any) => String(x.id)).join() === order.slice(2).join() && page2.totalCount === 4,
      `${label}: offset 2 is the two historical matches, total 4  [${page2.rows.map((x: any) => x.id)}; ${page2.totalCount}]`);
    // A small head/tail reads only that many historical rows BEFORE the residual
    // pass (a pre-existing fetch-then-filter limit, not changed here): exact when
    // those rows hold the matches, otherwise the plan must say the answer is short.
    // What can never happen again is an unfiltered row in the answer.
    const ORDERED: Array<[string, string[], "exact" | "flagged"]> = [
      ["| head 3", order.slice(0, 3), tier === "ch" ? "exact" : "flagged"],
      ["| tail 1", order.slice(3), "flagged"],
    ];
    for (const [suffix, exactIds, expect] of ORDERED) {
      const r = await exec(`${B} | where action=deny OR port=22 ${suffix}`);
      const ids = r.rows.map((x: any) => String(x.id));
      ok(r.rows.length > 0 && ids.every((id: string) => ["deny443", "allow22"].includes(shapeOf(id))),
        `${label} \`${suffix}\`: every row satisfies the OR — no unfiltered historical row  [${ids.map((id: string) => `${tierOf(id)}-${shapeOf(id)}`)}]`);
      const exact = ids.join() === exactIds.join();
      const flagged = r.plan?.incomplete === true && r.plan?.totalCountIsLowerBound === true;
      ok(expect === "exact" ? exact : (exact || flagged),
        `${label} \`${suffix}\`: ${exact ? "the exact answer" : "not the exact answer, and the plan says so (incomplete, lower bound)"}  [expected ${expect}; plan: ${r.plan?.reason}]`);
    }
  };

  console.log("\n── 2a. cold archive (ClickHouse off) ──");
  const realEnabled = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(clickhouse), "isEnabled")!;
  Object.defineProperty(clickhouse, "isEnabled", { get: () => false, configurable: true });
  await tiersRun("cold", "cold");

  console.log("\n── 2b. ClickHouse (enabled; queryLogs answered by a stand-in) ──");
  Object.defineProperty(clickhouse, "isEnabled", { get: realEnabled.get!.bind(clickhouse), configurable: true });
  const calls: any[] = [];
  const realQueryLogs = clickhouse.queryLogs;
  clickhouse.queryLogs = async (opts: any) => {
    calls.push({ q: currentQuery, opts });
    // What ClickHouse would return (server/clickhouseClient.ts queryLogs): every
    // pushed predicate as its exact `column = value`, in the asked order, up to
    // the asked limit, the document only on demand.
    const EQ = ["source", "level", "action", "protocol", "user", "category"];
    const rows = chRows.filter((r: any) => EQ.every((c) => opts[c] == null || r[c] === opts[c]) && (opts.port == null || r.port === opts.port))
      .sort((a, b) => (opts.orderDir === "ASC" ? 1 : -1) * (Date.parse(a.timestamp) - Date.parse(b.timestamp)))
      .slice(0, opts.limit ?? 1000)
      .map((r) => ({ ...r, normalized_payload: opts.withNormalized ? r.normalized_payload : undefined }));
    return { rows, total: rows.length, totalIsLowerBound: false };
  };
  try {
    await tiersRun("ClickHouse", "ch");
    const orCalls = calls.filter((c) => / OR /.test(c.q));
    const pushedFromOr = orCalls.filter(({ opts: o }) => o.action != null || o.port != null || o.user != null || o.level != null || o.customFields != null);
    ok(orCalls.length > 0 && pushedFromOr.length === 0, `no OR leg is pushed to ClickHouse as an AND predicate (${orCalls.length} OR reads, ${pushedFromOr.length} with a leg pushed)`);
    const lvl = calls.find((c) => /\| where level=high$/.test(c.q));
    ok(lvl?.opts.level === "error", `an AND \`where level=high\` is pushed as the value the column holds, "error" — "high" matched nothing in ClickHouse  [pushed ${JSON.stringify(lvl?.opts.level)}]`);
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

console.log(`\n=== where OR holds on every tier: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0); // the engine import holds timers open

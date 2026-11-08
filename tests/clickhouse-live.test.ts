/**
 * Live ClickHouse tier tests — run against a REAL ClickHouse endpoint.
 *
 * Gated on CLICKHOUSE_URL. In CI that variable is set by the clickhouse-schema
 * job, which runs a real ClickHouse 24.3 with the repo's own config.d and
 * users.d and clickhouse/001_init.sql applied, and a run there without it
 * fails rather than skipping — see the guard below for why that matters. To
 * run locally without a clickhouse-server binary use the embedded-engine dev
 * server (real ClickHouse compiled as a library, real MergeTree on disk):
 *
 *   pip install chdb && python3 tools/ch-dev-server.py &
 *   CLICKHOUSE_URL=http://127.0.0.1:8123 npx tsx tests/clickhouse-live.test.ts
 *
 * These tests exist because the CH tier's three timezone/format defects
 * (ISO-Z inserts rejected by date_time_input_format=basic; ISO-Z typed params
 * rejected by the strict DateTime64 cast; naive read-back strings parsed in
 * the local zone) were ALL invisible to unit tests and only surfaced against
 * a real engine.
 */

const CH_URL = process.env.CLICKHOUSE_URL;
if (!CH_URL) {
  // A skip that exits 0 reads as a pass, and that is how this suite stayed
  // green for months without executing: the only lane that selected it
  // (unwired-gates) sets no CLICKHOUSE_URL, and ci.yml said so in a comment —
  // "The ClickHouse suites skip themselves". 19 assertions over the at-scale
  // event store, reported green, never run. It is now named by the
  // clickhouse-schema job, which has a real ClickHouse 24.3 with the repo's
  // own configs and schema. If that wiring is ever dropped, CI fails here
  // instead of the lane going quietly green; locally a skip is still a skip,
  // and `npm run ch:dev` (chdb, no Docker) gives you an engine to run against.
  const inCi = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
  if (inCi) {
    console.error("NOT VERIFIED: CLICKHOUSE_URL is not set in CI — the ClickHouse live suite did not run.");
    console.error("  Point it at the job's ClickHouse, or take this suite out of CI deliberately.");
    process.exit(1);
  }
  console.log("SKIP: CLICKHOUSE_URL not set — the ClickHouse live suite not run (npm run ch:dev starts one)");
  process.exit(0);
}

import { clickhouse, CH_RAW_TTL_DAYS } from "../server/clickhouseClient";

// Fixture times are relative to now. They were fixed July 2026 dates, and the
// table's raw-log TTL (CH_RAW_TTL_DAYS, 90 days) passed them on 2026-10-18.
// From then on CI's fresh ClickHouse dropped the rows in a TTLDeleteMerge
// within a second of the insert and every read came back empty (system.part_log:
// NewPart 3 rows, then TTLDeleteMerge 0 rows). Anchoring on a UTC midnight ten
// days back keeps the same shape: a millisecond-exact time that morning, the
// next midnight, and a delete cutoff between them.
const DAY = 86_400_000, HOUR = 3_600_000;
const DAY0 = Math.floor((Date.now() - 10 * DAY) / DAY) * DAY;
const at = (offsetMs: number) => new Date(DAY0 + offsetMs);

let passed = 0;
let failed = 0;
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; console.log(`  PASS  ${name}`); }
  else { failed++; console.log(`  FAIL  ${name}${detail ? ` — ${detail}` : ""}`); }
}

async function main() {
  const tenant = `t-chlive-${Date.now()}`;
  const otherTenant = `${tenant}-other`;

  check("client enabled with CLICKHOUSE_URL", clickhouse.isEnabled);
  check("ping", await clickhouse.ping());

  // Idempotent schema init (twice — second run must not throw)
  await clickhouse.initSchema();
  await clickhouse.initSchema();
  check("initSchema idempotent", true);

  // ── Insert with ISO-8601 Z timestamps (the historical failure mode) ──────
  const id1 = "deadbeef-1111-4222-8333-444455556666";
  const t1 = at(11 * HOUR + 22 * 60_000 + 33_789);   // that morning, 11:22:33.789
  const t2 = at(DAY);                                  // the next midnight
  check("the fixtures sit inside the raw-log TTL, so ClickHouse keeps them",
    Date.now() - t1.getTime() < (CH_RAW_TTL_DAYS - 7) * DAY, `t1=${t1.toISOString()}, TTL ${CH_RAW_TTL_DAYS} days`);
  await clickhouse.insertLogs([
    { id: id1, tenant_id: tenant, timestamp: t1, source: "chlive-fw", level: "error", category: "network", message: "CHLIVE Failed password for root from 10.0.0.1", source_ip: "10.0.0.1", dest_ip: "10.0.0.2", port: 22, protocol: "tcp", user: "root", parser_used: "auth", raw_line: "raw1" },
    { tenant_id: tenant, timestamp: t2, source: "chlive-fw", level: "info", category: "network", message: "CHLIVE connection allowed", source_ip: "10.0.0.3", parser_used: "leef" },
    { tenant_id: otherTenant, timestamp: t2, source: "chlive-x", level: "info", category: "network", message: "CHLIVE other tenant row", parser_used: "raw" },
  ]);
  // This used to be check(…, true): it could not fail, and when the TTL started
  // eating the rows it still printed PASS while everything after it failed.
  const landed = await (clickhouse as any)["client"].query({
    query: "SELECT tenant_id = {t:String} AS mine, count() AS n FROM security_logs WHERE tenant_id IN ({t:String}, {o:String}) GROUP BY mine ORDER BY mine DESC",
    query_params: { t: tenant, o: otherTenant }, format: "JSONEachRow",
  }).then((r: any) => r.json()) as Array<{ mine: number; n: string | number }>;
  check("insertLogs with ISO-Z timestamps: all three rows are in the table",
    landed.length === 2 && Number(landed[0].n) === 2 && Number(landed[1].n) === 1, JSON.stringify(landed));

  // ── Read-back: exact millisecond round-trip, ISO-8601 UTC shape ──────────
  const q = await clickhouse.queryLogs({ tenantId: tenant, since: at(-19 * DAY), search: "failed password", limit: 10 });
  check("search push-down (case-insensitive substring)", q.total === 1, `total=${q.total}`);
  const row = q.rows[0] ?? {};
  check("timestamp round-trips to exact ms UTC", row.timestamp === t1.toISOString(), `got ${row.timestamp}`);
  check("row carries parsed fields", row.source_ip === "10.0.0.1" && row.user === "root" && row.parser_used === "auth");
  check("row id preserved (enrichment target)", row.id === id1, `got ${row.id}`);

  // Time bound actually constrains (param cast path)
  const qBound = await clickhouse.queryLogs({ tenantId: tenant, since: at(23 * HOUR), limit: 10 });
  check("since bound excludes older rows", qBound.total === 1, `total=${qBound.total}`);

  // ── Counts ────────────────────────────────────────────────────────────────
  check("countTotal", (await clickhouse.countTotal({ tenantId: tenant })) === 2);
  const by = await clickhouse.countBy({ tenantId: tenant, groupColumn: "source" });
  check("countBy source", by.length === 1 && by[0].grp === "chlive-fw" && by[0].cnt === 2, JSON.stringify(by));

  // ── Tenant isolation ─────────────────────────────────────────────────────
  check("tenant isolation on read", (await clickhouse.queryLogs({ tenantId: otherTenant, limit: 10 })).total === 1);

  // ── AI enrichment mutation: tenant-scoped, id-targeted ───────────────────
  await clickhouse.updateAIEnrichment([id1], { ai_threat_score: 91, ai_category: "brute_force", ai_mitre_technique: "T1110", ai_confidence: 0.95, ai_action: "alert" }, "WRONG-TENANT");
  await new Promise(r => setTimeout(r, 1200));
  let after = await clickhouse.queryLogs({ tenantId: tenant, search: "failed password", limit: 10 });
  check("mutation with wrong tenant is a no-op", (after.rows[0]?.ai_category ?? "") === "", `got ${after.rows[0]?.ai_category}`);

  await clickhouse.updateAIEnrichment([id1], { ai_threat_score: 91, ai_category: "brute_force", ai_mitre_technique: "T1110", ai_confidence: 0.95, ai_action: "alert" }, tenant);
  await new Promise(r => setTimeout(r, 1500));
  after = await clickhouse.queryLogs({ tenantId: tenant, search: "failed password", limit: 10 });
  check("mutation with right tenant applies", after.rows[0]?.ai_category === "brute_force" && Number(after.rows[0]?.ai_threat_score) === 91, JSON.stringify({ cat: after.rows[0]?.ai_category, score: after.rows[0]?.ai_threat_score }));

  const summary = await clickhouse.getThreatSummary(tenant, at(-19 * DAY));
  check("threat summary sees enrichment", summary.some((s: any) => s.ai_category === "brute_force" && s.mitre_technique === "T1110"), JSON.stringify(summary));

  // ── Pivot projections (Round 290): present, and provably harmless ────────
  // The planner picks a projection only when it wins (verified at 300k-row
  // scale: the source_ip pivot → binary search, 5/36 granules); at any scale the
  // row SET must be identical with projections force-disabled.
  const ddl = await (clickhouse as any)["client"].query({ query: "SHOW CREATE TABLE security_logs", format: "TSVRaw" }).then((r: any) => r.text());
  check("pivot projection in DDL", ddl.includes("proj_by_source_ip") && !ddl.includes("proj_by_user"));
  const eq = async (settings: string) => (await (clickhouse as any)["client"].query({
    query: `SELECT id, user, source_ip FROM security_logs WHERE tenant_id = {t:String} AND user = 'root' ORDER BY id SETTINGS ${settings}`,
    query_params: { t: tenant }, format: "JSONEachRow",
  }).then((r: any) => r.json())) as any[];
  const projOn = await eq("optimize_use_projections=1");
  const projOff = await eq("optimize_use_projections=0");
  check("projection results identical to full scan", JSON.stringify(projOn) === JSON.stringify(projOff));

  // ── Retention delete: cutoff semantics, tenant-scoped ────────────────────
  await clickhouse.deleteLogsOlderThan(tenant, at(12 * HOUR));
  await new Promise(r => setTimeout(r, 1500));
  const kept = await clickhouse.queryLogs({ tenantId: tenant, limit: 10 });
  check("retention delete removes only rows older than cutoff", kept.total === 1 && kept.rows[0]?.message === "CHLIVE connection allowed", JSON.stringify(kept.rows.map((r: any) => r.message)));
  check("retention delete never touches other tenants", (await clickhouse.queryLogs({ tenantId: otherTenant, limit: 10 })).total === 1);

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch(e => { console.error("SUITE ERROR:", e?.message ?? e); process.exit(1); });

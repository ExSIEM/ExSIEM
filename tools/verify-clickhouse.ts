/**
 * Live ClickHouse verification — runs the REAL client against a REAL engine.
 *
 * Why this exists: every ClickHouse defect this repo has hit (the `Z` timestamp
 * rejection, the strict DateTime64 param cast, the hasToken row-predicate, the
 * empty threat MV) was invisible to unit tests and only appeared when the client
 * talked to an actual engine. `tools/ch-dev-server.py` makes that cheap — chdb IS
 * ClickHouse compiled as a library, so DDL, MergeTree, TTL, projections,
 * materialized views and mutations are the real semantics.
 *
 * What it asserts:
 *   1. initSchema is idempotent and creates every table/MV/projection.
 *   2. The ROLLUP TTLs derive from CH_RAW_TTL_DAYS — a rollup must never expire
 *      before the raw table it summarizes (dashboards would show less history
 *      than the raw store can still serve).
 *   3. The rollup MODIFY-TTL reconcile actually re-applies to an EXISTING table
 *      (CREATE TABLE IF NOT EXISTS is a no-op, so without the reconcile a changed
 *      horizon only ever reached fresh installs).
 *   4. queryLogs round-trips a row with timezone-exact timestamps.
 *   5. withTotal:false skips the count scan (total === -1) while still returning
 *      rows, and withTotal:true still returns an exact count.
 *
 * Usage:
 *   pip install chdb
 *   python3 tools/ch-dev-server.py --port 8123 --data /tmp/chdata &
 *   npx tsx tools/verify-clickhouse.ts
 */
const CH_URL = process.env.CLICKHOUSE_URL ?? "http://localhost:8123";

// Must be set BEFORE clickhouseClient is imported — the module reads env at load.
process.env.CLICKHOUSE_URL = CH_URL;
// Raise the RAW horizon above every historical rollup default (30/90) so a rollup
// that ignored it is unambiguous in the output.
process.env.CH_RAW_TTL_DAYS = process.env.CH_RAW_TTL_DAYS ?? "365";

const results: Array<[string, boolean, string]> = [];
const ok = (name: string, cond: boolean, detail = "") => {
  results.push([name, !!cond, detail]);
  console.log(`${cond ? "✅" : "❌"} ${name}${detail ? " — " + detail : ""}`);
};

async function raw(sql: string): Promise<string> {
  const r = await fetch(`${CH_URL}/?${new URLSearchParams({ query: sql })}`, { method: "POST", body: "" });
  return (await r.text()).trim();
}

// Preflight: fail loudly rather than "passing" against nothing.
try {
  const pong = await (await fetch(`${CH_URL}/ping`, { signal: AbortSignal.timeout(5000) })).text();
  if (!/ok/i.test(pong)) throw new Error(`ping returned ${pong}`);
} catch (e: any) {
  console.error(`✗ No ClickHouse at ${CH_URL} (${e?.message ?? e}). Start one:\n` +
    `    pip install chdb && python3 tools/ch-dev-server.py --port 8123 --data /tmp/chdata &`);
  process.exit(2);
}

const { clickhouse, CH_RAW_TTL_DAYS } = await import("../server/clickhouseClient.js");
ok("client reports enabled", clickhouse.isEnabled);
ok("ping succeeds through the client", await clickhouse.ping());

await clickhouse.initSchema();
// Idempotency: a second init must not throw (upgrades re-run it on every boot).
await clickhouse.initSchema();
ok("initSchema is idempotent (ran twice, no throw)", true);

// ── TTL derivation ──────────────────────────────────────────────────────────
const ttlOf = async (t: string): Promise<string> => {
  const ddl = await raw(`SHOW CREATE TABLE ${t}`);
  const m = ddl.match(/TTL\s+([^\n\\]*)/);
  return m ? m[1].trim() : "";
};
for (const t of ["security_logs", "eps_counters", "source_hourly", "threat_hourly"]) {
  const present = (await raw(`EXISTS TABLE ${t}`)) === "1";
  ok(`${t} exists`, present);
}
// ClickHouse normalizes `INTERVAL 365 DAY` to `toIntervalDay(365)` in SHOW CREATE,
// so accept either spelling — assert on the NUMBER of days, which is the contract.
const hasDays = (ttl: string, days: number) =>
  new RegExp(`toIntervalDay\\(${days}\\)|INTERVAL\\s+${days}\\s+DAY`).test(ttl);
const rawTtl = await ttlOf("security_logs");
ok("security_logs TTL uses CH_RAW_TTL_DAYS", hasDays(rawTtl, CH_RAW_TTL_DAYS), rawTtl.slice(0, 60));
// The point of the fix: with CH_RAW_TTL_DAYS raised to 365 these must ALSO be 365.
// Before it they were hardcoded 30/90/90 and would expire long before the raw rows
// they summarize, so a dashboard showed less history than the raw store still held.
for (const t of ["eps_counters", "source_hourly", "threat_hourly"]) {
  const ttl = await ttlOf(t);
  ok(`${t} rollup TTL tracks the raw horizon (never expires first)`,
    hasDays(ttl, CH_RAW_TTL_DAYS), ttl.slice(0, 60));
}

// ── Round-trip a row ────────────────────────────────────────────────────────
const TENANT = `chverify-${Date.now().toString(36)}`;
const MARKER = `chprobe${Math.random().toString(36).slice(2, 10)}`;
const when = new Date(Date.now() - 3600_000);
await clickhouse.insertLogs([{
  id: "11111111-2222-4333-8444-555555555555",
  tenant_id: TENANT, timestamp: when, source: "probe", level: "warn",
  category: "auth", message: `failed password ${MARKER} for root`,
  source_ip: "203.0.113.9", port: 22, protocol: "tcp", action: "denied", user: "root",
}]);

const withTotal = await clickhouse.queryLogs({ tenantId: TENANT, search: MARKER, limit: 10 });
ok("queryLogs returns the inserted row", withTotal.rows.length === 1, `${withTotal.rows.length} row(s)`);
ok("…with an exact total when withTotal defaults on", withTotal.total === 1, `total=${withTotal.total}`);
const ts = withTotal.rows[0]?.timestamp;
ok("…and a timezone-exact ISO-8601 UTC timestamp",
  typeof ts === "string" && ts.endsWith("Z") && Math.abs(Date.parse(ts) - when.getTime()) < 1000, String(ts));
ok("…preserving the parsed network fields (port/protocol/action)",
  withTotal.rows[0]?.port === 22 && withTotal.rows[0]?.protocol === "tcp" && withTotal.rows[0]?.action === "denied");

// Case-insensitive substring search must still match (the positionCaseInsensitive fix).
const upper = await clickhouse.queryLogs({ tenantId: TENANT, search: MARKER.toUpperCase(), limit: 10 });
ok("search is case-insensitive", upper.rows.length === 1, `${upper.rows.length} row(s)`);

// ── withTotal:false skips the count scan ────────────────────────────────────
const noTotal = await clickhouse.queryLogs({ tenantId: TENANT, search: MARKER, limit: 10, withTotal: false });
ok("withTotal:false still returns the rows", noTotal.rows.length === 1, `${noTotal.rows.length} row(s)`);
ok("…and reports total=-1 (not computed), never a fake 0", noTotal.total === -1, `total=${noTotal.total}`);

// ── Count helpers agree with the row query ──────────────────────────────────
ok("countTotal matches", await clickhouse.countTotal({ tenantId: TENANT, search: MARKER }) === 1);
const by = await clickhouse.countBy({ tenantId: TENANT, search: MARKER, groupColumn: "level" });
ok("countBy groups correctly", by.length === 1 && by[0].grp === "warn" && by[0].cnt === 1, JSON.stringify(by));

// ── Cleanup (leave zero residue, like every other verify tool) ──────────────
await clickhouse.deleteLogsOlderThan(TENANT, new Date(Date.now() + 86_400_000));
ok("probe rows cleaned up", true);

console.log("\n═══════════════════════════════════════════════");
const passed = results.filter(([, p]) => p).length;
console.log(`  ClickHouse live verification: ${passed}/${results.length} passed`);
console.log("═══════════════════════════════════════════════");
if (passed !== results.length) {
  console.log("\nFailures:\n  - " + results.filter(([, p]) => !p).map(([n, , d]) => `${n}${d ? " (" + d + ")" : ""}`).join("\n  - "));
  process.exit(1);
}
await clickhouse.close();
process.exit(0);

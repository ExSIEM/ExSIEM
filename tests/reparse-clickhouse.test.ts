/**
 * Historical reparse over the ClickHouse tier (the at-scale event store).
 *
 * Same safety contract as the PG path — dry-run default, in-place by id, no
 * downgrade, tenant-scoped — proven against a real ClickHouse engine (embedded
 * 25.x via tools/ch-dev-server.py locally, the clickhouse-schema job's real
 * 24.3 server in CI). Without CLICKHOUSE_URL it skips locally and FAILS in CI,
 * so the wiring cannot quietly disappear again — see the guard below.
 */

const CH_URL = process.env.CLICKHOUSE_URL;
if (!CH_URL) {
  // A skip that exits 0 reads as a pass, and that is how this suite stayed
  // green for months without executing: the only lane that selected it
  // (unwired-gates) sets no CLICKHOUSE_URL, and ci.yml said so in a comment —
  // "The ClickHouse suites skip themselves". 15 assertions over the at-scale
  // event store, reported green, never run. It is now named by the
  // clickhouse-schema job, which has a real ClickHouse 24.3 with the repo's
  // own configs and schema. If that wiring is ever dropped, CI fails here
  // instead of the lane going quietly green; locally a skip is still a skip,
  // and `npm run ch:dev` (chdb, no Docker) gives you an engine to run against.
  const inCi = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
  if (inCi) {
    console.error("NOT VERIFIED: CLICKHOUSE_URL is not set in CI — the ClickHouse reparse suite did not run.");
    console.error("  Point it at the job's ClickHouse, or take this suite out of CI deliberately.");
    process.exit(1);
  }
  console.log("SKIP: CLICKHOUSE_URL not set — the ClickHouse reparse suite not run (npm run ch:dev starts one)");
  process.exit(0);
}

import { clickhouse } from "../server/clickhouseClient";
import { reparseClickHouse } from "../server/reparseEngine";

let passed = 0, failed = 0;
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; console.log(`  PASS  ${name}`); }
  else { failed++; console.log(`  FAIL  ${name}${detail ? ` — ${detail}` : ""}`); }
}

const RAW = "%ASA-6-302013: Built inbound TCP connection 11077 for outside:203.0.113.5/49722 (203.0.113.5/49722) to inside:10.1.1.5/443 (10.1.1.5/443)";

async function main() {
  await clickhouse.initSchema();
  const tenant = `ch-reparse-${Date.now()}`;
  const staleId = "aaaaaaaa-bbbb-4ccc-8ddd-000000000001";
  const goodId = "aaaaaaaa-bbbb-4ccc-8ddd-000000000002";

  // Relative to now: fixed July 2026 dates fell outside the raw-log TTL
  // (CH_RAW_TTL_DAYS, 90 days) on 2026-10-18, and a fresh ClickHouse drops
  // expired rows in a TTL merge right after the insert (see clickhouse-live).
  const t0 = Date.now() - 10 * 86_400_000;
  await clickhouse.insertLogs([
    // stale: raw text present, but stored as a generic parse with no fields
    { id: staleId, tenant_id: tenant, timestamp: new Date(t0), source: "asa-fw",
      level: "info", category: "syslog", message: RAW, raw_line: RAW, parser_used: "raw" },
    // already-good: a real vendor parse, but its raw text is now unrecognizable
    { id: goodId, tenant_id: tenant, timestamp: new Date(t0 + 60_000), source: "vendor",
      level: "warn", category: "firewall", message: "no-recognizable-format", raw_line: "no-recognizable-format",
      source_ip: "9.9.9.9", user: "keepme", parser_used: "forcepoint" },
  ]);
  await new Promise(r => setTimeout(r, 500));

  // ── Dry run: reports, writes nothing ─────────────────────────────────────────
  const dry = await reparseClickHouse(tenant, { apply: false });
  check("CH dry-run scans both rows", dry.scanned === 2, `scanned=${dry.scanned}`);
  check("CH dry-run flags the stale row", dry.changed >= 1, `changed=${dry.changed}`);
  check("CH dry-run parserAfter shows parseCiscoASASyslog", (dry.parserAfter["parseCiscoASASyslog"] ?? 0) >= 1, JSON.stringify(dry.parserAfter));
  check("CH dry-run is marked dryRun", dry.dryRun === true);
  const stillStale = await clickhouse.queryLogs({ tenantId: tenant, limit: 10 });
  const staleRow0 = stillStale.rows.find((r: any) => r.id === staleId);
  check("CH dry-run wrote NOTHING (source_ip still empty)", !staleRow0?.source_ip, `src=${staleRow0?.source_ip}`);

  // ── Apply: repairs the stale row in place ────────────────────────────────────
  const app = await reparseClickHouse(tenant, { apply: true });
  check("CH apply updated at least one row", app.applied >= 1, `applied=${app.applied}`);
  await new Promise(r => setTimeout(r, 1500)); // CH mutation is async
  const after = await clickhouse.queryLogs({ tenantId: tenant, limit: 10 });
  const fixed = after.rows.find((r: any) => r.id === staleId);
  check("CH stale row now has directional source IP", fixed?.source_ip === "203.0.113.5", `src=${fixed?.source_ip}`);
  check("CH stale row now has directional dest IP", fixed?.dest_ip === "10.1.1.5", `dst=${fixed?.dest_ip}`);
  check("CH stale row now has service port 443", Number(fixed?.port) === 443, `port=${fixed?.port}`);
  check("CH stale row parser stamped", fixed?.parser_used === "parseCiscoASASyslog", `parser=${fixed?.parser_used}`);
  check("CH stale row id preserved (in-place)", fixed?.id === staleId);

  // ── No-downgrade: the already-good row keeps its fields + parser ─────────────
  const good = after.rows.find((r: any) => r.id === goodId);
  check("CH well-parsed row NOT downgraded (source_ip kept)", good?.source_ip === "9.9.9.9", `src=${good?.source_ip}`);
  check("CH well-parsed row parser NOT overwritten", good?.parser_used === "forcepoint", `parser=${good?.parser_used}`);

  // ── Idempotent second apply ─────────────────────────────────────────────────
  const again = await reparseClickHouse(tenant, { apply: true });
  check("CH second apply idempotent (0 changed)", again.changed === 0, `changed=${again.changed}`);

  // ── Tenant isolation ────────────────────────────────────────────────────────
  const iso = await reparseClickHouse(`${tenant}-other`, { apply: true });
  check("CH other tenant scans zero of our rows", iso.scanned === 0, `scanned=${iso.scanned}`);

  await clickhouse.deleteLogsOlderThan(tenant, new Date(Date.now() + 86_400_000));   // every row of ours

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error("SUITE ERROR:", e?.message ?? e); process.exit(1); });

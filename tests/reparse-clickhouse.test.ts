/**
 * Historical reparse over the ClickHouse tier (the at-scale event store).
 *
 * Same safety contract as the PG path — dry-run default, in-place by id, no
 * downgrade, tenant-scoped — proven against a real ClickHouse engine (embedded
 * 25.x via tools/ch-dev-server.py). Self-skips without CLICKHOUSE_URL.
 */

const CH_URL = process.env.CLICKHOUSE_URL;
if (!CH_URL) { console.log("SKIP: CLICKHOUSE_URL not set — CH reparse suite not run"); process.exit(0); }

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

  await clickhouse.insertLogs([
    // stale: raw text present, but stored as a generic parse with no fields
    { id: staleId, tenant_id: tenant, timestamp: new Date("2026-07-20T10:00:00Z"), source: "asa-fw",
      level: "info", category: "syslog", message: RAW, raw_line: RAW, parser_used: "raw" },
    // already-good: a real vendor parse, but its raw text is now unrecognizable
    { id: goodId, tenant_id: tenant, timestamp: new Date("2026-07-20T10:01:00Z"), source: "vendor",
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

  await clickhouse.deleteLogsOlderThan(tenant, new Date("2030-01-01T00:00:00Z"));

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error("SUITE ERROR:", e?.message ?? e); process.exit(1); });

/**
 * Alert-stitching candidate lookups must drive from offenses, not scan alerts
 * (audit F-003 — the last release-blocker in the correlation hot path).
 *
 * The old shape in BOTH engines (alertStitchingEngine + realtimePipeline):
 *
 *   SELECT o.id FROM offenses o JOIN alerts a ON a.offense_id = o.id
 *   WHERE o.tenant_id = ? AND a.source_log_ids && ARRAY[?] ... LIMIT 1
 *
 * Postgres cannot estimate `text[] && text[]` selectivity, and under LIMIT 1
 * the mis-estimate makes a full seq scan of `alerts` look cheap — measured at
 * 139 ms per call at 600k alerts (vs 13 ms indexed), invoked up to 400×/min
 * INSIDE the advisory lock that serialises stitching (2.626.0 documented this
 * as tracked-not-fixed; the idx_alerts_offense_id release deliberately did not
 * claim to fix it).
 *
 * The new shape inverts the drive direction: enumerate the SMALL set of
 * recent open offenses (idx_offenses_tenant_status), and probe each via
 * EXISTS over idx_alerts_offense_id — the exact plan the 2.626.0 measurement
 * showed at 13 ms when forced. ORDER BY o.last_updated DESC also makes the
 * candidate pick deterministic (most recent) instead of planner-arbitrary.
 *
 * Behavioural (real Postgres: correctness + EXPLAIN has no alerts seq scan)
 * + source invariants (all four call sites — 2 per engine — use the new shape).
 *
 * Requires DATABASE_URL. Run:
 *   DATABASE_URL=... npx tsx tests/stitching-query-shape.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "b".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── Source invariants ────────────────────────────────────────────────────────
const stitching = readFileSync(join(root, "server/alertStitchingEngine.ts"), "utf8");
const pipeline = readFileSync(join(root, "server/realtimePipeline.ts"), "utf8");

console.log("source: the seq-scan-prone JOIN shape is gone from both engines");
for (const [name, src] of [["alertStitchingEngine", stitching], ["realtimePipeline", pipeline]] as const) {
  ok(!/JOIN alerts a ON a\.offense_id = o\.id[\s\S]{0,400}?source_log_ids &&/.test(src),
    `${name}: no offenses⋈alerts JOIN driven by source_log_ids && overlap`);
  ok(!/JOIN alerts a ON a\.offense_id = o\.id[\s\S]{0,400}?correlation_rule_id =/.test(src),
    `${name}: no offenses⋈alerts JOIN driven by correlation_rule_id`);
}

console.log("source: all four lookups use the offense-driven EXISTS shape");
const existsLog = /AND EXISTS \(SELECT 1 FROM alerts a WHERE a\.offense_id = o\.id\s*\n?\s*AND a\.source_log_ids &&/g;
const existsRule = /AND EXISTS \(SELECT 1 FROM alerts a WHERE a\.offense_id = o\.id\s*\n?\s*AND a\.correlation_rule_id =/g;
ok((stitching.match(existsLog) ?? []).length === 1, "alertStitchingEngine: source-log lookup uses EXISTS probe");
ok((stitching.match(existsRule) ?? []).length === 1, "alertStitchingEngine: correlation-rule lookup uses EXISTS probe");
ok((pipeline.match(existsLog) ?? []).length === 1, "realtimePipeline: source-log lookup uses EXISTS probe");
ok((pipeline.match(existsRule) ?? []).length === 1, "realtimePipeline: correlation-rule lookup uses EXISTS probe");
ok((stitching.match(/ORDER BY o\.last_updated DESC LIMIT 1/g) ?? []).length === 2,
  "alertStitchingEngine: both lookups pick the most-recent offense deterministically");

// ── Behavioural (real Postgres) ──────────────────────────────────────────────
async function main() {
  if (!process.env.DATABASE_URL) {
    console.log("\nDATABASE_URL not set — behavioural half skipped (source invariants above still gate).");
    report();
    return;
  }
  const { Client } = await import("pg");
  const client = new Client({ connectionString: process.env.DATABASE_URL });
  await client.connect();

  const T = "t-stitchshape-test";
  const cleanup = async () => {
    await client.query(`DELETE FROM alerts WHERE tenant_id = $1`, [T]);
    await client.query(`DELETE FROM offenses WHERE tenant_id = $1`, [T]);
    await client.query(`DELETE FROM tenants WHERE id = $1`, [T]);
  };

  try {
    await cleanup();
    await client.query(
      `INSERT INTO tenants (id, name, contact_email) VALUES ($1, 'stitch shape test', 'stitch@shape.test') ON CONFLICT (id) DO NOTHING`,
      [T],
    );

    // Two open offenses; the newer one also matches — the query must pick it.
    const oldOff = (await client.query(
      `INSERT INTO offenses (title, description, severity, status, source, category, tenant_id, created_by, last_updated)
       VALUES ('old', 'd', 'medium', 'open', 'test', 'other', $1, NULL, NOW() - INTERVAL '10 minutes') RETURNING id`, [T])).rows[0].id;
    const newOff = (await client.query(
      `INSERT INTO offenses (title, description, severity, status, source, category, tenant_id, created_by, last_updated)
       VALUES ('new', 'd', 'medium', 'open', 'test', 'other', $1, NULL, NOW() - INTERVAL '1 minute') RETURNING id`, [T])).rows[0].id;
    // A closed offense that matches must NOT be picked.
    const closedOff = (await client.query(
      `INSERT INTO offenses (title, description, severity, status, source, category, tenant_id, created_by, last_updated)
       VALUES ('closed', 'd', 'medium', 'closed', 'test', 'other', $1, NULL, NOW()) RETURNING id`, [T])).rows[0].id;

    const LOG = "log-stitch-shape-1";
    for (const [off, rule] of [[oldOff, "rule-A"], [newOff, "rule-A"], [closedOff, "rule-A"]] as const) {
      await client.query(
        `INSERT INTO alerts (title, description, severity, category, status, tenant_id, offense_id, source_log_ids, correlation_rule_id)
         VALUES ('a', 'd', 'medium', 'other', 'open', $1, $2, ARRAY[$3]::text[], NULL)`, [T, off, LOG]);
    }

    const q = `
      SELECT o.id FROM offenses o
      WHERE o.tenant_id = $1
        AND o.status IN ('open','investigating') AND o.last_updated >= NOW() - INTERVAL '15 minutes'
        AND EXISTS (SELECT 1 FROM alerts a WHERE a.offense_id = o.id
          AND a.source_log_ids && ARRAY[$2]::text[])
      ORDER BY o.last_updated DESC LIMIT 1`;

    console.log("behaviour: offense-driven lookup returns the right candidate");
    const r = await client.query(q, [T, LOG]);
    ok(r.rows.length === 1, "finds a candidate offense for a shared source log");
    ok(r.rows[0]?.id === newOff, "picks the MOST RECENT open offense (deterministic), not an arbitrary one");
    const rMiss = await client.query(q, [T, "log-that-matches-nothing"]);
    ok(rMiss.rows.length === 0, "no candidate for an unrelated source log (closed offense never matches)");

    console.log("plan: no sequential scan of alerts in the new shape (at realistic cardinality)");
    // At 3 rows a seq scan is legitimately cheapest — seed 60k unstitched alerts
    // (the 2.626.0 measurement scale) so the planner faces the real trade-off.
    await client.query(
      `INSERT INTO alerts (title, description, severity, category, status, tenant_id, offense_id, source_log_ids)
       SELECT 'bulk-' || g, 'd', 'low', 'other', 'open', $1, NULL, ARRAY['bulk-log-' || g]::text[]
       FROM generate_series(1, 60000) g`, [T]);
    await client.query(`ANALYZE alerts`);
    const plan = await client.query(`EXPLAIN (FORMAT JSON) ${q}`, [T, LOG]);
    const planText = JSON.stringify(plan.rows[0]);
    const alertsSeqScan = /"Node Type":"Seq Scan"[^}]*"Relation Name":"alerts"/.test(planText)
      || /"Relation Name":"alerts"[^}]*"Node Type":"Seq Scan"/.test(planText);
    ok(!alertsSeqScan, "EXPLAIN shows no Seq Scan over alerts (probes go through the offense_id index)");
  } finally {
    await cleanup().catch(() => {});
    await client.end().catch(() => {});
  }
  report();
}

function report() {
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}

main().catch((e) => { console.error(e); process.exit(1); });

/**
 * End-to-end proof for the API/cloud-connector ingest path:
 *
 *   cloudApiPoller / edrCollectors
 *     -> batchLogWriter.enqueueMany()          (the EXACT call both pollers make)
 *     -> security_logs                         (searchable in the DB, tenant-scoped)
 *     -> realtimePipeline onPreWrite/onFlush   (correlation rules evaluated)
 *     -> alerts                                (rule fires)
 *     -> offenses                              (alert escalates)
 *
 * Why this test exists: logs that arrive over an API poller take a DIFFERENT
 * entry path from syslog/agent ingest. If the correlation engine were only wired
 * to the syslog path — or if pollers wrote straight to the table, bypassing
 * batchLogWriter — then API-sourced logs (Microsoft 365, GuardDuty, Okta,
 * CrowdStrike, ...) would land in the database, be searchable, and yet NEVER
 * produce a detection. That is a silent, whole-source detection blind spot: the
 * data looks present, so nothing appears wrong.
 *
 * This drives the real batchLogWriter, the real startRealtimePipeline() wiring,
 * the real correlation-rule loader, and the real DB, and asserts all four links
 * of the chain against a live Postgres.
 *
 * Run:
 *   DATABASE_URL="postgresql://exsiem:exsiem@localhost:5432/exsiem" \
 *   SESSION_SECRET="$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))")" \
 *   npx tsx tests/api-ingest-search-correlate-offense-e2e.test.ts
 */
import { randomBytes, randomUUID } from "crypto";
import { requireLiveDb } from "./_require-live-db";
// Wholly live: there is no source-pin half to run without a database. A
// placeholder URL here only turned "no database" into ECONNREFUSED; the
// contract is requireLiveDb — CI without one FAILS, a laptop is told it is a
// partial run, and this file exits before importing anything that connects.
if (!requireLiveDb("the ingest→search→correlate→offense chain")) process.exit(0);
// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so the assignment ran too late and this test
// died on its own import graph with "DATABASE_URL must be set" — it was never
// runnable as written and never wired into CI. Dynamic imports run in order.
const { db } = await import("../server/db");
const { batchLogWriter } = await import("../server/batchLogWriter");
const { startRealtimePipeline } = await import("../server/realtimePipeline");

process.env.SESSION_SECRET = process.env.SESSION_SECRET || randomBytes(48).toString("hex");

import { sql } from "drizzle-orm";



let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const TENANT = randomUUID();
const RULE_ID = randomUUID();
// A token no other test/data uses, so every assertion below is unambiguous.
const MARK = `apie2e-${randomBytes(6).toString("hex")}`;
const SRC_IP = "203.0.113.77";

async function waitFor<T>(what: string, fn: () => Promise<T | null>, timeoutMs = 30_000): Promise<T | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const r = await fn();
    if (r) return r;
    await new Promise((res) => setTimeout(res, 300));
  }
  console.log(`  (timed out waiting for ${what})`);
  return null;
}

async function cleanup() {
  try {
    await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${TENANT}`);
    await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${TENANT}`);
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);
    await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${TENANT}`);
    await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
  } catch { /* best effort */ }
}

async function run() {
  await cleanup();

  // ── Arrange: a tenant and ONE enabled correlation rule ────────────────────
  // The canonical "system" actor. Engine-generated offenses attribute themselves
  // with createdBy:"system", and offenses.created_by is FK-constrained to
  // users(id) — so without this row every engine offense insert FK-violates
  // inside its transaction and is swallowed. The real server seeds it at boot
  // (server/index.ts, "Ensure the canonical 'system' actor exists"); this test
  // does not boot the server, so it seeds the same row the same idempotent way.
  await db.execute(sql`
    INSERT INTO users (id, email, first_name, last_name, is_active)
    VALUES ('system', 'system@exsiem.local', 'ExSIEM', 'System', false)
    ON CONFLICT (id) DO NOTHING
  `);

  await db.execute(sql`
    INSERT INTO tenants (id, name, contact_email, auto_offense_threshold)
    VALUES (${TENANT}, ${"api-e2e-" + MARK}, ${"e2e@example.com"}, 1)
  `);

  // Single-event rule (threshold 1) keyed on our unique marker, so exactly one
  // ingested event must fire it.
  await db.execute(sql`
    INSERT INTO correlation_rules
      (id, tenant_id, name, description, rule_type, conditions, rule_logic, output_severity, is_enabled, time_window_minutes)
    VALUES (
      ${RULE_ID}, ${TENANT}, ${"API E2E " + MARK},
      ${"end-to-end: API-ingested log must fire correlation and raise an offense"},
      ${"pattern_match"},
      ${JSON.stringify([{ field: "message", operator: "contains", value: MARK }])}::jsonb,
      ${JSON.stringify({ threshold: 1 })}::jsonb,
      ${"critical"}, true, 5
    )
  `);

  // ── Act: start the real pipeline and ingest through the poller's own call ──
  // startRealtimePipeline() kicks off refreshCorrelationRules() (fire-and-forget)
  // and registers the onPreWrite/onFlush correlation hooks. The rule above is
  // already committed, so the initial refresh picks it up; give it a moment to
  // land before ingesting.
  startRealtimePipeline();
  // Until the rule is IN the cache, not for a fixed three seconds: the first
  // build measures every regex and reads every tenant's rules, and on a
  // database holding sixty tenants' libraries it takes longer than that — the
  // event was then ingested before the rule existed and this gate failed for a
  // reason that had nothing to do with API ingest (2026-11-27, three times).
  const { _compiledRuleIdsForTests } = await import("../server/realtimePipeline");
  const loaded = await waitFor("the rule in the engine's cache", async () => (_compiledRuleIdsForTests().includes(RULE_ID) ? true : null), 120_000);
  ok(loaded, "the correlation engine did not load the gate's rule within two minutes");

  // This is byte-for-byte how cloudApiPoller.pollSource and
  // edrCollectors.runCollector hand their fetched events to the platform.
  const entry: any = {
    tenantId: TENANT,
    timestamp: new Date(),
    source: "cloud_api",
    level: "error",
    category: "endpoint",
    message: `Suspicious sign-in from ${SRC_IP} ${MARK} (api-connector synthetic)`,
    sourceIp: SRC_IP,
    action: "audit",
    rawLog: JSON.stringify({ marker: MARK, via: "api-poller" }),
  };
  const { accepted, dropped } = batchLogWriter.enqueueMany([entry]);
  ok(accepted === 1 && dropped === 0, `batchLogWriter rejected the API entry (accepted=${accepted} dropped=${dropped})`);
  await batchLogWriter.flushAll?.();

  // ── Assert 1: the log is PERSISTED and SEARCHABLE, scoped to the tenant ───
  const logRow = await waitFor("security_logs row", async () => {
    const r: any = await db.execute(sql`
      SELECT id, tenant_id, source_ip, message FROM security_logs
      WHERE tenant_id = ${TENANT} AND message LIKE ${"%" + MARK + "%"} LIMIT 1
    `);
    return (r.rows ?? r)[0] ?? null;
  });
  ok(logRow, "API-ingested log never reached security_logs — not searchable in the DB");
  if (logRow) {
    ok(String(logRow.tenant_id) === TENANT, "security_logs row landed under the wrong tenant (isolation break)");
    ok(String(logRow.source_ip ?? "") === SRC_IP, `sourceIp not preserved through the API path (got ${logRow.source_ip})`);
  }

  // Assert it is reachable by the same shape the log-search UI/API uses
  // (tenant filter + message ILIKE), not just by primary key.
  const searchHit: any = await db.execute(sql`
    SELECT count(*)::int AS n FROM security_logs
    WHERE tenant_id = ${TENANT} AND message ILIKE ${"%" + MARK + "%"}
  `);
  ok(((searchHit.rows ?? searchHit)[0]?.n ?? 0) >= 1,
     "API-ingested log is not returned by a tenant-scoped message search");

  // ── Assert 2: the correlation rule ACTUALLY FIRED (alert created) ─────────
  const alertRow = await waitFor("alert", async () => {
    const r: any = await db.execute(sql`
      SELECT id, tenant_id, severity FROM alerts
      WHERE tenant_id = ${TENANT} AND (description LIKE ${"%" + MARK + "%"} OR title LIKE ${"%" + MARK + "%"})
      LIMIT 1
    `);
    return (r.rows ?? r)[0] ?? null;
  });
  ok(alertRow, "correlation rule did NOT fire on an API-ingested log — whole-source detection blind spot");

  // ── Assert 3: the alert ESCALATED to an offense ──────────────────────────
  const offenseRow = await waitFor("offense", async () => {
    const r: any = await db.execute(sql`
      SELECT id, tenant_id FROM offenses WHERE tenant_id = ${TENANT} LIMIT 1
    `);
    return (r.rows ?? r)[0] ?? null;
  });
  ok(offenseRow, "alert from an API-ingested log did NOT produce an offense");
  if (offenseRow) ok(String(offenseRow.tenant_id) === TENANT, "offense created under the wrong tenant");

  // ── Assert 4: rule match counter advanced (the rule is credited) ──────────
  const ruleRow: any = await db.execute(sql`SELECT trigger_count FROM correlation_rules WHERE id = ${RULE_ID}`);
  const mc = Number((ruleRow.rows ?? ruleRow)[0]?.trigger_count ?? 0);
  ok(mc >= 1, `correlation_rules.trigger_count did not advance for the API-ingested match (got ${mc})`);
}

run()
  .catch((err) => { failed++; fails.push(`TEST ERROR: ${err?.message ?? String(err)}`); console.log(err); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${passed} passed, ${failed} failed`);
    if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
    console.log("ALL PASS");
    process.exit(0);
  });

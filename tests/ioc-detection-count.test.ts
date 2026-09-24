/**
 * Live-Postgres regression for the IOC detection-counter defect (v12 audit).
 * `ioc_entries.detection_count` existed and the IOC UI read it, but no matcher
 * ever incremented it on a hit — so a real IOC that matched logs still showed
 * "Detections: 0". fireIocAlert now bumps detection_count + last_seen on a match.
 * This drives the REAL fireIocAlert against the REAL tables.
 *
 * Requires DATABASE_URL. Run:  DATABASE_URL=... npx tsx tests/ioc-detection-count.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { fireIocAlert } from "../server/realtimePipeline";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

const T = "ioc-detcount-tenant";
const IP = "185.220.101.42";

async function detCount(): Promise<number> {
  const r: any = await db.execute(sql`SELECT detection_count n FROM ioc_entries WHERE tenant_id = ${T} AND value = ${IP}`);
  return Number((r.rows ?? r)[0]?.n ?? -1);
}
async function lastSeen(): Promise<number> {
  const r: any = await db.execute(sql`SELECT last_seen ts FROM ioc_entries WHERE tenant_id = ${T} AND value = ${IP}`);
  const v = (r.rows ?? r)[0]?.ts; return v ? new Date(v).getTime() : 0;
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${T}`);
  await db.execute(sql`INSERT INTO ioc_entries (tenant_id, source, type, value, threat_level, description, is_active, detection_count, last_seen)
    VALUES (${T}, 'test', 'IP', ${IP}, 'high', 'Tor exit node', true, 0, ${new Date(Date.now() - 3600_000)})`);

  ok(await detCount() === 0, "IOC starts at detection_count = 0");
  const before = await lastSeen();

  const log: any = { tenantId: T, sourceIp: IP, source: "test", message: "connection to tor exit", timestamp: new Date() };
  const matchedIoc = { value: IP, severity: "high", description: "Tor exit node", tenantId: T };

  // fireIocAlert is fire-and-forget (void) — it kicks off the alert insert + the
  // detection_count UPDATE. Poll for the async UPDATE to land.
  //
  // THE BUDGET USED TO BE 2 SECONDS (40 × 50ms) AND THAT WAS NOT ENOUGH ON A
  // LOADED RUNNER. CI run 3059's unwired lane reported 218 passed, 1 failed,
  // and this was the one: `detection_count to 1 (got 0)` plus `last_seen
  // advances`. What proves it was the WAIT and not the mechanism is the
  // assertion that did NOT fail — the second match reached 2, which is only
  // reachable if the first increment landed. It landed after the window closed.
  //
  // The lane runs 218 files serially against one Postgres whose usable
  // max_connections is 97 against an assumed 100, so a fire-and-forget write
  // can sit behind a busy pool for longer than two seconds. The budget is now
  // fifteen seconds at the same cadence: still bounded, no longer a race the
  // machine's load decides.
  fireIocAlert(log, T, IP, "IP", matchedIoc as any);
  let c = 0; for (let i = 0; i < 300 && c < 1; i++) { await sleep(50); c = await detCount(); }
  ok(c === 1, `first match increments detection_count to 1 (got ${c})`);
  ok(await lastSeen() > before, "last_seen advances on a match");

  // A second match increments again (per-hit counter).
  fireIocAlert(log, T, IP, "IP", matchedIoc as any);
  let c2 = 1; for (let i = 0; i < 300 && c2 < 2; i++) { await sleep(50); c2 = await detCount(); }
  ok(c2 === 2, `second match increments detection_count to 2 (got ${c2})`);

  // An inactive IOC is not counted (matcher already scopes to is_active, and the
  // UPDATE guards on it too).
  await db.execute(sql`UPDATE ioc_entries SET is_active = false, detection_count = 5 WHERE tenant_id = ${T} AND value = ${IP}`);
  fireIocAlert(log, T, IP, "IP", matchedIoc as any);
  await sleep(400);
  ok(await detCount() === 5, "inactive IOC is not incremented");

  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${T}`);
}

main().then(async () => {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  IOC detection count: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ IOC detection-count increment holds!");
  process.exit(0);
}).catch((e) => { console.error("crash:", e); process.exit(2); });

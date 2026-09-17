/**
 * Log-type report export must window security_logs in SQL by `timestamp`, not
 * JS-filter a page already capped to the 5000 MOST-RECENT rows
 * (GET /api/reports/:id/download, the `/log/` branch of server/routes.ts).
 *
 * The prior code called storage.getSecurityLogs(tenantId, 5000) — which returns
 * the 5000 newest rows ordered by timestamp DESC, with no date window — and THEN
 * filtered by the report's dateRange in JS. So a log report over an OLDER period,
 * whose in-period rows sit beyond the newest 5000, silently rendered "0 events"
 * for a period that actually had them: the same date-window evidence-drop the
 * offense branch (tests/report-offense-window.test.ts) was fixed for. The fix
 * pushes the window into SQL ordered by timestamp (mirroring the alert branch).
 * This reproduces the exact miss and proves the SQL window recovers it.
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/report-log-window.test.ts
 */
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { storage } from "../server/storage";
import { randomUUID } from "crypto";
import { fileURLToPath } from "url";
import { dirname } from "path";
import { purgeTenantVia } from "./_tenant-cleanup";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; fails.push(m); console.log("  ❌", m); } };

const T = "report-logwin-tenant";
const FROM = new Date("2026-06-01T00:00:00Z");
const TO = new Date("2026-06-30T23:59:59Z");
const IN_PERIOD = new Date("2026-06-15T12:00:00Z");   // timestamp inside the report window
const RECENT = new Date("2026-07-20T12:00:00Z");      // a recent timestamp (post-period)

async function addLog(ts: Date, message: string): Promise<void> {
  await db.execute(sql`
    INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category)
    VALUES (${randomUUID()}, ${T}, ${ts}, 'fw', 'warn', ${message}, 'network')`);
}

// The exact SQL the fixed `/log/` branch runs — window by timestamp in SQL.
async function fixedWindow(): Promise<any[]> {
  const res: any = await db.execute(sql`
    SELECT id, timestamp, source, level, message,
           source_ip AS "sourceIp", "user", category
    FROM security_logs
    WHERE tenant_id = ${T}
      AND timestamp < '9000-01-01'::timestamp
      AND timestamp >= ${FROM} AND timestamp <= ${TO}
    ORDER BY timestamp DESC
    LIMIT 5000`);
  return (res.rows ?? res) as any[];
}

// Source invariant — fails if the route is reverted to the recent-page + JS-filter
// form. Runs with or without a DB, so a revert is caught even in the no-DB CI job.
function checkSourceInvariant() {
  const __dirname = dirname(fileURLToPath(import.meta.url));
  const src = readRouteSource();
  const branch = src.slice(src.indexOf("} else if (/log/.test(type)) {"));
  const logBranch = branch.slice(0, branch.indexOf("} else if (/ioc/.test(type)) {"));
  ok(/FROM security_logs/.test(logBranch) && /ORDER BY timestamp DESC/.test(logBranch),
    "the /log/ download branch windows security_logs in SQL ordered by timestamp");
  // Strip comment lines so the explanatory comment's mention of getSecurityLogs()
  // doesn't count — only a real call in executable code should fail this.
  const code = logBranch.split("\n").filter(l => !l.trim().startsWith("//")).join("\n");
  ok(!/getSecurityLogs\s*\(/.test(code),
    "the /log/ download branch no longer fetches the recent-5000 page via getSecurityLogs then JS-filters");
}

async function main() {
  checkSourceInvariant();
  if (!process.env.DATABASE_URL) {
    console.log("⚠️  DATABASE_URL not set — ran source invariant only, skipping DB checks.");
    if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
    process.exit(0);
  }

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);

  // 5001 RECENT logs OUTSIDE the window — they fill the entire top-5000-by-timestamp page.
  for (let i = 0; i < 5001; i++) await addLog(RECENT, `recent-${i}`);
  // 3 logs INSIDE the window but OLDER — pushed past the 5000-most-recent cap.
  for (let i = 0; i < 3; i++) await addLog(IN_PERIOD, `in-period-${i}`);

  // OLD behavior: getSecurityLogs (top 5000 by timestamp) then JS-filter by window.
  const page = await storage.getSecurityLogs(T, 5000);
  const fromMs = FROM.getTime(), toMs = TO.getTime();
  const oldRows = (page as any[]).filter(l => l.timestamp && new Date(l.timestamp).getTime() >= fromMs && new Date(l.timestamp).getTime() <= toMs);
  ok(oldRows.length === 0, `OLD approach (top-5000-by-timestamp then JS filter) MISSES the in-period logs (got ${oldRows.length}) — the bug`);

  // NEW behavior: the fixed route's SQL window recovers them.
  const newRows = await fixedWindow();
  ok(newRows.length === 3, `NEW SQL window recovers all 3 in-period logs regardless of the recent backlog (got ${newRows.length})`);
  ok(newRows.every(r => { const ms = new Date(r.timestamp).getTime(); return ms >= fromMs && ms <= toMs; }), "every returned log is genuinely inside the report window");
  ok(newRows.every(r => String(r.message).startsWith("in-period")), "the recovered rows are exactly the in-period logs, not recent-backlog rows");

  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Report log date-window: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Log-type reports window by timestamp in SQL — in-period log evidence is no longer silently dropped.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });

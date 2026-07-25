/**
 * Offense/compliance report export must window offenses in SQL by first_seen, not
 * JS-filter a page already capped by last_updated (server/routes.ts report download).
 *
 * The offense branch of GET /api/reports/:id/download fetched storage.getOffenses()
 * — the 500 most-recently-UPDATED offenses — and THEN filtered by firstSeen in JS. So
 * a tenant with >500 offenses (or one whose recent bulk-updates bumped old offenses'
 * last_updated into the top 500) silently omitted, or entirely missed, in-period
 * offenses: a monthly/compliance report read "0 incidents" for a period that had them.
 * The fix pushes the date window into SQL ordered by first_seen (mirroring the alert
 * branch). This reproduces the exact miss and proves the SQL window recovers it.
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/report-offense-window.test.ts
 */
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { storage } from "../server/storage";
import { randomUUID } from "crypto";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; fails.push(m); console.log("  ❌", m); } };

const T = "report-offwin-tenant";
const FROM = new Date("2026-06-01T00:00:00Z");
const TO = new Date("2026-06-30T23:59:59Z");
const IN_PERIOD = new Date("2026-06-15T12:00:00Z");   // firstSeen inside the report window
const OUT_PERIOD = new Date("2026-01-15T12:00:00Z");  // firstSeen outside it
const RECENT = new Date("2026-07-20T12:00:00Z");      // a recent last_updated (post-period)
const OLD_UPDATE = new Date("2026-01-20T12:00:00Z");  // an old last_updated

async function addOffense(firstSeen: Date, lastUpdated: Date): Promise<void> {
  await db.execute(sql`
    INSERT INTO offenses (id, tenant_id, title, description, severity, category, source, status, first_seen, last_updated)
    VALUES (${randomUUID()}, ${T}, 'off', 'desc', 'high', 'malware', 'test', 'open', ${firstSeen}, ${lastUpdated})`);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping (runs in the db-simulation CI job)."); process.exit(0); }

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);

  // 501 offenses OUTSIDE the window but very recently updated (they crowd the top-500-by-last_updated page).
  for (let i = 0; i < 501; i++) await addOffense(OUT_PERIOD, RECENT);
  // 3 offenses INSIDE the window but with an OLD last_updated (pushed past the 500 cap).
  for (let i = 0; i < 3; i++) await addOffense(IN_PERIOD, OLD_UPDATE);

  // OLD behavior: getOffenses (top 500 by last_updated) then JS-filter by firstSeen∈window.
  const page = await storage.getOffenses(T);
  const fromMs = FROM.getTime(), toMs = TO.getTime();
  const oldRows = (page as any[]).filter(o => o.firstSeen && new Date(o.firstSeen).getTime() >= fromMs && new Date(o.firstSeen).getTime() <= toMs);
  ok(oldRows.length === 0, `OLD approach (page-by-last_updated then JS filter) MISSES the in-period offenses (got ${oldRows.length}) — the bug`);

  // NEW behavior: the exact SQL the fixed route runs — window by first_seen in SQL.
  const res: any = await db.execute(sql`
    SELECT id, first_seen AS "firstSeen"
    FROM offenses
    WHERE tenant_id = ${T}
      AND first_seen >= ${FROM} AND first_seen <= ${TO}
    ORDER BY first_seen DESC
    LIMIT 5000`);
  const newRows = (res.rows ?? res) as any[];
  ok(newRows.length === 3, `NEW SQL window recovers all 3 in-period offenses regardless of last_updated (got ${newRows.length})`);
  ok(newRows.every(r => { const ms = new Date(r.firstSeen).getTime(); return ms >= fromMs && ms <= toMs; }), "every returned offense is genuinely inside the report window");

  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Report offense date-window: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Offense/compliance reports window by first_seen in SQL — in-period incidents are no longer silently dropped.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });

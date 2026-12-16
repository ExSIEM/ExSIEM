/** ExSIEM — release regression test. */
/**
 * A plain-English search reads a calendar date the way it is typed — found on
 * 2026-12-16, reported by an analyst:
 *
 *   1. "show all logs from December 7th 2026" came back empty. Only ISO dates
 *      (2026-12-07) were understood; the rest became search words:
 *      `December OR 7th OR 2026 last 24h` — the last day's events containing
 *      one of those words. "Dec 7", "7 December", "12/7/2026" and "in
 *      November" fell through the same way (server/nlDates.ts).
 *   2. A single day ("on 2026-12-07", "from 2026-12-07") was `after` that day,
 *      running to now; it is that day alone.
 *   3. The engine's `between A and B` includes all of day B, but the reader
 *      wrote one day as `between X and X+1`: "rdp logins on last tuesday"
 *      searched Tuesday AND Wednesday, and "over the weekend" Saturday to
 *      Monday.
 *
 * Needs DATABASE_URL for section 4 (the search run end to end).
 * Run: npx tsx tests/nl-search-reads-calendar-dates.test.ts
 */
import { randomBytes, randomUUID } from "node:crypto";

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

async function main(): Promise<void> {
  const { translateNaturalLanguageToExQL: t } = await import("../server/nlHeuristicTranslator");
  const { normalizeCalendarDates } = await import("../server/nlDates");
  const E = await import("../server/exqlEngine");
  const span = (q: string): [string, string] => {
    const p = E.parseExQLQuery(t(q, { timeRange: "24h" })) as any;
    return [p.timeRange?.start?.toISOString?.() ?? "-", p.timeRange?.end?.toISOString?.() ?? "-"];
  };
  const DAY7: [string, string] = ["2026-12-07T00:00:00.000Z", "2026-12-07T23:59:59.000Z"];
  const same = (a: [string, string], b: [string, string]) => a[0] === b[0] && a[1] === b[1];

  console.log("\n=== 1. a date typed any common way is that whole day, and only that day ===");
  for (const q of [
    "show all logs from December 7th 2026", "show all logs from december 7 2026", "logs on Dec. 7, 2026",
    "failed logins on 7 December 2026", "errors from the 7th of December 2026", "logs from 12/7/2026",
    "logs from 2026/12/07", "logs from 2026-12-07", "logs on 2026-12-07",
  ]) {
    const exql = t(q, { timeRange: "24h" });
    ok(same(span(q), DAY7) && !/\b(?:december|dec|7th|2026)\b(?!-)/i.test(exql.replace(/\d{4}-\d{2}-\d{2}/g, "")), `"${q}" → ${exql}`);
  }

  console.log("\n=== 2. ranges, months and open starts ===");
  ok(same(span("logs from Dec 1 2026 to Dec 3 2026"), ["2026-12-01T00:00:00.000Z", "2026-12-03T23:59:59.000Z"]), "\"from Dec 1 to Dec 3\" covers the 1st through the 3rd");
  ok(same(span("auth logs from November 2026"), ["2026-11-01T00:00:00.000Z", "2026-11-30T23:59:59.000Z"]), "\"November 2026\" is the whole month");
  ok(same(span("events in February 2026"), ["2026-02-01T00:00:00.000Z", "2026-02-28T23:59:59.000Z"]), "\"February 2026\" ends on the 28th");
  ok(/after 2026-12-01$/.test(t("failed logins since December 1st 2026", { timeRange: "24h" })), "\"since December 1st\" runs to now");
  ok(t("failed logins since 2026-07-01 until 2026-07-02", { timeRange: "24h" }).includes("after 2026-07-01 before 2026-07-02"), "\"since … until …\" is unchanged");
  ok(t("what happened on srv-web-02 between 2026-12-01 and 2026-12-02", { timeRange: "24h" }).endsWith("between 2026-12-01 and 2026-12-02"), "an analyst's own between is unchanged");

  console.log("\n=== 3. a date without a year is the most recent one; not every number is a date ===");
  const now = new Date("2026-12-16T12:00:00Z");
  ok(normalizeCalendarDates("logs from December 7th", now) === "logs from 2026-12-07", "\"December 7th\" on Dec 16 is this year's");
  ok(normalizeCalendarDates("logs from December 20th", now) === "logs from 2025-12-20", "\"December 20th\" on Dec 16 is last year's — not a day still ahead");
  ok(normalizeCalendarDates("logs from 25/12/2025", now) === "logs from 2025-12-25", "a day-first slash date is read when the first number cannot be a month");
  for (const s of ["requests to /wp-admin", "port 1/2/3", "users who may 5x", "February 30th 2026", "top 10 hosts", "logs from 10.0.0.5"]) {
    ok(normalizeCalendarDates(s, now) === s, `"${s}" is left as typed`);
  }

  console.log("\n=== 4. a weekday and the weekend end where they say ===");
  {
    const [s, e] = span("rdp logins on last tuesday");
    ok(Date.parse(e) - Date.parse(s) < 86_400_000, `"on last tuesday" is one day (${s} → ${e})`);
    const [ws, we] = span("logins over the weekend");
    ok(Date.parse(we) - Date.parse(ws) < 2 * 86_400_000, `"over the weekend" is two days (${ws} → ${we})`);
  }

  console.log("\n=== 5. the search returns December 7th's logs ===");
  if (!process.env.DATABASE_URL) { console.log("  (skipped: no DATABASE_URL)"); }
  else {
    const pg = (await import("pg")).default;
    const { purgeTenant } = await import("./_tenant-cleanup");
    const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    const TENANT = `nl-dates-${randomUUID().slice(0, 8)}`;
    try {
      await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [TENANT, "calendar dates", `${TENANT}@example.test`]);
      const at = [["dec6-late", "2026-12-06T23:30:00Z"], ["dec7-early", "2026-12-07T00:10:00Z"], ["dec7-late", "2026-12-07T23:50:00Z"], ["dec8-early", "2026-12-08T00:10:00Z"], ["now", new Date().toISOString()]];
      for (const [tag, ts] of at) {
        await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message) VALUES ($1,$2,$3,'probe','info','probe',$4)`,
          [randomUUID(), TENANT, ts, `calendar probe ${tag}`]);
      }
      const { performAiLogSearch } = await import("../server/routes");
      const res: any = await performAiLogSearch("show all logs from December 7th 2026", { tenantId: TENANT, timeRange: "24h" });
      const tags = (res.logs ?? res.results ?? []).map((l: any) => String(l.message).replace("calendar probe ", "")).sort();
      ok(JSON.stringify(tags) === JSON.stringify(["dec7-early", "dec7-late"]), `it finds both of December 7th's logs and nothing else (${res.exqlQuery}: ${tags.join(", ") || "none"})`);
    } finally {
      await purgeTenant(pool as any, TENANT).catch(() => undefined);
      await pool.end().catch(() => undefined);
    }
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

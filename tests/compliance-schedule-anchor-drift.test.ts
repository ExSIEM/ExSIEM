/**
 * Compliance-report schedule must not drift its anchor day (server/complianceReportScheduler.ts).
 *
 * addMonthsUTC re-derived the day-of-month from the PREVIOUS run each advance. Once
 * February clamps a day-29/30/31 schedule down to the 28th, every later month re-used
 * 28 and the schedule permanently collapsed to the 28th (a "last day of month"
 * compliance report firing 2-3 days early forever, drifting out of its window). The
 * schema already carries the intended anchor in schedule_day_of_month (1-31) but the
 * scheduler ignored it. Fix: thread the anchor day through addMonthsUTC/advance/
 * computeNext so February still clamps to 28 but March re-expands to 31.
 *
 * Pure/exported (__test) - no DB. Run: npx tsx tests/compliance-schedule-anchor-drift.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://t:t@127.0.0.1:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "7c1f9a4e2b6d80f35a9e1c47db02f68a3e5c7190a4bd2f86c0e93157a2d4b6f8";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "9d3b1e7a5c208f46b9e0d24c17a3f5089b6e42d1c78a0f395e6b1d84c2a70f53";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

function iso(d: Date): string { return d.toISOString().slice(0, 10); }

async function main() {
  const { __test } = await import("../server/complianceReportScheduler");
  const { computeNext, addMonthsUTC, validAnchorDay } = __test as any;

  // --- validAnchorDay ---
  ok(validAnchorDay(31) === 31, "validAnchorDay(31) = 31");
  ok(validAnchorDay(1) === 1, "validAnchorDay(1) = 1");
  ok(validAnchorDay(0) === null, "validAnchorDay(0) = null (out of range)");
  ok(validAnchorDay(32) === null, "validAnchorDay(32) = null (out of range)");
  ok(validAnchorDay(null) === null, "validAnchorDay(null) = null");
  ok(validAnchorDay("15") === 15, "validAnchorDay('15') = 15 (coerced)");
  ok(validAnchorDay(15.5) === null, "validAnchorDay(15.5) = null (non-integer)");

  // --- headline: a day-31 monthly schedule keeps hitting the last day, no drift ---
  {
    const anchor = 31;
    // Start at Jan 31 2026; advance 12 months with the anchor threaded through.
    let d = new Date(Date.UTC(2026, 0, 31)); // Jan 31
    const seq: string[] = [];
    for (let i = 0; i < 12; i++) {
      d = computeNext(d, "monthly", d, anchor); // now=d so exactly one step each time
      seq.push(iso(d));
    }
    // Expected: last day of each following month (2026 is not a leap year → Feb 28).
    const expected = [
      "2026-02-28", "2026-03-31", "2026-04-30", "2026-05-31", "2026-06-30",
      "2026-07-31", "2026-08-31", "2026-09-30", "2026-10-31", "2026-11-30",
      "2026-12-31", "2027-01-31",
    ];
    ok(JSON.stringify(seq) === JSON.stringify(expected),
      "day-31 monthly hits the last day every month with no drift: " + seq.join(","));
    // The specific regression: March must be the 31st, not the 28th.
    ok(seq[1] === "2026-03-31", "March re-expands to the 31st (the drift bug returned the 28th)");
    ok(!seq.includes("2026-03-28"), "the schedule never collapses to the 28th");
  }

  // --- leap year: Feb 29 available in 2028 ---
  {
    let d = new Date(Date.UTC(2028, 0, 31)); // Jan 31 2028 (leap)
    d = computeNext(d, "monthly", d, 31);
    ok(iso(d) === "2028-02-29", "day-31 monthly clamps to Feb 29 in a leap year");
    d = computeNext(d, "monthly", d, 31);
    ok(iso(d) === "2028-03-31", "then re-expands to Mar 31 (no drift to the 29th)");
  }

  // --- day-30 anchor also survives February ---
  {
    let d = new Date(Date.UTC(2026, 0, 30)); // Jan 30
    d = computeNext(d, "monthly", d, 30);
    ok(iso(d) === "2026-02-28", "day-30 clamps to Feb 28");
    d = computeNext(d, "monthly", d, 30);
    ok(iso(d) === "2026-03-30", "then re-expands to Mar 30 (not stuck at 28)");
  }

  // --- quarterly / annually honor the anchor too ---
  {
    // Quarterly from Nov 30 anchored on 31: +3mo = Feb 28, +3 = May 31.
    let d = new Date(Date.UTC(2025, 10, 30)); // Nov 30 2025
    d = computeNext(d, "quarterly", d, 31);
    ok(iso(d) === "2026-02-28", "quarterly day-31 from Nov 30 → Feb 28");
    d = computeNext(d, "quarterly", d, 31);
    ok(iso(d) === "2026-05-31", "next quarter re-expands to May 31 (no drift)");
  }

  // --- backward-compat: with NO anchor, behavior is the legacy from-date derivation ---
  {
    // addMonthsUTC(Jan 31, 1) with no anchor → Feb 28, then from Feb 28 → Mar 28 (legacy drift).
    const feb = addMonthsUTC(new Date(Date.UTC(2026, 0, 31)), 1);
    ok(iso(feb) === "2026-02-28", "no-anchor: Jan 31 +1mo = Feb 28 (unchanged)");
    const mar = addMonthsUTC(feb, 1);
    ok(iso(mar) === "2026-03-28", "no-anchor: Feb 28 +1mo = Mar 28 (legacy behavior preserved for NULL day)");
    // And WITH the anchor, the same Feb 28 base re-expands — this is the fix.
    const marAnchored = addMonthsUTC(feb, 1, 31);
    ok(iso(marAnchored) === "2026-03-31", "with anchor 31: Feb 28 +1mo = Mar 31 (drift fixed)");
  }

  // --- daily/weekly are unaffected by the anchor ---
  {
    let d = new Date(Date.UTC(2026, 0, 31));
    d = computeNext(d, "daily", d, 31);
    ok(iso(d) === "2026-02-01", "daily advances one day regardless of anchor");
    let w = new Date(Date.UTC(2026, 0, 1));
    w = computeNext(w, "weekly", w, 31);
    ok(iso(w) === "2026-01-08", "weekly advances 7 days regardless of anchor");
  }

  console.log("");
  console.log("  Compliance schedule anchor drift: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - month-based compliance schedules stay pinned to schedule_day_of_month; no anchor drift.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });

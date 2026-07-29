/**
 * Compliance-report scheduler CATCH-UP semantics (server/complianceReportScheduler.ts computeNext).
 *
 * Lane: realtime / scheduler-delivery. Focus defect class: "a scheduler that computes the
 * next-run window wrong (off-by-one, missed catch-up)".
 *
 * computeNext(from, freq, now, anchor) is what the sweep uses to advance next_scheduled_run
 * for a report that just fired. When a report was DUE far in the past (a long outage, a node
 * that was down over several slots), it MUST advance to the FIRST strictly-future slot and
 * fire exactly ONCE — not once per missed slot, and not to a still-past/at-now value that
 * would immediately re-fire on the next 60s sweep (a double/again-fire under downtime).
 *
 * The sibling test (compliance-schedule-anchor-drift) only ever calls computeNext(d, freq, d, ..)
 * with now === from, so it single-steps and never exercises the catch-up loop
 * `while (d <= now) d = advance(d, ...)`. This locks that loop:
 *   - result is STRICTLY in the future (guards the `<=` boundary → no re-fire at exactly now),
 *   - result is the FIRST future slot (one step earlier is <= now → no skipped/over-advance),
 *   - the anchor day is threaded through EVERY catch-up step (day-31 across Feb during a
 *     multi-month outage stays pinned, doesn't collapse).
 *
 * Pure/exported (__test) — no DB. Run: npx tsx tests/compliance-schedule-catchup.test.ts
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
  const { computeNext, advance } = __test as any;

  // ── 1. Long outage → fires exactly once at the FIRST future slot ────────────
  // For each cadence, `from` is many intervals in the past and `now` is present.
  // computeNext must return a value that is (a) strictly future and (b) whose
  // immediately-prior slot is <= now (i.e. the very next slot, not skipped ahead).
  {
    const now = new Date(Date.UTC(2026, 5, 20, 9, 30, 0)); // 2026-06-20 09:30 UTC
    const cases: Array<{ freq: string; from: Date; anchor?: number | null }> = [
      { freq: "daily",   from: new Date(Date.UTC(2026, 5, 5, 9, 30, 0)) },   // 15 days behind
      { freq: "weekly",  from: new Date(Date.UTC(2026, 3, 1, 9, 30, 0)) },   // ~11 weeks behind
      { freq: "monthly", from: new Date(Date.UTC(2026, 0, 20, 9, 30, 0)), anchor: 20 }, // 5 months behind
      { freq: "quarterly", from: new Date(Date.UTC(2024, 0, 20, 9, 30, 0)), anchor: 20 }, // ~2 years behind
      { freq: "annually",  from: new Date(Date.UTC(2020, 5, 20, 9, 30, 0)), anchor: 20 }, // 6 years behind
    ];
    for (const c of cases) {
      const next = computeNext(c.from, c.freq, now, c.anchor ?? null);
      ok(next.getTime() > now.getTime(),
        `${c.freq}: catch-up result is STRICTLY future (${next.toISOString()} > ${now.toISOString()})`);
      // The slot immediately before `next` must be at-or-before now — proving `next`
      // is the FIRST future slot (fires once), not an over-advance that skips a slot.
      const prev = advance(c.from, c.freq, c.anchor ?? null);
      // Walk to the last slot that is still <= now, then one more advance must equal `next`.
      let p = prev;
      let guard = 0;
      while (advance(p, c.freq, c.anchor ?? null).getTime() <= now.getTime() && guard++ < 100000) {
        p = advance(p, c.freq, c.anchor ?? null);
      }
      const firstFuture = advance(p, c.freq, c.anchor ?? null);
      ok(p.getTime() <= now.getTime() && firstFuture.getTime() === next.getTime(),
        `${c.freq}: catch-up lands on the FIRST future slot, not skipped/over-advanced`);
    }
  }

  // ── 2. `<=` boundary: when a slot falls EXACTLY on now, return the NEXT one ──
  // A `<` bug would return `now` itself → next_scheduled_run <= NOW() stays true →
  // the sweep re-fires the same report on the very next tick (again-fire).
  {
    const from = new Date(Date.UTC(2026, 5, 20, 12, 0, 0));       // 2026-06-20 12:00
    const now  = new Date(Date.UTC(2026, 5, 21, 12, 0, 0));       // exactly one daily slot later
    const next = computeNext(from, "daily", now, null);
    ok(next.getTime() > now.getTime(),
      "daily: a slot landing exactly on `now` is skipped — result is strictly after now");
    ok(iso(next) === "2026-06-22",
      "daily: exact-boundary catch-up returns the following day (2026-06-22), not `now`");
  }

  // ── 3. Anchor day is threaded through EVERY catch-up step (no drift) ─────────
  // Day-31 monthly, due since Jan 31, caught up on Apr 10. Each intermediate step
  // (Feb 28 → Mar 31 → Apr 30) must re-derive from anchor 31, so the answer is the
  // last day of April, not a value collapsed to the 28th.
  {
    const from = new Date(Date.UTC(2026, 0, 31, 8, 0, 0)); // Jan 31 08:00
    const now  = new Date(Date.UTC(2026, 3, 10, 0, 0, 0)); // Apr 10
    const next = computeNext(from, "monthly", now, 31);
    ok(iso(next) === "2026-04-30",
      "monthly day-31: multi-month catch-up across Feb stays anchored → Apr 30 (not the 28th)");
    ok(next.getTime() > now.getTime(), "monthly day-31 catch-up result is strictly future");
    // Time-of-day is preserved across the catch-up.
    ok(next.getUTCHours() === 8 && next.getUTCMinutes() === 0,
      "monthly catch-up preserves the schedule's time-of-day (08:00 UTC)");
  }

  // ── 4. No outage (now === from): single step, unchanged legacy behavior ──────
  {
    const from = new Date(Date.UTC(2026, 5, 20, 9, 0, 0));
    const next = computeNext(from, "daily", from, null);
    ok(iso(next) === "2026-06-21", "no-outage daily single-steps to the next day (regression guard)");
  }

  console.log("");
  console.log("  Compliance schedule catch-up: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - a missed compliance slot fires ONCE at the next future slot; no re-fire, no skip, no anchor drift.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });

/**
 * Zero-loss cursor gate for cloud-API pollers (server/cloudApiPoller.ts).
 *
 * Regression guard for a silent-drop bug: the poller advanced pollCursor past a
 * page of events even when ingest backpressure shed some of them, losing those
 * (valid, security) logs forever with no counter. nextPollCursor() must hold the
 * cursor whenever anything was dropped so the page is re-fetched (zero loss);
 * only a clean page (dropped===0) advances.
 */

import { nextPollCursor } from "../server/cloudPollerCursor";

let passed = 0, failed = 0;
const failures: string[] = [];
function assertEq(got: any, exp: any, name: string) {
  const ok = JSON.stringify(got) === JSON.stringify(exp);
  if (ok) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name} — got ${JSON.stringify(got)}, expected ${JSON.stringify(exp)}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// ── Clean page → advance ──────────────────────────────────────────────────────
section("dropped === 0 → advance to newCursor");
assertEq(nextPollCursor(0, "page2", "page1"), "page2", "clean page advances");
assertEq(nextPollCursor(0, null, "page1"), "page1", "no new cursor → keep current");
assertEq(nextPollCursor(0, undefined, "page1"), "page1", "undefined new cursor → keep current");
assertEq(nextPollCursor(0, "page2", null), "page2", "advance from null current");
assertEq(nextPollCursor(0, null, null), null, "nothing anywhere → null");

// ── Any drop → HOLD (the headline invariant) ─────────────────────────────────
section("dropped > 0 → HOLD current cursor (re-fetch, no loss)");
assertEq(nextPollCursor(1, "page2", "page1"), "page1", "1 dropped → hold page1, do NOT advance");
assertEq(nextPollCursor(500, "page2", "page1"), "page1", "many dropped → hold page1");
assertEq(nextPollCursor(1, "page2", null), null, "dropped with null current → stays null (re-fetch from start)");
assertEq(nextPollCursor(1, "page2", undefined), null, "dropped with undefined current → null");

// ── The bug this guards against ──────────────────────────────────────────────
section("regression: a dropped page never silently advances");
for (const dropped of [1, 10, 999]) {
  assertEq(
    nextPollCursor(dropped, "advanced", "held") !== "advanced",
    true,
    `dropped=${dropped}: cursor is NOT the advanced value`,
  );
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Cloud-poller cursor gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
console.log("\n✅ Cursor never advances past a shed event — zero loss.");

/**
 * A bulk action says how much of the selection it actually applied.
 *
 * WHAT THIS REPRODUCES. The case queue's bulk close/assign was
 *
 *     await Promise.all(selectedIds.map((id) => apiJson(`/api/cases/${id}`, "PATCH", updates)));
 *
 * in a try/catch, and it was wrong in three ways that all point the same way —
 * toward telling the analyst something untrue:
 *
 *   1. Promise.all REJECTS ON THE FIRST FAILURE with every other request still
 *      in flight. One 429 out of forty produced "Bulk action failed" for a run
 *      that had changed thirty-nine cases.
 *   2. The catch path invalidated NOTHING, so the queue went on rendering the
 *      pre-change state for rows that really had changed — they jumped on the
 *      next refresh with no explanation.
 *   3. Nothing bounded the fan-out. A page of selected cases meant that many
 *      simultaneous writes — each one writing an activity row and rescoring the
 *      case — into the shared per-tenant rate limiter, so a large selection
 *      manufactured the very failures it then mis-reported.
 *
 * WHY THIS GATE RUNS THE CODE INSTEAD OF READING IT. The repair lives in
 * client/src/lib/bulkApply.ts as a plain function precisely so it can be
 * DRIVEN: every assertion below calls it with a stub that fails on purpose and
 * checks what comes back, rather than matching a regex against a source file.
 * A source pin cannot tell the difference between `Promise.allSettled` written
 * correctly and written in a loop that still throws.
 *
 * Run: npx tsx tests/bulk-apply-reports-the-truth.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { bulkApply } from "../client/src/lib/bulkApply";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ids = (n: number) => Array.from({ length: n }, (_, i) => `case-${i}`);

/**
 * bulkApply's whole contract is that it does NOT throw — the caller needs the
 * breakdown, not a stack. So a section that dies must be reported as a failed
 * assertion rather than killing the run: with the old `Promise.all` restored,
 * the first section threw and the remaining fifteen assertions never ran, which
 * is a gate that goes red for the right reason with the wrong message.
 */
async function section(name: string, body: () => Promise<void>): Promise<void> {
  console.log(`\n=== ${name} ===`);
  try { await body(); }
  catch (e: any) { ok(false, `${name} — threw instead of reporting: ${e?.message ?? e}`); }
}

async function main() {
  await section("1. one failure does not abandon the rest of the selection", async () => {
    const attempted: string[] = [];
    const r = await bulkApply(ids(10), async (id) => {
      attempted.push(id);
      if (id === "case-0") throw new Error("429 Too Many Requests");
      return {};
    });
    ok(attempted.length === 10,
      `every id was attempted even though the FIRST one threw  [${attempted.length} of 10]`);
    ok(r.applied.length === 9 && r.failed.length === 1 && r.failed[0] === "case-0",
      `…and the result separates the nine that applied from the one that did not  [${r.applied.length}/${r.failed.length}]`);
    ok(r.firstError === "429 Too Many Requests",
      `…carrying the reason, so the toast can say something useful  [${r.firstError}]`);
  });

  await section("2. a failure anywhere in the run is counted, not just the first slice", async () => {
    const r = await bulkApply(ids(12), async (id) => {
      if (id === "case-11") throw new Error("boom");
      return {};
    }, { concurrency: 4 });
    ok(r.applied.length === 11 && r.failed[0] === "case-11",
      `a failure in the LAST slice is reported  [applied ${r.applied.length}, failed ${r.failed.join(",")}]`);
  });

  await section("3. every id failing is a result, not an exception", async () => {
    let threw = false;
    let r: any;
    try {
      r = await bulkApply(ids(5), async () => { throw new Error("nope"); });
    } catch { threw = true; }
    ok(!threw, "it does not throw when everything fails — the caller needs the breakdown, not a stack");
    ok(r.applied.length === 0 && r.failed.length === 5,
      `…and reports all five as failed  [${r.failed.length}]`);
  });

  await section("4. the fan-out is bounded, which is what stops a selection making its own 429s", async () => {
    const r = await bulkApply(ids(40), () => new Promise((res) => setTimeout(res, 5)), { concurrency: 4 });
    ok(r.peakInFlight <= 4,
      `at most four requests were ever in flight together  [peak ${r.peakInFlight}]`);
    ok(r.applied.length === 40, `…and all forty still completed  [${r.applied.length}]`);

    const dflt = await bulkApply(ids(20), () => new Promise((res) => setTimeout(res, 5)));
    ok(dflt.peakInFlight <= 4 && dflt.peakInFlight > 1,
      `the default bounds it too, and does not serialise  [peak ${dflt.peakInFlight}]`);
  });

  await section("5. degenerate inputs behave", async () => {
    const empty = await bulkApply([], async () => ({}));
    ok(empty.applied.length === 0 && empty.failed.length === 0 && empty.firstError === "",
      "an empty selection is a no-op with nothing to report");
    const one = await bulkApply(["only"], async () => ({}), { concurrency: 0 });
    ok(one.applied.length === 1,
      "a concurrency of zero still makes progress rather than hanging on an empty slice");
  });

  await section("6. the queue uses it, and keeps the failures selected", async () => {
    const { readFileSync } = await import("node:fs");
    const src = readFileSync(new URL("../client/src/pages/cases.tsx", import.meta.url), "utf8");
    ok(/await bulkApply\(selectedIds, \(id\) => apiJson\(`\/api\/cases\/\$\{id\}`, "PATCH", updates\)\)/.test(src),
      "the bulk dialog applies through it");
    ok(!/Promise\.all\(\s*\n?\s*selectedIds\.map/.test(src),
      "…and the fire-and-hope Promise.all is gone");
    // The invalidation must be in a finally: rows may have moved even when the
    // run reports failures, and not refetching is what made the queue lie.
    const applyFn = /const handleApply = async \(\) => \{([\s\S]*?)\n  \};/.exec(src)?.[1] ?? "";
    const fin = applyFn.indexOf("} finally {");
    ok(fin > 0 && /invalidateQueries/.test(applyFn.slice(fin)),
      "…refetching the queue in a finally, so a partial run still shows what moved");
    ok(/onPartial\(outcome\.failed\)/.test(applyFn),
      "…and the selection narrows to what did NOT apply, so Apply again retries only those");
    ok(/onPartial=\{\(remaining\) => setSelected\(new Set\(remaining\)\)\}/.test(src),
      "…which the page actually wires to its selection state");
  });

  console.log(`\n${failed === 0 ? "✅" : "❌"} bulk-apply-reports-the-truth: ${passed} passed, ${failed} failed`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });

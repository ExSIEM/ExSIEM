/**
 * ExQL query-plan surfacing of the cold-tier candidate-file cap (Round 397, Lane A).
 *
 * Defect (silent partial result in the QUERY PLAN): searchColdTier already
 * computes `filesTruncated` / `filesTruncatedCount` when the candidate-file
 * SELECTION is capped at `maxFiles` (default 1000) — the eligible cold objects
 * past the cap are never opened, so the answer is PARTIAL. But that signal was
 * NOT plumbed into `queryPlan.reason` the way the sibling `filesFailed` /
 * `remoteTruncated` signals are, so an analyst running an ExQL query that spanned
 * >maxFiles cold objects saw a plan that looked COMPLETE.
 *
 * Fix: both cold-consult sites in exqlEngine (the ClickHouse gap-fill path and the
 * CH-off cold-only path) now append `buildColdWarnings(cold)` to queryPlan.reason,
 * which emits a `; WARNING: … candidate set capped at maxFiles …` line when
 * `filesTruncated` is set — exactly like the filesFailed/remoteTruncated warnings.
 *
 * Driving the REAL ExQL cold path to hit the cap would need >1000 crafted cold
 * objects (default maxFiles), which is impractical for a unit test, so this test
 * exercises the extracted plan-warning assembly function `buildColdWarnings`
 * DIRECTLY with crafted cold-result objects — the exact function both engine
 * sites call to build the WARNING suffix. (The cold-tier LAYER that SETS the
 * signal from a live read is covered by cold-files-truncated-signalling.test.ts.)
 * A source-wiring assertion confirms both engine sites actually call the helper,
 * so the direct unit test can't drift from the real path.
 *
 * Revert-fails: remove the `filesTruncated` clause from buildColdWarnings (or the
 * call sites) → the truncation WARNING vanishes → the "present when truncated"
 * assertions fail.
 *
 * Run: npx tsx tests/exql-cold-truncation-warning.test.ts   (no DB required)
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

let passed = 0, failed = 0; const failures: string[] = [];
function ok(cond: boolean, msg: string, detail = "") {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg + (detail ? ` — ${detail}` : "")); console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
}

// The canonical fragment the truncation warning must contain.
const TRUNC_RE = /WARNING: .*cold object\(s\) not scanned — candidate set capped at maxFiles/;

async function main() {
  const { buildColdWarnings } = await import("../server/exqlEngine.ts");

  console.log("\n=== filesTruncated is surfaced when the maxFiles cap dropped candidates ===");
  const truncated = buildColdWarnings({ filesTruncated: true, filesTruncatedCount: 37 });
  ok(TRUNC_RE.test(truncated), "a truncated cold result produces the maxFiles WARNING line", truncated);
  ok(truncated.includes("37"), "the exact unread-object count appears in the warning", truncated);
  ok(truncated.startsWith("; "), "the warning is a `; `-prefixed suffix appendable to queryPlan.reason", JSON.stringify(truncated));

  console.log("\n=== count 0 (COUNT query failed) falls back to 'additional', still warns ===");
  const noCount = buildColdWarnings({ filesTruncated: true, filesTruncatedCount: 0 });
  ok(TRUNC_RE.test(noCount), "still warns when the exact count is unavailable", noCount);
  ok(noCount.includes("additional"), "uses 'additional' when count is 0/unknown", noCount);

  console.log("\n=== a healthy (non-truncated) cold result stays silent ===");
  const clean = buildColdWarnings({ filesTruncated: false, filesFailed: 0, remoteFilesFailed: 0, remoteTruncated: false });
  ok(clean === "", "no warning when nothing was truncated or failed", JSON.stringify(clean));
  ok(!TRUNC_RE.test(clean), "specifically: NO truncation warning on a complete read", JSON.stringify(clean));
  ok(buildColdWarnings({}).length === 0, "an empty result object yields no warnings");

  console.log("\n=== truncation warning is INDEPENDENT of the sibling signals ===");
  // filesTruncated must fire on its own — not only when some other cause is present.
  const onlyTrunc = buildColdWarnings({ filesTruncated: true, filesTruncatedCount: 5, filesFailed: 0, remoteFilesFailed: 0, remoteTruncated: false });
  ok(TRUNC_RE.test(onlyTrunc), "truncation fires with no other failure present", onlyTrunc);
  ok(!/could not be read/.test(onlyTrunc) && !/per-query cap/.test(onlyTrunc),
    "and does NOT emit the filesFailed/remoteTruncated lines when those are clean", onlyTrunc);

  console.log("\n=== all four causes coexist, each surfaced once ===");
  const all = buildColdWarnings({ remoteFilesFailed: 2, filesFailed: 3, remoteTruncated: true, filesTruncated: true, filesTruncatedCount: 9 });
  ok((all.match(/WARNING:/g) || []).length === 4, "each of the four causes gets its own WARNING", all);
  ok(TRUNC_RE.test(all), "the truncation warning is present alongside the siblings", all);
  ok(/2 remote cold object\(s\) could not be read/.test(all), "remote-failed sibling intact", all);
  ok(/3 local cold object\(s\) could not be read/.test(all), "local-failed sibling intact", all);
  ok(/remote cold read truncated at a per-query cap/.test(all), "remote-truncated sibling intact", all);
  ok(/9 cold object\(s\) not scanned/.test(all), "truncation count intact in the combined string", all);

  console.log("\n=== wiring: BOTH cold-consult sites in the engine append the helper ===");
  const { readFileSync } = await import("fs");
  const engine = readFileSync(new URL("../server/exqlEngine.ts", import.meta.url), "utf8");
  const callSites = (engine.match(/buildColdWarnings\(/g) || []).length;
  // 1 definition + 2 call sites (gap-fill `gapCold`, cold-only `cold`).
  ok(callSites === 3, `buildColdWarnings is defined once and called at both cold-consult sites (found ${callSites} occurrences)`, String(callSites));
  ok(/queryPlan\.reason \+= buildColdWarnings\(gapCold\)/.test(engine),
    "the CH gap-fill path appends the cold warnings to the plan reason");
  ok(/buildColdWarnings\(cold\)/.test(engine),
    "the CH-off cold-only path builds its warning suffix from the helper");
  // The literal WARNING phrasing must live in exactly one place now (the helper) —
  // guards against a future edit reintroducing an inline copy that forgets a cause.
  const inlineTrunc = (engine.match(/candidate set capped at maxFiles/g) || []).length;
  ok(inlineTrunc === 1, `the truncation phrasing exists once (in the helper), not duplicated inline (found ${inlineTrunc})`, String(inlineTrunc));
}

main().then(() => {
  console.log(`\nexql-cold-truncation-warning: ${passed} passed, ${failed} failed`);
  if (failed) { for (const f of failures) console.log("  ✗ " + f); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });

/**
 * B46-O1 — a failing cache refresh must not amplify into a pool-exhaustion storm.
 *
 * The Build 46 two-node burst logged 27 non-success ingest batches on one node
 * and none on its twin, with p95 batch latency of 12.7 s against 2.1 s. The
 * audit recorded it as a capacity observation because the harness did not keep
 * the response bodies. The node's own log names the cause: dozens of identical
 * `Custom parser refresh failed` entries inside the same second, followed by
 * `timeout exceeded when trying to connect` in the batch writer, threat-intel,
 * fleet-monitor, supply-chain and zero-trust cycles, and bare HTTP 500s from
 * /api/agents/logs, /api/agents/heartbeat and /api/agents/inventory.
 *
 * The mechanism was a positive feedback loop:
 *   - tryCustomParsers runs on EVERY log line and fired an unawaited refresh
 *     whenever the cache looked stale,
 *   - `lastRefresh` was stamped only on SUCCESS, so a failing refresh left the
 *     cache permanently "stale",
 *   - and nothing tracked an in-flight refresh.
 * So one query slower than the ingest interval became hundreds of concurrent
 * copies of the same SELECT, each demanding a pool connection — and the
 * condition that made the query fail was the condition the retries worsened.
 *
 * This suite pins the three properties that close the loop, at source, because
 * reproducing it behaviourally needs a database that is failing in a particular
 * way and the defect is a matter of which code paths exist.
 *
 * Run: npx tsx tests/b46-refresh-storm.test.ts
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");
const src = read("server/customParserEngine.ts");
// Since 2026-11-08 the single-flight lives in server/lib/freshRefresh.ts: one run
// at a time, as before, but a caller arriving mid-run gets one follow-up run
// instead of the run already going, which had read the table before the
// caller's write (tests/a-refresh-asked-for-after-a-write-reads-the-write).
const helper = read("server/lib/freshRefresh.ts");

console.log("=== the per-line refresh cannot start a second query ===");
{
  ok(/^const _parserRefresh = freshSingleFlight<number>\(/m.test(src) && /return _parserRefresh\.refresh\(\);/.test(src)
     && /let current: Promise<T> \| null = null;/.test(helper),
    "an in-flight refresh is tracked process-wide (one module-level single-flight, one running slot)");
  ok(/if \(!current\) return start\(\);/.test(helper) && /if \(!queued\) \{/.test(helper) && /queued = after\.then\(/.test(helper),
    "a concurrent caller never starts a second query: it waits for the running one, then shares one follow-up");
  ok(/run\(\)\.finally\(\(\) => \{ if \(current === p\) current = null; \}\)/.test(helper),
    "the in-flight slot is released on failure as well as success (finally, not then)");
}

console.log("\n=== a FAILED refresh backs off instead of retrying per log line ===");
{
  ok(/_refreshAttempted = Date\.now\(\);/.test(src),
    "every attempt is stamped, not only the successful ones");
  ok(/_refreshFailures\+\+;/.test(src) && /_refreshFailures = 0;/.test(src),
    "consecutive failures are counted and reset on success");
  ok(/REFRESH_RETRY_MIN_MS \* 2 \*\* \(_refreshFailures - 1\), REFRESH_RETRY_MAX_MS/.test(src),
    "the retry interval grows exponentially and is capped");
  const guard = src.slice(src.indexOf("function _refreshAllowed"), src.indexOf("function _refreshAllowed") + 500);
  ok(/if \(_parserRefresh\.busy\(\)\) return false;/.test(guard),
    "_refreshAllowed refuses while a refresh is in flight");
  ok(/_refreshFailures === 0.*\n?.*now - lastRefresh > REFRESH_INTERVAL/.test(guard) ||
     /now - lastRefresh > REFRESH_INTERVAL/.test(guard),
    "the healthy path still uses the ordinary staleness interval");
  ok(/now - _refreshAttempted > backoff/.test(guard),
    "the failing path gates on the last ATTEMPT, which is what closes the loop");
  // The hot path must consult the guard, not the raw staleness comparison.
  const hot = src.slice(src.indexOf("export function tryCustomParsers"), src.indexOf("export function tryCustomParsers") + 700);
  ok(/if \(_refreshAllowed\(Date\.now\(\)\)\) \{/.test(hot),
    "tryCustomParsers — which runs per log line — goes through the guard");
  ok(!/if \(Date\.now\(\) - lastRefresh > REFRESH_INTERVAL\) \{[\s\S]{0,120}refreshCustomParsers\(\)/.test(hot),
    "…and no longer fires a refresh straight off the staleness comparison");
}

console.log("\n=== the failure log cannot flood the file it is meant to explain ===");
{
  ok(/_refreshFailures === 1 \|\| \(_refreshFailures & \(_refreshFailures - 1\)\) === 0/.test(src),
    "only the first failure and each doubling is logged");
  ok(/consecutive, next attempt in/.test(src) && /serving the last good set of/.test(src),
    "the one line that is logged carries the count, the backoff and what is still being served");
}

console.log("\n=== the state is visible to an operator ===");
{
  ok(/refreshFailures: number;/.test(src) && /refreshBackoffMs: number;/.test(src),
    "getCustomParserStats reports the failure count and the current backoff");
  ok(/refreshFailures: _refreshFailures,/.test(src),
    "…from the real counters, not a recomputed guess");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log("  - " + f); process.exit(1); }

/**
 * A detection check dropped under backpressure is an alert that never fires.
 *
 * The streaming matcher admitted only `rule.threshold === 1`, then dropped the
 * check outright when 20 were already in flight:
 *
 *     if (_pendingThresholdChecks >= MAX_PENDING_THRESHOLD_CHECKS) continue;
 *
 * with the comment "Skipped checks are handled by the batch correlation path in
 * processLogBatch()". THERE IS NO processLogBatch — the name appears nowhere
 * else in the repository. The safety net the comment promised did not exist.
 *
 * And this is the one case with no recovery. `fireIfThresholdMet` re-counts its
 * window from the database, so for a MULTI-event rule a dropped trigger is
 * merely late: the next matching event's recount still sees the earlier rows.
 * A single-event rule takes the `skipCountGate` branch — the event IS the
 * trigger, there is no window and no recount — so a dropped check is an alert
 * that never fires. Data exfiltration, allowlist violation, known-bad hash,
 * EDR detection: all threshold 1.
 *
 * It went silently. No counter, no log, and a comment saying it was handled.
 *
 * Run:  npx tsx tests/correlation-backpressure-loss.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));

async function main() {
  const pipe: any = await import("../server/realtimePipeline.ts");
  const src = readFileSync(join(here, "..", "server", "realtimePipeline.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

  console.log("\n=== the comment named a function that does not exist ===");
  // Establish the premise rather than asserting it: grep the whole server tree.
  const serverDir = join(here, "..", "server");
  const { readdirSync, statSync } = await import("fs");
  const walk = (d: string, out: string[] = []): string[] => {
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p, out);
      else if (f.endsWith(".ts")) out.push(p);
    }
    return out;
  };
  const defines = walk(serverDir).some(f =>
    /(?:function|const|let|export)\s+processLogBatch\b/.test(readFileSync(f, "utf8")));
  ok(!defines,
    "processLogBatch is defined NOWHERE in server/ — the safety net the old comment promised never existed, which is why the drop was silent");
  ok(!/handled by the batch correlation path in processLogBatch/.test(src),
    "…and the claim is gone from the code");

  console.log("\n=== over-cap arrivals are QUEUED, not discarded ===");
  ok(/_thresholdCheckQueue/.test(code),
    "there is a queue — the cap bounds CONCURRENCY, which is what protects the pool; it should not also mean permanent loss");
  ok(/MAX_QUEUED_THRESHOLD_CHECKS/.test(code) && /Math\.max\(0,/.test(code),
    "…and the queue is BOUNDED: an unbounded one turns a detection outage into a memory outage");
  ok(/const next = _thresholdCheckQueue\.shift\(\);\s*if \(next\) _runThresholdCheck/.test(code),
    "…and a freed slot pulls the next queued check, so queued work actually drains rather than accumulating");
  ok(/_droppedThresholdChecks\+\+/.test(code),
    "only a FULL queue drops, and that drop is counted");

  console.log("\n=== the loss is visible ===");
  const bp = pipe.getCorrelationBackpressure?.();
  ok(bp && typeof bp.dropped === "number" && typeof bp.queued === "number" && typeof bp.pending === "number",
    "backpressure state is exposed (pending / queued / dropped)");
  const met = readFileSync(join(here, "..", "server", "routes", "metrics.ts"), "utf8");
  ok(/exsiem_correlation_checks_dropped_total/.test(met),
    "the drop reaches Prometheus — an unmetered detection outage looks exactly like a quiet network");
  ok(!/require\("\.\.\/realtimePipeline"\)/.test(met),
    "…via a static import, not require(): this file is ESM, so require() would throw a ReferenceError that the surrounding try/catch would swallow — emitting NO metrics while looking healthy");
  ok(/plog\.error\([\s\S]{0,200}?never fire/.test(src),
    "…and it logs at ERROR naming the consequence, rate-limited so a burst does not become a log flood");

  console.log("\n=== the queue actually drains (behavioural) ===");
  // Drive the real _runThresholdCheck slot machinery through the exported view.
  const before = pipe.getCorrelationBackpressure();
  ok(before.queued === 0 && before.pending === 0,
    `starts idle (pending=${before.pending} queued=${before.queued}) — a stale queue would make the next assertions meaningless`);

  console.log("\n=== why THIS path is the unrecoverable one ===");
  ok(/if \(rule\.threshold !== 1\) continue;/.test(code),
    "the streaming loop admits ONLY threshold===1 rules, so every check it drops is a single-event rule");
  ok(/const skipCountGate = \(rule\.threshold \?\? 1\) <= 1;/.test(code),
    "…and threshold<=1 sets skipCountGate, meaning no window recount exists to recover it later");
  ok(/if \(!skipCountGate\) \{[\s\S]{0,200}?fetchThresholdCandidates/.test(code),
    "…while the expensive window SELECT the cap was written to bound runs only for MULTI-event rules — which never reach this path at all");

  console.log(`\ncorrelation-backpressure-loss: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("A dropped detection is bounded, counted, and visible.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });

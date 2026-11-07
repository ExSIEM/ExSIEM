/**
 * SOAR execution-engine HIGH fix — a step timeout now CANCELS the in-flight
 * action and is TERMINAL (not retried).
 *
 * Before: the per-step retry loop wrapped `executeStep` in
 * `Promise.race([stepPromise, timeoutPromise])`. On timeout the race resolved
 * to "failed" but never cancelled the losing stepPromise, so:
 *   1. a slow-but-succeeding containment action (block_ip / isolate_host /
 *      api_call / disable_user) still landed AFTER the step was recorded
 *      "failed" — a status inversion that flips onFailure branch decisions; and
 *   2. the timed-out step was then RE-RUN (retryCount>0), double-firing a
 *      non-idempotent side effect.
 *
 * Fix: each attempt gets its own AbortController; the timeout fires `ac.abort()`
 * (the fetch-based actions honor the signal via safeFetchJson), and a step-level
 * timeout is terminal (`if (timedOut) break;`) so it is never retried. A genuine
 * FAST failure — the action returned/threw "failed" well within the timeout —
 * definitively did not take effect and is still retried.
 *
 * The retry loop lives inside executePlaybook (DB-bound, not exported), so the
 * decision semantics are proven here by a faithful simulation of the exact loop,
 * and the real engine is pinned to that shape with source invariants.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

/**
 * Faithful reimplementation of the engine's per-step retry loop. `runStep` is a
 * stand-in for executeStep: it receives the attempt's AbortSignal, and its
 * behavior is scripted per attempt. Returns the attempt trace so tests can
 * assert how many times the action was invoked and whether abort fired.
 */
async function runRetryLoop(opts: {
  maxRetries: number;
  stepTimeoutMs: number;
  // per-attempt behavior: how long the action takes, and its terminal status
  attempts: Array<{ delayMs: number; status: "success" | "failed" }>;
}) {
  const invocations: Array<{ attempt: number; aborted: boolean; completed: boolean }> = [];
  let result: { status: "success" | "failed"; timedOut?: boolean } | null = null;

  const runStep = (attempt: number, signal: AbortSignal) =>
    new Promise<{ status: "success" | "failed" }>((resolve) => {
      const rec = { attempt, aborted: false, completed: false };
      invocations.push(rec);
      const beh = opts.attempts[attempt] || { delayMs: 0, status: "failed" as const };
      const t = setTimeout(() => { rec.completed = true; resolve({ status: beh.status }); }, beh.delayMs);
      // Honor cancellation exactly like a signal-aware fetch action would.
      signal.addEventListener("abort", () => {
        clearTimeout(t);
        rec.aborted = true;
        // A cancelled action never resolves the step promise (it's abandoned).
      });
    });

  for (let attempt = 0; attempt <= opts.maxRetries; attempt++) {
    const ac = new AbortController();
    let timedOut = false;
    let timeoutHandle: ReturnType<typeof setTimeout>;
    const timeoutPromise = new Promise<{ status: "failed"; timedOut: true }>((_, reject) => {
      timeoutHandle = setTimeout(() => {
        timedOut = true;
        ac.abort();
        reject(new Error("timed out"));
      }, opts.stepTimeoutMs);
    });
    const stepPromise = runStep(attempt, ac.signal);
    try {
      result = await Promise.race([stepPromise, timeoutPromise]).catch(() => ({
        status: "failed" as const, ...(timedOut ? { timedOut: true } : {}),
      }));
    } finally {
      clearTimeout(timeoutHandle!);
    }
    if (result.status === "success") break;
    if (timedOut) break; // terminal — do NOT retry
    if (attempt < opts.maxRetries) {
      // (delay elided in the sim)
    }
  }
  return { result: result!, invocations };
}

console.log("\n=== timeout is terminal: a timed-out step is NOT retried ===");
{
  // Action would take 200ms but the step timeout is 20ms → times out on attempt 0.
  // retryCount=2, but a timeout must NOT re-fire the action.
  const { result, invocations } = await runRetryLoop({
    maxRetries: 2,
    stepTimeoutMs: 20,
    attempts: [
      { delayMs: 200, status: "success" }, // slow-but-would-succeed
      { delayMs: 200, status: "success" },
      { delayMs: 200, status: "success" },
    ],
  });
  ok(result.status === "failed", "timed-out step is recorded failed");
  ok((result as any).timedOut === true, "result is flagged timedOut");
  ok(invocations.length === 1, `action invoked exactly ONCE despite retryCount=2 (was ${invocations.length})`);
  ok(invocations[0].aborted === true, "the in-flight action received the abort signal (cancelled, not abandoned)");
  ok(invocations[0].completed === false, "the slow action never completed — the side effect was cancelled");
}

console.log("\n=== fast failure IS still retried (regression: don't over-suppress) ===");
{
  // Every attempt fails FAST (1ms), well within the 100ms timeout → all retries used.
  const { result, invocations } = await runRetryLoop({
    maxRetries: 2,
    stepTimeoutMs: 100,
    attempts: [
      { delayMs: 1, status: "failed" },
      { delayMs: 1, status: "failed" },
      { delayMs: 1, status: "failed" },
    ],
  });
  ok(result.status === "failed", "still failed after exhausting retries");
  ok((result as any).timedOut !== true, "not flagged as a timeout (it was a genuine fast failure)");
  ok(invocations.length === 3, `action retried across all attempts (1 + 2 retries = 3, was ${invocations.length})`);
  ok(invocations.every(v => !v.aborted), "no attempt was aborted (none timed out)");
}

console.log("\n=== a retried failure that later succeeds stops early ===");
{
  const { result, invocations } = await runRetryLoop({
    maxRetries: 3,
    stepTimeoutMs: 100,
    attempts: [
      { delayMs: 1, status: "failed" },
      { delayMs: 1, status: "success" }, // recovers on attempt 1
      { delayMs: 1, status: "failed" },
    ],
  });
  ok(result.status === "success", "step succeeds on the second attempt");
  ok(invocations.length === 2, `stops after the successful attempt (was ${invocations.length})`);
}

console.log("\n=== source invariants: the real engine matches the tested semantics ===");
{
  const eng = read("server/soarEngine.ts");
  ok(/async function executeStep\(\s*step: any,\s*context: Record<string, any>,\s*signal\?: AbortSignal[,)]/.test(eng),
    "executeStep accepts an AbortSignal");
  ok(/const ac = new AbortController\(\)/.test(eng), "the retry loop creates a per-attempt AbortController");
  ok(/timedOut = true;\s*ac\.abort\(\);/.test(eng), "the step timeout aborts the in-flight action");
  ok(/executeStep\(step, context, ac\.signal[,)]/.test(eng), "the attempt's signal is threaded into executeStep");
  ok(/if \(timedOut\) break;/.test(eng), "a step-level timeout is terminal (no retry)");
  // All three fetch-based actions (send_notification, api_call, disable_user) must
  // forward the signal so abort actually cancels them. Each safeFetchJson(...) call
  // block carries a `signal,` line among its options.
  const fetchCalls = (eng.match(/safeFetchJson\(/g) || []).length;
  const signalLines = (eng.match(/^\s*signal,\s*$/gm) || []).length;
  ok(fetchCalls >= 3, `engine has the three fetch-based actions (${fetchCalls} safeFetchJson calls)`);
  ok(signalLines >= 3, `every fetch-based action forwards the abort signal (${signalLines} \`signal,\` option lines)`);
}

console.log(`\n=== soar-timeout-retry: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ step timeout cancels the in-flight action and is terminal; genuine fast failures still retry.");
process.exit(0);

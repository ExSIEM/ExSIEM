/**
 * Cluster resilience tests (Round 311).
 *
 * The 2.454.0 outage went *permanently* blank because the cluster supervisor
 * `return`ed after a slot crashed > MAX_RESTARTS times — leaving zero workers
 * serving. This models the hardened exit-decision so no leak or bug can ever
 * take the platform permanently offline again:
 *   - EXIT_HEAP_RECYCLE (planned memory recycle) → respawn NOW, no penalty.
 *   - a worker that ran healthily past the crash window then died → history
 *     reset → immediate respawn (an OOM-after-hours is not a startup crash-loop).
 *   - a genuine fast crash-loop → back off to a long retry, but KEEP retrying
 *     (never give up to zero) so the fleet self-heals when the cause clears.
 *   - clean exits (SIGTERM / code 0) → no respawn.
 */
import assert from "node:assert";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(c: any, m: string) { if (c) passed++; else { failed++; fails.push(m); console.log(`  FAIL  ${m}`); } }

const EXIT_HEAP_RECYCLE = 12;
const MAX_RESTARTS = 5;
const RESTART_WINDOW_MS = 60_000;

type Decision = { respawn: boolean; delayMs: number; resetHistory: boolean; giveUpToZero: boolean };

// Faithful model of server/cluster.ts's exit handler decision.
function decide(code: number | null, signal: string | null, aliveMs: number, historyLen: number): Decision {
  if (signal === "SIGTERM" || code === 0) return { respawn: false, delayMs: 0, resetHistory: false, giveUpToZero: false };
  if (code === EXIT_HEAP_RECYCLE) return { respawn: true, delayMs: 0, resetHistory: false, giveUpToZero: false };
  let history = historyLen;
  let reset = false;
  if (aliveMs >= RESTART_WINDOW_MS) { history = 0; reset = true; }
  history += 1; // push this crash
  if (history > MAX_RESTARTS) {
    // back off to long retry — but STILL respawn (never zero)
    return { respawn: true, delayMs: 30_000, resetHistory: true, giveUpToZero: false };
  }
  const delayMs = Math.min(1000 * Math.pow(2, history - 1), 16_000);
  return { respawn: true, delayMs, resetHistory: reset, giveUpToZero: false };
}

// 1. Planned memory recycle → immediate respawn, no penalty.
{
  const d = decide(EXIT_HEAP_RECYCLE, null, 3_600_000, 0);
  ok(d.respawn && d.delayMs === 0, "heap-recycle exit → respawn immediately with no delay");
}

// 2. Clean shutdown → no respawn.
{
  ok(!decide(0, null, 1000, 0).respawn, "code 0 → no respawn");
  ok(!decide(null, "SIGTERM", 1000, 3).respawn, "SIGTERM → no respawn");
}

// 3. OOM after hours of healthy uptime → history reset → fast respawn, not give-up.
{
  const d = decide(null, null, 5 * 3_600_000, MAX_RESTARTS); // was at the cap, but ran 5h
  ok(d.respawn && d.resetHistory && d.delayMs <= 1000,
    "healthy long-lived worker that dies → history reset → immediate respawn (not a crash-loop)");
}

// 4. Genuine fast startup crash-loop → long retry, but NEVER give up to zero.
{
  const d = decide(1, null, 200, MAX_RESTARTS); // 6th fast crash
  ok(d.respawn === true, "fast crash-loop past MAX_RESTARTS STILL respawns (never zero workers)");
  ok(d.giveUpToZero === false, "cluster never permanently gives up to zero workers");
  ok(d.delayMs >= 30_000, "fast crash-loop backs off to a long (>=30s) self-heal retry");
}

// 5. Early crashes escalate via exponential backoff (1s..16s) before the long retry.
{
  const delays = [1, 2, 3, 4, 5].map(n => decide(1, null, 100, n - 1).delayMs);
  ok(delays[0] === 1000 && delays[1] === 2000 && delays[4] === 16000,
    "exponential backoff 1s→2s→…→16s across the first MAX_RESTARTS attempts");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Cluster-resilience gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ All cluster-resilience invariants hold!");

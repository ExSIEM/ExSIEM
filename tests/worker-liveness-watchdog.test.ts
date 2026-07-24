/**
 * Hung-worker liveness watchdog (server/cluster.ts).
 *
 * cluster.on("exit") only fires when a worker CRASHES. A worker whose event loop
 * is BLOCKED (runaway sync op, pathological regex, deadlocked await) stays alive,
 * keeps its SO_REUSEPORT socket, and black-holes its share of traffic — but never
 * emits "exit", so it was never respawned. Self-healing covered crashes but not
 * hangs. The watchdog uses the existing 5 s WORKER_STATS heartbeat as the liveness
 * signal: a loop that can't fire its own 5 s interval is wedged, so a worker that
 * heartbeated once and then went silent past the timeout is SIGKILL'd → respawned.
 *
 * This tests the pure decision (isWorkerHung) behaviourally and asserts the
 * watchdog + heartbeat are wired in source. No DB / no forking.
 * Run: npx tsx tests/worker-liveness-watchdog.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, resolve } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

async function main() {
  const { isWorkerHung } = await import("../server/cluster");
  const now = 1_000_000;
  const T = 60_000;

  // ── Behaviour of the liveness decision ──────────────────────────────────────
  console.log("\n── isWorkerHung decision ──");
  ok(isWorkerHung({ lastSeen: undefined, now, timeoutMs: T }) === false,
    "a worker that has NEVER heartbeated is not judged (still starting up)");
  ok(isWorkerHung({ lastSeen: now - 3_000, now, timeoutMs: T }) === false,
    "a worker heartbeating recently is healthy");
  ok(isWorkerHung({ lastSeen: now - (T + 5_000), now, timeoutMs: T }) === true,
    "a worker silent past the timeout is hung");
  ok(isWorkerHung({ lastSeen: now - T, now, timeoutMs: T }) === false,
    "exactly at the timeout is not yet hung (strict >)");
  ok(isWorkerHung({ lastSeen: now - (T + 1), now, timeoutMs: T }) === true,
    "one ms past the timeout is hung");

  // ── Source-invariants: the watchdog + heartbeat are actually wired ──────────
  console.log("\n── watchdog wiring (cluster.ts) ──");
  const src = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../server/cluster.ts"), "utf8");
  ok(/WORKER_LIVENESS_WATCHDOG/.test(src) && /WORKER_LIVENESS_TIMEOUT_MS/.test(src),
    "watchdog is configurable (WORKER_LIVENESS_WATCHDOG / _TIMEOUT_MS)");
  ok(/isWorkerHung\(/.test(src), "watchdog uses the isWorkerHung decision");
  ok(/kill\(["']SIGKILL["']\)/.test(src),
    "an unresponsive worker is SIGKILL'd (a blocked loop can't run a SIGTERM handler)");
  // The SIGKILL must land on the respawn path: the exit handler only skips respawn
  // for SIGTERM / code 0, so a SIGKILL'd worker is respawned.
  ok(/signal === "SIGTERM" \|\| code === 0/.test(src),
    "exit handler respawns non-clean exits (SIGKILL → respawn, not skipped)");
  // The heartbeat that feeds the watchdog must be sent unconditionally on a timer,
  // otherwise an idle worker would look hung.
  const idx = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../server/index.ts"), "utf8");
  ok(/reportWorkerStats\(\{[\s\S]{0,400}?\}\);\s*\n\s*\},\s*5_?000\)/.test(idx) || /reportWorkerStats\(/.test(idx) && /},\s*5_?000\)/.test(idx),
    "workers heartbeat unconditionally every 5s (reportWorkerStats on a fixed interval)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Hung-worker liveness watchdog: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ A hung (event-loop-blocked) worker is now detected and recycled, not just a crashed one.");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });

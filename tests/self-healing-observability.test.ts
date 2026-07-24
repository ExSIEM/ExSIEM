/**
 * Self-healing observability — worker-recycle counters on /metrics.
 *
 * The cluster respawns crashed workers, recycles them before OOM, and SIGKILLs a
 * wedged one (liveness watchdog). Those events used to be log-only; now each is
 * counted by reason and exposed as exsiem_worker_recycles_total{reason=...} so the
 * harness is OBSERVABLE — an operator can alert on a rising crash/hang rate and
 * actually see the platform healing itself.
 *
 * Verifies the accessor shape + the Prometheus emission + the primary-side
 * attribution (hang vs crash) is wired. Self-contained (dummy env; no forking).
 * Run: npx tsx tests/self-healing-observability.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(40);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, resolve } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

async function main() {
  const { getWorkerRecycles } = await import("../server/cluster");

  // ── Accessor shape ──────────────────────────────────────────────────────────
  const rc = getWorkerRecycles();
  ok(rc && typeof rc.crash === "number" && typeof rc.heapRecycle === "number" && typeof rc.hangKill === "number",
    "getWorkerRecycles() returns { crash, heapRecycle, hangKill } numbers");
  ok(rc.crash === 0 && rc.heapRecycle === 0 && rc.hangKill === 0, "counters start at zero");
  // Returned object is a copy — callers can't corrupt the internal counter.
  (rc as any).crash = 999;
  ok(getWorkerRecycles().crash === 0, "accessor returns a copy (internal counter not mutable by callers)");

  // ── Prometheus emission ──────────────────────────────────────────────────────
  const { renderPrometheus } = await import("../server/routes/metrics");
  const out = renderPrometheus();
  ok(/# TYPE exsiem_worker_recycles_total counter/.test(out), "exsiem_worker_recycles_total is a declared counter");
  for (const reason of ["crash", "heap_recycle", "hang"]) {
    ok(new RegExp(`exsiem_worker_recycles_total\\{reason="${reason}"\\} \\d+`).test(out), `emits reason="${reason}"`);
  }

  // ── Primary-side wiring (source-invariant) ────────────────────────────────────
  const cl = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../server/cluster.ts"), "utf8");
  ok(/workerRecycles\.heapRecycle\+\+/.test(cl), "a memory recycle increments heapRecycle");
  ok(/_hangKilling\.delete\(worker\.id\)\s*\)\s*workerRecycles\.hangKill\+\+/.test(cl) && /workerRecycles\.crash\+\+/.test(cl),
    "exit handler attributes a watchdog SIGKILL to hang, everything else to crash (no double-count)");
  ok(/_hangKilling\.add\(w\.id\)/.test(cl), "the watchdog marks a worker as hang-killed before SIGKILL");
  ok(/recycles: workerRecycles/.test(cl), "recycle counts are broadcast to workers on the stats snapshot");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Self-healing observability: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Worker recycles (crash / heap / hang) are counted and exposed on /metrics.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });

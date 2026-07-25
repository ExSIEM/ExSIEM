/**
 * Shared outbound circuit breaker (server/lib/circuitBreaker.ts).
 *
 * Every outbound integration already has a request timeout, but a persistently-down
 * endpoint still gets re-hit every alert and eats the full timeout each time. The
 * breaker short-circuits that: N consecutive failures OPEN it (calls skipped), a
 * cooldown later a single HALF-OPEN probe either CLOSES it (recovered) or re-OPENs
 * it (still down). This drives the full state machine with a VIRTUAL CLOCK (every
 * method takes `now`) so the transitions are deterministic, and verifies the
 * opt-in gate and the registry.
 *
 * Run: npx tsx tests/circuit-breaker.test.ts
 */
import { CircuitBreaker, getBreaker, breakerEnabled, allBreakerSnapshots, trippedBreakerCount, _resetBreakersForTest } from "../server/lib/circuitBreaker";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

function main() {
  // ── State machine with a virtual clock ─────────────────────────────────────
  const b = new CircuitBreaker("t", { failureThreshold: 3, cooldownMs: 1000, halfOpenMax: 1 });
  let t = 0;
  ok(b.allow(t) === true && b.snapshot().state === "closed", "starts CLOSED and allows calls");

  // Below threshold: stays closed.
  b.onFailure(t); b.onFailure(t);
  ok(b.snapshot().state === "closed" && b.allow(t) === true, "2 failures (< threshold 3) — still CLOSED");

  // Hitting the threshold trips it OPEN and blocks calls immediately.
  b.onFailure(t);
  ok(b.snapshot().state === "open", "3rd consecutive failure trips OPEN");
  ok(b.allow(t) === false, "OPEN breaker blocks calls (short-circuit, no endpoint hit)");
  ok(b.allow(t + 999) === false, "still blocked one ms before the cooldown elapses");

  // After cooldown, the first call becomes the HALF-OPEN probe.
  const probeAllowed = b.allow(t + 1000);
  ok(probeAllowed === true && b.snapshot().state === "half_open", "after cooldown, one probe is allowed (HALF-OPEN)");
  ok(b.allow(t + 1000) === false, "HALF-OPEN allows only halfOpenMax probes (2nd blocked)");

  // A failing probe re-OPENs and restarts the cooldown.
  b.onFailure(t + 1000);
  ok(b.snapshot().state === "open", "a failed probe re-OPENs the breaker");
  ok(b.allow(t + 1500) === false, "re-opened: cooldown restarts from the probe time (blocked at +500ms)");

  // A successful probe CLOSEs and resets the failure count.
  ok(b.allow(t + 2000) === true, "after the fresh cooldown, another probe is allowed");
  b.onSuccess();
  ok(b.snapshot().state === "closed" && b.snapshot().consecutiveFailures === 0, "a successful probe CLOSEs and resets failures");
  ok(b.allow(t + 2000) === true, "closed again — calls flow normally");

  // A success in the CLOSED state clears a partial failure streak.
  const b2 = new CircuitBreaker("s", { failureThreshold: 3 });
  b2.onFailure(0); b2.onFailure(0);
  b2.onSuccess();
  b2.onFailure(0); b2.onFailure(0);
  ok(b2.snapshot().state === "closed", "an interleaved success resets the streak (2+2 with a success between ≠ trip)");

  // failureThreshold floors at 1 (no divide-by-zero / instant-trip-on-construct).
  const b3 = new CircuitBreaker("z", { failureThreshold: 0 });
  ok(b3.allow(0) === true, "threshold clamped to ≥1 — a fresh breaker still allows the first call");
  b3.onFailure(0);
  ok(b3.snapshot().state === "open", "  ...and one failure trips the clamped-to-1 threshold");

  // ── Opt-in gate ────────────────────────────────────────────────────────────
  delete process.env.OUTBOUND_BREAKER_ENABLED;
  ok(breakerEnabled() === false, "breakerEnabled() defaults OFF (byte-for-byte no-op)");
  for (const v of ["1", "true", "on", "yes", "TRUE"]) { process.env.OUTBOUND_BREAKER_ENABLED = v; ok(breakerEnabled() === true, `OUTBOUND_BREAKER_ENABLED=${v} enables it`); }
  for (const v of ["0", "false", "off", ""]) { process.env.OUTBOUND_BREAKER_ENABLED = v; ok(breakerEnabled() === false, `OUTBOUND_BREAKER_ENABLED=${v} keeps it off`); }
  delete process.env.OUTBOUND_BREAKER_ENABLED;

  // ── Registry + observability ───────────────────────────────────────────────
  _resetBreakersForTest();
  const r1 = getBreaker("notify:a"); const r1b = getBreaker("notify:a");
  ok(r1 === r1b, "getBreaker returns the SAME instance for a key (per-destination state persists)");
  const r2 = getBreaker("notify:b", { failureThreshold: 1 });
  r2.onFailure(0); // opens (threshold 1)
  ok(trippedBreakerCount().open === 1, "trippedBreakerCount reports the open breaker");
  ok(allBreakerSnapshots().length === 2 && allBreakerSnapshots().some(s => s.key === "notify:b" && s.state === "open"), "allBreakerSnapshots exposes every breaker's state for /metrics");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Circuit breaker: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ The breaker opens on repeated failure, probes once after cooldown, and closes on recovery — opt-in, per-destination.");
  process.exit(0);
}

main();

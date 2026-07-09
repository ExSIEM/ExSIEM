/**
 * Pure agent connection-state derivation (shared/agentConnection.ts).
 *
 * Locks in the logic the Agents page uses for the live Online/Stale/Offline
 * indicator so it can't silently drift — and, critically, so its boundary stays
 * tied to the Fleet Health SLA (staleAfterSecs): within the window = Online,
 * past it = down (Stale then Offline). Deterministic (time injected).
 */

import { agentConnectionState, isAgentConnUp, type AgentConnLevel } from "../shared/agentConnection";

let passed = 0, failed = 0;
const failures: string[] = [];
function assertEq(got: any, exp: any, name: string) {
  const ok = JSON.stringify(got) === JSON.stringify(exp);
  if (ok) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name} — got ${JSON.stringify(got)}, expected ${JSON.stringify(exp)}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

const NOW = 1_000_000_000_000; // fixed "now"
const lvl = (lastMs: number | null, staleSecs: number): AgentConnLevel =>
  agentConnectionState(lastMs, NOW, staleSecs).level;

// ── Never connected ──────────────────────────────────────────────────────────
section("never connected");
assertEq(lvl(null, 300), "never", "null last-contact → never");
assertEq(lvl(undefined as any, 300), "never", "undefined → never");
assertEq(lvl(NaN, 300), "never", "NaN → never");
assertEq(agentConnectionState(null, NOW, 300).label, "Never connected", "never has human label");

// ── SLA boundary (staleAfterSecs = 300) ──────────────────────────────────────
section("SLA boundary @ 300s");
assertEq(lvl(NOW - 60_000, 300), "online", "60s ago → online");
assertEq(lvl(NOW - 300_000, 300), "online", "exactly at SLA (300s) → still online (inclusive)");
assertEq(lvl(NOW - 300_001, 300), "stale", "1ms past SLA → stale");
assertEq(lvl(NOW - 600_000, 300), "stale", "2× SLA (600s) → still stale (inclusive)");
assertEq(lvl(NOW - 600_001, 300), "offline", "past 2× SLA → offline");
assertEq(lvl(NOW - 86_400_000, 300), "offline", "a day ago → offline");

// ── Boundary tracks a custom SLA ─────────────────────────────────────────────
section("boundary follows the tenant SLA");
assertEq(lvl(NOW - 400_000, 300), "stale", "400s ago @ 300s SLA → stale");
assertEq(lvl(NOW - 400_000, 600), "online", "400s ago @ 600s SLA → online (SLA raised)");
assertEq(lvl(NOW - 700_000, 600), "stale", "700s ago @ 600s SLA → stale");

// ── Clock skew (future timestamp) ────────────────────────────────────────────
section("clock skew");
assertEq(lvl(NOW + 120_000, 300), "online", "future last-contact → online, not down");

// ── Degenerate SLA is clamped, never divides/negatives ───────────────────────
section("degenerate SLA clamps");
assertEq(lvl(NOW - 500, 0), "online", "staleSecs 0 clamps to 1s → 500ms ago → online");
assertEq(lvl(NOW - 5000, 0), "offline", "staleSecs 0 clamped to 1s → 5s ago → offline (>2s)");

// ── isAgentConnUp ────────────────────────────────────────────────────────────
section("isAgentConnUp");
assertEq(isAgentConnUp("online"), true, "online is up");
assertEq(isAgentConnUp("stale"), false, "stale is down");
assertEq(isAgentConnUp("offline"), false, "offline is down");
assertEq(isAgentConnUp("never"), false, "never is down");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Agent connection-state tests: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
console.log("\n✅ All agent connection-state invariants hold!");

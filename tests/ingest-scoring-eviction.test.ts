/**
 * Ingest threat-scoring state must stay bounded.
 *
 * computeThreatScore() stamps every ingested log with an inline anomaly score
 * and, as a side effect, keeps a per-tenant map of per-IP sliding-window state.
 * The 100k-per-tenant soft cap only drops entries on *overflow* (never on
 * staleness), and the outer per-tenant map was never trimmed by the hot path at
 * all — so evictStaleIpState() existed but had no caller, and an idle tenant that
 * once saw many IPs (or a deployment that churns through tenantIds) leaked that
 * state forever.
 *
 * The scorer now runs evictStaleIpState() inline, throttled to once/minute, so
 * stale per-IP entries are reclaimed and emptied tenant submaps disappear. This
 * pins both the direct eviction and the inline throttled sweep on a single
 * deterministic clock. DB-free.
 *
 * Usage: npx tsx tests/ingest-scoring-eviction.test.ts
 */
import { computeThreatScore, evictStaleIpState, _ingestScoringStats } from "../server/ingestThreatScoring.ts";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const TTL = 5 * 60_000; // IP_STATE_TTL_MS
// One monotonically increasing clock across the whole test — the inline sweep
// keeps module-level throttle state, so cases must share a timeline.
let T = 1_000_000_000;

console.log("\n=== evictStaleIpState reclaims stale entries and empty tenant submaps ===");
// First scored event: seeds tenant 'ta' with ip 'a'. (This first call also trips
// the once/minute sweep on an empty map — a harmless no-op that arms the clock.)
computeThreatScore({ tenantId: "ta", sourceIp: "10.0.0.1", message: "hello" }, T);
let s = _ingestScoringStats();
ok(s.tenants === 1 && s.totalIps === 1, "a scored event with a source IP creates one tenant/one IP entry");

// Advance past the TTL and evict directly.
const evicted = evictStaleIpState(T + TTL + 1);
ok(evicted === 1, "evictStaleIpState removes the now-stale entry (returns 1)");
s = _ingestScoringStats();
ok(s.totalIps === 0, "the stale IP entry is gone");
ok(s.tenants === 0, "the emptied per-tenant submap is reclaimed (outer map can't grow unboundedly)");

console.log("\n=== the scorer sweeps inline (state stays bounded without a separate interval) ===");
// New tenant seeded well after the last sweep so the next boundary is clean.
T = T + TTL + 100_000;                 // > 60s since last sweep → this call sweeps (empty), then inserts
computeThreatScore({ tenantId: "tb", sourceIp: "10.0.0.2" }, T);
s = _ingestScoringStats();
ok(s.tenants === 1 && s.totalIps === 1, "tenant tb seeded with one IP");

// Jump forward past both the sweep interval AND the TTL, then score another
// event. The inline sweep must fire *before* the insert and evict tb's stale IP.
T = T + TTL + 100_000;
computeThreatScore({ tenantId: "tb", sourceIp: "10.0.0.99" }, T);
s = _ingestScoringStats();
ok(s.totalIps === 1, "inline sweep evicted the stale IP before inserting the new one (net: 1, not 2)");
ok(s.tenants === 1, "tenant tb still present (it has a live IP again)");

console.log("\n=== scoring itself is unaffected ===");
const hit = computeThreatScore({ tenantId: "tb", message: "possible ransomware lockbit payload" }, T + 1);
ok(hit.score >= 0.9 && hit.flags.some((f) => f.startsWith("kw:")), "a high-risk keyword still scores high");
const calm = computeThreatScore({ tenantId: "tb", message: "user logged in" }, T + 2);
ok(calm.score >= 0 && calm.score <= 1, "a benign event returns a bounded score");

console.log(`\n=== ingest-scoring-eviction: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); process.exit(1); }
console.log("Inline threat-scoring state is now bounded (evictStaleIpState is wired in).");
process.exit(0);

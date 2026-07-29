/**
 * Multi-module hot-path soak: sustained high-cardinality ingest must not leak.
 *
 * A SIEM runs for months. The three DB-free in-memory accumulators on the ingest
 * hot path are each keyed on unbounded, spoofable input:
 *
 *   - ingestThreatScoring._ipStateByTenant  — keyed (tenantId, sourceIp); a
 *     forged-source flood mints a new per-IP state per event. Bounded by a
 *     100k/tenant soft cap PLUS an inline 5-min staleness sweep, so the *live*
 *     working set tracks only the recent window, not lifetime cardinality.
 *   - sourceRateLimiter.sourceBuckets       — keyed (tenantId, source); bounded
 *     by MAX_SOURCES (50k) with idle-sweep + evict-oldest on overflow.
 *   - parserHealth.sources                  — keyed (tenantId, source); bounded
 *     by MAX_SOURCES (10k) with LRU-ish evict-oldest on overflow.
 *
 * This pumps 200k DISTINCT keys through each (the classic slow-OOM shape — every
 * event a brand-new key) and asserts the tracked structure stays at/under its
 * documented cap and that heapUsed returns near baseline after a forced GC. If
 * any cap is reverted to "grow forever", the size assertion trips (200k >> cap)
 * and, on netflow-scale structures, the heap assertion follows.
 *
 * DB-free. Usage: npx tsx tests/hotpath-soak-bounds.test.ts
 *   (heap assertion only runs under --expose-gc; otherwise it is reported+skipped)
 */
import { computeThreatScore, evictStaleIpState, _ingestScoringStats } from "../server/ingestThreatScoring.ts";
import { checkSourceRate, getSourceRateStats } from "../server/sourceRateLimiter.ts";
import { recordParse, getParserHealthStats, _resetParserHealthForTest } from "../server/parserHealth.ts";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// parserHealth + ingest evict in O(1) (delete-oldest), so they run at high N.
// sourceRateLimiter's overflow reclaim scans the map once at the cap, so we drive
// it just past MAX_SOURCES (enough to prove eviction) to keep the gate fast.
const N = 200_000;
// MAX_SOURCES is 50k. sourceRateLimiter's overflow reclaim scans the map on each
// over-cap insert (O(n)), so we go just past the cap — enough to prove eviction
// pins the map at 50k — without paying that scan hundreds of thousands of times.
const N_SRC = 52_000;
const MB = 1048576;
const heap = () => process.memoryUsage().heapUsed;
const gc = () => { if ((global as any).gc) { (global as any).gc(); (global as any).gc(); } };
function randIp(i: number): string {
  return `${(i >>> 24) & 255}.${(i >>> 16) & 255}.${(i >>> 8) & 255}.${i & 255}`;
}

gc();
const heap0 = heap();

// ── 1. ingestThreatScoring: 200k distinct (tenant, IP) with advancing clock ────
{
  const TENANTS = 5;
  let now = 1_700_000_000_000;
  for (let i = 0; i < N; i++) {
    now += 50; // 50ms/event → the inline 5-min staleness sweep keeps only a ~6k window
    computeThreatScore({
      tenantId: `t${i % TENANTS}`,
      sourceIp: randIp((i * 2654435761) >>> 0),
      port: i % 65535,
      message: "connection established",
    }, now);
  }
  evictStaleIpState(now);
  const st = _ingestScoringStats();
  // Soft cap is 100k/tenant; the TTL sweep keeps the live set far below that.
  ok(st.totalIps <= TENANTS * 100_000, `ingest IP-state <= per-tenant cap (got ${st.totalIps})`);
  ok(st.totalIps < 50_000, `ingest IP-state tracks the live TTL window, not lifetime cardinality (got ${st.totalIps} for ${N} distinct IPs)`);
}

// ── 2. sourceRateLimiter: 200k distinct sources ───────────────────────────────
{
  for (let i = 0; i < N_SRC; i++) checkSourceRate(`src-${i}-${(i * 2246822519) >>> 0}`, `t${i % 3}`);
  const st: any = getSourceRateStats();
  const size = st.activeSources ?? st.trackedSources ?? st.sources ?? st.size ?? -1;
  ok(size >= 0 && size <= 50_000, `sourceRateLimiter buckets <= MAX_SOURCES 50k (got ${size} for ${N_SRC} distinct sources)`);
}

// ── 3. parserHealth: 200k distinct (tenant, source) ───────────────────────────
{
  _resetParserHealthForTest();
  const parsers = ["syslog", "fortinet", "raw", "kv-generic", "cisco"];
  for (let i = 0; i < N; i++) recordParse(`t${i % 4}`, `source-${i}`, parsers[i % parsers.length]);
  const st = getParserHealthStats();
  ok(st.sources <= 10_000, `parserHealth sources <= MAX_SOURCES 10k (got ${st.sources} for ${N} distinct sources)`);
  ok(st.evictions > 0, `parserHealth actually evicted under the flood (evictions=${st.evictions})`);
  _resetParserHealthForTest();
}

// ── 4. heap returns near baseline (bounded caches, not lifetime cardinality) ───
{
  gc();
  const delta = heap() - heap0;
  if ((global as any).gc) {
    // Retained set is the three bounded caches (≤ ~6k + 50k + 0 entries), tiny vs
    // the ~600k events pumped. A reverted cap would retain 200k+ keys per module.
    ok(delta < 150 * MB, `heapUsed returns near baseline after ${N * 2 + N_SRC} events (delta ${(delta / MB).toFixed(1)}MB)`);
  } else {
    console.log(`  ~ heap check skipped (run with --expose-gc); delta ${(delta / MB).toFixed(1)}MB`);
  }
}

console.log(`\nhotpath-soak-bounds: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
console.log("✅ Hot-path accumulators stay bounded under sustained high-cardinality load");
// sourceRateLimiter's idle-evict interval keeps the event loop alive; this is a
// one-shot check, so exit explicitly rather than hang after the assertions pass.
process.exit(0);

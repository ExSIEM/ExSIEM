/**
 * IOC enrichment negative-cache poisoning: a transient feed failure must not pin a
 * "clean" verdict on a malicious indicator for the full cache hour.
 *
 * queryVirusTotal / queryAbuseIPDB return `null` (a FULFILLED value) on every
 * non-success — HTTP 429 rate-limit, 5xx, network/timeout — indistinguishable from a
 * real "not found / clean". When external feeds are configured but every call fails,
 * enrichIndicator falls back to the local heuristic ({malicious:false, confidence:0}
 * for an ordinary public IP) and previously cached that fallback with the SAME 1-hour
 * TTL as an authoritative verdict. VirusTotal's free tier is ~4 req/min, so 429s are
 * routine under any real ingest load — one 429 on a genuine C2 IP pinned it "clean"
 * for an hour, and every read (analyst triage, alert enrichment) served the poisoned
 * verdict without re-querying.
 *
 * The fix marks the feeds-configured-but-all-failed result DEGRADED and caches it with
 * a short TTL (DEGRADED_CACHE_TTL_MS, 1 min) so the next lookup re-queries once the
 * feed recovers. An authoritative verdict (a feed answered) and the no-keys-configured
 * heuristic (the intended steady state) keep the full 1-hour TTL.
 *
 * Behavioral: mocks global.fetch (no DB — enrichIndicator is called without a tenantId,
 * so the heuristic never queries security_logs) and reads the applied cache TTL via the
 * test-only peek. Reverting to the full TTL on the degraded path makes the degraded
 * assertion fail (its entry would carry ~1h instead of ~1min).
 *
 * Usage: npx tsx tests/ioc-enrichment-degraded-cache-ttl.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://exsiem:exsiem@127.0.0.1:5432/exsiem_test";
process.env.VIRUSTOTAL_API_KEY = "test-key";          // hasVT = true
delete process.env.ABUSEIPDB_API_KEY;                 // only VT is queried (simpler)

const { enrichIndicator, __peekCacheTtlMsForTest } = await import("../server/iocEnrichmentService");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const realFetch = globalThis.fetch;
function mockFetch(fn: (url: string) => any) { (globalThis as any).fetch = async (url: any) => fn(String(url)); }

const FIVE_MIN = 5 * 60_000;
const THIRTY_MIN = 30 * 60_000;

console.log("A transient feed failure (429) is cached only briefly, not for the full hour:");

// VirusTotal returns 429 (rate limited) → queryVirusTotal returns null → degraded path.
mockFetch(() => ({ status: 429, ok: false, json: async () => ({}) }));
// A genuinely PUBLIC address. This was 203.0.113.77 — TEST-NET-3 (RFC 5737
// documentation space), chosen because it is safe to write in a test. It stopped
// exercising this path once isPrivateOrReservedIp learned the reserved ranges
// (EX63-006): the enrichment service now short-circuits documentation addresses
// before querying VirusTotal, which is correct — a documentation range is not a
// host, and sending it to a third party is both meaningless and a disclosure.
// The path under test needs an address the service will actually look up.
const degradedIp = "93.184.216.34";
const dResult = await enrichIndicator(degradedIp); // no tenantId → heuristic skips the DB
ok(dResult !== null && dResult.malicious === false, "a rate-limited lookup falls back to a (clean) heuristic result");
const dTtl = __peekCacheTtlMsForTest(degradedIp);
ok(dTtl !== null, "the degraded result is cached");
ok(dTtl !== null && dTtl <= FIVE_MIN,
  `the degraded (feed-failed) verdict carries a SHORT TTL so it re-queries on recovery (remaining ${dTtl}ms, must be <= 5min)`);

console.log("\nAn authoritative feed verdict keeps the full 1-hour TTL:");

// VirusTotal answers with a real malicious verdict → not degraded → full TTL.
mockFetch(() => ({
  status: 200, ok: true,
  json: async () => ({ data: { attributes: { last_analysis_stats: { malicious: 8, harmless: 60, undetected: 2 } } } }),
}));
const maliciousIp = "104.244.42.1"; // public; was 198.51.100.42 (TEST-NET-2) — see above
const mResult = await enrichIndicator(maliciousIp);
ok(mResult !== null && mResult.malicious === true, "a real VirusTotal detection is reported malicious");
const mTtl = __peekCacheTtlMsForTest(maliciousIp);
ok(mTtl !== null && mTtl >= THIRTY_MIN,
  `the authoritative verdict keeps the long TTL (remaining ${mTtl}ms, must be >= 30min)`);

// The degraded TTL must be strictly shorter than the authoritative one (the whole point).
ok(dTtl !== null && mTtl !== null && dTtl < mTtl,
  "a degraded verdict is cached strictly more briefly than an authoritative one");

(globalThis as any).fetch = realFetch;

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

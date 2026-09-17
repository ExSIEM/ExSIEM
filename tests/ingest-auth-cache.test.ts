/**
 * The machine-ingest credential cache must be fast WITHOUT weakening a single
 * policy control.
 *
 * What is pinned:
 *   1. server/ingestAuthCache.ts semantics — hit/miss, negative caching,
 *      TTL-independent invalidation, error passthrough (a DB failure is never
 *      cached as "unknown credential"), and the entry cap.
 *   2. Wiring — the three machine-ingest surfaces (hecReceiver, routes'
 *      resolveIngestAuth, beatsReceiver) resolve credentials THROUGH the
 *      cache; storage's API-key and log-agent mutators invalidate it; and the
 *      interactive middleware (server/auth.ts) deliberately does NOT use it,
 *      so admin-facing revocation stays instantaneous everywhere.
 *   3. recordApiKeyUsage coalescing — one UPDATE per key per window instead
 *      of one per request, without losing the count or the latest attribution.
 *
 * Run: npx tsx tests/ingest-auth-cache.test.ts
 *
 * Stump Industries, LLC
 */
import { readFileSync } from "fs";
import { join } from "path";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function main() {
  process.env.INGEST_AUTH_CACHE_TTL_MS = "120"; // short TTL so expiry is testable
  const { cachedIngestLookup, invalidateIngestAuthCache, ingestAuthCacheStats } =
    await import("../server/ingestAuthCache.ts");

  console.log("\n=== cache semantics ===");
  {
    let calls = 0;
    const fetch = async () => { calls++; return { id: "k1", tenantId: "t1" }; };
    const a = await cachedIngestLookup("apiKey", "hash-a", fetch);
    const b = await cachedIngestLookup("apiKey", "hash-a", fetch);
    ok(calls === 1 && (a as any).id === "k1" && b === a,
      "second lookup within TTL is served from cache (one fetch, same object)");

    await sleep(150);
    await cachedIngestLookup("apiKey", "hash-a", fetch);
    ok(calls === 2, "an expired entry refetches — TTL is honoured");

    // Negative caching: an unknown credential is remembered briefly…
    let negCalls = 0;
    const negFetch = async () => { negCalls++; return undefined; };
    await cachedIngestLookup("apiKey", "hash-miss", negFetch);
    await cachedIngestLookup("apiKey", "hash-miss", negFetch);
    ok(negCalls === 1, "an unknown credential is negative-cached (invalid-token floods don't become per-request SELECTs)");

    // …but invalidation clears positives AND negatives at once.
    invalidateIngestAuthCache();
    await cachedIngestLookup("apiKey", "hash-miss", negFetch);
    ok(negCalls === 2, "invalidateIngestAuthCache clears negative entries (a freshly-minted key is usable immediately)");
    let calls2 = 0;
    await cachedIngestLookup("apiKey", "hash-a", async () => { calls2++; return { id: "k1" }; });
    ok(calls2 === 1, "…and positive entries (a revoked credential's row is not served after invalidation)");

    // Errors pass through un-cached.
    let boom = 0;
    const throwing = async () => { boom++; throw new Error("db down"); };
    let threw = 0;
    for (let i = 0; i < 2; i++) { try { await cachedIngestLookup("apiKey", "hash-err", throwing); } catch { threw++; } }
    ok(threw === 2 && boom === 2,
      "a fetch failure propagates every time and is never cached — DB-down must surface as 503/fall-through, not as 'invalid token'");

    // Kinds are separate namespaces.
    let agentCalls = 0;
    await cachedIngestLookup("agentToken", "hash-a", async () => { agentCalls++; return { tenantId: "t2" }; });
    ok(agentCalls === 1, "apiKey and agentToken entries live in separate namespaces (no cross-kind collision on one hash)");

    ok(ingestAuthCacheStats().size >= 2, "stats expose the live entry count");
  }

  console.log("\n=== cap: the cache cannot grow without bound ===");
  {
    invalidateIngestAuthCache();
    for (let i = 0; i < 5_200; i++) {
      await cachedIngestLookup("apiKey", `hash-${i}`, async () => ({ id: i }));
    }
    ok(ingestAuthCacheStats().size <= 5_000,
      `entry cap holds under a flood of distinct hashes (size ${ingestAuthCacheStats().size})`);
  }

  console.log("\n=== wiring: hot paths use the cache; policy and admin auth do not change ===");
  {
    const hec = read("server/hecReceiver.ts");
    const rt = readRouteSource();
    const beats = read("server/beatsReceiver.ts");
    const auth = read("server/auth.ts");
    const st = read("server/storage.ts");

    ok(/cachedIngestLookup\("apiKey", hash/.test(hec) && /cachedIngestLookup\("agentToken", hash/.test(hec),
      "hecReceiver resolves both credential types through the cache");
    ok(/cachedIngestLookup\("apiKey", hash/.test(rt) && /cachedIngestLookup\("agentToken", hash/.test(rt),
      "routes.ts resolveIngestAuth (Bearer + X-API-Key machine ingest) rides the cache");
    ok(/cachedIngestLookup\("apiKey", hash/.test(beats) && /cachedIngestLookup\("agentToken", hash/.test(beats),
      "beatsReceiver (Lumberjack) rides the cache");
    ok(/authorizeIngestApiKey\(key, req\)/.test(hec) && /authorizeIngestApiKey\(key, pseudoReq\)/.test(beats),
      "…while authorizeIngestApiKey (active/expiry/IP/scope/rate policy) still runs per request on the cached row");
    ok(!/cachedIngestLookup/.test(auth),
      "server/auth.ts (interactive/admin API-key middleware) deliberately does NOT use the cache — admin revocation stays instant");

    const hooks = (st.match(/invalidateIngestAuthCache\(\)/g) || []).length;
    ok(hooks >= 8,
      `storage's API-key and log-agent mutators invalidate the cache (create/revoke key, create/update/delete agent config × both impls — ${hooks} sites)`);
  }

  console.log("\n=== recordApiKeyUsage coalescing ===");
  {
    const svc = read("server/apiKeyService.ts");
    ok(/API_KEY_USAGE_FLUSH_MS/.test(svc) && /pendingUsage/.test(svc),
      "usage telemetry is window-coalesced (one UPDATE per key per window, not one per request)");
    ok(/usage_count = COALESCE\(usage_count, 0\) \+ \$\{count\}/.test(svc),
      "…the flush adds the aggregated COUNT, so no use is lost");
    ok(/last_used_at = \$\{at\}/.test(svc),
      "…and last_used_at carries the actual latest-use time, not the flush time");
    ok(/unref\?\.\(\)/.test(svc), "…the flush timer is unref'd so pending telemetry never holds the process open");
    ok(/USAGE_FLUSH_MS <= 0/.test(svc), "…and API_KEY_USAGE_FLUSH_MS=0 restores per-use writes");
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
}

main().catch((e) => { console.error(e); process.exit(1); });

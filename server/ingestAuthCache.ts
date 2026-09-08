/**
 * Credential-lookup cache for the machine-ingest hot paths.
 *
 * Every machine-ingest request (HEC, /api/logs/ingest, Beats/Lumberjack)
 * resolved its API key or agent token with a fresh SELECT — measured live,
 * that DB round-trip dominates the one-event-per-request pattern a
 * PAN-OS/Panorama HTTP server profile actually sends (~250 req/sec/worker,
 * request cost ≈ auth lookup + one-line parse). Batched senders amortize it;
 * single-event senders pay it on every log line.
 *
 * What is cached: the SELECT result only, keyed by the credential's SHA-256
 * hash — the raw token is never stored. Misses (unknown hash) are cached as
 * negative entries with a shorter TTL so an invalid-token flood cannot turn
 * into a per-request DB query. Every policy check stays per-request and
 * uncached: isActive/revokedAt/expiresAt, the IP allowlist, the write:logs
 * scope, and the per-key rate limit all run on each request via
 * authorizeIngestApiKey (and getAgentByTokenHash's own lifecycle WHERE clause
 * is re-applied on refetch).
 *
 * Revocation semantics: storage's API-key and log-agent mutators call
 * invalidateIngestAuthCache(), so on the node that served the revoke/disable
 * the kill is immediate. Other nodes see it within INGEST_AUTH_CACHE_TTL_MS
 * (default 15s; set 0 to disable caching entirely and restore per-request
 * lookups). The interactive/admin API-key middleware (server/auth.ts) is
 * deliberately NOT routed through this cache — revocation there stays
 * instantaneous on every node.
 *
 * #StumpIndustriesLLC;)
 */

const TTL_MS = parseInt(process.env.INGEST_AUTH_CACHE_TTL_MS ?? "15000", 10);
// Negative entries protect the DB from invalid-token floods but must not
// delay a freshly-minted credential's first use for long.
const NEG_TTL_MS = Math.min(TTL_MS, 3_000);
// Cap total entries; positive + negative share the budget. Eviction is
// oldest-insertion-first (Map iteration order) — cheap and good enough for a
// cache whose entries expire in seconds anyway.
const MAX_ENTRIES = 5_000;
const MAX_NEGATIVE_ENTRIES = 1_000;
const negatives = new Map<string, number>();

type Kind = "apiKey" | "agentToken";
interface Entry { v: unknown; exp: number }

const caches: Record<Kind, Map<string, Entry>> = {
  apiKey: new Map(),
  agentToken: new Map(),
};

/** Cache stats for tests/diagnostics. */
export function ingestAuthCacheStats(): { size: number; hits: number; misses: number } {
  return { size: caches.apiKey.size + caches.agentToken.size, hits, misses };
}
let hits = 0, misses = 0;

/**
 * Resolve a credential hash through the cache. `fetch` runs on a miss; its
 * result (including `undefined` = unknown credential) is cached. A fetch that
 * THROWS is not cached — the error propagates so callers keep their existing
 * DB-down semantics (503 / fall-through), and the next request retries.
 */
export async function cachedIngestLookup<T>(
  kind: Kind,
  hash: string,
  fetch: () => Promise<T | undefined>,
): Promise<T | undefined> {
  if (TTL_MS <= 0) return fetch();
  const cache = caches[kind];
  const now = Date.now();
  const hit = cache.get(hash);
  if (hit && hit.exp > now) { hits++; return hit.v as T | undefined; }
  if (hit) cache.delete(hash);
  const negExp = negatives.get(`${kind}:${hash}`);
  if (negExp !== undefined) {
    if (negExp > now) { hits++; return undefined; }
    negatives.delete(`${kind}:${hash}`);
  }
  misses++;
  const v = await fetch();
  if (v === undefined) {
    // Negative entries live in their own small map: an invalid-token flood
    // used to cycle the shared map and evict live positives continuously.
    if (negatives.size >= MAX_NEGATIVE_ENTRIES) {
      const oldest = negatives.keys().next().value;
      if (oldest !== undefined) negatives.delete(oldest);
    }
    negatives.set(`${kind}:${hash}`, now + NEG_TTL_MS);
    return v;
  }
  if (cache.size >= MAX_ENTRIES) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(hash, { v, exp: now + TTL_MS });
  return v;
}

/**
 * Drop every cached credential. Called by storage's API-key and log-agent
 * mutators (create/revoke/update/delete) — mutations are rare and the cache
 * refills in one round-trip per active credential, so clearing everything is
 * simpler and safer than tracking which hash a row-id maps to.
 */
export function invalidateIngestAuthCache(): void {
  negatives.clear();
  caches.apiKey.clear();
  caches.agentToken.clear();
}

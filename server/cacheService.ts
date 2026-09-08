/**
 * Enterprise Caching Layer
 * High-performance caching for:
 * - IOC lookups
 * - MISP correlation results
 * - AI response deduplication
 * - Frequent query results
 *
 * #StumpIndustriesLLC;)
 */

interface CacheEntry<T> {
  data: T;
  expires: number;
  hits: number;
  created: number;
}

interface CacheStats {
  hits: number;
  misses: number;
  size: number;
  evictions: number;
  hitRate: string;
  avgAge: number;
}

type CacheCategory = 'ioc' | 'misp' | 'ai' | 'query' | 'general';

export class CacheService {
  private static instance: CacheService;
  
  // Separate caches for different data types with different TTLs
  private caches: Map<CacheCategory, Map<string, CacheEntry<any>>> = new Map();
  
  // Default TTLs in milliseconds
  private readonly ttls: Record<CacheCategory, number> = {
    ioc: 5 * 60 * 1000,      // 5 minutes - IOCs change frequently
    misp: 15 * 60 * 1000,    // 15 minutes - MISP data is relatively stable
    ai: 60 * 60 * 1000,      // 1 hour - AI responses for same input don't change
    query: 2 * 60 * 1000,    // 2 minutes - query results
    general: 5 * 60 * 1000   // 5 minutes - general cache
  };
  
  // Max entries per category
  private readonly maxEntries: Record<CacheCategory, number> = {
    ioc: 50000,
    misp: 10000,
    ai: 5000,
    query: 10000,
    general: 20000
  };
  
  // Stats tracking
  private stats: Record<CacheCategory, { hits: number; misses: number; evictions: number }> = {
    ioc: { hits: 0, misses: 0, evictions: 0 },
    misp: { hits: 0, misses: 0, evictions: 0 },
    ai: { hits: 0, misses: 0, evictions: 0 },
    query: { hits: 0, misses: 0, evictions: 0 },
    general: { hits: 0, misses: 0, evictions: 0 }
  };
  
  private cleanupInterval?: NodeJS.Timeout;
  
  private constructor() {
    // Initialize caches
    this.caches.set('ioc', new Map());
    this.caches.set('misp', new Map());
    this.caches.set('ai', new Map());
    this.caches.set('query', new Map());
    this.caches.set('general', new Map());
    
    // Start cleanup interval
    this.cleanupInterval = setInterval(() => this.cleanup(), 60000).unref(); // Every minute
  }
  
  static getInstance(): CacheService {
    if (!CacheService.instance) {
      CacheService.instance = new CacheService();
    }
    return CacheService.instance;
  }
  
  /**
   * Get a value from cache
   */
  get<T>(category: CacheCategory, key: string): T | null {
    const cache = this.caches.get(category);
    if (!cache) return null;
    
    const entry = cache.get(key);
    if (!entry) {
      this.stats[category].misses++;
      return null;
    }
    
    // Check expiration
    if (Date.now() > entry.expires) {
      cache.delete(key);
      this.stats[category].misses++;
      return null;
    }
    
    entry.hits++;
    this.stats[category].hits++;
    return entry.data as T;
  }
  
  /**
   * Set a value in cache
   */
  set<T>(category: CacheCategory, key: string, data: T, ttlMs?: number): void {
    const cache = this.caches.get(category);
    if (!cache) return;
    
    // Check if we need to evict
    if (cache.size >= this.maxEntries[category]) {
      this.evictOldest(category);
    }
    
    const ttl = ttlMs || this.ttls[category];
    
    cache.set(key, {
      data,
      expires: Date.now() + ttl,
      hits: 0,
      created: Date.now()
    });
  }
  
  /**
   * Delete a key from cache
   */
  delete(category: CacheCategory, key: string): boolean {
    const cache = this.caches.get(category);
    if (!cache) return false;
    return cache.delete(key);
  }
  
  /**
   * Delete all keys matching a pattern
   */
  deletePattern(category: CacheCategory, pattern: string): number {
    const cache = this.caches.get(category);
    if (!cache) return 0;
    
    let regex: RegExp;
    try { regex = new RegExp(pattern); } catch { return 0; }
    let deleted = 0;
    
    for (const key of cache.keys()) {
      if (regex.test(key)) {
        cache.delete(key);
        deleted++;
      }
    }
    
    return deleted;
  }
  
  /**
   * Clear a specific cache category
   */
  clear(category: CacheCategory): void {
    const cache = this.caches.get(category);
    if (cache) {
      cache.clear();
    }
  }
  
  /**
   * Clear all caches
   */
  clearAll(): void {
    for (const cache of this.caches.values()) {
      cache.clear();
    }
  }
  
  /**
   * Get cache statistics
   */
  getStats(category?: CacheCategory): Record<CacheCategory, CacheStats> | CacheStats {
    if (category) {
      return this.getCategoryStats(category);
    }
    
    const allStats: Record<string, CacheStats> = {};
    for (const cat of this.caches.keys()) {
      allStats[cat] = this.getCategoryStats(cat);
    }
    return allStats as Record<CacheCategory, CacheStats>;
  }
  
  private getCategoryStats(category: CacheCategory): CacheStats {
    const cache = this.caches.get(category);
    const stats = this.stats[category];
    
    const total = stats.hits + stats.misses;
    const hitRate = total > 0 ? ((stats.hits / total) * 100).toFixed(1) : '0';
    
    let avgAge = 0;
    if (cache && cache.size > 0) {
      const now = Date.now();
      let totalAge = 0;
      for (const entry of cache.values()) {
        totalAge += now - entry.created;
      }
      avgAge = Math.round(totalAge / cache.size / 1000); // In seconds
    }
    
    return {
      hits: stats.hits,
      misses: stats.misses,
      size: cache?.size || 0,
      evictions: stats.evictions,
      hitRate: `${hitRate}%`,
      avgAge
    };
  }
  
  /**
   * Evict oldest entries when cache is full
   */
  private evictOldest(category: CacheCategory): void {
    const cache = this.caches.get(category);
    if (!cache) return;

    // JavaScript Map preserves insertion order, so the oldest 10% are
    // simply the first N keys returned by the iterator. The prior
    // implementation materialised the entire entry list AND O(n log n)
    // sorted it by created-time on every eviction — for the ioc cache
    // (maxEntries = 50 000) that's a 50 k-entry sort triggered by every
    // single set() call at steady state. Walking the iterator is O(toEvict)
    // and uses the same insertion order semantics for correctness.
    const toEvict = Math.max(1, Math.floor(cache.size * 0.1));
    let evicted = 0;
    for (const key of cache.keys()) {
      if (evicted >= toEvict) break;
      cache.delete(key);
      this.stats[category].evictions++;
      evicted++;
    }
  }
  
  /**
   * Cleanup expired entries
   */
  private cleanup(): void {
    const now = Date.now();
    
    for (const [category, cache] of this.caches.entries()) {
      for (const [key, entry] of cache.entries()) {
        if (now > entry.expires) {
          cache.delete(key);
        }
      }
    }
  }
  
  /**
   * Shutdown cleanup
   */
  shutdown(): void {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
    }
  }
}

// Export singleton instance
export const cache = CacheService.getInstance();

export function invalidateTenantCache(tenantId: string): number {
  const escapedId = tenantId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  let total = 0;
  total += cache.deletePattern('ioc', `^${escapedId}:`);
  total += cache.deletePattern('misp', `^${escapedId}:`);
  total += cache.deletePattern('ai', `^${escapedId}:`);
  // Unlike ioc/misp/ai keys (which are tenant-first, `${tenantId}:…`), query
  // cache keys are RESOURCE-first with the tenant as a later segment
  // (`corrules:${tenantId}:…`, `users:${tenantId}`, `offenses:${tenantId}`), so
  // an anchored `^${tenantId}:` matched none of them and the admin "clear tenant
  // cache" left every cached query result stale. Match the tenant as a
  // colon-delimited segment anywhere in the key.
  total += cache.deletePattern('query', `(^|:)${escapedId}(:|$)`);
  return total;
}

/**
 * Drop the cached default offense list page for a tenant. The REST create/update
 * handlers did this; the engines that ALSO create offenses (alert stitching, UEBA,
 * title stitching, threat hunting) did not, so an automated detection stayed
 * invisible on the SOC queue's first page for the 120 s TTL.
 */
export function invalidateOffenseListCache(tenantId: string | null | undefined): void {
  if (!tenantId) return;
  try {
    const cache = CacheService.getInstance();
    cache.delete('query', `offenses:${tenantId}`);
    cache.delete('query', `offenses:counts:${tenantId}`);
  } catch { /* cache is best-effort */ }
}

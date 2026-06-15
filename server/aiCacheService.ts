import crypto from 'crypto';
import { createChildLogger } from "./logger";
const cacheLog = createChildLogger("cache");
import type { IStorage } from "./storage";
import type { AiQueryCache, InsertAiQueryCache } from "@shared/schema";

export class AiCacheService {
  constructor(private storage: IStorage) {}

  /**
   * Generate a unique hash for a query with context
   */
  private generateQueryHash(query: string, contextType: string, contextId?: string, aiModel?: string, tenantId?: string): string {
    const hashInput = `${tenantId ?? ""}|${query}|${contextType}|${contextId || ''}|${aiModel || ''}`;
    return crypto.createHash('sha256').update(hashInput).digest('hex');
  }

  /**
   * Check if a query result is cached and still valid
   */
  async getCachedResponse(
    query: string,
    contextType: string,
    contextId?: string,
    aiModel?: string,
    tenantId?: string
  ): Promise<AiQueryCache | null> {
    const queryHash = this.generateQueryHash(query, contextType, contextId, aiModel, tenantId);
    
    try {
      const cached = await this.storage.getCachedAiQuery(queryHash, tenantId);
      
      if (!cached) {
        return null;
      }
      
      // Check if cache has expired
      if (cached.expiresAt && new Date() > new Date(cached.expiresAt)) {
        // Delete expired cache entry
        await this.storage.deleteCachedAiQuery(cached.id);
        return null;
      }
      
      // Update hit count and last accessed time
      await this.storage.updateCacheHit(cached.id);
      
      return cached;
    } catch (error) {
      cacheLog.error(`Error retrieving cached AI response: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      return null;
    }
  }

  /**
   * Cache a new AI response
   */
  async cacheResponse(
    query: string,
    response: any,
    contextType: string,
    contextId: string | undefined,
    aiModel: string,
    tenantId: string,
    userId: string,
    responseTime?: number,
    tokenCount?: number,
    estimatedCost?: number
  ): Promise<void> {
    const queryHash = this.generateQueryHash(query, contextType, contextId, aiModel, tenantId);

    // Set cache expiration based on context type
    const expirationHours = this.getCacheExpirationHours(contextType);
    const expiresAt = new Date();
    expiresAt.setHours(expiresAt.getHours() + expirationHours);
    
    const cacheData: InsertAiQueryCache = {
      queryHash,
      originalQuery: query,
      contextType: contextType as any,
      contextId,
      aiModel,
      response,
      responseTime,
      tokenCount,
      estimatedCost: estimatedCost ? estimatedCost.toString() : undefined,
      tenantId,
      userId,
      expiresAt,
    };
    
    try {
      await this.storage.createCachedAiQuery(cacheData);
    } catch (error) {
      cacheLog.error(`Error caching AI response: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      // Don't throw error - caching failure shouldn't break the main flow
    }
  }

  /**
   * Get cache expiration hours based on context type
   */
  private getCacheExpirationHours(contextType: string): number {
    switch (contextType) {
      case 'offense':
        return 24; // 24 hours for offense summaries
      case 'log_search':
        return 6; // 6 hours for log searches
      case 'threat_analysis':
        return 12; // 12 hours for threat analysis
      default:
        return 4; // 4 hours for general queries
    }
  }

  /**
   * Clear expired cache entries (cleanup job)
   */
  async clearExpiredCache(tenantId?: string): Promise<number> {
    try {
      return await this.storage.clearExpiredAiCache(tenantId);
    } catch (error) {
      cacheLog.error(`Error clearing expired cache: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      return 0;
    }
  }

  /**
   * Get cache statistics for cost monitoring
   */
  async getCacheStats(tenantId: string, days = 30): Promise<{
    totalQueries: number;
    cacheHits: number;
    cacheMisses: number;
    hitRate: number;
    estimatedSavings: number;
    topQueries: Array<{
      query: string;
      hitCount: number;
      contextType: string;
      lastAccessed: Date;
    }>;
  }> {
    try {
      const stats = await this.storage.getCacheStats(tenantId, days);
      return stats;
    } catch (error) {
      cacheLog.error(`Error getting cache stats: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      return {
        totalQueries: 0,
        cacheHits: 0,
        cacheMisses: 0,
        hitRate: 0,
        estimatedSavings: 0,
        topQueries: [],
      };
    }
  }

  /**
   * Invalidate cache for a specific context (e.g., when offense is updated)
   */
  async invalidateContextCache(contextType: string, contextId: string, tenantId: string): Promise<void> {
    try {
      await this.storage.invalidateContextCache(contextType, contextId, tenantId);
    } catch (error) {
      cacheLog.error(`Error invalidating context cache: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    }
  }
}
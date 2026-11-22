import { createHash } from 'crypto';
import { aiLog, performanceLog, errorLog, auditLog } from '../logger';

export interface AIOperationContext {
  userId?: string;
  tenantId?: string;
  operation: string;
  aiModel: string;
  endpoint?: string;
  requestTokens?: number;
  responseTokens?: number;
  totalTokens?: number;
  estimatedCost?: number;
  cacheHit?: boolean;
  queryType?: string;
  contextId?: string;
  metadata?: any;
}

export interface AIPerformanceMetrics {
  responseTime: number;
  tokenProcessingRate: number;
  costEfficiency: number;
  cacheEffectiveness: number;
}

/**
 * AI Model Interaction Logging Service
 * Provides comprehensive logging for all AI model interactions including
 * performance metrics, cost tracking, and optimization insights
 */
export class AILogger {
  /**
   * Log AI model operation with comprehensive metrics
   */
  static async logAIOperation<T>(
    context: AIOperationContext,
    operation: () => Promise<T>,
    user?: any
  ): Promise<T> {
    const startTime = process.hrtime();
    const operationStartTime = Date.now();
    
    const {
      userId,
      tenantId,
      operation: op,
      aiModel,
      endpoint,
      requestTokens = 0,
      responseTokens = 0,
      totalTokens = 0,
      estimatedCost = 0,
      cacheHit = false,
      queryType,
      contextId,
      metadata
    } = context;

    // Log the AI operation start
    aiLog(op, aiModel, {
      operation: op,
      model: aiModel,
      endpoint,
      requestTokens,
      queryType,
      contextId,
      cacheHit,
      tenantId,
      metadata: this.sanitizeMetadata(metadata),
      status: 'started'
    }, user);

    try {
      const result = await operation();
      
      // Calculate operation metrics
      const [seconds, nanoseconds] = process.hrtime(startTime);
      const duration = seconds * 1000 + nanoseconds / 1000000;
      const tokenProcessingRate = totalTokens > 0 ? totalTokens / (duration / 1000) : 0;

      // Log successful AI operation
      aiLog(op, aiModel, {
        operation: op,
        model: aiModel,
        endpoint,
        requestTokens,
        responseTokens,
        totalTokens,
        estimatedCost,
        duration,
        tokenProcessingRate,
        cacheHit,
        queryType,
        contextId,
        tenantId,
        metadata: this.sanitizeMetadata(metadata),
        status: 'completed',
        resultSize: this.getResultSize(result)
      }, user, duration);

      // Log performance metrics
      if (duration > 1000) { // Log slow AI operations (>1 second)
        performanceLog(`ai_slow_${op}_${aiModel}`, duration, {
          model: aiModel,
          tokenCount: totalTokens,
          tokenProcessingRate,
          cacheHit,
          tenantId,
          userId: userId || user?.id
        }, user);
      }

      // Log cost metrics
      if (estimatedCost > 0) {
        aiLog(`cost_${op}`, aiModel, {
          tokens: totalTokens,
          requestTokens,
          responseTokens,
          cacheHit,
          costPerToken: totalTokens > 0 ? estimatedCost / totalTokens : 0,
          tenantId,
          operationDuration: duration
        }, user, duration, estimatedCost);
      }

      // Log cache effectiveness
      this.logCacheMetrics(cacheHit, duration, tenantId, aiModel, user);

      // Log audit trail for sensitive AI operations
      if (['analyze_logs', 'generate_dashboard', 'offense_summary'].includes(op.toLowerCase())) {
        auditLog(
          `ai_${op.toLowerCase()}`,
          {
            model: aiModel,
            operation: op,
            contextId,
            tenantId,
            duration,
            tokens: totalTokens,
            cost: estimatedCost,
            timestamp: new Date().toISOString()
          },
          user
        );
      }

      return result;
    } catch (error) {
      // Calculate operation duration for failed operations
      const [seconds, nanoseconds] = process.hrtime(startTime);
      const duration = seconds * 1000 + nanoseconds / 1000000;

      // Log the error
      errorLog(error as Error, {
        operation: op,
        model: aiModel,
        endpoint,
        duration,
        requestTokens,
        tenantId,
        contextId,
        metadata: this.sanitizeMetadata(metadata)
      }, user);

      // Log failed AI operation
      aiLog(`${op}_failed`, aiModel, {
        operation: op,
        model: aiModel,
        endpoint,
        requestTokens,
        error: error instanceof Error ? error.message : String(error),
        duration,
        tenantId,
        contextId,
        status: 'failed'
      }, user, duration);

      throw error;
    }
  }

  /**
   * Log model configuration and testing operations
   */
  static logModelConfiguration(
    modelId: string,
    modelConfig: any,
    operation: 'create' | 'update' | 'test' | 'delete',
    user?: any,
    tenantId?: string,
    testResults?: any
  ): void {
    auditLog(
      `ai_model_${operation}`,
      {
        modelId,
        modelName: modelConfig?.name || modelConfig?.displayName,
        modelType: modelConfig?.modelType,
        operation,
        tenantId,
        endpoint: modelConfig?.endpoint,
        capabilities: modelConfig?.capabilities,
        testResults: testResults ? {
          success: testResults.success,
          responseTime: testResults.responseTime,
          error: testResults.error
        } : undefined,
        timestamp: new Date().toISOString()
      },
      user
    );

    aiLog(`model_${operation}`, modelConfig?.name || 'unknown', {
      modelId,
      operation,
      modelType: modelConfig?.modelType,
      endpoint: modelConfig?.endpoint,
      tenantId,
      testResults
    }, user);
  }

  /**
   * Log AI query caching operations
   */
  static logCacheOperation(
    operation: 'hit' | 'miss' | 'store' | 'expire',
    queryHash: string,
    aiModel: string,
    contextType: string,
    responseTime?: number,
    tokensSaved?: number,
    costSaved?: number,
    user?: any,
    tenantId?: string
  ): void {
    const cacheData = {
      operation,
      queryHash: queryHash.substring(0, 16), // Only log first 16 chars for privacy
      model: aiModel,
      contextType,
      responseTime,
      tokensSaved,
      costSaved,
      tenantId
    };

    aiLog(`cache_${operation}`, aiModel, cacheData, user, responseTime);

    // Log cache cost savings
    if (operation === 'hit' && costSaved && costSaved > 0) {
      aiLog('cache_savings', aiModel, {
        tokensSaved,
        contextType,
        tenantId
      }, user, responseTime, costSaved);
    }
  }

  /**
   * Log model performance and health metrics
   */
  static logModelHealth(
    modelId: string,
    modelName: string,
    healthMetrics: {
      status: 'active' | 'inactive' | 'error' | 'testing';
      responseTime?: number;
      accuracy?: number;
      lastActivity?: Date;
      errorRate?: number;
      processingRate?: string;
    },
    user?: any,
    tenantId?: string
  ): void {
    performanceLog(`model_health_${modelName}`, healthMetrics.responseTime || 0, {
      modelId,
      status: healthMetrics.status,
      accuracy: healthMetrics.accuracy,
      errorRate: healthMetrics.errorRate,
      processingRate: healthMetrics.processingRate,
      tenantId
    }, user);

    aiLog('model_health_check', modelName, {
      modelId,
      ...healthMetrics,
      tenantId
    }, user);
  }

  /**
   * Log bulk AI operations (multiple queries)
   */
  static async logBulkAIOperation<T>(
    operations: (() => Promise<T>)[],
    baseContext: Omit<AIOperationContext, 'operation'>,
    operationName: string,
    user?: any
  ): Promise<T[]> {
    const startTime = process.hrtime();
    const results: T[] = [];
    let totalTokens = 0;
    let totalCost = 0;
    let cacheHits = 0;

    try {
      for (let i = 0; i < operations.length; i++) {
        const context: AIOperationContext = {
          ...baseContext,
          operation: `${operationName}_batch_${i + 1}`
        };
        
        const result = await this.logAIOperation(context, operations[i], user);
        results.push(result);
        
        totalTokens += context.totalTokens || 0;
        totalCost += context.estimatedCost || 0;
        if (context.cacheHit) cacheHits++;
      }

      // Calculate bulk operation metrics
      const [seconds, nanoseconds] = process.hrtime(startTime);
      const totalDuration = seconds * 1000 + nanoseconds / 1000000;

      // Log bulk operation summary
      aiLog(`${operationName}_bulk_complete`, baseContext.aiModel, {
        operation: `${operationName}_bulk`,
        batchSize: operations.length,
        totalTokens,
        totalCost,
        cacheHits,
        cacheHitRate: (cacheHits / operations.length) * 100,
        totalDuration,
        avgDurationPerOp: totalDuration / operations.length,
        tenantId: baseContext.tenantId
      }, user, totalDuration);

      return results;
    } catch (error) {
      const [seconds, nanoseconds] = process.hrtime(startTime);
      const duration = seconds * 1000 + nanoseconds / 1000000;

      errorLog(error as Error, {
        operation: `${operationName}_bulk`,
        model: baseContext.aiModel,
        batchSize: operations.length,
        completedOperations: results.length,
        duration,
        tenantId: baseContext.tenantId
      }, user);

      throw error;
    }
  }

  /**
   * Private helper methods
   */
  private static sanitizeMetadata(metadata: any): any {
    if (!metadata) return metadata;
    
    const sanitized = { ...metadata };
    // Lowercased once — see database-logging.ts for the perf rationale.
    const sensitiveFieldsLc = ['apikey', 'token', 'secret', 'password', 'credentials'];

    Object.keys(sanitized).forEach(key => {
      const keyLc = key.toLowerCase();
      if (sensitiveFieldsLc.some(field => keyLc.includes(field))) {
        sanitized[key] = '[REDACTED]';
      }
    });
    
    return sanitized;
  }

  private static getResultSize(result: any): number {
    if (!result) return 0;
    if (typeof result === 'string') return result.length;
    if (Array.isArray(result)) return result.length;
    if (typeof result === 'object') return Object.keys(result).length;
    return 1;
  }

  private static logCacheMetrics(
    cacheHit: boolean,
    duration: number,
    tenantId?: string,
    aiModel?: string,
    user?: any
  ): void {
    performanceLog('ai_cache_effectiveness', cacheHit ? 1 : 0, {
      cacheHit,
      duration,
      model: aiModel,
      tenantId
    }, user);
  }
}

// Specialized AI loggers for different AI operations
export const ThreatAnalysisLogger = {
  logAnalysis: async <T>(
    operation: () => Promise<T>,
    logs: string[],
    aiModel: string,
    user?: any,
    tenantId?: string
  ): Promise<T> => {
    return AILogger.logAIOperation({
      operation: 'threat_analysis',
      aiModel,
      queryType: 'log_analysis',
      metadata: {
        logCount: logs.length,
        analysisType: 'threat_detection'
      },
      userId: user?.id,
      tenantId
    }, operation, user);
  }
};

export const DashboardGenerationLogger = {
  logGeneration: async <T>(
    operation: () => Promise<T>,
    prompt: string,
    aiModel: string,
    user?: any,
    tenantId?: string
  ): Promise<T> => {
    return AILogger.logAIOperation({
      operation: 'dashboard_generation',
      aiModel,
      queryType: 'dashboard_creation',
      metadata: {
        promptLength: prompt.length,
        promptHash: createHash('sha256').update(prompt).digest('hex').substring(0, 16)
      },
      userId: user?.id,
      tenantId
    }, operation, user);
  }
};

export const OffenseSummaryLogger = {
  logSummary: async <T>(
    operation: () => Promise<T>,
    offenseId: string,
    aiModel: string,
    user?: any,
    tenantId?: string
  ): Promise<T> => {
    return AILogger.logAIOperation({
      operation: 'offense_summary',
      aiModel,
      queryType: 'summarization',
      contextId: offenseId,
      metadata: {
        offenseId
      },
      userId: user?.id,
      tenantId
    }, operation, user);
  }
};

export default AILogger;
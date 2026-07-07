/**
 * Enterprise AI Model Load Balancer
 * Handles multi-model routing with:
 * - Request queuing with priority
 * - Circuit breaker pattern
 * - Automatic failover
 * - Token budget tracking per tenant
 * - Rate limiting
 * - Health monitoring
 */

import { storage } from './storage';
import { randomBytes } from "crypto";
import { isAllowedFetchUrl } from "./security";
import { createChildLogger } from "./logger";
const lbLog = createChildLogger("lb");
import type { AiModel } from '@shared/schema';
import { aiResourceManager } from './aiResourceManager';
import { db } from './db';
import { inferenceJobs } from '@shared/schema';

interface ModelHealth {
  modelId: string;
  isHealthy: boolean;
  lastCheck: number;
  consecutiveFailures: number;
  avgLatency: number;
  requestsPerMinute: number;
  errorRate: number;
  circuitOpen: boolean;
  circuitOpenedAt?: number;
}

interface TenantBudget {
  tenantId: string;
  tokenLimit: number;
  tokensUsed: number;
  costLimit: number;
  costUsed: number;
  periodStart: Date;
  periodEnd: Date;
  warningThreshold: number;
  alerts: BudgetAlert[];
}

interface BudgetAlert {
  type: 'warning' | 'limit_reached' | 'overage';
  message: string;
  timestamp: Date;
  acknowledged: boolean;
}

interface QueuedRequest {
  id: string;
  tenantId: string;
  priority: number;
  taskType: string;
  messages: Array<{ role: string; content: string }>;
  options: any;
  resolve: (value: any) => void;
  reject: (error: any) => void;
  enqueueTime: number;
  timeout: number;
}

interface LoadBalancerStats {
  totalRequests: number;
  successfulRequests: number;
  failedRequests: number;
  totalTokens: number;
  avgLatency: number;
  queueDepth: number;
  activeModels: number;
  healthyModels: number;
  circuitBreakersOpen: number;
}

// Per-tenant AI model list cache. The selectModel() hot path used to
// re-query storage.getAiModels() per request; under 10-way batched
// concurrency that's 10 DB round trips per inference. Cache for 60s.
// invalidateAiModelCache() is called by routes that create/update/delete
// models so admin changes propagate without a process restart.
const AI_MODEL_CACHE_TTL_MS = 60 * 1000;
const _aiModelCache: Map<string, { at: number; models: AiModel[] }> = new Map();
export function invalidateAiModelCache(tenantId?: string): void {
  if (tenantId) _aiModelCache.delete(tenantId);
  else _aiModelCache.clear();
}

export class AILoadBalancer {
  private static instance: AILoadBalancer;

  private async getModelsCached(tenantId: string): Promise<AiModel[]> {
    const hit = _aiModelCache.get(tenantId);
    if (hit && Date.now() - hit.at < AI_MODEL_CACHE_TTL_MS) return hit.models;
    const models = await storage.getAiModels(tenantId);
    _aiModelCache.set(tenantId, { at: Date.now(), models });
    return models;
  }

  // Model health tracking
  private modelHealth: Map<string, ModelHealth> = new Map();
  
  // Tenant budgets
  private tenantBudgets: Map<string, TenantBudget> = new Map();
  
  // Request queue
  private requestQueue: QueuedRequest[] = [];
  private processing = false;
  private readonly MAX_QUEUE_DEPTH = 1000;
  
  // Circuit breaker configuration
  private readonly circuitConfig = {
    failureThreshold: 5,
    resetTimeout: 60000, // 1 minute
    halfOpenRequests: 3
  };
  
  // Rate limiting per model
  private modelRateLimits: Map<string, { count: number; resetTime: number }> = new Map();
  private readonly defaultRateLimit = 100; // requests per minute
  
  // Stats
  private stats: LoadBalancerStats = {
    totalRequests: 0,
    successfulRequests: 0,
    failedRequests: 0,
    totalTokens: 0,
    avgLatency: 0,
    queueDepth: 0,
    activeModels: 0,
    healthyModels: 0,
    circuitBreakersOpen: 0
  };
  
  private latencies: number[] = [];
  private healthCheckInterval?: NodeJS.Timeout;
  private queueProcessorInterval?: NodeJS.Timeout;
  private rateLimitResetInterval?: NodeJS.Timeout;
  
  private constructor() {
    // Start health checker
    this.healthCheckInterval = setInterval(() => {
      this.checkAllModels().catch(e => lbLog.error(`Health check error: ${(e as any)?.message ?? String(e)}`, { stack: (e as any)?.stack }));
    }, 30000).unref();

    // Start queue processor
    this.queueProcessorInterval = setInterval(() => {
      this.processQueue().catch(e => lbLog.error(`Queue processor error: ${(e as any)?.message ?? String(e)}`, { stack: (e as any)?.stack }));
    }, 100).unref();

    // Reset rate limits every minute
    this.rateLimitResetInterval = setInterval(() => this.resetRateLimits(), 60000).unref();
  }
  
  static getInstance(): AILoadBalancer {
    if (!AILoadBalancer.instance) {
      AILoadBalancer.instance = new AILoadBalancer();
    }
    return AILoadBalancer.instance;
  }
  
  /**
   * Select the best model for a request
   */
  async selectModel(
    tenantId: string,
    taskType: string,
    options?: { preferredModel?: string; threatScore?: number }
  ): Promise<AiModel | null> {
    // Get all models for tenant — cached for AI_MODEL_CACHE_TTL_MS so the
    // hot path (10 concurrent requests/batch) doesn't re-query the DB on
    // every selection. Cache is invalidated by invalidateAiModelCache()
    // which is called whenever an admin creates/updates/deletes a model.
    const models = await this.getModelsCached(tenantId);
    const enabledModels = models.filter(m => m.isEnabled && m.apiKey);
    
    if (enabledModels.length === 0) {
      return null;
    }
    
    // Filter by health
    const healthyModels = enabledModels.filter(m => {
      const health = this.modelHealth.get(m.id);
      return !health || (health.isHealthy && !health.circuitOpen);
    });
    
    if (healthyModels.length === 0) {
      // All models unhealthy - try the one with lowest error rate
      const sortedByHealth = [...enabledModels].sort((a, b) => {
        const healthA = this.modelHealth.get(a.id);
        const healthB = this.modelHealth.get(b.id);
        return (healthA?.errorRate || 0) - (healthB?.errorRate || 0);
      });
      return sortedByHealth[0] || null;
    }
    
    // Check rate limits
    const availableModels = healthyModels.filter(m => !this.isRateLimited(m.id));
    
    if (availableModels.length === 0) {
      // All rate limited - return model with soonest reset
      return healthyModels[0];
    }
    
    // Preferred model?
    if (options?.preferredModel) {
      const preferred = availableModels.find(m => m.id === options.preferredModel);
      if (preferred) return preferred;
    }
    
    // Tier-aware GPU/CPU model preference
    const tier = aiResourceManager.getActiveTier();
    const isGpuModel = (m: AiModel) =>
      (m as any).gpuAccelerated === true ||
      ((m as any).gpuLayers && (m as any).gpuLayers > 0) ||
      m.modelType === 'tensorrt' ||
      m.modelType === 'vllm';

    let candidates = availableModels;
    if (tier === 'gpu_forced') {
      const gpuOnly = availableModels.filter(isGpuModel);
      if (gpuOnly.length > 0) candidates = gpuOnly;
      else lbLog.warn('[AILoadBalancer] gpu_forced but no GPU models — CPU fallback');
    }

    const sortedModels = [...candidates].sort((a, b) => {
      if (tier === 'gpu_preferred') {
        const aGpu = isGpuModel(a) ? 0 : 1;
        const bGpu = isGpuModel(b) ? 0 : 1;
        if (aGpu !== bGpu) return aGpu - bGpu;
      }
      const priorityDiff = (a.priority || 999) - (b.priority || 999);
      if (priorityDiff !== 0) return priorityDiff;
      const healthA = this.modelHealth.get(a.id);
      const healthB = this.modelHealth.get(b.id);
      return (healthA?.avgLatency || 0) - (healthB?.avgLatency || 0);
    });

    return sortedModels[0] || null;
  }
  
  /**
   * Execute a request with load balancing
   */
  async executeRequest(
    tenantId: string,
    taskType: string,
    messages: Array<{ role: string; content: string }>,
    options?: {
      preferredModel?: string;
      threatScore?: number;
      maxTokens?: number;
      temperature?: number;
      timeout?: number;
      priority?: number;
    }
  ): Promise<{ content: string; modelUsed: string; tokensUsed: number }> {
    this.stats.totalRequests++;
    
    // Check tenant budget
    const budget = this.getTenantBudget(tenantId);
    if (budget && budget.tokensUsed >= budget.tokenLimit) {
      throw new Error('Token budget exceeded for this billing period');
    }
    
    if (this.requestQueue.length >= this.MAX_QUEUE_DEPTH) {
      this.stats.failedRequests++;
      throw new Error("AI request queue full — try again later");
    }

    return new Promise((resolve, reject) => {
      const timeoutMs = options?.timeout || 30000;
      const request: QueuedRequest = {
        id: this.generateRequestId(),
        tenantId,
        priority: options?.priority || 5,
        taskType,
        messages,
        options,
        resolve,
        reject,
        enqueueTime: Date.now(),
        timeout: timeoutMs
      };

      // Per-request deadline timer so callers are never permanently blocked
      const deadlineTimer = setTimeout(() => {
        const idx = this.requestQueue.indexOf(request);
        if (idx !== -1) {
          this.requestQueue.splice(idx, 1);
          this.stats.queueDepth = this.requestQueue.length;
          this.stats.failedRequests++;
        }
        reject(new Error("AI request timed out waiting in queue"));
      }, timeoutMs);

      const origResolve = resolve;
      const origReject = reject;
      request.resolve = (v) => { clearTimeout(deadlineTimer); origResolve(v); };
      request.reject = (e) => { clearTimeout(deadlineTimer); origReject(e); };

      // Insert by priority
      const insertIndex = this.requestQueue.findIndex(r => r.priority > request.priority);
      if (insertIndex === -1) {
        this.requestQueue.push(request);
      } else {
        this.requestQueue.splice(insertIndex, 0, request);
      }

      this.stats.queueDepth = this.requestQueue.length;
    });
  }
  
  /**
   * Process the request queue
   */
  private async processQueue(): Promise<void> {
    if (this.processing || this.requestQueue.length === 0) return;
    
    this.processing = true;
    
    try {
      // Process up to 10 concurrent requests
      const batch = this.requestQueue.splice(0, 10);
      this.stats.queueDepth = this.requestQueue.length;
      
      await Promise.all(batch.map(request => this.processRequest(request)));
    } finally {
      this.processing = false;
    }
  }
  
  /**
   * Process a single request
   */
  private async processRequest(request: QueuedRequest): Promise<void> {
    const startTime = Date.now();
    // Captured in the outer scope so the catch can attribute a failure to the
    // model that was ACTUALLY selected. Previously the failure path used
    // request.options?.preferredModel, which is undefined for normal auto-routing
    // — so recordFailure never ran, the circuit breaker never tripped on a dead
    // model, and failover never happened; and when a preferredModel WAS passed
    // but selectModel chose a different one, the failure was mischarged to the
    // innocent preferred model.
    let selectedModel: AiModel | null = null;

    // Check timeout
    if (Date.now() - request.enqueueTime > request.timeout) {
      this.stats.failedRequests++;
      request.reject(new Error('Request timed out in queue'));
      return;
    }

    try {
      const model = await this.selectModel(request.tenantId, request.taskType, {
        preferredModel: request.options?.preferredModel,
        threatScore: request.options?.threatScore
      });
      
      if (!model) {
        throw new Error('No AI model available');
      }
      selectedModel = model;

      // Increment rate limit counter
      this.incrementRateLimit(model.id);
      
      // Execute the actual API call
      const result = await this.callModelAPI(model, request.messages, request.options);
      
      // Track success
      const latency = Date.now() - startTime;
      this.recordSuccess(model.id, latency);
      
      // Track token usage
      const tokensUsed = result.tokensUsed || this.estimateTokens(request.messages);
      this.trackTokenUsage(request.tenantId, tokensUsed, model.costPerToken || 0);

      // Persist to inference_jobs for historical reporting (fire-and-forget)
      db.insert(inferenceJobs).values({
        modelId: model.id,
        jobType: request.taskType || 'inference',
        status: 'completed',
        actualTokens: tokensUsed,
        processingTimeMs: latency,
        tenantId: request.tenantId,
      } as any).catch(() => { /* non-critical */ });

      this.stats.successfulRequests++;
      this.stats.totalTokens += tokensUsed;
      
      request.resolve({
        content: result.content,
        modelUsed: model.displayName || model.name,
        tokensUsed
      });
      
    } catch (error: any) {
      this.stats.failedRequests++;

      // Attribute the failure to the model that was actually selected (falling
      // back to preferredModel only if selection itself failed before assigning).
      const failedModelId = selectedModel?.id ?? request.options?.preferredModel;
      if (failedModelId) {
        db.insert(inferenceJobs).values({
          modelId: failedModelId,
          jobType: request.taskType || 'inference',
          status: 'failed',
          actualTokens: 0,
          processingTimeMs: Date.now() - startTime,
          errorMessage: this.sanitizeErrorMessage(error?.message ?? 'Unknown error'),
          tenantId: request.tenantId,
        } as any).catch(() => { /* non-critical */ });

        // Record failure for the circuit breaker against the real model, so it
        // trips after failureThreshold consecutive failures and selectModel
        // fails over to the next healthy model.
        this.recordFailure(failedModelId);
      }

      request.reject(error);
    }
  }

  /**
   * Call the model API, routing Anthropic models through the Anthropic SDK
   * and all others through the OpenAI-compatible SDK.
   */
  private async callModelAPI(
    model: AiModel,
    messages: Array<{ role: string; content: string }>,
    options?: any
  ): Promise<{ content: string; tokensUsed: number }> {
    const timeoutMs = options?.timeout ?? 30000;
    const timeout = new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("inference_timeout")), timeoutMs).unref()
    );

    if (model.modelType === 'anthropic' && !model.endpoint) {
      const { default: Anthropic } = await import('@anthropic-ai/sdk');
      const client = new Anthropic({ apiKey: model.apiKey! });
      const systemContent = messages.find(m => m.role === 'system')?.content;
      const nonSystemMessages = messages.filter(m => m.role !== 'system');

      const response = await Promise.race([
        client.messages.create({
          model: model.name,
          messages: nonSystemMessages as Array<{ role: 'user' | 'assistant'; content: string }>,
          max_tokens: options?.maxTokens || model.maxTokens || 4096,
          ...(systemContent ? { system: systemContent } : {}),
        }),
        timeout,
      ]);

      return {
        content: response.content[0]?.type === 'text' ? response.content[0].text : '',
        tokensUsed: response.usage.input_tokens + response.usage.output_tokens,
      };
    }

    // OpenAI and OpenAI-compatible providers (Google, custom endpoints)
    const { default: OpenAI } = await import('openai');
    const baseURL = this.getBaseUrl(model.modelType, model.endpoint);
    const client = new OpenAI({ apiKey: model.apiKey!, baseURL, timeout: timeoutMs });

    const response = await Promise.race([
      client.chat.completions.create({
        model: model.name,
        messages: messages as any,
        max_tokens: options?.maxTokens || model.maxTokens || 4096,
        temperature: options?.temperature ?? model.temperature ?? 0.7
      }),
      timeout,
    ]);

    return {
      content: response.choices[0]?.message?.content || '',
      tokensUsed: response.usage?.total_tokens || 0
    };
  }

  // Strip credential tokens from error messages before persistence
  private sanitizeErrorMessage(msg: string): string {
    return msg
      .replace(/Bearer\s+\S+/gi, "Bearer [REDACTED]")
      .replace(/api[-_]?key\s*[:=]\s*\S+/gi, "api-key=[REDACTED]")
      .replace(/authorization\s*[:=]\s*\S+/gi, "authorization=[REDACTED]")
      .slice(0, 500);
  }
  
  private getBaseUrl(modelType: string, endpoint?: string | null): string {
    if (endpoint) {
      if (!isAllowedFetchUrl(endpoint, modelType)) {
        throw new Error(`SSRF-blocked: AI model endpoint '${endpoint}' is not a permitted URL`);
      }
      return endpoint;
    }
    switch (modelType) {
      case 'anthropic': return 'https://api.anthropic.com/v1/';
      case 'openai': return 'https://api.openai.com/v1';
      case 'google': return 'https://generativelanguage.googleapis.com/v1beta/openai/';
      default: return 'https://api.openai.com/v1';
    }
  }
  
  /**
   * Record successful request
   */
  private recordSuccess(modelId: string, latency: number): void {
    let health = this.modelHealth.get(modelId);
    if (!health) {
      health = this.initModelHealth(modelId);
    }
    
    health.isHealthy = true;
    health.consecutiveFailures = 0;
    health.lastCheck = Date.now();
    
    // Update average latency (exponential moving average)
    health.avgLatency = health.avgLatency * 0.9 + latency * 0.1;
    health.requestsPerMinute++;
    
    // Close circuit if it was half-open
    if (health.circuitOpen) {
      health.circuitOpen = false;
      lbLog.info(`[LoadBalancer] Circuit closed for model ${modelId}`);
    }
    
    this.modelHealth.set(modelId, health);
    
    // Track latency stats
    this.latencies.push(latency);
    if (this.latencies.length > 100) this.latencies.shift();
    this.stats.avgLatency = this.latencies.reduce((a, b) => a + b, 0) / this.latencies.length;
  }
  
  /**
   * Record failed request
   */
  private recordFailure(modelId: string): void {
    let health = this.modelHealth.get(modelId);
    if (!health) {
      health = this.initModelHealth(modelId);
    }
    
    health.consecutiveFailures++;
    health.lastCheck = Date.now();
    
    // Update error rate
    health.errorRate = Math.min(1, health.errorRate + 0.1);
    
    // Check circuit breaker
    if (health.consecutiveFailures >= this.circuitConfig.failureThreshold) {
      health.circuitOpen = true;
      health.circuitOpenedAt = Date.now();
      health.isHealthy = false;
      lbLog.warn(`[LoadBalancer] Circuit opened for model ${modelId}`);
    }
    
    this.modelHealth.set(modelId, health);
    this.updateStats();
  }
  
  /**
   * Initialize model health
   */
  private initModelHealth(modelId: string): ModelHealth {
    return {
      modelId,
      isHealthy: true,
      lastCheck: Date.now(),
      consecutiveFailures: 0,
      avgLatency: 0,
      requestsPerMinute: 0,
      errorRate: 0,
      circuitOpen: false
    };
  }
  
  /**
   * Check all models health
   */
  private async checkAllModels(): Promise<void> {
    try {
      const models = await storage.getAiModels();
      this.stats.activeModels = models.length;
      
      let healthyCount = 0;
      let circuitOpenCount = 0;
      
      for (const model of models) {
        const health = this.modelHealth.get(model.id);
        
        if (health) {
          // Check if circuit should be reset
          if (health.circuitOpen && health.circuitOpenedAt) {
            if (Date.now() - health.circuitOpenedAt > this.circuitConfig.resetTimeout) {
              health.circuitOpen = false;
              health.consecutiveFailures = 0;
              // Restore to a selectable (half-open) state. recordFailure sets
              // isHealthy=false when it opens the circuit, but the reset only
              // cleared circuitOpen — leaving isHealthy=false. selectModel's
              // filter requires isHealthy && !circuitOpen, and the only path
              // that sets isHealthy=true is recordSuccess, which can't run until
              // the model is selected: a recovered endpoint would be excluded
              // from routing forever. Mark it healthy so it can take a trial
              // request (and be re-opened by recordFailure if it's still down).
              health.isHealthy = true;
              lbLog.info(`[LoadBalancer] Circuit reset for model ${model.id}`);
            }
          }
          
          // Reset request counter
          health.requestsPerMinute = 0;
          
          // Decay error rate
          health.errorRate = Math.max(0, health.errorRate - 0.01);
          
          if (health.isHealthy && !health.circuitOpen) healthyCount++;
          if (health.circuitOpen) circuitOpenCount++;
          
          this.modelHealth.set(model.id, health);
        } else {
          this.modelHealth.set(model.id, this.initModelHealth(model.id));
          healthyCount++;
        }
      }
      
      this.stats.healthyModels = healthyCount;
      this.stats.circuitBreakersOpen = circuitOpenCount;
    } catch (error) {
      lbLog.error(`[LoadBalancer] Health check error: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    }
  }
  
  /**
   * Rate limiting helpers
   */
  private isRateLimited(modelId: string): boolean {
    const limit = this.modelRateLimits.get(modelId);
    if (!limit) return false;
    return limit.count >= this.defaultRateLimit;
  }
  
  private incrementRateLimit(modelId: string): void {
    const limit = this.modelRateLimits.get(modelId) || { count: 0, resetTime: Date.now() + 60000 };
    limit.count++;
    this.modelRateLimits.set(modelId, limit);
  }
  
  private resetRateLimits(): void {
    this.modelRateLimits.clear();
  }
  
  /**
   * Token budget management
   */
  setTenantBudget(
    tenantId: string,
    config: { tokenLimit: number; costLimit: number; warningThreshold?: number }
  ): void {
    const now = new Date();
    const periodEnd = new Date(now);
    periodEnd.setMonth(periodEnd.getMonth() + 1);
    
    this.tenantBudgets.set(tenantId, {
      tenantId,
      tokenLimit: config.tokenLimit,
      tokensUsed: 0,
      costLimit: config.costLimit,
      costUsed: 0,
      periodStart: now,
      periodEnd,
      warningThreshold: config.warningThreshold || 0.8,
      alerts: []
    });
  }
  
  getTenantBudget(tenantId: string): TenantBudget | undefined {
    return this.tenantBudgets.get(tenantId);
  }
  
  private trackTokenUsage(tenantId: string, tokens: number, costPerToken: number): void {
    const budget = this.tenantBudgets.get(tenantId);
    if (!budget) return;
    
    budget.tokensUsed += tokens;
    budget.costUsed += tokens * costPerToken;
    
    // Check warning threshold
    const usagePercent = budget.tokensUsed / budget.tokenLimit;
    
    if (usagePercent >= 1 && !budget.alerts.find(a => a.type === 'limit_reached')) {
      budget.alerts.push({
        type: 'limit_reached',
        message: `Token limit reached: ${budget.tokensUsed.toLocaleString()} / ${budget.tokenLimit.toLocaleString()}`,
        timestamp: new Date(),
        acknowledged: false
      });
    } else if (usagePercent >= budget.warningThreshold && !budget.alerts.find(a => a.type === 'warning')) {
      budget.alerts.push({
        type: 'warning',
        message: `Token usage at ${(usagePercent * 100).toFixed(1)}% of limit`,
        timestamp: new Date(),
        acknowledged: false
      });
    }
    
    this.tenantBudgets.set(tenantId, budget);
  }
  
  private estimateTokens(messages: Array<{ role: string; content: string }>): number {
    // Rough estimate: ~4 characters per token
    return Math.ceil(messages.reduce((acc, m) => acc + m.content.length, 0) / 4);
  }
  
  /**
   * Get load balancer statistics
   */
  getStats(): LoadBalancerStats {
    return { ...this.stats };
  }
  
  /**
   * Get model health status
   */
  getModelHealth(): ModelHealth[] {
    return Array.from(this.modelHealth.values());
  }
  
  /**
   * Get all tenant budgets
   */
  getAllBudgets(): TenantBudget[] {
    return Array.from(this.tenantBudgets.values());
  }
  
  private updateStats(): void {
    let circuitOpenCount = 0;
    let healthyCount = 0;
    
    for (const health of this.modelHealth.values()) {
      if (health.circuitOpen) circuitOpenCount++;
      if (health.isHealthy && !health.circuitOpen) healthyCount++;
    }
    
    this.stats.circuitBreakersOpen = circuitOpenCount;
    this.stats.healthyModels = healthyCount;
  }
  
  private generateRequestId(): string {
    return `req_${Date.now().toString(36)}_${randomBytes(4).toString("hex")}`;
  }
  
  /**
   * Shutdown gracefully
   */
  shutdown(): void {
    if (this.healthCheckInterval) clearInterval(this.healthCheckInterval);
    if (this.queueProcessorInterval) clearInterval(this.queueProcessorInterval);
    if (this.rateLimitResetInterval) clearInterval(this.rateLimitResetInterval);
  }
}

export const aiLoadBalancer = AILoadBalancer.getInstance();

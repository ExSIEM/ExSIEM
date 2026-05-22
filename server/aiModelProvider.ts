import OpenAI from 'openai';
import { createChildLogger } from "./logger";
const aiLog = createChildLogger("ai-models");
import { storage } from './storage';
import type { AiModel, AiTaskAssignment, AiTaskType } from '@shared/schema';
import { tierIndex } from './aiHarnessProfiler';

export type { AiTaskType as AITaskType };

export const AI_TASK_TYPES: AiTaskType[] = [
  'log_ingestion',
  'log_search', 
  'threat_analysis_low',
  'threat_analysis_medium',
  'threat_analysis_high',
  'threat_analysis_critical',
  'correlation_rule_generation',
  'rule_generation',
  'ioc_extraction',
  'anomaly_detection',
  'compliance_checking',
  'incident_response',
  'vulnerability_assessment',
  'forensic_analysis'
];

interface AIClientConfig {
  client: OpenAI;
  model: string;
  maxTokens: number;
  temperature: number;
  modelName: string;
  modelType: string;
  systemPrompt?: string;
}

const clientCache = new Map<string, { client: OpenAI; expiry: number }>();
const CACHE_TTL = 5 * 60 * 1000; // 5 minutes

export class AIModelProvider {
  private static instance: AIModelProvider;

  static getInstance(): AIModelProvider {
    if (!AIModelProvider.instance) {
      AIModelProvider.instance = new AIModelProvider();
    }
    return AIModelProvider.instance;
  }

  private getBaseUrl(modelType: string, endpoint?: string | null): string {
    if (endpoint) {
      // SSRF guard: only allow HTTPS endpoints to external hosts
      let parsed: URL;
      try { parsed = new URL(endpoint); } catch { return 'https://api.openai.com/v1'; }
      if (parsed.protocol !== 'https:') return 'https://api.openai.com/v1';
      // Block private/loopback ranges
      const host = parsed.hostname.toLowerCase();
      if (
        host === 'localhost' ||
        host.startsWith('127.') ||
        host.startsWith('10.') ||
        host.startsWith('192.168.') ||
        host === '0.0.0.0' ||
        host.endsWith('.internal') ||
        host.endsWith('.local') ||
        host === '169.254.169.254' ||  // AWS metadata
        host === 'metadata.google.internal'
      ) {
        return 'https://api.openai.com/v1';
      }
      // Block 172.16.0.0/12 private range
      const m = host.match(/^172\.(\d+)\./);
      if (m && parseInt(m[1]) >= 16 && parseInt(m[1]) <= 31) return 'https://api.openai.com/v1';
      return endpoint;
    }

    switch (modelType) {
      case 'anthropic':
        return 'https://api.anthropic.com/v1/';
      case 'openai':
        return 'https://api.openai.com/v1';
      case 'google':
        return 'https://generativelanguage.googleapis.com/v1beta/openai/';
      default:
        return 'https://api.openai.com/v1';
    }
  }

  private getDefaultModel(modelType: string): string {
    switch (modelType) {
      case 'anthropic':
        return 'claude-sonnet-4-6';
      case 'openai':
        return 'gpt-4o';
      case 'google':
        return 'gemini-1.5-pro';
      default:
        return 'gpt-4o';
    }
  }

  private createClient(apiKey: string, baseURL: string): OpenAI {
    const cacheKey = `${apiKey.substring(0, 8)}-${baseURL}`;
    const cached = clientCache.get(cacheKey);
    
    if (cached && cached.expiry > Date.now()) {
      return cached.client;
    }

    const client = new OpenAI({ apiKey, baseURL });
    clientCache.set(cacheKey, { client, expiry: Date.now() + CACHE_TTL });
    return client;
  }

  private getThreatAnalysisTask(threatScore?: number): AiTaskType {
    if (!threatScore) return 'threat_analysis_medium';
    if (threatScore >= 9) return 'threat_analysis_critical';
    if (threatScore >= 7) return 'threat_analysis_high';
    if (threatScore >= 4) return 'threat_analysis_medium';
    return 'threat_analysis_low';
  }

  async getClientForTask(
    tenantId: string,
    taskType: AiTaskType,
    options?: { threatScore?: number }
  ): Promise<AIClientConfig | null> {
    try {
      const actualTask = taskType.startsWith('threat_analysis') 
        ? this.getThreatAnalysisTask(options?.threatScore)
        : taskType;

      const assignments = await storage.getAiTaskAssignments(tenantId, actualTask);
      
      if (assignments.length > 0) {
        const assignment = assignments.sort((a, b) => (a.priority || 999) - (b.priority || 999))[0];
        const model = await storage.getAiModel(assignment.modelId);
        
        if (model && model.isEnabled && model.apiKey) {
          const baseURL = this.getBaseUrl(model.modelType, model.endpoint);
          const client = this.createClient(model.apiKey, baseURL);
          
          return {
            client,
            model: model.name,
            maxTokens: assignment.maxTokens || model.maxTokens || 4096,
            temperature: assignment.temperature ?? model.temperature ?? 0.7,
            modelName: model.displayName,
            modelType: model.modelType,
            systemPrompt: assignment.systemPrompt
          };
        }
      }

      return this.getFallbackClient(tenantId);
    } catch (error) {
      aiLog.error("Error getting AI client for task:", { error: (error as any)?.message || error });
      return this.getFallbackClient(tenantId);
    }
  }

  async getFallbackClient(tenantId?: string): Promise<AIClientConfig | null> {
    try {
      const models = await storage.getAiModels(tenantId);
      const enabledModels = models.filter(m => m.isEnabled && m.apiKey);
      enabledModels.sort((a, b) => (a.priority || 999) - (b.priority || 999));

      if (enabledModels.length > 0) {
        const model = enabledModels[0];
        const baseURL = this.getBaseUrl(model.modelType, model.endpoint);
        const client = this.createClient(model.apiKey!, baseURL);
        
        return {
          client,
          model: model.name,
          maxTokens: model.maxTokens || 4096,
          temperature: model.temperature || 0.7,
          modelName: model.displayName,
          modelType: model.modelType
        };
      }

      const anthropicKey = process.env.ANTHROPIC_API_KEY;
      if (anthropicKey) {
        const baseURL = process.env.CLAUDE_BASE_URL || 'https://api.anthropic.com/v1/';
        return {
          client: this.createClient(anthropicKey, baseURL),
          model: process.env.CLAUDE_MODEL || 'claude-sonnet-4-6',
          maxTokens: 2000,
          temperature: 0.1,
          modelName: 'Claude Sonnet 4.5 (Environment)',
          modelType: 'anthropic'
        };
      }

      const openaiKey = process.env.OPENAI_API_KEY;
      if (openaiKey) {
        return {
          client: this.createClient(openaiKey, 'https://api.openai.com/v1'),
          model: 'gpt-4o',
          maxTokens: 2000,
          temperature: 0.1,
          modelName: 'GPT-4o (Environment)',
          modelType: 'openai'
        };
      }

      return null;
    } catch (error) {
      aiLog.error("Error getting fallback AI client:", { error: (error as any)?.message || error });
      
      const anthropicKey = process.env.ANTHROPIC_API_KEY;
      if (anthropicKey) {
        const baseURL = process.env.CLAUDE_BASE_URL || 'https://api.anthropic.com/v1/';
        return {
          client: this.createClient(anthropicKey, baseURL),
          model: process.env.CLAUDE_MODEL || 'claude-sonnet-4-6',
          maxTokens: 2000,
          temperature: 0.1,
          modelName: 'Claude Sonnet 4.5 (Fallback)',
          modelType: 'anthropic'
        };
      }
      
      return null;
    }
  }

  async testModel(model: AiModel): Promise<{ success: boolean; latency: number; error?: string }> {
    const startTime = Date.now();
    
    try {
      if (!model.apiKey) {
        return { success: false, latency: 0, error: 'No API key configured' };
      }

      const baseURL = this.getBaseUrl(model.modelType, model.endpoint);
      const client = new OpenAI({ apiKey: model.apiKey, baseURL });
      
      const modelName = model.name || this.getDefaultModel(model.modelType);
      
      await client.chat.completions.create({
        model: modelName,
        messages: [{ role: 'user', content: 'Hello' }],
        max_tokens: 10
      });

      return { success: true, latency: Date.now() - startTime };
    } catch (error: any) {
      return { 
        success: false, 
        latency: Date.now() - startTime, 
        error: error.message || 'Connection failed' 
      };
    }
  }

  async chat(
    messages: Array<{ role: 'system' | 'user' | 'assistant'; content: string }>,
    options?: { 
      tenantId?: string; 
      taskType?: AiTaskType;
      threatScore?: number;
      maxTokens?: number; 
      temperature?: number 
    }
  ): Promise<{ content: string; modelUsed: string } | null> {
    let config: AIClientConfig | null = null;

    if (options?.tenantId && options?.taskType) {
      config = await this.getClientForTask(options.tenantId, options.taskType, {
        threatScore: options.threatScore
      });
    } else {
      config = await this.getFallbackClient(options?.tenantId);
    }
    
    if (!config) {
      throw new Error('No AI model available. Please configure an AI model or set ANTHROPIC_API_KEY environment variable.');
    }

    try {
      const finalMessages = [...messages];
      
      if (config.systemPrompt && finalMessages[0]?.role === 'system') {
        finalMessages[0] = {
          role: 'system',
          content: `${config.systemPrompt}\n\n${finalMessages[0].content}`
        };
      } else if (config.systemPrompt) {
        finalMessages.unshift({ role: 'system', content: config.systemPrompt });
      }

      const response = await config.client.chat.completions.create({
        model: config.model,
        messages: finalMessages,
        max_tokens: options?.maxTokens || config.maxTokens,
        temperature: options?.temperature ?? config.temperature
      });

      return {
        content: response.choices[0]?.message?.content || '',
        modelUsed: config.modelName
      };
    } catch (error: any) {
      if (error.status === 401) {
        throw new Error(`Invalid API key for ${config.modelName}`);
      }
      throw error;
    }
  }

  /**
   * Return enabled models for a harness task, sorted smallest-tier first.
   * minTier / maxTier are hardware tier names (e.g. "gpu_small").
   */
  async getModelsForTask(
    taskType: string,
    minTier: string,
    maxTier: string,
    tenantId?: string
  ): Promise<AiModel[]> {
    try {
      const models = await storage.getAiModels(tenantId);
      const minIdx = tierIndex(minTier);
      const maxIdx = tierIndex(maxTier);

      return models
        .filter((m) => {
          if (!m.isEnabled) return false;
          const effectiveTier = m.tier ?? "remote_managed";
          // remote_managed = cloud API — always reachable regardless of local hw tier
          if (effectiveTier !== "remote_managed") {
            const mIdx = tierIndex(effectiveTier);
            if (mIdx < minIdx || mIdx > maxIdx) return false;
          }
          const tasks = m.supportedTasks as string[] | null;
          if (tasks && tasks.length > 0 && !tasks.includes(taskType)) return false;
          return true;
        })
        .sort((a, b) => tierIndex(a.tier ?? "remote_managed") - tierIndex(b.tier ?? "remote_managed"));
    } catch (err) {
      aiLog.error("getModelsForTask failed", { error: (err as any)?.message });
      return [];
    }
  }

  /** Call a specific model by DB id — used by the harness router. */
  async chatWithModel(
    model: AiModel,
    messages: Array<{ role: "system" | "user" | "assistant"; content: string }>,
    options?: { maxTokens?: number; temperature?: number; timeoutMs?: number }
  ): Promise<{ content: string; modelUsed: string }> {
    if (!model.apiKey) throw new Error(`Model ${model.name} has no API key`);
    const baseURL = this.getBaseUrl(model.modelType, model.endpoint);
    const client = this.createClient(model.apiKey, baseURL);

    const timeoutMs = options?.timeoutMs ?? 60_000;
    const response = await Promise.race([
      client.chat.completions.create({
        model: model.name,
        messages,
        max_tokens: options?.maxTokens ?? model.maxTokens ?? 2048,
        temperature: options?.temperature ?? model.temperature ?? 0.3,
        stream: false,
      }),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("inference_timeout")), timeoutMs).unref()
      ),
    ]);

    return {
      content: response.choices[0]?.message?.content ?? "",
      modelUsed: model.displayName ?? model.name,
    };
  }

  async getAvailableModels(tenantId: string): Promise<AiModel[]> {
    try {
      const models = await storage.getAiModels(tenantId);
      return models || [];
    } catch (error) {
      aiLog.error("Error fetching AI models:", { error: (error as any)?.message || error });
      return [];
    }
  }

  async getTaskAssignments(tenantId: string): Promise<AiTaskAssignment[]> {
    return storage.getAiTaskAssignments(tenantId);
  }

  async createTaskAssignment(assignment: Omit<AiTaskAssignment, 'id' | 'createdAt' | 'updatedAt'>): Promise<AiTaskAssignment> {
    return storage.createAiTaskAssignment(assignment);
  }

  async updateTaskAssignment(id: string, updates: Partial<AiTaskAssignment>): Promise<AiTaskAssignment> {
    return storage.updateAiTaskAssignment(id, updates);
  }

  async deleteTaskAssignment(id: string): Promise<void> {
    return storage.deleteAiTaskAssignment(id);
  }
}

export const aiModelProvider = AIModelProvider.getInstance();

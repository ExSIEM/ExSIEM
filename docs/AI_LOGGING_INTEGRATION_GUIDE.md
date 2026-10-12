# AI Logging Integration Guide

> **Status (2026-10-12):** the middleware this guide describes, `server/middleware/ai-logging.ts`, is not wired into the server — nothing imports it, and `OffenseSummaryLogger` is not what the offense summary route uses. The live inference record is the `ai_inference_events` table, written by the AI plane (`server/aiModelProvider.ts`) for every call that goes through it. Treat the examples below as a design, not as what runs.

This guide demonstrates how to integrate the comprehensive AI logging middleware with ExSIEM's existing AI services and endpoints.

## Overview

The AI logging system provides enterprise-grade monitoring for all AI model interactions including:

- **Performance Tracking** - Response times, token processing rates, and throughput metrics
- **Cost Management** - Token usage tracking, cost per operation, and budget monitoring
- **Cache Analytics** - Hit rates, cost savings, and performance optimization insights
- **Error Monitoring** - Failed operations, retry logic, and model health tracking
- **Audit Compliance** - Complete audit trails for AI-powered security analysis

## Integration Points

### 1. AI Cache Service Integration

**Before (aiCacheService.ts):**
```typescript
async cacheResponse(query: string, response: any, contextType: string, ...args) {
  // Original caching logic
  await this.storage.createCachedAiQuery(cacheData);
}
```

**After (with AI logging):**
```typescript
import { AILogger } from './middleware/ai-logging';

async cacheResponse(query: string, response: any, contextType: string, contextId: string | undefined, aiModel: string, tenantId: string, userId: string, responseTime?: number, tokenCount?: number, estimatedCost?: number) {
  return AILogger.logAIOperation({
    operation: 'cache_store',
    aiModel,
    queryType: contextType,
    contextId,
    totalTokens: tokenCount,
    estimatedCost,
    userId,
    tenantId
  }, async () => {
    // Original caching logic
    const queryHash = this.generateQueryHash(query, contextType, contextId, aiModel);
    const cacheData = { /* ... existing logic ... */ };
    await this.storage.createCachedAiQuery(cacheData);
    
    // Log cache operation
    AILogger.logCacheOperation('store', queryHash, aiModel, contextType, responseTime, tokenCount, estimatedCost, { id: userId }, tenantId);
  });
}
```

### 2. AI Dashboard Generation Integration

**Before (aiDashboardService.ts):**
```typescript
async generateDashboard(prompt: string, userId: string, tenantId: string) {
  // Check cache first
  const cached = await aiCacheService.getCachedResponse(prompt, 'dashboard_generation');
  if (cached) return cached.response;
  
  // Call OpenAI API
  const completion = await openai.chat.completions.create({
    model: "gpt-4",
    messages: [{ role: "user", content: prompt }]
  });
  
  return completion;
}
```

**After (with AI logging):**
```typescript
import { DashboardGenerationLogger } from './middleware/ai-logging';

async generateDashboard(prompt: string, userId: string, tenantId: string) {
  return DashboardGenerationLogger.logGeneration(async () => {
    // Check cache first with logging
    const cached = await aiCacheService.getCachedResponse(prompt, 'dashboard_generation', undefined, 'gpt-4', tenantId);
    
    if (cached) {
      AILogger.logCacheOperation('hit', cached.queryHash, 'gpt-4', 'dashboard_generation', 
        cached.responseTime, cached.tokenCount, cached.estimatedCost, { id: userId }, tenantId);
      return cached.response;
    }

    // Log cache miss
    AILogger.logCacheOperation('miss', 'new-query', 'gpt-4', 'dashboard_generation', undefined, undefined, undefined, { id: userId }, tenantId);
    
    // Call OpenAI API with performance tracking
    const startTime = Date.now();
    const completion = await openai.chat.completions.create({
      model: "gpt-4",
      messages: [{ role: "user", content: prompt }]
    });
    const responseTime = Date.now() - startTime;
    
    // Cache with logging
    await aiCacheService.cacheResponse(
      prompt,
      completion,
      'dashboard_generation',
      undefined,
      'gpt-4',
      tenantId,
      userId,
      responseTime,
      completion.usage?.total_tokens,
      this.calculateCost(completion.usage?.total_tokens || 0, 'gpt-4')
    );
    
    return completion;
  }, prompt, 'gpt-4', { id: userId }, tenantId);
}
```

### 3. Log Search AI Integration

**Example Route Integration:**
```typescript
// In server/routes.ts - AI-powered log search endpoint
app.post("/api/logs/ai-search", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { query, maxResults = 50 } = req.body;
    const user = req.user;
    const tenantId = req.tenantId;

    // Use AI logging wrapper for the entire search operation
    const searchResults = await ThreatAnalysisLogger.logAnalysis(
      async () => {
        // Get relevant logs
        const logs = await storage.getSecurityLogs(tenantId, maxResults);
        const logTexts = logs.map(log => `${log.timestamp}: ${log.message}`);
        
        // Check cache first
        const cacheKey = `${query}|${tenantId}|${maxResults}`;
        const cached = await aiCacheService.getCachedResponse(
          cacheKey, 
          'log_analysis', 
          tenantId, 
          'gpt-3.5-turbo', 
          tenantId
        );
        
        if (cached) {
          return cached.response;
        }
        
        // Perform AI analysis
        const completion = await openai.chat.completions.create({
          model: "gpt-3.5-turbo",
          messages: [
            {
              role: "system",
              content: "You are a cybersecurity analyst. Analyze the provided logs for threats, patterns, and security insights."
            },
            {
              role: "user", 
              content: `Query: ${query}\n\nLogs:\n${logTexts.slice(0, 20).join('\n')}`
            }
          ],
          temperature: 0.3,
          max_tokens: 1000
        });

        const result = {
          analysis: completion.choices[0].message.content,
          threats_detected: [], // Extracted from analysis
          recommendations: [], // Extracted from analysis
          log_count: logs.length,
          query_processed: query
        };

        // Cache the result
        await aiCacheService.cacheResponse(
          cacheKey,
          result,
          'log_analysis',
          tenantId,
          'gpt-3.5-turbo',
          tenantId,
          user.id,
          undefined, // Response time calculated by logger
          completion.usage?.total_tokens,
          this.calculateCost(completion.usage?.total_tokens || 0, 'gpt-3.5-turbo')
        );

        return result;
      },
      [`${query} (${maxResults} logs)`], // Log texts for analysis
      'gpt-3.5-turbo',
      user,
      tenantId
    );

    res.json(searchResults);
  } catch (error: any) {
    res.status(500).json({ 
      message: "AI log search failed", 
      error: error.message 
    });
  }
});
```

### 4. AI Model Management Integration

**AI Model Testing with Logging:**
```typescript
// In server/routes.ts - AI model testing endpoint
app.post("/api/ai-models/:id/test", isAuthenticated, async (req: any, res) => {
  try {
    const { id } = req.params;
    const model = await storage.getAiModel(id);
    
    if (!model) {
      return res.status(404).json({ message: "AI model not found" });
    }

    // Test the model with comprehensive logging
    const testResult = await AILogger.logAIOperation({
      operation: 'model_test',
      aiModel: model.name,
      endpoint: model.endpoint,
      userId: req.user?.id,
      tenantId: req.tenantId,
      metadata: {
        modelType: model.modelType,
        testQuery: 'Health check - analyze this sample log for threats'
      }
    }, async () => {
      const startTime = Date.now();
      
      try {
        // Make test request to the model
        const response = await fetch(model.endpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${model.apiKey}`,
            ...model.headers
          },
          body: JSON.stringify({
            messages: [
              {
                role: 'user',
                content: 'Test message: Analyze this sample security log for any threats or anomalies.'
              }
            ],
            max_tokens: 100,
            temperature: 0.3
          })
        });

        const responseTime = Date.now() - startTime;
        const data = await response.json();

        if (!response.ok) {
          throw new Error(`Model test failed: ${response.status} - ${data.error || 'Unknown error'}`);
        }

        const result = {
          success: true,
          responseTime,
          modelResponse: data.choices?.[0]?.message?.content || 'No response',
          tokensUsed: data.usage?.total_tokens || 0,
          status: 'healthy'
        };

        // Log successful test
        AILogger.logModelConfiguration(
          id,
          model,
          'test',
          req.user,
          req.tenantId,
          result
        );

        return result;
      } catch (error) {
        const responseTime = Date.now() - startTime;
        const result = {
          success: false,
          responseTime,
          error: (error as Error).message,
          status: 'unhealthy'
        };

        // Log failed test
        AILogger.logModelConfiguration(
          id,
          model,
          'test',
          req.user,
          req.tenantId,
          result
        );

        throw error;
      }
    }, req.user);

    res.json(testResult);
  } catch (error: any) {
    res.status(500).json({ 
      message: "Model test failed", 
      error: error.message 
    });
  }
});
```

### 5. Offense Summary AI Integration

**AI-Generated Offense Summaries:**
```typescript
// In server/routes.ts - Offense AI summary endpoint
app.post("/api/offenses/:id/ai-summary", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id: offenseId } = req.params;
    const user = req.user;
    const tenantId = req.tenantId;

    // Get offense and related data
    const offense = await storage.getOffense(offenseId);
    if (!offense) {
      return res.status(404).json({ message: "Offense not found" });
    }

    // Generate AI summary with comprehensive logging
    const summary = await OffenseSummaryLogger.logSummary(
      async () => {
        // Check cache first
        const cached = await aiCacheService.getCachedResponse(
          `offense_summary_${offenseId}`,
          'offense_summary',
          offenseId,
          'gpt-4',
          tenantId
        );

        if (cached) {
          return cached.response;
        }

        // Get related logs and artifacts
        const relatedLogs = await storage.getLogsByOffense(offenseId);
        const artifacts = await storage.getOffenseArtifacts(offenseId);
        
        // Prepare context for AI analysis
        const context = {
          offense: {
            title: offense.title,
            description: offense.description,
            severity: offense.severity,
            status: offense.status,
            category: offense.category
          },
          relatedLogs: relatedLogs.slice(0, 10).map(log => ({
            timestamp: log.timestamp,
            message: log.message,
            source: log.source
          })),
          artifacts: artifacts.map(artifact => ({
            type: artifact.artifactType,
            value: artifact.artifactValue,
            confidence: artifact.confidence
          }))
        };

        // Generate AI summary
        const completion = await openai.chat.completions.create({
          model: "gpt-4",
          messages: [
            {
              role: "system",
              content: "You are a senior cybersecurity analyst. Provide a detailed analysis of this security offense including threat assessment, impact analysis, and remediation recommendations."
            },
            {
              role: "user",
              content: `Analyze this security offense:\n\n${JSON.stringify(context, null, 2)}`
            }
          ],
          temperature: 0.2,
          max_tokens: 1500
        });

        const result = {
          summary: completion.choices[0].message.content,
          threatLevel: offense.severity,
          confidence: 0.85,
          recommendations: [], // Extracted from AI response
          generatedAt: new Date().toISOString(),
          offenseId
        };

        // Cache the summary
        await aiCacheService.cacheResponse(
          `offense_summary_${offenseId}`,
          result,
          'offense_summary',
          offenseId,
          'gpt-4',
          tenantId,
          user.id,
          undefined,
          completion.usage?.total_tokens,
          this.calculateCost(completion.usage?.total_tokens || 0, 'gpt-4')
        );

        return result;
      },
      offenseId,
      'gpt-4',
      user,
      tenantId
    );

    res.json(summary);
  } catch (error: any) {
    res.status(500).json({ 
      message: "Failed to generate AI summary", 
      error: error.message 
    });
  }
});
```

## Log Output Examples

### AI Operation Success Log
```json
{
  "timestamp": "2025-09-26T07:30:15.456Z",
  "level": "info",
  "message": "AI Operation",
  "operation": "threat_analysis",
  "model": "gpt-3.5-turbo",
  "duration": 1250,
  "details": {
    "requestTokens": 450,
    "responseTokens": 320,
    "totalTokens": 770,
    "estimatedCost": 0.0015,
    "tokenProcessingRate": 616.0,
    "cacheHit": false,
    "queryType": "log_analysis",
    "tenantId": "tenant-uuid-123",
    "status": "completed",
    "resultSize": 1
  },
  "user": {
    "id": "user-uuid-456",
    "tenantId": "tenant-uuid-123"
  }
}
```

### AI Cache Hit Log
```json
{
  "timestamp": "2025-09-26T07:30:16.789Z",
  "level": "info",
  "message": "AI Operation",
  "operation": "cache_hit",
  "model": "gpt-4",
  "responseTime": 45,
  "details": {
    "queryHash": "a1b2c3d4e5f6g7h8",
    "contextType": "dashboard_generation",
    "tokensSaved": 890,
    "costSaved": 0.0267,
    "tenantId": "tenant-uuid-123"
  }
}
```

### AI Performance Warning Log
```json
{
  "timestamp": "2025-09-26T07:30:17.123Z",
  "level": "info",
  "message": "Performance Metric",
  "operation": "ai_slow_threat_analysis_gpt-3.5-turbo",
  "duration": 3450,
  "details": {
    "model": "gpt-3.5-turbo",
    "tokenCount": 1200,
    "tokenProcessingRate": 347.8,
    "cacheHit": false,
    "tenantId": "tenant-uuid-123",
    "userId": "user-uuid-456"
  }
}
```

### AI Cost Tracking Log
```json
{
  "timestamp": "2025-09-26T07:30:18.456Z",
  "level": "info",
  "message": "AI Operation",
  "operation": "cost_dashboard_generation",
  "model": "gpt-4",
  "duration": 2100,
  "cost": 0.0423,
  "details": {
    "tokens": 1410,
    "requestTokens": 890,
    "responseTokens": 520,
    "cacheHit": false,
    "costPerToken": 0.00003,
    "tenantId": "tenant-uuid-123",
    "operationDuration": 2100
  }
}
```

## Performance Monitoring

### Key Metrics Tracked
- **Response Time**: All AI operations with duration tracking
- **Token Efficiency**: Processing rate and cost optimization
- **Cache Effectiveness**: Hit rates and cost savings
- **Model Health**: Error rates and availability
- **Cost Optimization**: Per-tenant cost tracking and budgets

### Alerting Thresholds
- Slow operations (>2 seconds)
- High cost operations (>$0.10)
- Low cache hit rates (<60%)
- Model errors (>5% error rate)

## Best Practices

1. **Always wrap AI operations** with appropriate loggers
2. **Use specialized loggers** for different AI operation types
3. **Monitor costs closely** with per-tenant tracking
4. **Optimize cache usage** to reduce API costs
5. **Set up alerting** for performance and cost thresholds
6. **Review logs regularly** for optimization opportunities

## Integration Checklist

- [ ] Wrap all AI API calls with AILogger.logAIOperation()
- [ ] Add cache logging to aiCacheService methods
- [ ] Integrate specialized loggers for different AI operations
- [ ] Add model health monitoring to AI model management
- [ ] Set up cost tracking and budgets per tenant
- [ ] Configure performance alerting thresholds
- [ ] Review and optimize cache strategies based on logs
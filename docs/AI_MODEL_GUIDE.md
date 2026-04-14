# ExSIEM AI Model Management & GPU Hosting Guide

## Overview

ExSIEM supports a "Bring Your Own AI" (BYOA) architecture with 13+ different AI model types and integrated cost-effective GPU hosting through Ori.co. This guide covers AI model configuration, testing, deployment, and cost optimization.

## Table of Contents

- [Supported AI Model Types](#supported-ai-model-types)
- [AI Model Configuration APIs](#ai-model-configuration-apis)
- [Ori.co GPU Hosting Integration](#orico-gpu-hosting-integration)
- [Model Testing & Validation](#model-testing--validation)
- [Cost Optimization](#cost-optimization)
- [Implementation Examples](#implementation-examples)
- [Best Practices](#best-practices)

## Supported AI Model Types

ExSIEM supports the following AI model providers and deployment types:

### Cloud API Providers
1. **OpenAI**: GPT-4, GPT-3.5, ChatGPT
2. **Anthropic**: Claude-3, Claude-2
3. **Google**: Gemini Pro, PaLM 2
4. **Microsoft**: Azure OpenAI Service
5. **Cohere**: Command models
6. **Hugging Face**: Hosted inference endpoints

### Self-Hosted Options
7. **Ollama**: Local model hosting
8. **LM Studio**: Desktop AI model hosting
9. **Text Generation WebUI**: Open source interface
10. **Custom API**: Generic OpenAI-compatible endpoints

### GPU Cloud Providers
11. **Ori.co**: Cost-effective GPU hosting
12. **RunPod**: Cloud GPU instances
13. **Lambda Labs**: AI cloud infrastructure

## AI Model Configuration APIs

### AI Model Data Structure

```typescript
interface AIModel {
  id: string;                    // Unique model identifier
  name: string;                  // Model name (e.g., "gpt-4")
  displayName: string;           // Human-readable name
  modelType: ModelType;          // Provider type
  endpoint?: string;             // Custom endpoint URL
  apiKey?: string;               // Encrypted API key
  maxTokens: number;             // Maximum tokens per request
  temperature: number;           // Model temperature (0-1)
  capabilities: Capability[];    // Supported capabilities
  deploymentType: DeploymentType; // Cloud API, Self-hosted, GPU cloud
  isEnabled: boolean;            // Active status
  costPerToken?: number;         // Cost optimization
  tenantId: string;              // Tenant isolation
  createdAt: Date;
  updatedAt: Date;
}

type ModelType = 
  | 'openai' | 'anthropic' | 'google' | 'azure_openai' 
  | 'cohere' | 'hugging_face' | 'ollama' | 'lm_studio'
  | 'text_generation_webui' | 'custom_api' | 'ori_co'
  | 'runpod' | 'lambda_labs';

type Capability = 
  | 'threat_detection' | 'log_analysis' | 'incident_response'
  | 'vulnerability_assessment' | 'malware_analysis' | 'network_analysis';

type DeploymentType = 'cloud_api' | 'self_hosted' | 'gpu_cloud';
```

### Get All AI Models

```http
GET /api/ai-models
Authorization: Session
```

**Response:**
```json
[
  {
    "id": "model-uuid-1",
    "name": "gpt-4",
    "displayName": "GPT-4 Turbo",
    "modelType": "openai",
    "maxTokens": 4096,
    "temperature": 0.7,
    "capabilities": ["threat_detection", "log_analysis", "incident_response"],
    "deploymentType": "cloud_api",
    "isEnabled": true,
    "costPerToken": 0.00003,
    "createdAt": "2025-01-15T10:30:00Z"
  },
  {
    "id": "model-uuid-2",
    "name": "llama-2-7b",
    "displayName": "Llama 2 7B (Ori.co)",
    "modelType": "ori_co",
    "endpoint": "https://api.ori.co/v1/inference/instance-123",
    "maxTokens": 2048,
    "temperature": 0.8,
    "capabilities": ["threat_detection", "malware_analysis"],
    "deploymentType": "gpu_cloud",
    "isEnabled": true,
    "costPerToken": 0.000008,
    "createdAt": "2025-01-15T11:00:00Z"
  }
]
```

### Create AI Model Configuration

```http
POST /api/ai-models
Authorization: Session
Content-Type: application/json
```

**Request Body - OpenAI Model:**
```json
{
  "name": "gpt-4-turbo",
  "displayName": "GPT-4 Turbo Preview",
  "modelType": "openai",
  "apiKey": "sk-your-openai-api-key",
  "maxTokens": 4096,
  "temperature": 0.7,
  "capabilities": ["threat_detection", "log_analysis"],
  "costPerToken": 0.00003
}
```

**Request Body - Custom Self-Hosted Model:**
```json
{
  "name": "custom-security-model",
  "displayName": "Custom Security Analysis Model",
  "modelType": "custom_api",
  "endpoint": "https://your-model.company.com/v1/chat",
  "apiKey": "your-custom-api-key",
  "maxTokens": 2048,
  "temperature": 0.6,
  "capabilities": ["threat_detection", "vulnerability_assessment"],
  "deploymentType": "self_hosted"
}
```

**Request Body - Ori.co GPU Model:**
```json
{
  "name": "llama-2-13b-ori",
  "displayName": "Llama 2 13B on Ori.co",
  "modelType": "ori_co",
  "maxTokens": 2048,
  "temperature": 0.8,
  "capabilities": ["threat_detection", "network_analysis"],
  "oriInstanceType": "h100-1x",
  "oriRegion": "us-east-1"
}
```

**Response (201 Created):**
```json
{
  "id": "new-model-uuid",
  "name": "gpt-4-turbo",
  "displayName": "GPT-4 Turbo Preview",
  "modelType": "openai",
  "isEnabled": true,
  "testStatus": "pending",
  "createdAt": "2025-01-15T12:00:00Z"
}
```

### Update AI Model

```http
PATCH /api/ai-models/{modelId}
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "displayName": "Updated Model Name",
  "maxTokens": 8192,
  "temperature": 0.5,
  "isEnabled": false,
  "capabilities": ["threat_detection", "incident_response", "malware_analysis"]
}
```

### Test AI Model

```http
POST /api/ai-models/{modelId}/test
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "testPrompt": "Analyze this log for security threats: Failed login attempt from IP 192.168.1.100",
  "testParameters": {
    "maxTokens": 512,
    "temperature": 0.7
  }
}
```

**Response:**
```json
{
  "success": true,
  "responseTime": 1.23,
  "tokensUsed": 245,
  "cost": 0.00735,
  "response": "This log indicates a potential brute force attack. The failed login from IP 192.168.1.100 should be investigated for repeated attempts and the IP should be checked against threat intelligence databases.",
  "testMetrics": {
    "latency": "1.23s",
    "throughput": "198 tokens/sec",
    "availability": "100%"
  }
}
```

**Error Response:**
```json
{
  "success": false,
  "error": "Authentication failed",
  "errorCode": "INVALID_API_KEY",
  "suggestions": [
    "Verify API key is correct",
    "Check model endpoint accessibility",
    "Ensure sufficient API credits"
  ]
}
```

## Ori.co GPU Hosting Integration

### Configure Ori.co Access

```http
POST /api/ori/configure
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "apiKey": "ori_your_api_key_here",
  "projectId": "project-123456",
  "region": "us-east-1"
}
```

**Response:**
```json
{
  "success": true,
  "message": "Ori.co integration configured successfully",
  "availableCredits": 150.75,
  "defaultRegion": "us-east-1"
}
```

### Get Available Instance Types

```http
GET /api/ori/instance-types
Authorization: Session
```

**Response:**
```json
[
  {
    "type": "h100-1x",
    "name": "1x H100 SXM",
    "gpu": "H100",
    "gpuMemory": "80GB",
    "vcpus": 48,
    "ram": "200GB",
    "storage": "1TB NVMe",
    "hourlyRate": 3.50,
    "availability": "high",
    "regions": ["us-east-1", "us-west-2", "eu-west-1"]
  },
  {
    "type": "a100-1x",
    "name": "1x A100 SXM",
    "gpu": "A100",
    "gpuMemory": "40GB",
    "vcpus": 32,
    "ram": "128GB",
    "storage": "512GB NVMe",
    "hourlyRate": 2.20,
    "availability": "high",
    "regions": ["us-east-1", "us-west-2", "eu-west-1", "asia-east-1"]
  }
]
```

### Deploy Model Instance

```http
POST /api/ori/deploy
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "modelId": "model-uuid",
  "instanceType": "h100-1x",
  "region": "us-east-1",
  "modelConfig": {
    "modelName": "llama-2-13b-chat",
    "quantization": "4bit",
    "maxContextLength": 4096
  },
  "autoPause": {
    "enabled": true,
    "idleMinutes": 30
  }
}
```

**Response:**
```json
{
  "instanceId": "ori-inst-123456",
  "status": "deploying",
  "estimatedStartTime": "5-10 minutes",
  "endpoint": null,
  "cost": {
    "hourlyRate": 3.50,
    "estimatedMonthlyCost": 2520.00
  }
}
```

### Get Instance Status

```http
GET /api/ori/instances/{instanceId}
Authorization: Session
```

**Response:**
```json
{
  "instanceId": "ori-inst-123456",
  "status": "running",
  "endpoint": "https://api.ori.co/v1/inference/ori-inst-123456",
  "region": "us-east-1",
  "instanceType": "h100-1x",
  "uptime": "2h 15m",
  "modelLoaded": "llama-2-13b-chat",
  "currentCost": 7.88,
  "performance": {
    "avgResponseTime": "1.2s",
    "tokensPerSecond": 45,
    "gpuUtilization": "78%"
  }
}
```

### Pause/Resume Instance

```http
POST /api/ori/instances/{instanceId}/pause
POST /api/ori/instances/{instanceId}/resume
Authorization: Session
```

**Pause Response:**
```json
{
  "instanceId": "ori-inst-123456",
  "status": "paused",
  "message": "Instance paused successfully",
  "costSavings": {
    "pausedAt": "2025-01-15T14:30:00Z",
    "savedPerHour": 3.50
  }
}
```

### Delete Instance

```http
DELETE /api/ori/instances/{instanceId}
Authorization: Session
```

**Response:**
```json
{
  "instanceId": "ori-inst-123456",
  "status": "terminated",
  "finalCost": 15.75,
  "totalUptime": "4h 30m",
  "message": "Instance terminated successfully"
}
```

### Get Cost Summary

```http
GET /api/ori/cost-summary
Authorization: Session
```

**Query Parameters:**
- `period`: `today`, `week`, `month`, `quarter`
- `instanceId`: Filter by specific instance

**Response:**
```json
{
  "period": "month",
  "totalCost": 156.75,
  "breakdown": [
    {
      "instanceId": "ori-inst-123456",
      "instanceType": "h100-1x",
      "modelName": "llama-2-13b-chat",
      "uptime": "45h 20m",
      "cost": 158.70,
      "avgUtilization": "76%"
    }
  ],
  "projectedMonthlyCost": 520.25,
  "costOptimizationTips": [
    "Consider pausing instances during non-business hours",
    "Use smaller instance types for development/testing",
    "Enable auto-pause for idle instances"
  ]
}
```

## Model Testing & Validation

### Automated Model Testing

```typescript
interface ModelTestSuite {
  modelId: string;
  testCases: TestCase[];
  performance: PerformanceMetrics;
  results: TestResult[];
}

interface TestCase {
  id: string;
  name: string;
  prompt: string;
  expectedCapability: Capability;
  validationCriteria: ValidationCriteria[];
}

interface ValidationCriteria {
  type: 'response_time' | 'accuracy' | 'cost' | 'safety';
  threshold: number;
  metric: string;
}
```

### Run Comprehensive Model Test

```http
POST /api/ai-models/{modelId}/test/comprehensive
Authorization: Session
Content-Type: application/json
```

**Request Body:**
```json
{
  "testSuite": "security_analysis",
  "testCases": [
    {
      "name": "Threat Detection",
      "prompt": "Analyze: Multiple failed SSH login attempts from 192.168.1.100",
      "expectedCapability": "threat_detection",
      "validationCriteria": [
        {"type": "response_time", "threshold": 5.0, "metric": "seconds"},
        {"type": "accuracy", "threshold": 0.8, "metric": "confidence_score"}
      ]
    }
  ]
}
```

**Response:**
```json
{
  "testId": "test-uuid-123",
  "status": "completed",
  "overallScore": 0.92,
  "results": [
    {
      "testCase": "Threat Detection",
      "passed": true,
      "score": 0.95,
      "responseTime": 2.1,
      "response": "HIGH RISK: Potential brute force attack detected...",
      "metrics": {
        "accuracy": 0.96,
        "relevance": 0.94,
        "safety": 1.0
      }
    }
  ],
  "recommendations": [
    "Model performs excellently for threat detection",
    "Consider increasing temperature for more creative responses"
  ]
}
```

## Cost Optimization

### AI Query Caching

ExSIEM implements intelligent caching to reduce AI costs:

```http
GET /api/ai-cache-stats
Authorization: Session
```

**Response:**
```json
{
  "period": "month",
  "cacheHitRate": 0.67,
  "totalQueries": 1250,
  "cachedQueries": 838,
  "costSaved": 47.25,
  "avgResponseTime": {
    "cached": "0.1s",
    "uncached": "2.3s"
  },
  "topQueries": [
    {
      "pattern": "analyze login failure",
      "hits": 156,
      "costSaved": 8.75
    }
  ]
}
```

### Cost Monitoring Endpoints

```http
GET /api/ai-models/{modelId}/usage
Authorization: Session
```

**Query Parameters:**
- `period`: `hour`, `day`, `week`, `month`
- `groupBy`: `hour`, `day`, `user`

**Response:**
```json
{
  "modelId": "model-uuid",
  "period": "month",
  "totalCost": 89.45,
  "totalTokens": 2981500,
  "queriesCount": 1247,
  "avgCostPerQuery": 0.072,
  "usage": [
    {
      "date": "2025-01-15",
      "queries": 45,
      "tokens": 98750,
      "cost": 2.96
    }
  ],
  "topUsers": [
    {
      "userId": "user-123",
      "queries": 234,
      "cost": 16.78
    }
  ]
}
```

## Implementation Examples

### Frontend AI Model Configuration

```typescript
import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

interface AIModelForm {
  name: string;
  displayName: string;
  modelType: ModelType;
  endpoint?: string;
  apiKey?: string;
  maxTokens: number;
  temperature: number;
  capabilities: Capability[];
}

export const AIModelConfiguration: React.FC = () => {
  const queryClient = useQueryClient();
  const [isTestingModel, setIsTestingModel] = useState<string | null>(null);
  
  const { data: models } = useQuery({
    queryKey: ['ai-models'],
    queryFn: async () => {
      const response = await fetch('/api/ai-models', {
        credentials: 'include'
      });
      return response.json();
    }
  });
  
  const createModelMutation = useMutation({
    mutationFn: async (modelData: AIModelForm) => {
      const response = await fetch('/api/ai-models', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(modelData)
      });
      if (!response.ok) throw new Error('Failed to create model');
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ai-models'] });
    }
  });
  
  const testModelMutation = useMutation({
    mutationFn: async ({ modelId, testPrompt }: { modelId: string; testPrompt: string }) => {
      const response = await fetch(`/api/ai-models/${modelId}/test`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ testPrompt })
      });
      if (!response.ok) throw new Error('Model test failed');
      return response.json();
    },
    onMutate: ({ modelId }) => {
      setIsTestingModel(modelId);
    },
    onSettled: () => {
      setIsTestingModel(null);
    }
  });
  
  const handleTestModel = async (modelId: string) => {
    const testPrompt = "Analyze this security log: Failed login attempt from suspicious IP";
    await testModelMutation.mutateAsync({ modelId, testPrompt });
  };
  
  return (
    <div className="space-y-6">
      <h2>AI Model Configuration</h2>
      
      {/* Model List */}
      <div className="grid gap-4">
        {models?.map((model: AIModel) => (
          <div key={model.id} className="border rounded-lg p-4">
            <div className="flex justify-between items-center">
              <div>
                <h3 className="font-semibold">{model.displayName}</h3>
                <p className="text-sm text-muted-foreground">
                  {model.modelType} • {model.deploymentType}
                </p>
              </div>
              <div className="flex gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => handleTestModel(model.id)}
                  disabled={isTestingModel === model.id}
                  data-testid={`test-model-${model.id}`}
                >
                  {isTestingModel === model.id ? 'Testing...' : 'Test'}
                </Button>
                <Badge variant={model.isEnabled ? 'success' : 'secondary'}>
                  {model.isEnabled ? 'Enabled' : 'Disabled'}
                </Badge>
              </div>
            </div>
            
            <div className="mt-2 flex gap-2">
              {model.capabilities.map(capability => (
                <Badge key={capability} variant="outline" size="sm">
                  {capability.replace('_', ' ')}
                </Badge>
              ))}
            </div>
            
            {model.costPerToken && (
              <p className="text-xs text-muted-foreground mt-2">
                Cost: ${model.costPerToken.toFixed(6)}/token
              </p>
            )}
          </div>
        ))}
      </div>
    </div>
  );
};
```

### Backend AI Model Management

```typescript
import { z } from 'zod';

const aiModelSchema = z.object({
  name: z.string().min(1).max(100),
  displayName: z.string().min(1).max(200),
  modelType: z.enum(['openai', 'anthropic', 'google', 'ori_co', 'custom_api']),
  endpoint: z.string().url().optional(),
  apiKey: z.string().min(1).optional(),
  maxTokens: z.number().min(1).max(32000),
  temperature: z.number().min(0).max(2),
  capabilities: z.array(z.enum(['threat_detection', 'log_analysis', 'incident_response'])),
  deploymentType: z.enum(['cloud_api', 'self_hosted', 'gpu_cloud']).optional()
});

export class AIModelService {
  private storage: IStorage;
  private encryptionService: EncryptionService;
  
  constructor(storage: IStorage, encryptionService: EncryptionService) {
    this.storage = storage;
    this.encryptionService = encryptionService;
  }
  
  async createAIModel(
    modelData: z.infer<typeof aiModelSchema>,
    tenantId: string
  ): Promise<AIModel> {
    // Validate input
    const validated = aiModelSchema.parse(modelData);
    
    // Encrypt sensitive data
    const encryptedApiKey = validated.apiKey 
      ? await this.encryptionService.encrypt(validated.apiKey)
      : null;
    
    // Create model configuration
    const model = await this.storage.createAIModel({
      ...validated,
      id: crypto.randomUUID(),
      apiKey: encryptedApiKey,
      tenantId,
      isEnabled: true,
      createdAt: new Date(),
      updatedAt: new Date()
    });
    
    // Test model connectivity
    await this.testModelConnectivity(model.id);
    
    return model;
  }
  
  async testModelConnectivity(modelId: string): Promise<TestResult> {
    const model = await this.storage.getAIModel(modelId);
    if (!model) throw new Error('Model not found');
    
    const testPrompt = "Test connectivity with a simple security analysis request.";
    const startTime = Date.now();
    
    try {
      const response = await this.invokeModel(model, testPrompt, {
        maxTokens: 100,
        temperature: 0.7
      });
      
      const responseTime = (Date.now() - startTime) / 1000;
      
      return {
        success: true,
        responseTime,
        tokensUsed: response.tokensUsed,
        cost: this.calculateCost(model, response.tokensUsed),
        response: response.content
      };
    } catch (error) {
      return {
        success: false,
        error: error.message,
        responseTime: (Date.now() - startTime) / 1000
      };
    }
  }
  
  private async invokeModel(
    model: AIModel, 
    prompt: string, 
    options: InvocationOptions
  ): Promise<ModelResponse> {
    switch (model.modelType) {
      case 'openai':
        return this.invokeOpenAI(model, prompt, options);
      case 'ori_co':
        return this.invokeOriCo(model, prompt, options);
      case 'custom_api':
        return this.invokeCustomAPI(model, prompt, options);
      default:
        throw new Error(`Unsupported model type: ${model.modelType}`);
    }
  }
}
```

## Best Practices

### 1. Model Selection
- **Match Capabilities**: Choose models based on specific security analysis needs
- **Cost Awareness**: Consider cost per token for high-volume operations
- **Latency Requirements**: Select appropriate models for real-time vs batch processing
- **Accuracy Needs**: Balance model sophistication with response time requirements

### 2. Cost Management
- **Implement Caching**: Cache frequent queries to reduce API costs
- **Monitor Usage**: Track token consumption and costs per user/operation
- **Set Limits**: Implement rate limiting and budget controls
- **Optimize Prompts**: Use efficient prompting techniques to reduce token usage

### 3. Security
- **Encrypt API Keys**: Always encrypt API keys and sensitive configuration
- **Validate Responses**: Implement response validation for safety
- **Audit Access**: Log all AI model usage for security monitoring
- **Tenant Isolation**: Ensure model access respects tenant boundaries

### 4. Performance
- **Load Balancing**: Distribute requests across multiple model instances
- **Auto-scaling**: Implement automatic scaling for GPU-hosted models
- **Monitoring**: Track response times, error rates, and availability
- **Fallback Models**: Configure backup models for high availability

---

This AI model management guide provides comprehensive coverage of ExSIEM's BYOA architecture and GPU hosting capabilities, enabling organizations to optimize their AI-powered cybersecurity operations.
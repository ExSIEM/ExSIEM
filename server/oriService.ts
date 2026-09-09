import crypto from "crypto";
import { createChildLogger } from "./logger";
const oriLog = createChildLogger("ori");
import type { oriConfigurations, oriInstances } from "@shared/schema";
import { DatabaseStorage } from "./storage";

interface OriInstanceSpec {
  instanceType: string; // h100, a100, l4, etc.
  gpuCount: number;
  region: string;
  modelConfig?: {
    framework: string; // vllm, ollama, transformers
    modelPath: string;
    quantization?: string;
  };
}

interface OriInstanceResponse {
  id: string;
  status: "pending" | "running" | "paused" | "stopped" | "error";
  endpoint?: string;
  hourlyRate: number;
  region: string;
  specs: {
    instanceType: string;
    gpuCount: number;
    totalVram: string;
  };
}

interface OriInstanceCost {
  instanceId: string;
  totalCost: number;
  hourlyRate: number;
  uptimeHours: number;
  lastBillingUpdate: string;
}

/**
 * Ori.co GPU hosting service integration
 * Handles GPU instance provisioning, management, and cost monitoring
 */
export class OriService {
  private storage: DatabaseStorage;
  private baseUrl = "https://api.ori.co/v1";
  
  constructor(storage: DatabaseStorage) {
    this.storage = storage;
  }

  /**
   * Get encryption key - requires ORI_ENCRYPTION_KEY environment variable
   * Throws if key is not set to prevent unrecoverable encrypted data
   */
  private getEncryptionKey(): string {
    const secretKey = process.env.ORI_ENCRYPTION_KEY;
    if (!secretKey || secretKey.length < 32) {
      throw new Error(
        "ORI_ENCRYPTION_KEY environment variable must be set with at least 32 characters. " +
        "Generate with: openssl rand -hex 32"
      );
    }
    return secretKey;
  }

  /**
   * Encrypt API token for secure storage using AES-256-GCM with proper key derivation
   * Format: salt(32hex):iv(24hex):authTag(32hex):ciphertext
   * Uses 12-byte IV per GCM best practices
   */
  private encryptToken(token: string, tenantId: string): string {
    const keyMaterial = this.getEncryptionKey();
    const salt = crypto.randomBytes(16);
    const key = crypto.scryptSync(keyMaterial, salt, 32);
    const iv = crypto.randomBytes(12); // 12 bytes is GCM standard
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    // Bind the token to its tenant as GCM AAD. All tenants' tokens are derived
    // from the one ORI_ENCRYPTION_KEY, so without this an attacker with write
    // access to oriConfigurations could copy tenant A's encrypted token into
    // tenant B's row and B would transparently bill against A's Ori account.
    // The ":v2" suffix marks AAD-bound tokens; legacy 4-part tokens decrypt
    // without AAD (backward compatible).
    cipher.setAAD(Buffer.from(tenantId, "utf8"));
    let encrypted = cipher.update(token, "utf8", "hex");
    encrypted += cipher.final("hex");
    const authTag = cipher.getAuthTag().toString("hex");

    return `${salt.toString("hex")}:${iv.toString("hex")}:${authTag}:${encrypted}:v2`;
  }

  /**
   * Decrypt API token for API calls using AES-256-GCM with proper key derivation
   */
  private decryptToken(encryptedToken: string, tenantId: string): string {
    const keyMaterial = this.getEncryptionKey();

    const parts = encryptedToken.split(":");
    // 5 parts with a "v2" marker → AAD-bound (new); 4 parts → legacy (no AAD).
    const isV2 = parts.length === 5 && parts[4] === "v2";
    if (parts.length !== 4 && !isV2) {
      throw new Error("Invalid encrypted token format - expected salt:iv:authTag:ciphertext[:v2]");
    }

    const [saltHex, ivHex, authTagHex, encrypted] = parts;
    const salt = Buffer.from(saltHex, "hex");
    const iv = Buffer.from(ivHex, "hex");
    const authTag = Buffer.from(authTagHex, "hex");
    // Full 128-bit tag required: Node accepts 4–16 bytes at setAuthTag() unless
    // the decipher is told the length, so a token whose tag was truncated in
    // the database would otherwise still decrypt with a weakened check.
    if (salt.length !== 16 || iv.length !== 12 || authTag.length !== 16 || !encrypted) {
      throw new Error("Invalid encrypted token format - salt/iv/tag length mismatch");
    }

    const key = crypto.scryptSync(keyMaterial, salt, 32);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
    decipher.setAuthTag(authTag);
    // AAD-bound tokens must present the same tenant context; a token copied into
    // another tenant's row fails the auth-tag check here.
    if (isV2) decipher.setAAD(Buffer.from(tenantId, "utf8"));

    let decrypted = decipher.update(encrypted, "hex", "utf8");
    decrypted += decipher.final("utf8");

    return decrypted;
  }

  /**
   * Make authenticated API call to Ori.co
   */
  private async oriApiCall(
    tenantId: string,
    endpoint: string,
    method: "GET" | "POST" | "PUT" | "DELETE" = "GET",
    body?: any
  ) {
    const config = await (this.storage as any).getOriConfiguration(tenantId);
    if (!config) {
      throw new Error("Ori.co configuration not found for tenant");
    }

    const apiToken = this.decryptToken(config.apiToken, tenantId);
    const response = await fetch(`${this.baseUrl}${endpoint}`, {
      method,
      headers: {
        "Authorization": `Bearer ${apiToken}`,
        "Content-Type": "application/json",
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(30_000),
    });

    if (!response.ok) {
      const error = await response.text();
      throw new Error(`Ori.co API error (${response.status}): ${error}`);
    }

    return response.json();
  }

  /**
   * Set up Ori.co configuration for a tenant
   */
  async configureOriAccess(tenantId: string, apiToken: string, projectId?: string): Promise<void> {
    // Test API token by making a simple API call
    try {
      const testResponse = await fetch(`${this.baseUrl}/projects`, {
        headers: { "Authorization": `Bearer ${apiToken}` },
        signal: AbortSignal.timeout(15_000),
      });
      
      if (!testResponse.ok) {
        throw new Error("Invalid Ori.co API token");
      }
    } catch (error) {
      throw new Error("Failed to validate Ori.co API token");
    }

    const encryptedToken = this.encryptToken(apiToken, tenantId);
    await (this.storage as any).upsertOriConfiguration(tenantId, {
      apiToken: encryptedToken,
      defaultProjectId: projectId,
      defaultRegion: "us-east-1",
      monthlyCostLimit: 100,
      currentMonthlySpend: 0,
      autoShutdownEnabled: true,
      maxIdleMinutes: 30,
    });
  }

  /**
   * List available GPU instance types and pricing
   */
  async getAvailableInstanceTypes(tenantId: string, region = "us-east-1") {
    try {
      const data = await this.oriApiCall(tenantId, `/instances/types?region=${region}`);
      
      // Map to our standardized format
      return data.instanceTypes?.map((type: any) => ({
        name: type.name,
        displayName: type.displayName || type.name,
        gpuType: type.gpu?.type,
        gpuCount: type.gpu?.count,
        vramGB: type.gpu?.vramGB,
        vcpus: type.cpu?.count,
        ramGB: type.memory?.sizeGB,
        hourlyRate: type.pricing?.hourlyRate,
        availability: type.availability || "available",
        description: `${type.gpu?.type} GPU with ${type.gpu?.vramGB}GB VRAM`,
      })) || [];
    } catch (error) {
      oriLog.error(`Failed to fetch Ori.co instance types: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
      // Return fallback data based on research
      return [
        {
          name: "h100-1x",
          displayName: "NVIDIA H100 (1x GPU)",
          gpuType: "H100",
          gpuCount: 1,
          vramGB: 80,
          vcpus: 16,
          ramGB: 128,
          hourlyRate: 2.20,
          availability: "available",
          description: "Latest H100 GPU with 80GB VRAM, ideal for large models",
        },
        {
          name: "a100-1x",
          displayName: "NVIDIA A100 (1x GPU)",
          gpuType: "A100",
          gpuCount: 1,
          vramGB: 80,
          vcpus: 12,
          ramGB: 96,
          hourlyRate: 1.50,
          availability: "available",
          description: "A100 GPU with 80GB VRAM, great balance of cost and performance",
        },
        {
          name: "l4-1x",
          displayName: "NVIDIA L4 (1x GPU)",
          gpuType: "L4",
          gpuCount: 1,
          vramGB: 24,
          vcpus: 8,
          ramGB: 64,
          hourlyRate: 0.75,
          availability: "available",
          description: "Cost-effective L4 GPU for inference and smaller models",
        },
      ];
    }
  }

  /**
   * Deploy a new GPU instance for AI model testing
   */
  async deployInstance(
    tenantId: string,
    modelId: string,
    specs: OriInstanceSpec
  ): Promise<string> {
    try {
      // Check cost limits. `config.currentMonthlySpend` is a dead column — it is set
      // to 0 at configure time and never incremented anywhere, so the guard was always
      // `0 >= limit` (false) and the monthly cap never fired. Compute the LIVE
      // current-month spend from the running instances instead (getCostSummary now
      // returns a real, calendar-month-clamped figure).
      const config = await (this.storage as any).getOriConfiguration(tenantId);
      if (config) {
        const { currentMonth } = await this.getCostSummary(tenantId);
        if (currentMonth >= config.monthlyCostLimit) {
          throw new Error("Monthly cost limit exceeded. Increase limit or wait for next billing cycle.");
        }
      }

      // Create instance via Ori.co API
      const instanceData = await this.oriApiCall(tenantId, "/instances", "POST", {
        instanceType: specs.instanceType,
        gpuCount: specs.gpuCount,
        region: specs.region,
        projectId: config?.defaultProjectId,
        environment: {
          framework: specs.modelConfig?.framework || "vllm",
          preInstalled: ["python3", "cuda", "pytorch", "transformers"],
        },
        networking: {
          public: true,
          ports: [8000, 8080], // Standard inference ports
        },
        lifecycle: {
          autoShutdown: config?.autoShutdownEnabled,
          maxIdleMinutes: config?.maxIdleMinutes || 30,
        },
      });

      // Store instance record in our database
      const instanceRecord = {
        tenantId,
        modelId,
        oriInstanceId: instanceData.id,
        instanceType: specs.instanceType,
        gpuCount: specs.gpuCount,
        region: specs.region,
        status: "pending" as const,
        hourlyRate: instanceData.hourlyRate || 2.20,
        totalCost: 0,
        deploymentLogs: {
          deployedAt: new Date().toISOString(),
          specs,
          config: config?.defaultProjectId ? { projectId: config.defaultProjectId } : {},
        },
      };

      const instanceId = await (this.storage as any).createOriInstance(instanceRecord);
      
      // Start monitoring this instance
      this.startInstanceMonitoring(instanceId, instanceData.id);
      
      return instanceId;
    } catch (error) {
      oriLog.error(`Failed to deploy Ori.co instance: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
      const errorMessage = error instanceof Error ? error.message : "Unknown error";
      throw new Error(`Deployment failed: ${errorMessage}`);
    }
  }

  /**
   * Get status and details of a GPU instance
   */
  async getInstanceStatus(tenantId: string, instanceId: string): Promise<OriInstanceResponse | null> {
    try {
      const instance = await (this.storage as any).getOriInstance(instanceId);
      if (!instance || instance.tenantId !== tenantId) {
        return null;
      }

      // Get real-time status from Ori.co
      const oriData = await this.oriApiCall(tenantId, `/instances/${instance.oriInstanceId}`);
      
      // Update our database with latest status
      await (this.storage as any).updateOriInstance(instanceId, {
        status: oriData.status,
        endpoint: oriData.endpoint,
        lastActiveAt: new Date(),
      });

      return {
        id: instanceId,
        status: oriData.status,
        endpoint: oriData.endpoint,
        hourlyRate: instance.hourlyRate,
        region: instance.region,
        specs: {
          instanceType: instance.instanceType,
          gpuCount: instance.gpuCount,
          totalVram: this.calculateVram(instance.instanceType, instance.gpuCount),
        },
      };
    } catch (error) {
      oriLog.error(`Failed to get instance status: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
      return null;
    }
  }

  /**
   * Pause a running GPU instance to save costs
   */
  async pauseInstance(tenantId: string, instanceId: string): Promise<void> {
    const instance = await (this.storage as any).getOriInstance(instanceId);
    if (!instance || instance.tenantId !== tenantId) {
      throw new Error("Instance not found");
    }

    await this.oriApiCall(tenantId, `/instances/${instance.oriInstanceId}/pause`, "POST");
    await (this.storage as any).updateOriInstance(instanceId, { status: "paused" });
  }

  /**
   * Resume a paused GPU instance
   */
  async resumeInstance(tenantId: string, instanceId: string): Promise<void> {
    const instance = await (this.storage as any).getOriInstance(instanceId);
    if (!instance || instance.tenantId !== tenantId) {
      throw new Error("Instance not found");
    }

    await this.oriApiCall(tenantId, `/instances/${instance.oriInstanceId}/resume`, "POST");
    await (this.storage as any).updateOriInstance(instanceId, { status: "running" });
  }

  /**
   * Terminate a GPU instance
   */
  async terminateInstance(tenantId: string, instanceId: string): Promise<void> {
    const instance = await (this.storage as any).getOriInstance(instanceId);
    if (!instance || instance.tenantId !== tenantId) {
      throw new Error("Instance not found");
    }

    await this.oriApiCall(tenantId, `/instances/${instance.oriInstanceId}`, "DELETE");
    await (this.storage as any).updateOriInstance(instanceId, { status: "stopped" });
  }

  /**
   * Get cost summary for all instances
   */
  async getCostSummary(tenantId: string): Promise<{
    currentMonth: number;
    runningInstances: number;
    costLimit: number;
    instances: Array<{
      id: string;
      instanceType: string;
      status: string;
      hourlyRate: number;
      totalCost: number;
      uptimeHours: number;
    }>;
  }> {
    const config = await (this.storage as any).getOriConfiguration(tenantId);
    const instances = await (this.storage as any).getOriInstancesByTenant(tenantId);
    
    let totalMonthCost = 0;
    let runningCount = 0;
    
    const instanceSummaries = instances.map((instance: any) => {
      const uptimeHours = this.calculateUptimeHours(instance.startedAt, instance.status);
      const instanceCost = uptimeHours * instance.hourlyRate;
      
      totalMonthCost += instanceCost;
      if (instance.status === "running") runningCount++;
      
      return {
        id: instance.id,
        instanceType: instance.instanceType,
        status: instance.status,
        hourlyRate: instance.hourlyRate,
        totalCost: instanceCost,
        uptimeHours,
      };
    });

    return {
      currentMonth: totalMonthCost,
      runningInstances: runningCount,
      costLimit: config?.monthlyCostLimit || 100,
      instances: instanceSummaries,
    };
  }

  /**
   * Calculate VRAM based on GPU type and count
   */
  private calculateVram(instanceType: string, gpuCount: number): string {
    const vramMap: Record<string, number> = {
      "h100": 80, "h100-1x": 80,
      "a100": 80, "a100-1x": 80,
      "l4": 24, "l4-1x": 24,
      "v100": 32, "v100-1x": 32,
    };
    
    const baseVram = vramMap[instanceType.toLowerCase()] || 24;
    return `${baseVram * gpuCount}GB`;
  }

  /**
   * Calculate uptime hours for cost estimation
   */
  private calculateUptimeHours(startedAt: Date, status: string): number {
    // Only a RUNNING instance consumes GPU compute. Previously this billed anything
    // except "stopped", so a "paused" instance kept accruing cost with wall-clock
    // forever (contradicting pauseInstance's "save costs" purpose) and a "pending"
    // instance that has run nothing was billed too. Bill running only.
    if (status !== "running") return 0;

    const now = new Date();
    // Clamp the window to the start of the current calendar MONTH. The caller labels
    // this figure `currentMonth`, but startedAt defaults to deployment time and is
    // never reset, so an instance alive 45 days otherwise reported 45 days of spend
    // (spanning prior months) under a "current month" field. Count only this month.
    const startOfMonth = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
    const windowStart = startedAt.getTime() > startOfMonth.getTime() ? startedAt : startOfMonth;
    const diffMs = now.getTime() - windowStart.getTime();
    return Math.max(0, diffMs / (1000 * 60 * 60)); // Convert to hours
  }

  /**
   * Start monitoring an instance for cost and status updates
   */
  private startInstanceMonitoring(instanceId: string, oriInstanceId: string): void {
    // In a production system, this would set up background monitoring
    // For now, we'll update costs on each status check
    oriLog.info(`Started monitoring Ori.co instance ${oriInstanceId} (${instanceId})`);
  }
}
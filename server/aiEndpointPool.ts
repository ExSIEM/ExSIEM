/**
 * AI Endpoint Pool Load Balancer
 * Manages a pool of AI API endpoints (Ollama, OpenAI-compatible) with health checking
 * and weighted round-robin selection.
 *
 * NOTE: This file provides the cluster-level endpoint pool functions.
 * The existing aiLoadBalancer.ts handles per-tenant model routing.
 *
 * #StumpIndustriesLLC;)
 */

import type { Express } from "express";
import { isAuthenticated } from "./auth";
import { requireAdmin } from "./rbac";
import { isAllowedFetchUrl } from "./security";
import { createChildLogger } from "./logger";

const poolLog = createChildLogger("ai-endpoint-pool");

interface EndpointEntry {
  url: string;
  healthy: boolean;
  latencyMs: number;
  requestCount: number;
  failCount: number;
}

let pool: EndpointEntry[] = [];
let roundRobinIndex = 0;

// ── URL normalization ─────────────────────────────────────────────────────────

function normalizeUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/$/, "");
  // Add /v1 if there's no path segment beyond the host
  try {
    const parsed = new URL(trimmed);
    if (parsed.pathname === "" || parsed.pathname === "/") {
      return trimmed + "/v1";
    }
  } catch {
    // Not a valid URL; return as-is
  }
  return trimmed;
}

function deduplicateUrls(urls: string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const u of urls) {
    const normalized = normalizeUrl(u);
    if (!normalized || seen.has(normalized)) continue;
    if (!isAllowedFetchUrl(normalized, "ollama")) {
      poolLog.warn(`Blocked SSRF-risky AI endpoint URL from config: ${normalized}`);
      continue;
    }
    seen.add(normalized);
    result.push(normalized);
  }
  return result;
}

// ── Health check ──────────────────────────────────────────────────────────────

async function checkEndpointHealth(entry: EndpointEntry): Promise<void> {
  const start = Date.now();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5_000);

  try {
    // Try /models (OpenAI style); Ollama also responds to this
    const response = await fetch(`${entry.url}/models`, {
      method: "GET",
      signal: controller.signal,
    });

    clearTimeout(timeout);

    if (response.ok || response.status === 200) {
      entry.healthy = true;
      entry.latencyMs = Date.now() - start;
    } else {
      entry.healthy = false;
      entry.failCount++;
    }
  } catch {
    clearTimeout(timeout);
    entry.healthy = false;
    entry.failCount++;
    entry.latencyMs = 5_000;
  }
}

async function runHealthChecks(): Promise<void> {
  await Promise.all(pool.map((entry) => checkEndpointHealth(entry)));

  const healthyCount = pool.filter((e) => e.healthy).length;
  poolLog.info(`AI endpoint health check complete: ${healthyCount}/${pool.length} healthy`);
}

// ── Public API ────────────────────────────────────────────────────────────────

export function initAILoadBalancer(): void {
  const urls: string[] = [];

  // AI_ENDPOINTS: comma-separated list
  const aiEndpoints = process.env.AI_ENDPOINTS;
  if (aiEndpoints) {
    for (const u of aiEndpoints.split(",")) {
      if (u.trim()) urls.push(u.trim());
    }
  }

  // OLLAMA_BASE_URL
  const ollamaUrl = process.env.OLLAMA_BASE_URL;
  if (ollamaUrl) urls.push(ollamaUrl.trim());

  // OPENAI_BASE_URL
  const openaiUrl = process.env.OPENAI_BASE_URL;
  if (openaiUrl) urls.push(openaiUrl.trim());

  const deduplicated = deduplicateUrls(urls);

  pool = deduplicated.map((url) => ({
    url,
    healthy: false,
    latencyMs: 0,
    requestCount: 0,
    failCount: 0,
  }));

  if (pool.length === 0) {
    poolLog.warn("No AI endpoints configured (AI_ENDPOINTS, OLLAMA_BASE_URL, OPENAI_BASE_URL)");
    return;
  }

  poolLog.info(`AI endpoint pool initialized with ${pool.length} endpoint(s)`);

  // Run initial health check immediately
  runHealthChecks().catch((err) =>
    poolLog.error(`Initial health check error: ${err?.message ?? String(err)}`, { stack: err?.stack })
  );

  // Schedule subsequent health checks every 60 seconds
  setInterval(() => {
    runHealthChecks().catch((err) =>
      poolLog.error(`Health check error: ${err?.message ?? String(err)}`, { stack: err?.stack })
    );
  }, 60_000).unref();
}

export function getAIEndpoint(): string | null {
  // Round-robin over the healthy endpoints in STABLE pool order. The previous
  // version re-sorted by latencyMs on every call and indexed into that sorted
  // array with a persistent positional counter — but latencyMs is mutated by
  // the periodic health checks, so whenever two endpoints' latency ranking
  // flipped, the same index mapped to a different endpoint: one endpoint got
  // returned on consecutive calls while another healthy one was starved for a
  // full rotation. Positional round-robin is only correct over a stable order,
  // and the sort gave no distribution benefit anyway (each endpoint is still
  // served once per rotation). filter() preserves pool order, which is stable.
  const healthyEndpoints = pool.filter((e) => e.healthy);
  if (healthyEndpoints.length === 0) return null;

  const selected = healthyEndpoints[roundRobinIndex % healthyEndpoints.length];
  roundRobinIndex = (roundRobinIndex + 1) % healthyEndpoints.length;

  selected.requestCount++;
  return selected.url;
}

export function getAIPoolStatus(): Array<{
  url: string;
  healthy: boolean;
  latencyMs: number;
  requestCount: number;
}> {
  return pool.map(({ url, healthy, latencyMs, requestCount }) => ({
    url,
    healthy,
    latencyMs,
    requestCount,
  }));
}

// ── Routes ────────────────────────────────────────────────────────────────────

export function registerAIPoolRoutes(app: Express): void {
  // GET /api/cluster/ai-pool
  app.get("/api/cluster/ai-pool", isAuthenticated, requireAdmin, (_req: any, res) => {
    const status = getAIPoolStatus();
    return res.json({
      endpoints: status,
      configured: pool.length,
      healthy: status.filter((e) => e.healthy).length,
    });
  });
}

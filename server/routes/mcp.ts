/**
 * POST /api/mcp — ExSIEM as a Model Context Protocol server for external AI
 * clients. The protocol lives in server/mcpServer.ts; this file is the Express
 * binding: the same guards every AI route carries (rate limit, authentication,
 * analyst or above, tenant isolation), the server-level switches, the Origin and
 * protocol-version checks, and the real dependencies — the investigator's
 * catalogue, the agent runtime's governed path for anything that acts, the
 * runtime itself for exsiem_agent_run, and the feedback service for
 * exsiem_rate_run.
 *
 * An MCP client authenticates with an ExSIEM API key as its bearer token
 * (`Authorization: Bearer exsiem_…`), which server/auth.ts already understands;
 * a scoped key needs use:ai (server/apiKeyService.ts names /api/mcp). There is
 * no server-initiated stream and no session, so GET and DELETE answer 405 and
 * every POST stands alone — a client may send Mcp-Session-Id, and it is ignored.
 *
 * Registered from server/routes/aiAgent.ts beside the other agent surfaces,
 * so server/routes.ts (held at its size by tests/module-size-ratchet.test.ts)
 * does not grow.
 */
import type { Express, Request, Response } from "express";
import { existsSync, readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { BRAND_PRODUCT } from "@shared/brand";
import { isAuthenticated } from "../auth";
import { requireAnalyst } from "../rbac";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { actionCatalogWithEffects, runReadOnlyAction } from "../agenticAI";
import { runAgentTask, runGovernedAction } from "../aiAgentRuntime";
import { submitFeedback } from "../aiFeedbackService";
import { createChildLogger } from "../logger";
import {
  MCP_LATEST_PROTOCOL_VERSION, MCP_PATH, MCP_PROTOCOL_VERSIONS,
  handleMcpBody, mcpEnabled, mcpSideEffectsEnabled, originAllowed, protocolVersionAccepted,
  type McpDeps, type McpPrincipal,
} from "../mcpServer";

const log = createChildLogger("routes:mcp");

let versionCache: string | null = null;
/** The VERSION file at the repository root — one level up from server/ in source and from dist/ in a build. */
function serverVersion(): string {
  if (versionCache) return versionCache;
  const here = dirname(fileURLToPath(import.meta.url));
  for (const candidate of [join(here, "..", "VERSION"), join(here, "..", "..", "VERSION"), join(process.cwd(), "VERSION")]) {
    try {
      if (existsSync(candidate)) { versionCache = readFileSync(candidate, "utf8").trim() || "unknown"; return versionCache; }
    } catch { /* try the next */ }
  }
  versionCache = "unknown";
  return versionCache;
}

function principalOf(req: any): McpPrincipal {
  const userId: string | null = req.user?.claims?.sub || req.user?.id || null;
  const who = req.authMethod === "api_key" ? `API key ${req.apiKey?.keyPrefix ?? "?"}` : `user ${userId ?? "unknown"}`;
  // The key's explicit scopes travel with the principal (AC-02): the tool list,
  // tools/call and the governed grant are all bounded by them. A session caller
  // carries null (role governs); an unrestricted key carries [].
  const apiKeyScopes: string[] | null = req.apiKey ? (Array.isArray(req.apiKey.scopes) ? req.apiKey.scopes.map(String) : []) : null;
  return { tenantId: req.tenantId, userId, role: req.user?.role ?? null, label: `MCP client (${who})`, apiKeyScopes };
}

/** Hosts a browser-borne Origin may name: how this request reached us, and the public address. */
function allowedOriginHosts(req: Request): string[] {
  const hosts = new Set<string>(["localhost", "127.0.0.1", "[::1]"]);
  const reached = req.get("host");
  if (reached) hosts.add(reached);
  const pub = process.env.PUBLIC_BASE_URL;
  if (pub) { try { hosts.add(new URL(pub).host); } catch { /* not a URL; nothing to allow */ } }
  return [...hosts];
}

function realDeps(): McpDeps {
  const agentPrincipal = (p: McpPrincipal) => ({ tenantId: p.tenantId, userId: p.userId, role: p.role, source: "api" as const, sourceLabel: p.label, apiKeyScopes: p.apiKeyScopes ?? null });
  return {
    catalog: actionCatalogWithEffects,
    runReadOnly: (name, params, p) => runReadOnlyAction(name, params, { tenantId: p.tenantId, userId: p.userId ?? undefined, allowResponseActions: false }),
    act: (name, params, p) => runGovernedAction(name, params, agentPrincipal(p)),
    runAgent: (a, p, signal) => runAgentTask(
      {
        goal: a.goal,
        instructions: a.instructions ?? null,
        tools: "read_only",
        grantedActions: [],
        limits: { maxSteps: a.maxSteps, maxSeconds: a.maxSeconds },
        offenseId: a.offenseId ?? null,
      },
      agentPrincipal(p),
      {},
      signal,
    ),
    rateRun: (a, p) => submitFeedback({
      tenantId: p.tenantId,
      analystId: p.userId ?? "mcp-client",
      rating: a.rating as "correct" | "partial" | "incorrect",
      notes: a.notes ?? undefined,
      subjectType: "agent_run",
      subjectId: a.runId,
    }),
    sideEffects: mcpSideEffectsEnabled(),
    serverInfo: { name: BRAND_PRODUCT, version: serverVersion() },
  };
}

export function registerMcpRoutes(app: Express): void {
  const guard = [apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation];

  app.post(MCP_PATH, ...guard, asyncHandler(async (req: any, res: Response) => {
    if (!mcpEnabled()) {
      return res.status(404).json({ error: "MCP is off on this server", hint: "EXSIEM_MCP=on turns it on" });
    }
    if (!originAllowed(req.get("origin"), allowedOriginHosts(req))) {
      log.warn(`MCP request refused: Origin ${String(req.get("origin"))} is not this server`, { tenantId: req.tenantId });
      return res.status(403).json({ error: "Origin not allowed" });
    }
    const requestedVersion = req.get("mcp-protocol-version");
    if (!protocolVersionAccepted(requestedVersion)) {
      return res.status(400).json({ error: `unsupported MCP-Protocol-Version: ${String(requestedVersion)}`, supported: MCP_PROTOCOL_VERSIONS });
    }
    const ac = new AbortController();
    req.on("close", () => { if (!res.writableEnded) ac.abort(); });
    const principal = principalOf(req);
    const answer = await handleMcpBody(req.body, principal, realDeps(), ac.signal);
    for (const c of answer.calls) {
      log.info(`mcp ${c.method}${c.tool ? ` ${c.tool}` : ""}`, { tenantId: principal.tenantId, userId: principal.userId, role: principal.role, via: principal.label });
    }
    res.set("MCP-Protocol-Version", MCP_LATEST_PROTOCOL_VERSION);
    if (answer.body === undefined) return res.status(answer.status).end();
    return res.status(answer.status).type("application/json").send(JSON.stringify(answer.body));
  }));

  // No server-initiated stream and no sessions to end: the specification lets a
  // server answer both with 405, and a client then simply keeps POSTing.
  const notOffered = (req: Request, res: Response) => {
    res.set("Allow", "POST");
    res.status(405).json({ error: `${req.method} ${MCP_PATH} is not offered — this server speaks MCP over POST only` });
  };
  app.get(MCP_PATH, ...guard, notOffered);
  app.delete(MCP_PATH, ...guard, notOffered);
}

/**
 * The AI agent surface — conversational investigation over the tenant's own data. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { listDecisions } from "../aiAgentGateway";
import { DEFAULT_POLICY_RULES, getActivePolicyHash, getActivePolicyRules, setActivePolicyRules } from "../aiAgentPolicy";
import { clearRevocation, listRevocations, revocationCacheAge, revokeAgent } from "../aiAgentRevocation";
import { listInstances } from "../aiAgentService";
import { isAuthenticated } from "../auth";
import { effectiveRoleFor, requireAdmin, requireAnalyst } from "../rbac";
import { requirePlatformSession } from "../middleware/interactiveSession";
import { aiSearchLimiter, apiLimiter, enforceTenantIsolation } from "../security";
import { runAgentTask } from "../aiAgentRuntime";
import { registerMcpRoutes } from "./mcp";
import { storage } from "../storage";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:ai-agent");

export function registerAiAgentRoutes(app: Express): void {
// effective between actions of an already-running plan.
app.get("/api/ai-agent/revocations", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    res.json({ revocations: await listRevocations((req as any).tenantId), cache: revocationCacheAge() });
  } catch (error: any) {
    routeLog.error(`List AI agent revocations failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to list revocations" });
  }
});

app.post("/api/ai-agent/revocations", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { scope, value, reason, expiresAt } = req.body ?? {};
    if (!["run", "principal", "agent_type"].includes(scope)) {
      return res.status(400).json({ error: "scope must be one of: run, principal, agent_type" });
    }
    if (typeof value !== "string" || !value.trim()) {
      return res.status(400).json({ error: "value is required" });
    }
    if (typeof reason !== "string" || reason.trim().length < 3) {
      return res.status(400).json({ error: "reason is required — containment must be explainable after the fact" });
    }
    // Revocation keys are a GLOBAL namespace (aiAgentRevocation.isRevoked has no
    // tenant segment): an agent_type stop halts every tenant's investigator and a
    // principal stop follows the user id wherever it acts. So a tenant admin may
    // only stop what is theirs — a principal who is a member of the tenant they
    // are acting in — and the platform-wide emergency stop takes the platform role.
    if (effectiveRoleFor(req) !== "superadmin") {
      if (scope === "agent_type") {
        return res.status(403).json({ error: "agent_type revocation halts every tenant's investigator; superadmin access required" });
      }
      if (scope === "principal") {
        const principal = await storage.getUser(value.trim());
        if (!principal || principal.tenantId !== (req as any).tenantId) {
          // Uniform 404: don't confirm a user id from another tenant exists.
          return res.status(404).json({ error: "principal not found in this tenant" });
        }
      }
    }
    const row = await revokeAgent({
      scope, value: value.trim(), reason: reason.trim(),
      revokedBy: req.user?.claims?.sub ?? req.user?.id ?? null,
      tenantId: (req as any).tenantId ?? null,
      expiresAt: expiresAt ? new Date(expiresAt) : null,
    });
    // Containment is a security event in its own right — someone decided the
    // agent could not be trusted, and that decision must outlive the session.
    await storage.createSecurityAuditEvent({
      eventType: "ai_agent_revoked", severity: scope === "agent_type" ? "critical" : "high",
      source: "ai-agent-containment",
      description: `AI investigator revoked (${row.scope}=${row.value}): ${row.reason}`,
      details: row, userId: row.revokedBy ?? "system", tenantId: (req as any).tenantId ?? null,
      ipAddress: req.ip ?? "unknown", userAgent: String(req.get?.("User-Agent") ?? "unknown"),
      outcome: "success",
    } as any).catch((e: any) => routeLog.error(`revocation audit write failed: ${e?.message ?? String(e)}`));
    res.status(201).json(row);
  } catch (error: any) {
    routeLog.error(`AI agent revoke failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to revoke" });
  }
});

app.delete("/api/ai-agent/revocations/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    // Tenant-scope the clear: without passing the caller's tenant, any admin
    // could lift ANOTHER tenant's AI-agent revocation (kill-switch) by id —
    // a cross-tenant mutation of a security control. clearRevocation enforces
    // the scope in-SQL; a foreign/global id returns false → the same 404 a
    // nonexistent id yields (matching assertTenantAccess's not-found shape).
    const cleared = await clearRevocation(req.params.id, {
      isSuperAdmin: !!(req as any).isSuperAdmin,
      tenantId: (req as any).tenantId,
    });
    if (!cleared) return res.status(404).json({ error: "Revocation not found or already cleared" });
    await storage.createSecurityAuditEvent({
      eventType: "ai_agent_revocation_cleared", severity: "medium", source: "ai-agent-containment",
      description: `AI investigator revocation ${req.params.id} lifted`,
      details: { revocationId: req.params.id },
      userId: req.user?.claims?.sub ?? req.user?.id ?? "system",
      tenantId: (req as any).tenantId ?? null,
      ipAddress: req.ip ?? "unknown", userAgent: String(req.get?.("User-Agent") ?? "unknown"),
      outcome: "success",
    } as any).catch(() => {});
    res.json({ cleared: true });
  } catch (error: any) {
    routeLog.error(`AI agent revocation clear failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to clear revocation" });
  }
});

// ─── AI agent identity: instances, policy, and the decision trail ─────────
// Read paths are tenant-scoped by the modules themselves (listInstances and
// listDecisions both refuse to run without a tenant), so there is no call shape
// here that can read across tenants.

app.get("/api/ai-agent/instances", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    res.json({ instances: await listInstances((req as any).tenantId) });
  } catch (error: any) {
    routeLog.error(`List agent instances failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to list agent instances" });
  }
});

// The decision trail: every allow, deny and escalate the gateway produced, with
// params hashed rather than stored. This is the record that answers "what did
// the agent try to do, and who decided it could?".
app.get("/api/ai-agent/decisions", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const limit = Math.max(1, Math.min(Number(req.query.limit) || 100, 500));
    res.json({ decisions: await listDecisions((req as any).tenantId, limit) });
  } catch (error: any) {
    routeLog.error(`List agent decisions failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to list agent decisions" });
  }
});

app.get("/api/ai-agent/policy", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    res.json({
      rules: getActivePolicyRules(),
      policyHash: getActivePolicyHash(),
      defaults: DEFAULT_POLICY_RULES,
    });
  } catch (error: any) {
    routeLog.error(`Read agent policy failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to read agent policy" });
  }
});

// Installing a rule set is all-or-nothing: one bad rule refuses the whole set
// and the previous one stays in force, because a partly-applied policy is a
// policy nobody wrote. Changing it also changes the policy hash, which
// invalidates every outstanding attestation token — that is the point.
//
// The active rule set is PROCESS-WIDE: setActivePolicyRules writes two module
// variables, rules with tenantId:null govern every tenant, and the hash change
// invalidates every tenant's outstanding attestation tokens on this worker. A
// tenant admin therefore must not be able to install it — that let tenant A
// remove the escalate-to-human rules tenant B's investigator runs under. It is
// platform configuration, so it takes the platform role (on the EFFECTIVE role:
// a superadmin switched into a tenant is that tenant's admin here).
app.put("/api/ai-agent/policy", apiLimiter, isAuthenticated, requirePlatformSession, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    if (effectiveRoleFor(req) !== "superadmin") {
      return res.status(403).json({ error: "The AI agent policy is platform-wide; superadmin access required" });
    }
    const rules = req.body?.rules;
    if (!Array.isArray(rules)) return res.status(400).json({ error: "rules must be an array" });
    const before = getActivePolicyHash();
    const result = setActivePolicyRules(rules);
    if (!result.installed) {
      return res.status(400).json({ error: "Policy refused — no rule was applied", problems: result.problems });
    }
    await storage.createSecurityAuditEvent({
      eventType: "ai_agent_policy_changed", severity: "high", source: "ai-agent-identity",
      description: `AI agent policy replaced: ${rules.length} rules, hash ${before.slice(0, 12)} -> ${result.hash.slice(0, 12)}`,
      details: { ruleCount: rules.length, previousHash: before, newHash: result.hash },
      userId: req.user?.claims?.sub ?? req.user?.id ?? "system",
      tenantId: (req as any).tenantId ?? null,
      ipAddress: req.ip ?? "unknown", userAgent: String(req.get?.("User-Agent") ?? "unknown"),
      outcome: "success",
    } as any).catch((e: any) => routeLog.error(`policy audit write failed: ${e?.message ?? String(e)}`));
    res.json({ installed: true, policyHash: result.hash, ruleCount: rules.length });
  } catch (error: any) {
    routeLog.error(`Set agent policy failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to set agent policy" });
  }
});

  // ─── Spawn an agent ──────────────────────────────────────────────────────────
  // The harness runs an autonomous, tool-using agent for this caller
  // (server/aiAgentRuntime.ts): a goal, a toolset and limits, on the model
  // assigned to the agent_run task, every turn budget-checked and recorded like
  // any other call. Side-effecting capabilities are granted per action, bounded
  // by the caller's role, then verified per call through the Agent Identity
  // Service. Synchronous and bounded by the run's own caps (at most ten minutes);
  // the result carries every step, every refusal and the run id the audit trail
  // and the Decisions page use. A client that goes away cancels the run.
  // `void (async () => …)()`: the handler answers on every path; the disable
  // covers enforceTenantIsolation, an async middleware, as the other route
  // files register it (no-misused-promises).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.post("/api/ai-agent/runs", aiSearchLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, (req: any, res) => { void (async () => {
    try {
      const tenantId = req.tenantId;
      const userId: string | null = req.user?.claims?.sub || req.user?.id || null;
      const role: string | null = req.user?.role ?? null;
      const b = req.body ?? {};
      const goal = typeof b.goal === "string" ? b.goal.trim() : "";
      if (!goal) return res.status(400).json({ error: "goal is required" });
      if (goal.length > 2000) return res.status(400).json({ error: "goal must be 2000 characters or fewer" });
      const tools = Array.isArray(b.tools)
        ? b.tools.filter((t: unknown) => typeof t === "string")
        : b.tools === "all" || b.tools === "read_only" ? b.tools : "read_only";
      const grantedActions = Array.isArray(b.grantedActions) ? b.grantedActions.filter((x: unknown) => typeof x === "string") : [];
      const ac = new AbortController();
      req.on("close", () => { if (!res.writableEnded) ac.abort(); });
      const result = await runAgentTask(
        {
          goal,
          instructions: typeof b.instructions === "string" ? b.instructions : null,
          tools,
          grantedActions,
          taskType: typeof b.taskType === "string" ? b.taskType : null,
          limits: b.limits && typeof b.limits === "object" ? b.limits : null,
          situation: b.situation && typeof b.situation === "object" ? b.situation : null,
          offenseId: typeof b.offenseId === "string" ? b.offenseId : null,
        },
        // An API-key caller's explicit scopes bound what the run may be granted
        // (AC-02 sibling): /api/ai-agent/runs is reachable with use:ai, which
        // must not by itself carry containment authority.
        { tenantId, userId, role, source: "api", sourceLabel: `API user ${userId ?? "unknown"}`, apiKeyScopes: req.apiKey ? (req.apiKey.scopes ?? []) : null },
        {},
        ac.signal,
      );
      res.json(result);
    } catch (error: any) {
      routeLog.error(`agent run failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Agent run failed" });
    }
  })(); });

  // ─── MCP: the same agent surface for an external AI client ───────────────
  // POST /api/mcp (server/routes/mcp.ts) offers the investigator's actions as
  // MCP tools and the runtime above as exsiem_agent_run, behind an API key.
  registerMcpRoutes(app);
}

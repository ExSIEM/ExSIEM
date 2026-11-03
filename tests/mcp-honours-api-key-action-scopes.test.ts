/** ExSIEM — release regression test. */
/**
 * AC-02 — MCP side-effect tools (and the agent grant behind them) honour the
 * API key's action scopes.
 *
 * /api/mcp admits a key holding use:ai (or manage:ai). The principal the route
 * built carried tenant, user and role but not the key's scopes, and both the
 * tool list and the governed grant were decided by role alone. With
 * EXSIEM_MCP_SIDE_EFFECTS on, an admin-owned key scoped ONLY use:ai — refused
 * /api/block-ip, which needs respond:actions / manage:soar — was offered and
 * granted block_ip and isolate_host over MCP. The same role-only grant sat behind
 * POST /api/ai-agent/runs and POST /api/ai-analyst/investigate (both reachable
 * with use:ai): siblings, fixed at the shared resolver.
 *
 * Layers driven, each with negative and positive controls:
 *   1. the real Express route (registerMcpRoutes) behind the real
 *      isAuthenticated / requireAnalyst / enforceTenantIsolation chain, with
 *      storage's key and user lookups replaced by an in-memory table — tools/list
 *      and tools/call for keys with different scopes, and a session-shaped
 *      principal through the protocol handler;
 *   2. the real governed path (runGovernedAction) with its executor, identity
 *      gateway and provenance as recording doubles — a use:ai key is refused at
 *      capability resolution and the executor never runs;
 *   3. resolveGrantedCapabilities for every capability's scope, and the two
 *      sibling routes passing the key's scopes in.
 *
 * Run: npx tsx tests/mcp-honours-api-key-action-scopes.test.ts
 */
import express from "express";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";

process.env.DATABASE_URL ||= "postgresql://gate:gate@127.0.0.1:1/gate_import_only";
process.env.SESSION_SECRET ??= "ac02-gate-session-secret-0123456789abcdef0123456789";
process.env.EXSIEM_MCP = "on";
process.env.EXSIEM_MCP_SIDE_EFFECTS = "on";
process.env.TRUSTED_PROXY_HOPS = "0";
process.env.AUTH_USER_CACHE_TTL_MS = "0";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const TENANT = "t-ac02";
const ADMIN = { id: "u-admin", tenantId: TENANT, isActive: true, role: "admin", email: "a@example.test" };
const CONTAINMENT = ["block_ip", "isolate_host", "run_playbook"];

async function main() {
  const { storage } = await import("../server/storage");
  const keys = new Map<string, any>();
  let n = 0;
  const mintKey = (scopes: string[]) => {
    const raw = `exsiem_ac02gate${++n}${"x".repeat(24)}`;
    keys.set(createHash("sha256").update(raw).digest("hex"), {
      id: `k${n}`, keyPrefix: raw.slice(0, 12), userId: ADMIN.id, tenantId: TENANT, scopes, isActive: true,
      revokedAt: null, expiresAt: null, allowedIps: null, rateLimitPerMin: null, issuedRole: "admin",
    });
    return raw;
  };
  (storage as any).getApiKeyByHash = async (h: string) => keys.get(h);
  (storage as any).getUser = async (id: string) => (id === ADMIN.id ? { ...ADMIN } : undefined);
  (storage as any).updateApiKeyLastUsed = async () => {};

  // ── 1. the real route ────────────────────────────────────────────────────
  console.log("\n=== the real /api/mcp route behind the real auth chain ===");
  const { registerMcpRoutes } = await import("../server/routes/mcp");
  const app = express();
  app.use(express.json());
  registerMcpRoutes(app);
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const rpc = async (key: string, method: string, params: Record<string, unknown> = {}) => {
    const r = await fetch(`${base}/api/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}`, "MCP-Protocol-Version": "2025-06-18" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    return { status: r.status, body: await r.json().catch(() => null) as any };
  };
  const toolNames = (b: any): string[] => (b?.result?.tools ?? []).map((t: any) => t.name);
  try {
    const useAi = mintKey(["use:ai"]);
    let r = await rpc(useAi, "tools/list");
    ok(r.status === 200, `a use:ai key reaches /api/mcp (status ${r.status})`);
    const listed = toolNames(r.body);
    ok(listed.length > 0 && !CONTAINMENT.some((t) => listed.includes(t)), `use:ai key (admin owner, side effects ON) is NOT offered ${CONTAINMENT.join("/")}`);
    ok(!listed.includes("draft_response_playbook") && !listed.includes("create_ticket"), "…nor playbook authoring or ticket creation");
    ok(listed.includes("exsiem_agent_run"), "…while the read-only agent tool is still offered");
    r = await rpc(useAi, "tools/call", { name: "block_ip", arguments: { ip: "198.51.100.1", reason: "gate" } });
    ok(r.status === 200 && r.body?.error && !r.body?.result, `tools/call block_ip with use:ai is refused before any action (${r.body?.error?.message})`);
    r = await rpc(useAi, "initialize", { protocolVersion: "2025-06-18" });
    ok(/No tool here changes the estate/.test(r.body?.result?.instructions ?? ""), "initialize tells a use:ai key it cannot act");

    const responder = mintKey(["use:ai", "respond:actions"]);
    r = await rpc(responder, "tools/list");
    const rl = toolNames(r.body);
    ok(CONTAINMENT.every((t) => rl.includes(t)), "positive: use:ai + respond:actions key is offered block_ip / isolate_host / run_playbook");
    ok(!rl.includes("draft_response_playbook"), "…but respond:actions may not author a playbook (manage:soar)");
    ok(!rl.includes("create_ticket"), "…nor open a ticket without write:offenses");
    const soar = mintKey(["use:ai", "manage:soar", "write:offenses"]);
    const sl = toolNames((await rpc(soar, "tools/list")).body);
    ok(["draft_response_playbook", "create_ticket", "block_ip"].every((t) => sl.includes(t)), "positive: manage:soar + write:offenses key is offered authoring and ticketing");
    const unrestricted = mintKey([]);
    const ul = toolNames((await rpc(unrestricted, "tools/list")).body);
    ok(CONTAINMENT.every((t) => ul.includes(t)), "positive: an unrestricted key (no explicit scopes) keeps its role's tools");
    const ingest = mintKey(["write:logs"]);
    r = await rpc(ingest, "tools/list");
    ok(r.status === 403, `negative: a write:logs key never reaches /api/mcp (status ${r.status})`);
  } finally {
    server.close();
  }

  const { handleMcpBody } = await import("../server/mcpServer");
  const { actionCatalogWithEffects } = await import("../server/agenticAI");
  const deps: any = { catalog: actionCatalogWithEffects, sideEffects: true, serverInfo: { name: "ExSIEM", version: "gate" },
    runReadOnly: async () => ({}), act: async () => { throw new Error("must not act"); }, runAgent: async () => ({}), rateRun: async () => ({}) };
  const sessionList = await handleMcpBody({ jsonrpc: "2.0", id: 1, method: "tools/list" }, { tenantId: TENANT, userId: ADMIN.id, role: "admin", label: "session", apiKeyScopes: null }, deps);
  ok(CONTAINMENT.every((t) => (sessionList.body as any).result.tools.some((x: any) => x.name === t)), "positive: a non-key (session) admin principal is governed by role as before");

  // ── 2. the governed path ─────────────────────────────────────────────────
  console.log("\n=== the governed path refuses at capability resolution ===");
  const { runGovernedAction } = await import("../server/aiAgentRuntime");
  let executed = 0;
  const provenance: any[] = [];
  const overrides: any = {
    catalog: () => actionCatalogWithEffects() as any,
    runReadOnly: async () => ({ actionName: "x", success: true, summary: "", data: {}, duration: 0 }),
    runSideEffect: async (name: string) => { executed++; return { actionName: name, success: true, summary: "executed", data: {}, duration: 0 }; },
    authorize: (run: any, action: string) => ({ allowed: (run.granted as string[]).includes(action), reason: "not granted" }),
    identity: async () => ({ instanceId: "i", verify: async () => ({ allowed: true, reason: "ok", stage: "gate" }), release: async () => {} }),
    recordProvenance: async (p: any) => { provenance.push(p); },
  };
  const principal = (apiKeyScopes: string[] | null) => ({ tenantId: TENANT, userId: ADMIN.id, role: "admin", source: "api" as const, sourceLabel: "gate", apiKeyScopes });
  let o: any = await runGovernedAction("block_ip", { ip: "198.51.100.1", reason: "gate" }, principal(["use:ai"]), overrides);
  ok(o.allowed === false && executed === 0 && /scope/i.test(o.reason), `use:ai key → block_ip refused, executor never ran (${o.reason})`);
  ok(provenance.some((p) => p.decision === "refused"), "…and the refusal is recorded with provenance");
  o = await runGovernedAction("isolate_host", { hostname: "h1", reason: "gate" }, principal(["use:ai", "manage:ai"]), overrides);
  ok(o.allowed === false && executed === 0, "use:ai + manage:ai key → isolate_host refused");
  o = await runGovernedAction("block_ip", { ip: "198.51.100.1", reason: "gate" }, principal(["use:ai", "respond:actions"]), overrides);
  ok(o.allowed === true && executed === 1, "positive: respond:actions key → block_ip allowed and executed once");
  o = await runGovernedAction("block_ip", { ip: "198.51.100.1", reason: "gate" }, principal(null), overrides);
  ok(o.allowed === true && executed === 2, "positive: a non-key admin principal → allowed (role governs)");

  // ── 3. the shared resolver and the sibling routes ────────────────────────
  console.log("\n=== the shared resolver, and the sibling routes feed it the key's scopes ===");
  const { resolveGrantedCapabilities, SIDE_EFFECT_CAPABILITIES } = await import("../server/aiAgentIdentity");
  const { CAPABILITY_API_KEY_SCOPES } = await import("../server/lib/agentCapabilityScopes");
  ok(SIDE_EFFECT_CAPABILITIES.every((c) => Array.isArray(CAPABILITY_API_KEY_SCOPES[c]) && CAPABILITY_API_KEY_SCOPES[c].length > 0),
    "every side-effecting capability has an API-key scope requirement");
  {
    // agent_live_query (added after the audit) is the REST POST /api/agents/:id/queries:
    // only manage:config is both an /api/agents scope and write-capable.
    const { apiKeyScopesPermitCapability } = await import("../server/lib/agentCapabilityScopes");
    ok(apiKeyScopesPermitCapability("agent_live_query", ["manage:config"]), "positive: manage:config key → agent_live_query permitted");
    ok(!apiKeyScopesPermitCapability("agent_live_query", ["read:agents"]) && !apiKeyScopesPermitCapability("agent_live_query", ["use:ai", "respond:actions"]),
      "read:agents alone, or use:ai + respond:actions → agent_live_query refused");
  }
  const all = { grantedActions: [...SIDE_EFFECT_CAPABILITIES] };
  ok(resolveGrantedCapabilities(all, "admin", ["use:ai"]).granted.length === 0, "use:ai key + admin role → nothing granted");
  ok(resolveGrantedCapabilities(all, "admin", ["write:offenses"]).granted.join() === "create_ticket", "write:offenses → create_ticket only");
  ok(resolveGrantedCapabilities(all, "admin", []).granted.length === SIDE_EFFECT_CAPABILITIES.length, "unrestricted key → role governs");
  ok(resolveGrantedCapabilities(all, "admin", ["admin"]).granted.length === SIDE_EFFECT_CAPABILITIES.length, "admin-scoped key → role governs");
  ok(resolveGrantedCapabilities(all, "admin").granted.length === SIDE_EFFECT_CAPABILITIES.length, "no key (session) → unchanged");
  ok(resolveGrantedCapabilities(all, "analyst", ["manage:soar", "respond:actions", "write:offenses"]).granted.sort().join() === "create_ticket,draft_response_playbook",
    "scopes never raise the role ceiling (analyst stays below containment)");
  const strip = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8").replace(/\/\/[^\n]*/g, "");
  ok(/apiKeyScopes:\s*req\.apiKey\s*\?/.test(strip("server/routes/aiAgent.ts")), "POST /api/ai-agent/runs passes the key's scopes into the run principal");
  ok(/resolveGrantedCapabilities\(req\.body, req\.user\?\.role, req\.apiKey \?/.test(strip("server/routes.ts")), "POST /api/ai-analyst/investigate passes the key's scopes into the grant");
  const rt = strip("server/aiAgentRuntime.ts");
  ok((rt.match(/resolveGrantedCapabilities\([^;]*principal\.apiKeyScopes\)/g) ?? []).length === 2, "runAgentTask and runGovernedAction both resolve with the principal's key scopes");

  console.log(`\n  MCP / agent API-key action scopes: ${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });

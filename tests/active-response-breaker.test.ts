/**
 * Active-response blast-radius breaker (deferred design item from the live-query/
 * fleet audit: MEDIUM — a rogue/compromised admin can mass-disrupt a fleet).
 *
 * Destructive endpoint actions (isolate_host / kill_process / disable_user /
 * block_ip) are gated only by requireAdmin + tenant match, so a compromised admin
 * session could issue them across every endpoint. A default-OFF, env-configured
 * per-tenant rate cap (EXSIEM_ACTIVE_RESPONSE_MAX_PER_WINDOW) bounds the number of
 * destructive actions per window; reversal actions (unblock/unisolate) are never
 * capped so recovery is always possible. Mirrors the SOAR auto-response breaker.
 *
 * Behavioral test of the counter (MemStorage, no DB) + source-invariant on the
 * route wiring. Usage: npx tsx tests/active-response-breaker.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { MemStorage } = await import("../server/storage");

console.log("\n=== countRecentAgentActions counts by tenant + type + window ===");
const s: any = new MemStorage();
const T = "tenant-A", OTHER = "tenant-B";
const DESTRUCTIVE = ["isolate_host", "kill_process", "disable_user", "block_ip"];
// 3 destructive actions for tenant A, now.
for (const t of ["isolate_host", "kill_process", "block_ip"]) {
  await s.createAgentAction({ tenantId: T, agentId: "a1", actionType: t, params: {}, status: "pending" });
}
// A reversal action (should NOT be counted as destructive).
await s.createAgentAction({ tenantId: T, agentId: "a1", actionType: "unblock_ip", params: {}, status: "pending" });
// Another tenant's destructive action (must not leak into A's count).
await s.createAgentAction({ tenantId: OTHER, agentId: "b1", actionType: "isolate_host", params: {}, status: "pending" });

ok(await s.countRecentAgentActions(T, DESTRUCTIVE, 10) === 3,
  "counts exactly tenant A's 3 destructive actions (reversal + other tenant excluded)");
ok(await s.countRecentAgentActions(OTHER, DESTRUCTIVE, 10) === 1, "tenant B's count is isolated");
ok(await s.countRecentAgentActions(T, ["unblock_ip", "unisolate_host"], 10) === 1,
  "reversal actions are countable separately (but never capped by the breaker)");
ok(await s.countRecentAgentActions(T, [], 10) === 0, "empty type list counts 0");

// Window: an old action falls outside the window.
const old: any = new MemStorage();
const rec = await old.createAgentAction({ tenantId: T, agentId: "a1", actionType: "isolate_host", params: {}, status: "pending" });
rec.createdAt = new Date(Date.now() - 30 * 60_000); // 30 min ago
ok(await old.countRecentAgentActions(T, DESTRUCTIVE, 10) === 0, "an action older than the window is not counted");
ok(await old.countRecentAgentActions(T, DESTRUCTIVE, 60) === 1, "a wider window includes it");

console.log("\n=== route wiring: default-off breaker, destructive-only, reversal-exempt ===");
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";
const routes = readRouteSource();
const route = routes.slice(routes.indexOf('app.post("/api/agents/:id/actions"'),
                          routes.indexOf('app.get("/api/agents/:id/actions"'));
ok(/const arMax = Number\(process\.env\.EXSIEM_ACTIVE_RESPONSE_MAX_PER_WINDOW\) \|\| 0/.test(route),
  "cap comes from EXSIEM_ACTIVE_RESPONSE_MAX_PER_WINDOW, default 0");
ok(/if \(arMax > 0 &&/.test(route), "the breaker is a no-op unless the cap is configured (> 0) — default off");
// Assert the MEMBERSHIP RULE, not a copy of the list. Pinning the literal array
// meant every legitimate addition failed here and got "fixed" by pasting the new
// text in — which is a gate that records what the code says rather than what it
// should say. What matters is which actions are capped and which are not.
const destructive = (/const DESTRUCTIVE_ACTIONS = \[([^\]]*)\]/.exec(route)?.[1] ?? "")
  .split(",").map((x) => x.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
for (const a of ["isolate_host", "kill_process", "disable_user", "block_ip"]) {
  ok(destructive.includes(a), `${a} is capped — it disrupts an endpoint`);
}
// Removing an agent from its machine stops the endpoint being monitored at all,
// which is the blind-the-SIEM move a compromised console would make.
ok(destructive.includes("uninstall_agent"), "uninstall_agent is capped — a mass removal blinds the fleet");
// An update leaves the endpoint monitored, and a fleet-wide update is the point.
ok(!destructive.includes("upgrade_agent"), "upgrade_agent is NOT capped — patching a fleet is the intended use");
for (const a of ["unblock_ip", "unisolate_host"]) {
  ok(!destructive.includes(a), `${a} is NOT capped — recovery must always be possible`);
}
ok(/res\.status\(429\)/.test(route), "over-cap enqueue returns 429");
// The cap check must run BEFORE the action is created.
ok(route.indexOf("countRecentAgentActions") < route.indexOf("storage.createAgentAction"),
  "the breaker check runs before createAgentAction");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

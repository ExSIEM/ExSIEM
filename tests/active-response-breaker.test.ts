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
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const routes = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "server", "routes.ts"), "utf8");
const route = routes.slice(routes.indexOf('app.post("/api/agents/:id/actions"'),
                          routes.indexOf('app.get("/api/agents/:id/actions"'));
ok(/const arMax = Number\(process\.env\.EXSIEM_ACTIVE_RESPONSE_MAX_PER_WINDOW\) \|\| 0/.test(route),
  "cap comes from EXSIEM_ACTIVE_RESPONSE_MAX_PER_WINDOW, default 0");
ok(/if \(arMax > 0 &&/.test(route), "the breaker is a no-op unless the cap is configured (> 0) — default off");
ok(/DESTRUCTIVE_ACTIONS = \["isolate_host", "kill_process", "disable_user", "block_ip"\]/.test(route),
  "only destructive actions are subject to the cap");
ok(!/unblock_ip|unisolate_host/.test(route.slice(route.indexOf("DESTRUCTIVE_ACTIONS"), route.indexOf("countRecentAgentActions"))),
  "reversal actions (unblock/unisolate) are not in the destructive set");
ok(/res\.status\(429\)/.test(route), "over-cap enqueue returns 429");
// The cap check must run BEFORE the action is created.
ok(route.indexOf("countRecentAgentActions") < route.indexOf("storage.createAgentAction"),
  "the breaker check runs before createAgentAction");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

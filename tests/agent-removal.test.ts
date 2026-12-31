/**
 * Removing an agent from its endpoint, and removing its record.
 *
 * Two traps sit in this feature, and both are the kind that look finished from
 * the console while nothing happened on the machine:
 *
 *  1. REVOKING LOCKS AN AGENT OUT OF THE CHANNEL THAT WOULD REMOVE IT.
 *     authenticateAgent refuses anything whose status is not "active", so a
 *     revoked agent 401s on /api/agents/actions/pending and the uninstall can
 *     never be delivered. It would sit installed and running on the endpoint
 *     forever, retrying against a server that rejects it. Hence the
 *     "decommissioning" state — and hence this file checking that it is
 *     narrow: the action queue and nothing else.
 *
 *  2. DELETING AN AGENT ROW WOULD HAVE 500'd ON EVERY REAL AGENT.
 *     agent_activity.agent_id references agents.id with NO cascade, and every
 *     agent has activity rows from registration onward. storage.deleteAgent()
 *     existed and no route called it, so nothing had ever exercised it.
 *
 * And one ordering rule the whole feature rests on: the agent REPORTS BEFORE IT
 * VANISHES. An agent that removed itself first would be reporting from a
 * process with no service, no config and (on Windows) no file — leaving the
 * console unable to tell "uninstalled cleanly" from "went offline", which is
 * the one distinction the operator pressed the button to learn.
 *
 * Run:
 *   npx tsx tests/agent-removal.test.ts
 */
process.env.SESSION_SECRET ||= "agent-removal-gate-0123456789abcdef";

import { createRequire } from "module";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { AGENT_ACTION_TYPES } from "../shared/schema";
import { validateAction } from "../server/activeResponse";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const requireCjs = createRequire(import.meta.url);
const routes = readRouteSource();
const storage = readFileSync(join(ROOT, "server", "storage.ts"), "utf8");
const agentJs = readFileSync(join(ROOT, "agent", "exsiem-agent.js"), "utf8");

// ───────────────────────── 1. the command exists and is treated as destructive
console.log("\n1. uninstall_agent is a command, and a destructive one");
{
  ok((AGENT_ACTION_TYPES as readonly string[]).includes("uninstall_agent"), "uninstall_agent is an action type");
  ok(validateAction("uninstall_agent", {}).ok, "it validates with no parameters");
  ok(!validateAction("uninstall_agent", { dir: "C:\\Windows" }).ok,
    "and takes NO parameters — a console must not choose what an endpoint deletes");

  const m = /const DESTRUCTIVE_ACTIONS = \[([^\]]*)\]/.exec(routes);
  const destructive = (m?.[1] ?? "").split(",").map((x) => x.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
  ok(destructive.includes("uninstall_agent"),
    `it is rate-capped with the containment actions (${destructive.join(", ")}) — mass-uninstalling a fleet is the blind-the-SIEM move`);
  ok(!destructive.includes("upgrade_agent"),
    "…while an update is not: it leaves the endpoint monitored");
}

// ───────────────────────── 2. the state that makes removal deliverable
console.log("\n2. a decommissioning agent can still be told to go, and nothing else");
{
  const fn = routes.slice(routes.indexOf("async function authenticateAgent"), routes.indexOf("return agent;\n  }", routes.indexOf("async function authenticateAgent")));
  ok(/agent\.status !== 'active'/.test(fn), "authenticateAgent still refuses any non-active agent by default");
  ok(/agent\.status === 'decommissioning' && decommissioningMayProceed\(req\)/.test(fn),
    "…with one exception, and it is guarded by an explicit path check");

  const allow = /const DECOMMISSIONING_ALLOWED_PATHS = new Set\(\[([\s\S]*?)\]\)/.exec(routes);
  const paths = (allow?.[1] ?? "").split(",").map((x) => x.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
  ok(paths.length === 2, `the exception is exactly two endpoints (${paths.join(", ")})`);
  ok(paths.includes("/api/agents/actions/pending"), "…receiving the command");
  ok(paths.includes("/api/agents/actions/:actionId/result"), "…and confirming it");
  for (const forbidden of ["/api/agents/logs", "/api/agents/config", "/api/agents/heartbeat", "/api/agents/version"]) {
    ok(!paths.includes(forbidden),
      `${forbidden} is NOT reachable while decommissioning — a machine still shipping logs has not been removed`);
  }

  // The allowlist must name paths that REALLY EXIST, or the exception is dead
  // and every removal silently 401s.
  for (const p of paths) {
    ok(routes.includes(`"${p}"`), `${p} is a route this server actually registers`);
  }

  // Matched on the route path, not a URL prefix: a prefix test would let
  // "/api/agents/actions/pending/../../logs" through.
  ok(/req\?\.route\?\.path/.test(routes) && !/startsWith\(["']\/api\/agents\/actions/.test(routes),
    "the match is on the matched ROUTE, not on a prefix of the raw URL");

  ok(/validated\.actionType === "uninstall_agent"/.test(routes) && /status: "decommissioning"/.test(routes),
    "enqueueing an uninstall moves the agent into that state in the same breath");
}

// ───────────────────────── 3. the delete that would have failed
console.log("\n3. deleting a record survives the foreign key that would have blocked it");
{
  const schema = readFileSync(join(ROOT, "shared", "schema.ts"), "utf8");
  const activity = schema.slice(schema.indexOf('export const agentActivity = pgTable'), schema.indexOf("export const agentActions = pgTable"));
  ok(/agentId: varchar\("agent_id"\)\.references\(\(\) => agents\.id\)\.notNull\(\)/.test(activity),
    "agent_activity still references agents.id WITHOUT a cascade — the reason this needs handling");

  const del = storage.slice(storage.indexOf("  async deleteAgent(id: string): Promise<void> {"));
  const body = del.slice(0, del.indexOf("\n  }") + 4);
  ok(/db\.transaction/.test(body), "deleteAgent runs in a transaction");
  ok(/delete\(agentActivity\)/.test(body),
    "…clearing the non-cascading activity rows, without which the delete throws a foreign-key violation");
  ok(body.indexOf("agentActivity") < body.indexOf("delete(agents)"),
    "…before deleting the agent, which is the only order the database accepts");

  ok(/app\.delete\("\/api\/agents\/:id"/.test(routes), "there is a DELETE route at all — there was none");
  const route = routes.slice(routes.indexOf('app.delete("/api/agents/:id"'));
  const routeBody = route.slice(0, route.indexOf("\n  });") + 6);
  ok(/requireAdmin/.test(routeBody), "it is admin-only");
  ok(/assertTenantAccess/.test(routeBody), "and tenant-scoped");
  ok(/auditLog\(/.test(routeBody), "and audited");
  ok(/force/.test(routeBody) && /409/.test(routeBody),
    "it refuses to delete the record of an agent that is still checking in unless forced — that agent would keep reporting under an id nobody can resolve");
}

// ───────────────────────── 4. report before you vanish
console.log("\n4. the agent reports the outcome BEFORE it removes itself");
{
  ok(/function removeSelfFromEndpoint\(\)/.test(agentJs), "the agent can remove itself");

  const tick = agentJs.slice(agentJs.indexOf("async function actionsTick()"));
  const reportAt = tick.indexOf("/actions/${encodeURIComponent(action.id)}/result");
  // The CALL, not a comment mentioning it — the comment above the dispatch names
  // the function too, and indexOf would find that first and compare the wrong
  // two positions. An ordering assertion that measures a comment is decoration.
  const removeAt = tick.indexOf("= removeSelfFromEndpoint()");
  ok(reportAt > 0 && removeAt > reportAt,
    "the result is reported first and the removal happens after — the other order leaves the console unable to tell uninstalled from offline");

  ok(/uninstallRequested = true/.test(tick) && /status: "completed"/.test(tick),
    "the outcome it reports is the one it is about to carry out");

  // Being restarted is the one thing that would undo the request.
  const remove = agentJs.slice(agentJs.indexOf("function removeSelfFromEndpoint()"));
  const removeBody = remove.slice(0, remove.indexOf("\nasync function actionsTick"));
  ok(/let exitSelf = PLATFORM === "win32"/.test(removeBody) && /return \{ detail: steps\.join\("; "\), exitSelf \}/.test(removeBody),
    "on Windows the agent exits itself — the task is already gone, so nothing restarts it");
  // The helper is exsiem-hostfiles.js now (it runs outside the service's cgroup;
  // executed in removing-the-linux-agent-removes-it.test.ts).
  ok(/scheduleLinuxRemoval\(/.test(removeBody) && /systemctl disable --now exsiem-agent/.test(readFileSync(join(ROOT, "agent", "exsiem-hostfiles.js"), "utf8")),
    "under systemd the removal helper stops the unit, because a running unit with Restart=always would just restart an agent that exited");
  ok(/process\.exit\(0\)/.test(tick) && !/process\.exit\(75\)/.test(tick),
    "and it exits 0, never the 75 an upgrade uses to ASK for a restart");

  ok(/detached: true/.test(removeBody) && /unref\(\)/.test(removeBody),
    "the file deletion is detached — a running Windows image cannot delete itself, and systemd kills this process mid-rm");

  // The uninstall must not be blocked by a capability toggle: an agent that
  // could refuse to be removed is the harder problem.
  // Whitespace-insensitive: the ternary legitimately wraps across lines as more
  // action kinds are added, and an assertion that breaks on formatting gets
  // "fixed" by reformatting rather than by thinking.
  ok(/isUninstall\s*\?\s*true\s*:/.test(tick),
    "an uninstall is always accepted by the agent; it is rate-capped on the server instead");
}

// ───────────────────────── 5. a confirmed removal finishes the job
console.log("\n5. a confirmed removal deletes the record, and never the logs");
{
  ok(/action\.actionType === "uninstall_agent" && status === "completed"/.test(routes),
    "the server acts on the endpoint's confirmation");
  ok(/deleteAgentRecord\(agent\.id\)/.test(routes), "…by deleting the record");

  const schema = readFileSync(join(ROOT, "shared", "schema.ts"), "utf8");
  // Assert the PROPERTY, not the count. Pinning "3" meant the next legitimate
  // table referencing agents.id failed here and got "fixed" by bumping the
  // number, which records what the code says rather than what it should say.
  // What matters: every such table must cascade, or deleting an agent throws the
  // foreign-key violation this whole section is about — and the ONE table that
  // must not reference it at all is the security log.
  const referencing = [...schema.matchAll(/references\(\(\) => agents\.id(,\s*\{[^}]*\})?\)/g)];
  ok(referencing.length >= 3, `${referencing.length} table(s) reference agents.id`);
  const nonCascading = referencing.filter((m) => !/onDelete:\s*"cascade"/.test(m[0]));
  ok(nonCascading.length === 1,
    `exactly one reference does not cascade — agent_activity, which deleteAgent clears by hand (${nonCascading.length} found)`);
  ok(/agentArtifacts[\s\S]{0,900}references\(\(\) => agents\.id, \{ onDelete: "cascade" \}\)/.test(schema),
    "the artifacts table cascades, so collecting a file does not make its agent undeletable");
  ok(!/agentId: varchar\("agent_id"\)\.references\(\(\) => agents\.id[^)]*\)[\s\S]{0,80}securityLogs/.test(schema),
    "security logs do NOT reference agents.id, so removing an endpoint never erases what it reported");

  // And the bytes those rows index must not be left on disk with nothing
  // pointing at them: no row, no listing, no way to find them, and they never
  // shrink.
  const del = storage.slice(storage.indexOf("  async deleteAgent(id: string): Promise<void> {"));
  const delBody = del.slice(0, del.indexOf("\n  }\n") + 4);
  ok(/agentArtifacts\.storagePath/.test(delBody) && /rmSync/.test(delBody),
    "deleting an agent removes the artifact files it collected, rather than orphaning them");
  ok(delBody.indexOf("db.select") < delBody.indexOf("db.transaction"),
    "…reading the paths BEFORE the cascade takes the rows that name them");
  ok(delBody.indexOf("db.transaction") < delBody.indexOf("rmSync"),
    "…and unlinking them AFTER the transaction commits, so a rollback does not leave files already gone");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} agent-removal: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log("   - " + f); process.exit(1); }

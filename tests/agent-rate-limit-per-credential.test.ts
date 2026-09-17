/**
 * A NAT'd agent fleet must not throttle itself.
 *
 * Endpoint agents authenticate with a Bearer agent key, not a session, so the
 * browser limiter's `${ip}:${userId}` key collapsed to `${ip}:anonymous` and
 * merged every agent behind one egress address into ONE 500-per-15-minute
 * bucket. At the shipped cadences (60s heartbeat + config pull, 30s action and
 * query polls, 5s log flush) that is roughly a dozen idle agents. The server
 * then answered 429, `lastHeartbeatAt` stopped advancing, and agentHealth
 * raised a high-severity "Agent silent" alert per agent while active-response
 * polls failed — a self-inflicted outage in the most common topology.
 *
 * Verified live before this gate was written: with the budget at its floor of
 * 60, one agent's 65 requests produced 13 × 429 while a second agent on the
 * SAME source address kept being served, and browser routes were unaffected.
 *
 * Run: npx tsx tests/agent-rate-limit-per-credential.test.ts
 */
import { readFileSync } from "fs";
import { resolve } from "path";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };
const read = (p: string) => readFileSync(resolve(process.cwd(), p), "utf8");

async function main() {
  const sec = read("server/security.ts");
  const routes = readRouteSource();

  console.log("\n── the agent limiter buckets per credential, not per address ──");
  ok(/export const agentLimiter = rateLimit\(\{/.test(sec), "a dedicated agentLimiter exists");
  ok(/return `agent:\$\{createHash\("sha256"\)\.update\(token\)\.digest\("hex"\)\.slice\(0, 16\)\}`;/.test(sec),
    "…keyed on a hash of the presented Bearer token, so two agents behind one NAT are two buckets");
  ok(/return `agent-ip:\$\{req\.ip \?\? "unknown"\}`;/.test(sec),
    "…falling back to the source address when no Bearer is presented");
  ok(/store: limiterStore\("agent", 15 \* 60 \* 1000\)/.test(sec),
    "…counted through the cluster store, so the limit is fleet-wide rather than per worker");

  console.log("\n── agent traffic is not ALSO counted in the browser bucket ──");
  ok(/export const AGENT_MACHINE_PATH_RE =/.test(sec), "the machine-route pattern is declared");
  ok(/if \(AGENT_MACHINE_PATH_RE\.test\(req\.path\)\) return true;/.test(sec),
    "…and the global /api limiter skips those paths (otherwise the fleet lands back in one ip:anonymous bucket)");
  {
    const { AGENT_MACHINE_PATH_RE } = await import("../server/security");
    const machine = ["/api/agents/config", "/api/agents/heartbeat", "/api/agents/logs", "/api/agents/register",
      "/api/agents/actions/pending", "/api/agents/queries/pending", "/api/agents/version", "/api/agents/inventory",
      "/api/agents/enroll-cert", "/api/agents/detection-rules"];
    const session = ["/api/agents", "/api/agents/summary", "/api/agents/manifest-key", "/api/agents/queries/broadcast",
      "/api/agent-groups/x", "/api/alerts"];
    ok(machine.every((p) => AGENT_MACHINE_PATH_RE.test(p)), "every machine route matches the pattern");
    ok(session.every((p) => !AGENT_MACHINE_PATH_RE.test(p)),
      "…and no session-authenticated route does, so operator traffic keeps the browser limits");
  }

  console.log("\n── the machine routes actually carry it ──");
  {
    const machineRoutes = [
      "/api/agents/config", "/api/agents/version", "/api/agents/addons", "/api/agents/threat-rules",
      "/api/agents/log-pipeline", "/api/agents/detection-rules", "/api/agents/actions/pending",
      "/api/agents/actions/:actionId/result", "/api/agents/queries/pending", "/api/agents/queries/:queryId/result",
      "/api/agents/enroll-cert", "/api/agents/logs", "/api/agents/register", "/api/agents/heartbeat",
      "/api/agents/inventory",
    ];
    const missing = machineRoutes.filter((r) => !new RegExp(`app\\.(get|post)\\("${r.replace(/[/:]/g, (m) => "\\" + m)}", agentLimiter,`).test(routes));
    ok(missing.length === 0, missing.length === 0
      ? `all ${machineRoutes.length} machine routes are mounted with agentLimiter`
      : `these machine routes still carry the browser limiter: ${missing.join(", ")}`);
    ok(!/app\.(get|post)\("\/api\/agents\/(config|heartbeat|logs|register|inventory|enroll-cert)", apiLimiter,/.test(routes),
      "…and none of them is still on apiLimiter");
  }

  console.log("\n── the budget fits the shipped cadences ──");
  {
    const { AGENT_LIMIT_MAX } = await import("../server/security");
    // 60s heartbeat + config pull, 30s action + query polls, 5s log flush:
    // ~15 + 15 + 30 + 30 + 180 = 270 requests per 15 min for ONE busy agent.
    ok(AGENT_LIMIT_MAX >= 270, `the default budget (${AGENT_LIMIT_MAX}) exceeds one busy agent's ~270 requests per window`);
    ok(/Math\.max\(60, parseInt\(process\.env\.AGENT_RATE_LIMIT_MAX/.test(sec),
      "…is operator-tunable with a floor, so it cannot be configured down to nothing");
  }

  console.log(`\nAgent rate limit per credential: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });

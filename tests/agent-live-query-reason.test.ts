/**
 * Live-query dispatch must require an audit `reason` (agent/EDR audit: C6).
 *
 * Action dispatch (POST /api/agents/:id/actions) has always required a `reason`
 * (min 3 chars) for the audit trail. Live query — which reads sensitive host
 * state (process list, network connections, listening ports, users, arbitrary
 * files) off an endpoint — is the same class of privileged fleet interrogation
 * but enforced NO reason, so an analyst could interrogate hosts fleet-wide with
 * no accountability record. Both dispatch routes now require the same reason:
 *   - POST /api/agents/:id/queries            (single agent)
 *   - POST /api/agents/queries/broadcast      (fleet fan-out)
 *
 * Two-part proof: (1) the source gate is present on both routes and the reason
 * is recorded to the audit activity/batch metadata; (2) the gate's decision is
 * exercised as a pure mirror.
 *
 * Source-invariant + logic test (no server boot). Usage:
 *   npx tsx tests/agent-live-query-reason.test.ts
 */
import { fileURLToPath } from "url";
import { dirname } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";
import { readFileSync } from "fs";
import { join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const routes = readRouteSource();

console.log("\n=== source: both live-query routes enforce an audit reason ===");
// The single-agent query handler must destructure reason and gate on it.
const single = routes.slice(
  routes.indexOf('app.post("/api/agents/:id/queries"'),
  routes.indexOf('app.get("/api/agents/:id/queries"'));
ok(/const \{ queryType, params, reason, ttlSecs \} = req\.body/.test(single),
  "single-agent query handler destructures `reason` from the body");
ok(/typeof reason !== "string" \|\| reason\.trim\(\)\.length < 3/.test(single) &&
   /A reason \(min 3 chars\) is required for audit\./.test(single),
  "single-agent query handler rejects a missing/short reason (min 3 chars)");
ok(/queryId: query\.id, requestedBy: userId, reason: auditReason/.test(routes),
  "single-agent query records the reason to the audit activity metadata");

// The fleet broadcast handler must do the same.
const broadcast = routes.slice(
  routes.indexOf('app.post("/api/agents/queries/broadcast"'),
  routes.indexOf('app.post("/api/agents/queries/broadcast"') + 6500);
ok(/const \{ queryType, params, target, reason, ttlSecs \} = req\.body/.test(broadcast),
  "broadcast handler destructures `reason` from the body");
// The fan-out itself lives in server/agentQueryPacks.ts (fanOutAgentQuery), shared
// with the scheduled query packs: the route hands `reason` over, and the gate and
// the audit record are enforced there for every caller.
const fanOut = readFileSync(join(__dirname, "..", "server", "agentQueryPacks.ts"), "utf8");
ok(/await fanOutAgentQuery\(\{[\s\S]{0,300}\breason\b/.test(broadcast) &&
   /const reason = typeof opts\.reason === "string" \? opts\.reason\.trim\(\) : "";\s*if \(reason\.length < 3\) return \{ ok: false, status: 400, message: "A reason \(min 3 chars\) is required for audit\." \}/.test(fanOut),
  "broadcast handler hands `reason` to fanOutAgentQuery, which rejects a missing/short reason (min 3 chars)");
ok(/batchId: batch\.id, totalTargets: targets\.length, mode, requestedBy: userId, reason: auditReason/.test(fanOut),
  "fanOutAgentQuery records the reason to the audit activity/batch metadata");

console.log("\n=== logic: the reason gate's decision (pure mirror) ===");
// 400 iff reason is not a string or trims to < 3 chars; else accepted.
function gate(reason: any): "400" | "ok" {
  if (typeof reason !== "string" || reason.trim().length < 3) return "400";
  return "ok";
}
ok(gate(undefined) === "400", "missing reason → 400");
ok(gate("") === "400", "empty reason → 400");
ok(gate("  ") === "400", "whitespace-only reason → 400");
ok(gate("ab") === "400", "2-char reason → 400");
ok(gate(123) === "400", "non-string reason → 400");
ok(gate("investigating suspicious process") === "ok", "a real reason → accepted");
ok(gate("  IOC sweep  ") === "ok", "a reason with surrounding whitespace but ≥3 real chars → accepted");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
console.log("✅ agent-live-query-reason: all checks passed");

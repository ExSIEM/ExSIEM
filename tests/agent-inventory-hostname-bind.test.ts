/**
 * Agent inventory is bound to the agent's enrolled hostname (vuln/asset audit F1).
 *
 * The vulnerability reconcile (runAssetScan / runDependencyScan /
 * runWindowsUpdateScan) resolves and inserts findings keyed on
 * (tenantId, hostname). `POST /api/agents/inventory` took `hostname` unverified
 * from the request body, so an attacker holding ONE agent's key could report a
 * clean inventory under ANOTHER host's name and flip that host's active vuln
 * findings to "resolved" — blinding the SIEM to real vulnerabilities across the
 * whole tenant fleet from a single foothold (and forge findings onto arbitrary
 * hosts). Tenant isolation was intact; this was an intra-tenant integrity break.
 *
 * The fix attributes inventory to the agent's ENROLLED hostname: if the agent has
 * a registered hostname, a conflicting body hostname is ignored (logged, not
 * rejected — FQDN-vs-short-name is legitimate); only an agent with no enrolled
 * hostname adopts the body value, which is then pinned to the agent.
 *
 * Source-invariant on the inventory handler in routes.ts.
 *
 * Usage: npx tsx tests/agent-inventory-hostname-bind.test.ts
 */
import { fileURLToPath } from "url";
import { dirname } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const routes = readRouteSource();

const hIdx = routes.indexOf('app.post("/api/agents/inventory"');
const body = routes.slice(hIdx, routes.indexOf("targetHostname", hIdx) + 1500);
ok(hIdx !== -1, "inventory handler located");

console.log("Inventory hostname is bound to the enrolled agent identity:");

// The unverified `hostname || agent.hostname` derivation is gone.
ok(
  !/const targetHostname\s*=\s*\(typeof hostname === "string" && hostname\)\s*\?\s*hostname\s*:\s*agent\.hostname/.test(routes),
  "the old unverified body-hostname derivation is removed",
);

// When the agent has an enrolled hostname, that is used (body is not trusted).
ok(
  /if\s*\(\s*agent\.hostname\s*\)\s*\{[\s\S]{0,400}?targetHostname\s*=\s*agent\.hostname/.test(body),
  "an enrolled agent's inventory is attributed to agent.hostname",
);

// A conflicting body hostname is logged, not silently accepted.
ok(
  /hostname\s*!==\s*agent\.hostname[\s\S]{0,160}?routeLog\.warn/.test(body),
  "a body hostname that differs from the enrolled one is logged as a mismatch",
);

// Only an agent WITHOUT an enrolled hostname adopts the body value, and pins it.
ok(
  /else\s*\{[\s\S]{0,300}?bodyHost[\s\S]{0,200}?updateAgent\(agent\.id,\s*\{\s*hostname:\s*bodyHost/.test(body),
  "an agent with no enrolled hostname adopts + pins the body hostname",
);

// The body hostname is never used directly as targetHostname when agent.hostname exists.
ok(
  !/targetHostname\s*=\s*hostname\b/.test(body),
  "targetHostname is never set directly from the raw body hostname",
);

// ── The register handler is the ANCHOR the inventory fix relies on ──────────────
// The inventory fix trusts agent.hostname as authoritative, but POST /api/agents/register
// previously OVERWROTE agent.hostname with any body value unconditionally
// (hostname = typeof hostname === "string" ? hostname.slice(...) : agent.hostname). So a
// compromised agent could just register a new hostname, then submit inventory — defeating
// the F1 fix. The enrolled hostname must be immutable on the agent path too.
console.log("\nRegister does NOT let the machine rewrite its enrolled hostname:");

const rIdx = routes.indexOf('app.post("/api/agents/register"');
ok(rIdx !== -1, "register handler located");
const reg = routes.slice(rIdx, routes.indexOf("updateAgentLastSeen", rIdx));

ok(
  !/hostname:\s*typeof hostname === "string"\s*\?\s*hostname\.slice\(0, 253\)\s*:\s*agent\.hostname/.test(reg),
  "the old unconditional body-hostname overwrite is removed from register",
);
ok(
  /let nextHostname = agent\.hostname/.test(reg) &&
  /if \(!agent\.hostname && typeof hostname === "string" && hostname\)/.test(reg),
  "register only adopts a body hostname when the agent has NONE enrolled (else keeps the enrolled identity)",
);
ok(
  /hostname:\s*nextHostname\b/.test(reg),
  "the agent update writes the guarded nextHostname, not the raw body hostname",
);
ok(
  /!= enrolled '\$\{agent\.hostname\}'; keeping enrolled identity/.test(reg),
  "a differing register hostname is logged and ignored (change goes through the admin route)",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

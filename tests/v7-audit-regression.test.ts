/**
 * Regression guards for the three release-blockers in the ExSIEM v7 audit
 * (Installation & Feature Validation, 2026-07-09):
 *   1. v7 tables missing from the Drizzle schema → 500 on a fresh DB.
 *   2. Agent security events rejected because their category wasn't accepted.
 *   3. /api/alerts/:id/enrich and /investigate 404 via route shadowing/dupes.
 *
 * All three are fixed in the current tree; these pin the fixes so they can't
 * silently regress. Source-level (no DB, no server boot), matching the
 * convention in tests/security-regression.test.ts.
 *
 * Run:  npx tsx tests/v7-audit-regression.test.ts
 */
import { readFileSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readRouteSource } from "./_route-source";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const stripComments = (s: string) =>
  s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/[^\n]*/g, "$1");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) { passed++; } else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }
function section(n: string) { console.log(`\n── ${n} ──`); }

const schema = read("shared/schema.ts");
// Raw (not stripComments): route-registration checks look for real app.post/use
// calls, and stripComments' non-greedy block-comment strip can eat real spans of
// this large file (e.g. across a regex literal containing "/*").
const routes = readRouteSource();
const detAlerts = read("server/agentDetectionAlerts.ts");
void stripComments;

// ── 1. v7 tables must live in the Drizzle schema ──────────────────────────────
// install.sh runs `drizzle-kit push` from shared/schema.ts, so every table the
// v7 UI queries must be defined here or a fresh DB 500s (audit Error 1).
section("v7 tables present in the Drizzle schema (push creates them on fresh DB)");
ok(/pgTable\("agent_groups"/.test(schema), "agent_groups table defined in schema.ts");
ok(/pgTable\("agent_health_policies"/.test(schema), "agent_health_policies table defined in schema.ts");
ok(/pgTable\("agents"/.test(schema), "agents (fleet) table defined in schema.ts");
// Sigma rules are stored AS correlation rules — there is intentionally no
// sigma_rules table; the API lists sigma-imported correlation rules.
// The route is registered on a router MOUNTED at /api, so the code spells it
// `router.get("/sigma/rules", …)` and the string `/api/sigma/rules` appears
// only in the comment above it. The old pattern matched that comment: delete
// the route and this stayed green; delete the comment and it went red for a
// route that still worked. Anchored on the registration itself, with its
// guards, on comment-stripped source.
{
  const siem = stripComments(read("server/routes/productionSiem.ts"));
  ok(/router\.get\("\/sigma\/rules",\s*isAuthenticated,\s*enforceTenantIsolation/.test(siem),
    "sigma rules exposed via /api/sigma/rules (correlation-rule backed, no missing table)");
}

// ── 2. Every security category the agent EMITS must be server-handled ─────────
// A category that is neither a telemetry-allow category (persisted directly)
// nor a detection category (promoted to an alert) would be silently dropped by
// the noise gate — the audit's "accepted=0" (Error 2). Pin that the agent's
// security categories are all in the detection set.
section("agent security categories are all server-handled (no silent drop)");
const SECURITY_CATS = [
  "malware", "credential-access", "persistence", "network", "process",
  "dns", "cryptominer", "container", "firewall", "kernel", "identity", "device",
];
for (const c of SECURITY_CATS) {
  ok(new RegExp(`"${c}"`).test(detAlerts), `AGENT_DETECTION_CATEGORIES covers "${c}"`);
}
// The stale literal that broke the audited build must not be what gates
// acceptance: acceptance is category-driven via the two sets, not a hardcoded
// {telemetry,system,audit} allowlist that rejects everything else.
// The lookup folds the spelling first (ff05269a: `credential-access` and
// `credential_access` are one bucket), so the shape is .has(foldLogCategory(category)).
ok(/AGENT_DETECTION_CATEGORIES\.has\((?:foldLogCategory\()?category\)?\)/.test(routes), "log ingestion routes security categories to detection, not a reject-by-default allowlist");

// ── 3. enrich/investigate registered exactly once, before the /api catch-all ──
section("alert enrich/investigate reachable (no shadowing / duplicate)");
const enrichCount = (routes.match(/app\.post\("\/api\/alerts\/:id\/enrich"/g) || []).length;
const investCount = (routes.match(/app\.post\("\/api\/alerts\/:id\/investigate"/g) || []).length;
ok(enrichCount === 1, `exactly one /api/alerts/:id/enrich registration (found ${enrichCount})`);
ok(investCount === 1, `exactly one /api/alerts/:id/investigate registration (found ${investCount})`);
const investIdx = routes.indexOf('app.post("/api/alerts/:id/investigate"');
const enrichIdx = routes.indexOf('app.post("/api/alerts/:id/enrich"');
// The broad feature router is mounted at /api; specific alert routes must be
// registered BEFORE it so Express matches them first.
const apiCatchAll = routes.search(/app\.use\(\s*['"]\/api['"]\s*,[^)]*missingRoutes/);
ok(enrichIdx !== -1 && (apiCatchAll === -1 || enrichIdx < apiCatchAll), "enrich registered before the /api feature-router mount");
ok(investIdx !== -1 && (apiCatchAll === -1 || investIdx < apiCatchAll), "investigate registered before the /api feature-router mount");

// ── 4. Additional audit 404s: client↔server API paths must agree ──────────────
// The audit hit 404s on several paths; the current UI calls the CORRECT paths
// and the servers register them. Pin the client/server agreement so a rename on
// one side can't silently 404 a whole page again.
section("client API paths match registered server routes");
{
  const sigmaPage = read("client/src/pages/sigma-rules.tsx");
  const psiem = read("server/routes/productionSiem.ts");
  ok(/["'`]\/api\/siem\/sigma\/rules["'`]/.test(sigmaPage), "Sigma page calls /api/siem/sigma/rules");
  ok(/router\.get\("\/sigma\/rules"/.test(psiem) && /app\.use\(['"]\/api\/siem['"]/.test(routes),
    "server serves /sigma/rules under the /api/siem mount");

  // Fleet dashboard endpoints must be registered (dedicated fleet router).
  const idx = read("server/index.ts");
  ok(/registerFleetRoutes\(app\)/.test(idx), "fleet routes are registered (registerFleetRoutes)");
  const fleet = read("server/fleetRoutes.ts");
  for (const ep of ["overview", "eps-trend", "alerts", "storage"]) {
    ok(new RegExp(`/api/fleet/${ep.replace("-", "\\-")}`).test(fleet), `fleet route /api/fleet/${ep} exists`);
  }

  // SOAR execution approval goes through PATCH /api/soar/executions/:id (there
  // is intentionally no POST .../approve — the audit tested a nonexistent path).
  ok(/app\.patch\("\/api\/soar\/executions\/:id"/.test(routes), "SOAR approval endpoint PATCH /api/soar/executions/:id exists");

  // MITRE coverage lives at the canonical /api/mitre-coverage (mitreCoverageRoutes.ts);
  // no UI may call the wrong path the audit found (/api/mitre/coverage).
  ok(/app\.get\("\/api\/mitre-coverage"/.test(read("server/mitreCoverageRoutes.ts")), "server serves /api/mitre-coverage");
  ok(/["'`]\/api\/mitre-coverage["'`]/.test(read("client/src/pages/mitre-coverage.tsx")), "MITRE page calls /api/mitre-coverage");
  ok(!read("client/src/pages/mitre-coverage.tsx").includes("/api/mitre/coverage"), "no UI call to the wrong /api/mitre/coverage path");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  v7 audit regression gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nRegressions:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ All v7-audit invariants hold — the three release-blockers stay fixed.");

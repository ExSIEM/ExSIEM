/**
 * Vuln-scan / threat-rule hardening (audit round: vulnScanner + threatScan).
 *
 * Two within-tenant defects found by the adversarial audit:
 *
 * 1. RBAC gap — POST /api/assets/:id/vuln-scan mutates vulnerability_findings
 *    (creates findings and flips existing active findings to "resolved") yet was
 *    gated only by isAuthenticated + enforceTenantIsolation, with no role check.
 *    A viewer-role user could force reconciliation cycles that mask open CVE
 *    findings. It must require at least requireAnalyst, matching every other
 *    mutating security-state route.
 *
 * 2. Validator bypass — POST/PATCH /api/threat-rules stored the row-level
 *    `severity` unvalidated (String(...).toLowerCase()) and shipped it fleet-wide
 *    via GET /api/agents/threat-rules. The embedded-definition validators check
 *    their own severity, but the override skipped VALID_SEVERITIES entirely, so a
 *    content-dev could distribute an arbitrary/oversized severity string that maps
 *    to no agent log level. The create route must reject severities outside
 *    VALID_SEVERITIES.
 *
 * Source-invariant (routes are Express + DB bound). Usage:
 *   npx tsx tests/vuln-scan-authz-severity.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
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

console.log("\n=== vuln-scan route requires a role gate ===");
const scanRoute = routes.slice(
  routes.indexOf("app.post('/api/assets/:id/vuln-scan'"),
  routes.indexOf("app.post('/api/assets/:id/vuln-scan'") + 200,
);
ok(scanRoute.length > 30, "vuln-scan route is present");
ok(/requireAnalyst|requireContentDev|requireAdmin/.test(scanRoute),
  "POST /api/assets/:id/vuln-scan carries a role gate (not just isAuthenticated)");

console.log("\n=== threat-rule severity is validated against VALID_SEVERITIES ===");
ok(/import\s*\{[^}]*VALID_SEVERITIES[^}]*\}\s*from\s*['"]\.\/threatScan['"]/.test(routes),
  "VALID_SEVERITIES is imported from ./threatScan");

// The create route (uses validateThreatRuleDefinition) must gate severity.
const createBlock = routes.slice(
  routes.indexOf('app.post("/api/threat-rules"'),
  routes.indexOf("validateThreatRuleDefinition(kind, definition)"),
);
ok(createBlock.length > 30, "threat-rule create route is present");
ok(/VALID_SEVERITIES\.has\(severity\)/.test(createBlock),
  "create rejects a severity absent from VALID_SEVERITIES before persisting");
ok(/res\.status\(400\)/.test(
     createBlock.slice(createBlock.indexOf("VALID_SEVERITIES.has(severity)")),
   ),
  "the invalid-severity branch returns 400");

// The severity check must sit BEFORE the row is written (createThreatRule).
const idxCheck = routes.indexOf("VALID_SEVERITIES.has(severity)");
const idxWrite = routes.indexOf("storage.createThreatRule");
ok(idxCheck !== -1 && idxWrite !== -1 && idxCheck < idxWrite,
  "the severity guard runs before storage.createThreatRule");

console.log("\n=== threatScan exports VALID_SEVERITIES covering the agent map ===");
const scan = readFileSync(join(__dirname, "..", "server", "threatScan.ts"), "utf8");
ok(/export const VALID_SEVERITIES = new Set\(Object\.keys\(SEVERITY_TO_LEVEL\)\)/.test(scan),
  "VALID_SEVERITIES is derived from SEVERITY_TO_LEVEL (agent's severity→level map)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

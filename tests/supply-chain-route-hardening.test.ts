/**
 * Supply-chain routes must apply the standard tenant/rate-limit middleware
 * (adversarial audit: MEDIUM + MEDIUM/LOW).
 *
 * 1. Every route was `isAuthenticated [, requireAdmin]` only — missing
 *    `enforceTenantIsolation` (where the per-tenant IP-access gate + API quota run)
 *    and `apiLimiter`. So a client the tenant admin has IP-blocked could still read
 *    all supply-chain risk data, and no endpoint was rate-limited. Every route now
 *    chains apiLimiter + isAuthenticated [+ requireAdmin] + enforceTenantIsolation,
 *    matching every sibling router.
 *
 * 2. POST /scan ran scanForSupplyChainRisks (5000 logs × 7 detectors + DB writes)
 *    with no concurrency guard on the manual path, so parallel calls stacked full
 *    scans (CPU/DB exhaustion + duplicate risks). It now bounds one manual scan per
 *    tenant (429 while one is in flight).
 *
 * Source-invariant (DB/Express bound). Usage:
 *   npx tsx tests/supply-chain-route-hardening.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readFileSync(join(__dirname, "..", "server", "supplyChainRoutes.ts"), "utf8");

console.log("\n=== every supply-chain route has apiLimiter + enforceTenantIsolation ===");
ok(/import \{ apiLimiter, enforceTenantIsolation \} from "\.\/security"/.test(src),
  "apiLimiter + enforceTenantIsolation are imported from ./security");

// Extract every app.<method>(...) registration line and assert its middleware chain.
const routeLines = src.split("\n").filter(l => /app\.(get|post|patch|delete)\(/.test(l));
ok(routeLines.length >= 8, `found ${routeLines.length} route registrations`);
for (const line of routeLines) {
  const path = (line.match(/["']\/api\/supply-chain[^"']*["']/) || ["<route>"])[0];
  ok(/apiLimiter,/.test(line), `apiLimiter present on ${path}`);
  ok(/enforceTenantIsolation,/.test(line), `enforceTenantIsolation present on ${path}`);
  ok(/isAuthenticated,/.test(line), `isAuthenticated present on ${path}`);
}

console.log("\n=== mutating routes keep requireAdmin ===");
for (const verb of ['app.patch("/api/supply-chain/risks/:id"',
                    'app.post("/api/supply-chain/scan"',
                    'app.post("/api/supply-chain/allowlist"',
                    'app.delete("/api/supply-chain/allowlist/:id"']) {
  const line = src.split("\n").find(l => l.includes(verb)) || "";
  ok(/requireAdmin,/.test(line), `${verb.split('"')[1]} keeps requireAdmin`);
  // enforceTenantIsolation must come AFTER requireAdmin (role gate first).
  ok(line.indexOf("requireAdmin") < line.indexOf("enforceTenantIsolation"),
    `${verb.split('"')[1]} runs requireAdmin before enforceTenantIsolation`);
}

console.log("\n=== POST /scan has a per-tenant in-flight guard ===");
ok(/const scanInFlight = new Set<string>\(\)/.test(src), "scanInFlight set is declared");
const scan = src.slice(src.indexOf('app.post("/api/supply-chain/scan"'),
                       src.indexOf('GET /api/supply-chain/allowlist'));
ok(/if \(scanInFlight\.has\(tenantId\)\)/.test(scan) && /res\.status\(429\)/.test(scan),
  "a scan already running for the tenant returns 429");
ok(/scanInFlight\.add\(tenantId\)/.test(scan) && /finally \{[\s\S]*scanInFlight\.delete\(tenantId\)/.test(scan),
  "the in-flight marker is added before the scan and cleared in finally");
ok(scan.indexOf("scanInFlight.add") < scan.indexOf("scanForSupplyChainRisks"),
  "the guard is set before the scan runs");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

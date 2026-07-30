/**
 * Dark-web / credential-monitoring manual-scan hardening (dark-web audit: HIGH + 2 MEDIUM).
 *
 * HIGH — the manual scan (scanDomainNow → scanDomain → checkHIBP) bypassed the
 * module-global HIBP circuit breaker AND had no throttle, so a user looping
 * POST …/domains/:id/scan on their own domain drove unbounded HIBP requests on the
 * SHARED api key until the breaker opened (30 min), halting the automated scan cycle
 * for EVERY tenant — cross-tenant breach-detection suppression.
 * MEDIUM — the scan route was bare isAuthenticated (a viewer could trigger scans).
 * MEDIUM — neither scan path checked domain-ownership verification (isVerified), so
 * a tenant could harvest breach intel for a domain they don't own.
 *
 * The three guards below were originally satisfied by module-level process state
 * (`let hibpCircuitOpenUntil`, `const manualScanCooldown = new Map()`), which
 * 2.675.0 moved into Postgres because per-process state is not shared across the
 * (default 8) workers an HTTP route is load-balanced over. The assertions here
 * follow that: they check the guards still HOLD, in their now-stronger form,
 * rather than pinning the implementation they used to have.
 *
 * Source-invariant (DB/HTTP bound). Usage:
 *   npx tsx tests/dark-web-scan-guard.test.ts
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

const mon = readFileSync(join(__dirname, "..", "server", "darkWebMonitor.ts"), "utf8");
const routes = readFileSync(join(__dirname, "..", "server", "routes", "featureRoutes.ts"), "utf8");
const fn = mon.slice(mon.indexOf("export async function scanDomainNow"), mon.indexOf("export async function scanDomainNow") + 2200);

console.log("\n=== manual scan respects the shared circuit breaker + cooldown ===");
ok(/if \(await hibpCircuitIsOpen\(\)\)[\s\S]{0,200}?DARKWEB_CIRCUIT_OPEN/.test(fn),
  "scanDomainNow refuses while the shared HIBP breaker is open (no cross-tenant suppression)");
ok(/MANUAL_SCAN_COOLDOWN_MS/.test(mon) && /last_manual_scan_at/.test(mon),
  "a per-domain manual-scan cooldown exists");
ok(/if \(!await claimManualScanWindow\(domainId, callerTenantId\)\)[\s\S]{0,200}?DARKWEB_SCAN_COOLDOWN/.test(fn),
  "a manual scan within the cooldown window is refused");
ok(fn.indexOf("hibpCircuitIsOpen()") < fn.indexOf("scanDomain(domain)"),
  "the breaker check runs before the scan");
// Both guards must be CLUSTER-wide. Module-level process state satisfied the
// three assertions above while allowing N workers one scan each per window
// against the shared HIBP key, and needing N times the failures to back off.
ok(!/let hibpConsecutiveFailures/.test(mon) && !/const manualScanCooldown = new Map/.test(mon),
  "…and neither guard is per-process module state (it would be ~1/Nth of a guard on an N-worker box)");
ok(/UPDATE credential_monitoring_domains[\s\S]{0,400}RETURNING id/.test(mon),
  "the cooldown window is test-and-set in one statement, so concurrent callers cannot both pass");

console.log("\n=== domain-ownership verification is enforced ===");
ok(/if \(!domain\.isVerified\)[\s\S]{0,220}?DARKWEB_DOMAIN_UNVERIFIED/.test(fn),
  "scanDomainNow refuses an unverified (unowned) domain");
ok(/eq\(credentialMonitoringDomains\.isVerified, true\)/.test(mon),
  "the periodic cycle only scans DNS-verified domains");

console.log("\n=== scan route is analyst-gated + maps guard errors to status codes ===");
const route = routes.slice(routes.indexOf('"/credential-monitoring/domains/:id/scan"'),
                           routes.indexOf('"/credential-monitoring/domains/:id/scan"') + 1500);
ok(/requireAnalyst/.test(route.slice(0, route.indexOf("async"))),
  "the scan route requires requireAnalyst (viewer can no longer trigger scans)");
ok(/DARKWEB_CIRCUIT_OPEN[\s\S]{0,60}?res\.status\(503\)/.test(route)
   && /DARKWEB_SCAN_COOLDOWN[\s\S]{0,60}?res\.status\(429\)/.test(route)
   && /DARKWEB_DOMAIN_UNVERIFIED[\s\S]{0,60}?res\.status\(403\)/.test(route),
  "guard errors map to 503 (breaker) / 429 (cooldown) / 403 (unverified)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

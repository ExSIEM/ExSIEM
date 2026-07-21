/**
 * Purple-team simulation safety (purple-team audit: HIGH-impact IOC neutralization + MEDIUM run cap).
 *
 * The engine injects synthetic attack telemetry into the LIVE ingest pipeline
 * (batchLogWriter → security_logs → correlation → alerts → SOAR), so a run can fire
 * real correlation alerts and — if a tenant has an auto-response SOAR playbook — real
 * active-response (block_ip / isolate_host). Several scenarios used REAL routable
 * public IPs (8.8.8.8, Google, AWS S3, Tor nodes) as exfil IOCs, so a block_ip
 * playbook firing on them would blackhole real services. Those are replaced with
 * RFC-5737 TEST-NET documentation ranges so a fired action can't harm real infra.
 * MEDIUM — no per-tenant concurrency cap let a user stack many ~14-min background
 * runs; now one simulation per tenant at a time (409).
 *
 * Source-invariant. Usage: npx tsx tests/purple-team-safety.test.ts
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

const eng = readFileSync(join(__dirname, "..", "server", "purpleTeamEngine.ts"), "utf8");
const routes = readFileSync(join(__dirname, "..", "server", "purpleTeamRoutes.ts"), "utf8");

console.log("\n=== scenario IOCs use documentation ranges, not real infrastructure ===");
// Collect all IPv4 literals in the scenario templates.
const ips = new Set<string>((eng.match(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g) || []));
const isDocOrPrivate = (ip: string) =>
  ip.startsWith("10.") || ip.startsWith("192.0.2.") || ip.startsWith("198.51.100.") ||
  ip.startsWith("203.0.113.") || ip.startsWith("127.") || /^192\.168\./.test(ip) ||
  /^172\.(1[6-9]|2\d|3[01])\./.test(ip);
const realPublic = [...ips].filter((ip) => !isDocOrPrivate(ip));
ok(realPublic.length === 0,
  realPublic.length === 0
    ? "no real routable public IPs remain in scenarios (all private or RFC-5737 doc ranges)"
    : `real public IPs still present (would be block_ip'd on real infra): ${realPublic.join(", ")}`);
// Spot-check the specific ones the audit flagged are gone.
for (const bad of ["8.8.8.8", "142.250.27.26", "52.218.128.0", "104.21.33.77", "185.220.100.22", "91.195.240.33"]) {
  ok(!eng.includes(bad), `flagged real IP ${bad} is removed`);
}

console.log("\n=== one simulation per tenant (no overlapping-run accumulation) ===");
ok(/const activeRunsByTenant = new Set<string>\(\)/.test(eng), "an active-runs-per-tenant set exists");
ok(/export function isSimulationRunning\(tenantId: string\): boolean/.test(eng), "isSimulationRunning is exported");
ok(/if \(activeRunsByTenant\.has\(tenantId\)\)[\s\S]{0,160}?PURPLE_TEAM_RUN_IN_PROGRESS/.test(eng),
  "runSimulation refuses a second concurrent run for the same tenant");
ok(/activeRunsByTenant\.add\(tenantId\)/.test(eng) && /finally \{[\s\S]{0,60}?activeRunsByTenant\.delete\(tenantId\)/.test(eng),
  "the tenant is marked active and cleared in finally (even on failure)");
const runRoute = routes.slice(routes.indexOf("Unknown scenario IDs"), routes.indexOf("runSimulation(tenantId"));
ok(/if \(isSimulationRunning\(tenantId\)\)[\s\S]{0,140}?res\.status\(409\)/.test(runRoute),
  "the /run route returns 409 when a simulation is already running for the tenant");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

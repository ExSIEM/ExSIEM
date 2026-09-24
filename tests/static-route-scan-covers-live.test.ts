/**
 * The static route scan must see everything the live server serves.
 *
 * WHAT THIS REPRODUCES. scripts/routeSourceScan.ts reads route registrations
 * out of the source tree so tooling can ask "what does this server serve?"
 * without booting anything. Three things depend on it: the published API
 * reference (scripts/generate-openapi.ts), the read-scope inventory that
 * decides which authenticated GETs an API key may reach
 * (tests/read-scope-inventory.test.ts), and the phantom-route gate that proves
 * every /api path the client calls exists (tests/client-routes-resolve.test.ts).
 *
 * It resolves a sub-router's mount through ROUTER_PREFIX, a map keyed by
 * FILENAME — and a file that is not in the map contributes NOTHING. Not a
 * warning, not a path without a prefix: the routes vanish. So a new router file
 * escapes the docs, the scope gate and the phantom check in one step, and every
 * one of them stays green while doing it, because each is checking a set that
 * quietly shrank.
 *
 * That is not hypothetical. server/tuningRoutes.ts was added — one route,
 * POST /api/siem/offenses/:id/tuning-proposals — and was missing from the scan
 * for as long as no client called it. The first thing to notice was the
 * phantom-route gate, and only because a button was wired up days later:
 *
 *     ❌ PHANTOM: /api/siem/offenses/:p/tuning-proposals
 *
 * THE CHECK. tests/fixtures/route-inventory.json is produced by walking the
 * LIVE Express stack (tools/route-inventory.ts), so it is the answer the static
 * scan is trying to approximate. Every /api route in it must be in the scan.
 *
 * THE OTHER DIRECTION IS DELIBERATELY NOT ASSERTED. The static scan legitimately
 * sees more: the OIDC login/callback/logout routes are registered only when a
 * provider is configured, and detectionCoverageRouter is forwarded from inside
 * an `app.use("/api", fn)` closure that the live walk records as one anonymous
 * middleware — it cannot enumerate the sub-router behind it. Those are reported
 * here for the reader, not failed on.
 *
 * Run: npx tsx tests/static-route-scan-covers-live.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { scanSource, ROUTER_PREFIX } from "../scripts/routeSourceScan";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const METHODS = /^(GET|POST|PUT|PATCH|DELETE) \/api/;

const staticRoutes = new Set(scanSource().map((r) => `${r.method} ${r.path}`));
const liveLines: string[] = JSON.parse(readFileSync(join(ROOT, "tests/fixtures/route-inventory.json"), "utf8")).lines;
// "0192 POST /api/siem/offenses/:id/tuning-proposals [isAuthenticated → …]"
const liveRoutes = [...new Set(liveLines.map((l) => l.split(" ").slice(1, 3).join(" ")).filter((k) => METHODS.test(k)))];

console.log("\n=== the static scan covers the live route table ===");
ok(staticRoutes.size > 1000, `static scan produced a route table  [${staticRoutes.size}]`);
ok(liveRoutes.length > 1000, `live inventory read from the fixture  [${liveRoutes.length} /api routes]`);

const missing = liveRoutes.filter((k) => !staticRoutes.has(k));
ok(missing.length === 0,
  `every route the live server serves is visible to the static scan${missing.length ? " — INVISIBLE: " + missing.slice(0, 8).join("; ") + (missing.length > 8 ? ` (+${missing.length - 8})` : "") : ""}`);

// The failure above is almost always one cause, so say so where it will be read.
if (missing.length > 0) {
  console.log("\n  A route goes invisible when its file is not in ROUTER_PREFIX");
  console.log("  (scripts/routeSourceScan.ts). Mapped files:");
  console.log("   " + Object.keys(ROUTER_PREFIX).sort().join(", "));
}

// Informational, never a failure: see the header for why these two directions
// are not symmetric.
const staticOnly = [...staticRoutes].filter((k) => !liveRoutes.includes(k));
console.log(`\n  ℹ ${staticOnly.length} route(s) the scan sees and the live walk does not — conditional mounts and the`);
console.log("    detection-coverage forwarder the walk cannot enter. Not asserted on:");
for (const r of staticOnly.slice(0, 12)) console.log(`      ${r}`);

console.log(`\n${failed === 0 ? "✅" : "❌"} static-route-scan-covers-live: ${passed} passed, ${failed} failed`);
if (failures.length) for (const f of failures) console.log(`   - ${f}`);
process.exit(failed > 0 ? 1 : 0);

/**
 * Zero-trust POST /assess must share the in-flight compute (audit: MEDIUM) and
 * reject an empty tenant (audit: LOW).
 *
 * The GET path de-duplicated the expensive (~15 log-scanning queries) assessment
 * via an in-flight guard, but POST /assess called assessZeroTrust directly with no
 * guard — a scripted admin could stack N parallel full scans against security_logs.
 * The tracker is now a per-tenant shared PROMISE map so concurrent triggers (GET
 * polling + manual POST) collapse onto one compute, and POST awaits that shared run.
 * POST also rejects an empty tenantId (superadmin aggregate view) with 400 instead
 * of scanning/inserting tenant_id='' (FK violation / 500).
 *
 * Source-invariant (DB-bound route). Usage:
 *   npx tsx tests/zero-trust-assess-dedup.test.ts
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

const src = readFileSync(join(__dirname, "..", "server", "zeroTrustRoutes.ts"), "utf8");

console.log("\n=== in-flight tracker shares the compute promise ===");
ok(/const assessmentsInFlight = new Map<string, Promise<AssessmentResult>>\(\)/.test(src),
  "assessmentsInFlight is a Map of shared promises (not a presence Set)");
const dedup = src.slice(src.indexOf("function runAssessmentDeduped"), src.indexOf("function triggerAssessmentInBackground"));
ok(/const existing = assessmentsInFlight\.get\(tenantId\)[\s\S]{0,60}?if \(existing\) return existing/.test(dedup),
  "runAssessmentDeduped joins an existing in-flight run instead of starting another");
ok(/assessmentsInFlight\.set\(tenantId, p\)/.test(dedup) && /\.finally\(\(\) => assessmentsInFlight\.delete\(tenantId\)\)/.test(dedup),
  "the promise is registered and cleared on settle");
ok(/runAssessmentDeduped\(tenantId\)/.test(src.slice(src.indexOf("function triggerAssessmentInBackground"))),
  "the background GET trigger also routes through the de-duplicator");

console.log("\n=== POST /assess uses the de-duplicator + rejects empty tenant ===");
const post = src.slice(src.indexOf('app.post("/api/zero-trust/assess"'), src.indexOf('GET /api/zero-trust/history'));
ok(/const assessment = await runAssessmentDeduped\(tenantId\)/.test(post),
  "POST /assess awaits runAssessmentDeduped (no direct assessZeroTrust call)");
ok(!/await assessZeroTrust\(tenantId\)/.test(post),
  "POST /assess no longer calls assessZeroTrust directly (which bypassed the guard)");
ok(/if \(!tenantId\) return res\.status\(400\)/.test(post),
  "an empty tenantId (superadmin aggregate view) is rejected with 400, not a 500/FK error");
ok(post.indexOf("if (!tenantId)") < post.indexOf("runAssessmentDeduped"),
  "the empty-tenant guard runs before the assessment is triggered");
// The admin role gate is still enforced.
ok(/\["admin", "superadmin"\]\.includes\(userRole\)/.test(post) && /req as any\)\.user\?\.role/.test(post),
  "the admin-only gate (server-side role) is retained");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

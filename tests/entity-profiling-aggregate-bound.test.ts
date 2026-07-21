/**
 * Entity-profiling aggregate must bound entityTypes (entity-profiling audit: MEDIUM).
 *
 * POST /entity-profiling/aggregate took `entityTypes` straight from the body with
 * no type check or length cap, and the handler scans up to 2000 artifacts + 5000
 * IOCs PER element. A ~1M-entry array (10 MB body) drove billions of synchronous
 * iterations, starving Node's single event loop for EVERY tenant in the process.
 * entityTypes is now validated against the 6 known types and de-duplicated, so the
 * outer loop runs at most 6 times regardless of input.
 *
 * Source-invariant (DB-bound route). Usage:
 *   npx tsx tests/entity-profiling-aggregate-bound.test.ts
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

const src = readFileSync(join(__dirname, "..", "server", "entityProfilingRoutes.ts"), "utf8");
const route = src.slice(src.indexOf('router.post("/entity-profiling/aggregate"'), src.indexOf("for (const entityType of typesToProcess)"));

console.log("\n=== entityTypes is validated + bounded to the known set ===");
ok(/ALLOWED_ENTITY_TYPES = \["ip_address", "domain", "email", "file_hash", "user_account", "url"\]/.test(route),
  "an allowlist of the 6 known entity types is defined");
ok(/if \(!Array\.isArray\(entityTypes\)\)[\s\S]{0,120}?res\.status\(400\)/.test(route),
  "a non-array entityTypes body is rejected with 400");
ok(/entityTypes\.filter\([\s\S]{0,160}?ALLOWED_ENTITY_TYPES[\s\S]{0,40}?\.includes\(t\)/.test(route),
  "entityTypes is filtered to the allowlist (unknown/junk types dropped before the scan)");
ok(/new Set\(entityTypes\.filter/.test(route),
  "the filtered list is de-duplicated (so the outer loop runs at most 6 times)");
ok(/typesToProcess\.length === 0[\s\S]{0,120}?res\.status\(400\)/.test(route),
  "an all-invalid entityTypes list is rejected with 400 (not run unbounded)");

// The raw unbounded pass-through is gone.
ok(!/const typesToProcess = entityTypes \|\|/.test(src),
  "the old `entityTypes || [defaults]` unbounded pass-through is removed");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

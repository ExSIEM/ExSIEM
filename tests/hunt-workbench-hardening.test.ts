/**
 * Hunt-workbench store-time + response hardening (hunt audit: MEDIUM×2).
 *
 * The hunt query engine itself audited SAFE (ExQL AST + bound params + forced
 * server-side tenant scope — no injection / cross-tenant). Two MEDIUMs:
 *  - Stored fields (name/description/query/tags) were persisted verbatim and
 *    re-emitted into auto-generated alert title/description + the UI. React escapes
 *    on render, but the server now strips control chars and length-caps at store
 *    time (defense-in-depth against log-injection into alert text + oversized rows).
 *  - POST /api/hunts/:id/run returned the entire result array (up to ExQL's 10k
 *    cap) on every repeatable call — a response-payload amplifier. It now returns a
 *    bounded sample + the true count + a truncated flag.
 *
 * Source-invariant. Usage: npx tsx tests/hunt-workbench-hardening.test.ts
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

const src = readFileSync(join(__dirname, "..", "server", "huntWorkbenchRoutes.ts"), "utf8");

console.log("\n=== store-time field hardening ===");
ok(/function cleanHuntText/.test(src) && /\\u0000-\\u001f\\u007f/.test(src),
  "cleanHuntText strips ASCII control chars");
ok(/\.slice\(0, maxLen\)/.test(src), "cleanHuntText length-caps the value");
ok(/const HUNT_FIELD_CAPS = \{ name: 200, description: 5000, query: 10000, tag: 100 \}/.test(src),
  "per-field length caps are defined");
ok(/function sanitizeHuntUpdates/.test(src) && /updates\.tags = Array\.isArray\(updates\.tags\)/.test(src),
  "sanitizeHuntUpdates caps name/description/query and bounds tags (≤50)");

// Applied in BOTH create and update.
const post = src.slice(src.indexOf('app.post("/api/hunts"'), src.indexOf('app.get("/api/hunts/:id"'));
ok(/sanitizeHuntUpdates\(clean\)/.test(post) && /name: clean\.name/.test(post),
  "POST /api/hunts sanitizes before insert");
const put = src.slice(src.indexOf('app.put("/api/hunts/:id"'), src.indexOf('app.delete("/api/hunts/:id"'));
ok(/sanitizeHuntUpdates\(updates\)/.test(put),
  "PUT /api/hunts/:id sanitizes the update set");

console.log("\n=== /run response rows are bounded ===");
const run = src.slice(src.indexOf('app.post("/api/hunts/:id/run"'), src.indexOf('app.get("/api/hunts/:id/results"'));
ok(/RUN_RESPONSE_ROW_CAP = 1000/.test(run), "a run-response row cap is defined");
ok(/const truncated = results\.length > RUN_RESPONSE_ROW_CAP/.test(run),
  "truncation is detected against the cap");
ok(/results: truncated \? results\.slice\(0, RUN_RESPONSE_ROW_CAP\) : results/.test(run),
  "the response returns at most RUN_RESPONSE_ROW_CAP rows");
ok(/truncated,/.test(run) && /returnedRows:/.test(run),
  "the response surfaces truncated + returnedRows (true count via resultCount preserved)");
ok(!/return res\.json\(\{ resultCount, results, durationMs, triggered, error \}\)/.test(run),
  "the old unbounded full-results response is gone");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

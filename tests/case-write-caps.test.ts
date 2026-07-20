/**
 * Case activity/evidence writes must cap per-field length (cases audit: LOW).
 *
 * POST /api/cases/:id/activities (content) and POST /api/cases/:id/evidence
 * (title/description/content/source) persisted user text bounded only by the ~1 MB
 * global body net — every other case field (title/description) is length-capped.
 * An analyst could inflate a case with megabyte comments/evidence (storage growth).
 * Both handlers now cap each field before persisting.
 *
 * Source-invariant (DB/Express bound). Usage:
 *   npx tsx tests/case-write-caps.test.ts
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

const src = readFileSync(join(__dirname, "..", "server", "caseRoutes.ts"), "utf8");

console.log("\n=== activity content is capped ===");
const act = src.slice(src.indexOf('app.post("/api/cases/:id/activities"'),
                      src.indexOf('app.get("/api/cases/:id/activities"'));
ok(/const cappedContent = String\(content\)\.slice\(0, 10000\)/.test(act),
  "activity content is capped at 10000 chars");
ok(/logActivity\(id, tenantId, resolvedType, cappedContent, userId\)/.test(act),
  "the capped value (not the raw content) is persisted");
ok(!/logActivity\(id, tenantId, resolvedType, content,/.test(act),
  "the raw uncapped content is no longer persisted");

console.log("\n=== evidence fields are capped ===");
const ev = src.slice(src.indexOf('app.post("/api/cases/:id/evidence"'),
                     src.indexOf('app.get("/api/cases/:id/evidence"'));
ok(/const capTitle = String\(title\)\.slice\(0, 500\)/.test(ev), "evidence title capped at 500");
ok(/const capDescription = description == null \? null : String\(description\)\.slice\(0, 10000\)/.test(ev),
  "evidence description capped at 10000 (null preserved)");
ok(/const capContent = content == null \? null : String\(content\)\.slice\(0, 100000\)/.test(ev),
  "evidence content capped at 100000 (null preserved)");
ok(/const capSource = source == null \? null : String\(source\)\.slice\(0, 2000\)/.test(ev),
  "evidence source capped at 2000 (null preserved)");
// The insert must use the capped values.
ok(/title: capTitle/.test(ev) && /description: capDescription/.test(ev) &&
   /content: capContent/.test(ev) && /source: capSource/.test(ev),
  "the insert persists the capped values");
ok(!/content: content \?\? null/.test(ev), "the raw uncapped evidence content is no longer persisted");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

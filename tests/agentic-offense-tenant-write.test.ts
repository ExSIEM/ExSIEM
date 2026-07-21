/**
 * Agentic AI — cross-tenant offense-activity write guard.
 *
 * `POST /api/ai-analyst/investigate` accepts an `offenseId` in the request body
 * (routes.ts) and passes it into `investigate()` (server/agenticAI.ts). During
 * execution, if `context.offenseId` is set, the engine writes rows into
 * `offenseActivities` keyed on that id ("AI: <summary>" comment activities).
 *
 * The defect: `offenseId` arrived unvalidated, so a tenant-A analyst could pass
 * tenant-B's offense id and inject activities into tenant B's offense timeline —
 * a cross-tenant write / audit-trail pollution.
 *
 * The fix validates, at the top of `investigate()`, that the offense belongs to
 * `context.tenantId`; if not owned (or ownership can't be confirmed), the id is
 * dropped so NO activity is written to a foreign offense, and the check happens
 * BEFORE the Phase-2 execution loop that keys the activity inserts.
 *
 * Source-invariant: asserts the surviving shape and ordering in agenticAI.ts.
 *
 * Usage: npx tsx tests/agentic-offense-tenant-write.test.ts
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

const src = readFileSync(join(__dirname, "..", "server", "agenticAI.ts"), "utf8");

console.log("Agentic offense-activity write is tenant-guarded (agenticAI.ts):");

const invStart = src.indexOf("export async function investigate");
const invBody = src.slice(invStart);
ok(invStart !== -1, "investigate() located");

// The ownership check exists: select offense by id AND tenantId.
const guardIdx = src.indexOf("Cross-tenant write guard", invStart);
ok(guardIdx !== -1, "cross-tenant write guard comment present");
const guardBlock = src.slice(guardIdx, guardIdx + 1600);
ok(
  /eq\(offenses\.id,\s*context\.offenseId\)[\s\S]{0,60}?eq\(offenses\.tenantId,\s*context\.tenantId\)/.test(guardBlock),
  "offense is looked up by BOTH id and context.tenantId",
);

// On a non-owned (or unverified) offense, offenseId is dropped.
ok(
  /if\s*\(\s*!owned\s*\)[\s\S]{0,160}?offenseId:\s*undefined/.test(guardBlock),
  "a non-owned offenseId is dropped (set undefined)",
);

// Fail-closed: an exception in the ownership check → owned=false.
ok(
  /catch[\s\S]{0,240}?owned\s*=\s*false/.test(guardBlock),
  "ownership check fails closed (owned=false on error)",
);

// Ordering: the guard must run BEFORE the offense-activity write that keys on
// context.offenseId, otherwise a foreign id could still be written.
const writeIdx = src.indexOf("offenseId: context.offenseId", invStart);
ok(writeIdx !== -1, "offense-activity write site located");
ok(
  guardIdx < writeIdx,
  "ownership guard runs before the offenseActivities write",
);

// The activity write is still gated on context.offenseId being truthy (so a
// dropped/undefined id writes nothing).
ok(
  /if\s*\(\s*context\.offenseId\s*\)\s*\{[\s\S]{0,120}?pendingActivities\.push/.test(src),
  "activity write is gated on a (now-validated) truthy context.offenseId",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

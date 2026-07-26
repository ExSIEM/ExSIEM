/**
 * Destroying a case (or a case evidence item) is admin-gated, not analyst-gated.
 *
 * A case bundles curated evidence + the chain-of-custody timeline. DELETE
 * /api/cases/:id hard-deletes the case, EVERY attached caseEvidence row, and the ENTIRE
 * caseActivities custody timeline with no archive and no restore path (unlike the
 * sibling DELETE /api/offenses/:id, which is requireAdmin and snapshots to an immutable
 * offenseDeletions archive + restoreOffense). It was gated only to requireAnalyst — the
 * lowest write role — and cases have no per-case ACL (only tenant scoping), so any
 * analyst (or a compromised analyst account) could permanently wipe another analyst's
 * evidence and chain-of-custody across the whole tenant. The per-item evidence delete
 * (DELETE /api/cases/:id/evidence/:evidenceId) had the same shape.
 *
 * The fix raises both destroy handlers to requireAdmin, matching the offense sibling's
 * established pattern for irreversible investigation-record deletion. (A durable
 * archive + restore for cases — full parity with offenseDeletions — is a separate,
 * larger change and is tracked, not done here.)
 *
 * Source-invariant on server/caseRoutes.ts. The non-destructive case ops
 * (create/patch/assign) intentionally stay requireAnalyst.
 *
 * Usage: npx tsx tests/case-delete-admin-gate.test.ts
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

console.log("Case + evidence destruction is admin-gated:");

ok(
  /import\s*\{[^}]*\brequireAdmin\b[^}]*\}\s*from\s*["']\.\/rbac["']/.test(src),
  "requireAdmin is imported from ./rbac",
);

// The case delete handler must be requireAdmin (not requireAnalyst).
ok(
  /app\.delete\(\s*["']\/api\/cases\/:id["']\s*,\s*isAuthenticated\s*,\s*requireAdmin\b/.test(src),
  "DELETE /api/cases/:id is gated by requireAdmin",
);
ok(
  !/app\.delete\(\s*["']\/api\/cases\/:id["']\s*,\s*isAuthenticated\s*,\s*requireAnalyst\b/.test(src),
  "DELETE /api/cases/:id is NOT gated by requireAnalyst anymore",
);

// The per-item evidence delete must be requireAdmin too.
ok(
  /app\.delete\(\s*["']\/api\/cases\/:id\/evidence\/:evidenceId["']\s*,\s*isAuthenticated\s*,\s*requireAdmin\b/.test(src),
  "DELETE /api/cases/:id/evidence/:evidenceId is gated by requireAdmin",
);
ok(
  !/app\.delete\(\s*["']\/api\/cases\/:id\/evidence\/:evidenceId["']\s*,\s*isAuthenticated\s*,\s*requireAnalyst\b/.test(src),
  "the evidence delete is NOT gated by requireAnalyst anymore",
);

console.log("\nNon-destructive case ops stay analyst-accessible (no over-tightening):");
ok(
  /app\.post\(\s*["']\/api\/cases["']\s*,\s*isAuthenticated\s*,\s*requireAnalyst\b/.test(src),
  "POST /api/cases (create) stays requireAnalyst",
);
ok(
  /app\.patch\(\s*["']\/api\/cases\/:id["']\s*,\s*isAuthenticated\s*,\s*requireAnalyst\b/.test(src),
  "PATCH /api/cases/:id (update) stays requireAnalyst",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

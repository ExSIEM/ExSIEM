/**
 * Case deletion is archived and restorable (chain-of-custody preservation), matching
 * the sibling offense_deletions recycle bin.
 *
 * A case bundles curated evidence + the chain-of-custody timeline. DELETE
 * /api/cases/:id used to hard-delete the case, all caseEvidence, and all caseActivities
 * with NO archive and NO restore path. The offense sibling (storage.deleteOffense →
 * offense_deletions snapshot + restoreOffense) proves the intended design: destroying an
 * investigation record must preserve chain-of-custody and stay restorable. This brings
 * cases to parity:
 *   - a case_deletions archive table (+ DDL in ensureTables so it exists),
 *   - DELETE snapshots the case + evidence + activities (via to_jsonb, snake_case keys)
 *     into the archive BEFORE the hard delete, atomically in one db.transaction,
 *   - GET /api/cases/deleted (admin) lists the recycle bin, registered BEFORE
 *     GET /api/cases/:id so "deleted" is not captured as an :id,
 *   - POST /api/cases/:id/restore (admin) re-inserts the case + evidence + activities via
 *     jsonb_populate_record and removes the archive row.
 *
 * Source-invariant on server/caseRoutes.ts (no live DB): pins the ordering and safety
 * properties that make the archive load-bearing. Reverting the snapshot, the ordering,
 * or the endpoints trips the corresponding assertion.
 *
 * Usage: npx tsx tests/case-deletion-archive-restore.test.ts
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

console.log("The case_deletions archive table exists:");
ok(/export const caseDeletions = pgTable\("case_deletions"/.test(src), "caseDeletions table is defined");
ok(/CREATE TABLE IF NOT EXISTS case_deletions/.test(src), "ensureTables creates case_deletions");
ok(/idx_case_deletions_tenant/.test(src) && /idx_case_deletions_case/.test(src), "archive indexes are created");

console.log("\nDELETE archives the case + evidence + activities BEFORE the hard delete, atomically:");
const delIdx = src.indexOf('app.delete("/api/cases/:id"');
const delEnd = src.indexOf('app.post("/api/cases/:id/restore"');
ok(delIdx !== -1 && delEnd !== -1 && delEnd > delIdx, "delete handler located");
const delBody = src.slice(delIdx, delEnd);

ok(/db\.transaction\(/.test(delBody), "the archive + deletes run inside a single db.transaction (atomic)");
ok(/to_jsonb\(c\)[\s\S]*?FROM cases/.test(delBody), "the case row is snapshotted via to_jsonb (snake_case keys for restore)");
ok(/to_jsonb\(e\)[\s\S]*?FROM case_evidence/.test(delBody), "all case evidence is snapshotted");
ok(/to_jsonb\(a\)[\s\S]*?FROM case_activities/.test(delBody), "all case activities is snapshotted");

const insertIdx = delBody.indexOf("insert(caseDeletions)");
const deleteCasesIdx = delBody.search(/delete\(cases\)/);
ok(insertIdx !== -1, "the delete handler inserts into caseDeletions");
ok(insertIdx !== -1 && deleteCasesIdx !== -1 && insertIdx < deleteCasesIdx,
  "the archive INSERT happens BEFORE the cases DELETE (never destroy evidence without an archive)");
ok(/restorable:\s*true/.test(delBody), "the delete response advertises restorable: true");

console.log("\nRecycle-bin list is admin-gated and registered before the :id route:");
const deletedRouteIdx = src.indexOf('app.get("/api/cases/deleted"');
const idRouteIdx = src.indexOf('app.get("/api/cases/:id"');
ok(deletedRouteIdx !== -1, "GET /api/cases/deleted is registered");
ok(deletedRouteIdx !== -1 && idRouteIdx !== -1 && deletedRouteIdx < idRouteIdx,
  "GET /api/cases/deleted is registered BEFORE GET /api/cases/:id (not captured as an :id)");
ok(/app\.get\("\/api\/cases\/deleted",\s*isAuthenticated,\s*requireAdmin/.test(src),
  "GET /api/cases/deleted is admin-gated");

console.log("\nRestore is admin-gated and re-inserts via jsonb_populate_record:");
const restoreIdx = src.indexOf('app.post("/api/cases/:id/restore"');
const restoreBody = src.slice(restoreIdx, restoreIdx + 2600);
ok(/app\.post\("\/api\/cases\/:id\/restore",\s*isAuthenticated,\s*requireAdmin/.test(src),
  "POST /api/cases/:id/restore is admin-gated");
ok(/jsonb_populate_record\(NULL::cases,/.test(restoreBody), "restore re-inserts the case via jsonb_populate_record");
ok(/jsonb_populate_record\(NULL::case_evidence,/.test(restoreBody), "restore re-inserts evidence");
ok(/jsonb_populate_record\(NULL::case_activities,/.test(restoreBody), "restore re-inserts activities");
ok(/delete\(caseDeletions\)/.test(restoreBody), "restore removes the archive row after re-inserting");
ok(/SELECT 1 FROM tenants WHERE id = \$\{cs\.tenant_id\}/.test(restoreBody),
  "restore refuses cleanly if the case's tenant is gone (no FK-abort)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

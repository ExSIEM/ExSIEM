/**
 * Saved-search LOW hardening (cases/saved-search adversarial audit).
 *
 * 1. Cross-tenant run-history eviction: deleteSavedSearch called
 *    runHistory.delete(id) UNCONDITIONALLY, before the tenant-scoped DB delete.
 *    An analyst in tenant A calling DELETE /api/saved-searches/<tenant-B-id> got a
 *    correct 404 (DB delete matched nothing) but had already evicted tenant B's
 *    ephemeral run-history for that id. The eviction now runs only after the
 *    tenant-scoped delete confirms the caller owned the search.
 *
 * 2. Uncapped saved-search query: every sibling field (name/description/schedule)
 *    was length-capped, but `query` was stored verbatim (bounded only by the ~1 MB
 *    global body net). A scheduled ~1 MB ExQL query would be re-parsed/executed
 *    every cycle. Both POST and PATCH now cap query at 10000 chars.
 *
 * Source-invariant (DB-bound). Usage:
 *   npx tsx tests/saved-search-hardening.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts): the code this file pins
// moved into a split module and a read of routes.ts alone could not see it.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const svc = readFileSync(join(__dirname, "..", "server", "savedSearches.ts"), "utf8");
const fn = svc.slice(svc.indexOf("export async function deleteSavedSearch"),
                     svc.indexOf("export function getRunHistory"));

console.log("\n=== deleteSavedSearch evicts run-history only after ownership-confirmed delete ===");
ok(fn.length > 0, "deleteSavedSearch present");
// The DB delete must happen before the eviction.
const idxDbDelete = fn.indexOf("db.delete(savedSearchesTable)");
const idxEvict = fn.indexOf("runHistory.delete(id)");
ok(idxDbDelete !== -1 && idxEvict !== -1 && idxDbDelete < idxEvict,
  "the tenant-scoped DB delete runs BEFORE runHistory.delete(id)");
ok(/if \(deleted\) runHistory\.delete\(id\)/.test(fn),
  "run-history is evicted only when the delete actually removed a row (caller owned it)");
// The where clause still tenant-scopes the delete.
ok(/eq\(savedSearchesTable\.tenantId, tenantId\)/.test(fn),
  "the DB delete remains tenant-scoped");

console.log("\n=== saved-search query is length-capped on create and update ===");
const routes = readRouteSource();
// POST
const postBlock = routes.slice(routes.indexOf('app.post("/api/saved-searches"'),
                               routes.indexOf('app.get("/api/saved-searches/:id"'));
ok(/query: String\(query\)\.slice\(0, 10000\)/.test(postBlock),
  "POST caps query at 10000 chars");
// PATCH
const patchBlock = routes.slice(routes.indexOf('app.patch("/api/saved-searches/:id"'),
                                routes.indexOf('app.patch("/api/saved-searches/:id"') + 1400);
ok(/patch\.query = String\(query\)\.slice\(0, 10000\)/.test(patchBlock),
  "PATCH caps query at 10000 chars");
// No uncapped String(query) remains at those sites.
ok(!/query: String\(query\),/.test(postBlock), "POST no longer stores an uncapped query");
ok(!/patch\.query = String\(query\);/.test(patchBlock), "PATCH no longer stores an uncapped query");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

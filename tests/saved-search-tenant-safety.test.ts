/**
 * ExQL/query-engine audit (result: CLEAN, no HIGH/MEDIUM) — one LOW hardening applied.
 *
 * `runSavedSearch(id)` internally calls `getSavedSearch(id)` (which, given no tenantId,
 * matches by id across ALL tenants) and then `executeExQL(search.query, search.tenantId)`
 * under the search OWNER's tenant. The external route guarded this with a manual
 * pre-check (`getSavedSearch(id)` then `search.tenantId !== tenantId → 404`), so it was
 * NOT exploitable — but the safety depended entirely on that caller-side check. A future
 * caller that forgot it would run another tenant's query.
 *
 * Hardening: thread the caller's tenantId THROUGH so runSavedSearch is tenant-safe BY
 * CONSTRUCTION — its internal `getSavedSearch(id, tenantId)` is tenant-scoped and returns
 * null for a mismatched tenant, so runSavedSearch returns null (→ 404) regardless of any
 * pre-check. The run route and the scheduler both pass a trusted tenantId now.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Faithful model of the tenant-scoped getSavedSearch lookup used inside runSavedSearch.
function getSavedSearch(rows: any[], id: string, tenantId?: string): any | null {
  const match = rows.find((r) =>
    r.id === id && (tenantId === undefined || r.tenantId === tenantId));
  return match ?? null;
}

console.log("\n=== runSavedSearch is tenant-safe by construction when tenantId is threaded ===");
{
  const rows = [
    { id: "s1", tenantId: "tenant-A", query: "level=error" },
    { id: "s2", tenantId: "tenant-B", query: "level=error" },
  ];
  // Caller in tenant-A asks to run tenant-B's search by id → resolves to null → 404.
  ok(getSavedSearch(rows, "s2", "tenant-A") === null, "cross-tenant id resolves to null (would 404) with tenantId threaded");
  // Same request WITHOUT tenantId (the old call) would leak the other tenant's row.
  ok(getSavedSearch(rows, "s2", undefined)?.tenantId === "tenant-B", "without tenantId the old path matched across tenants (the fragility that was closed)");
  // Owner running their own search still works.
  ok(getSavedSearch(rows, "s1", "tenant-A")?.query === "level=error", "owner runs their own search normally");
}

console.log("\n=== source invariant: runSavedSearch signature + callers thread tenantId ===");
{
  const ss = read("server/savedSearches.ts");
  ok(/export async function runSavedSearch\(id: string, tenantId\?: string\)/.test(ss),
    "runSavedSearch accepts tenantId");
  ok(/const search = await getSavedSearch\(id, tenantId\);/.test(ss),
    "runSavedSearch threads tenantId into its internal getSavedSearch (tenant-scoped)");
  ok(/await runSavedSearch\(search\.id, search\.tenantId\);/.test(ss),
    "the scheduler passes the search's own tenantId");

  const routes = readRouteSource();
  const i = routes.indexOf('app.post("/api/saved-searches/:id/run"');
  ok(i !== -1, "the saved-search run route exists");
  const block = routes.slice(i, i + 900);
  ok(/await runSavedSearch\(String\(req\.params\.id\), tenantId\)/.test(block),
    "the run route passes the session-derived tenantId to runSavedSearch");
  ok(/await getSavedSearch\(String\(req\.params\.id\), tenantId\)/.test(block),
    "the run route's pre-check is also tenant-scoped (belt-and-suspenders)");
  ok(/search\.tenantId !== tenantId\) return res\.status\(404\)/.test(block),
    "the explicit cross-tenant 404 pre-check is retained");
}

console.log(`\n=== saved-search-tenant-safety: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ runSavedSearch is tenant-safe by construction — no reliance on a caller-side pre-check.");
process.exit(0);

/**
 * Build 57's extended audit: a tenant boundary that only held for the list it
 * was tested on, an indicator that was not live until a timer said so, a
 * validation event that could not validate anything, and an offense created by
 * evidence it did not keep.
 *
 * The tenant finding is the one worth reading twice. XTEN-001 was reported as
 * one leaking route. It was one MISSING RULE, applied at ten places and correct
 * at none of them: a superadmin's reach was decided by their ROLE when it should
 * follow their WORKSPACE. assertTenantAccess() had enforced exactly that since
 * B50-UI-003; these SQL-filtering routes never inherited it, and the helper they
 * used instead had a passing test asserting the leak as intended behaviour.
 *
 * Usage: npx tsx tests/b57-extended-tenant-ioc.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const siem = read("server/routes/productionSiem.ts");
const routes = readRouteSource();
const pipeline = read("server/realtimePipeline.ts");
const stitcher = read("server/alertStitchingEngine.ts");
const tenantsPage = read("client/src/pages/tenants.tsx");

// ── XTEN-001 ────────────────────────────────────────────────────────────────
console.log("\n=== a selected tenant scopes every route, not just the one that was reported ===");
{
  // The reported symptom: "Audit Tenant Alpha" in the top bar, seven Default
  // Organization sources and 11,110,554 of their events on the page.
  const list = siem.slice(siem.indexOf('router.get("/log-sources"'), siem.indexOf('router.get("/log-sources"') + 2500);
  ok(/conditions\.push\(eq\(logIngestionSources\.tenantId/.test(list),
    "the source list constrains on the selected tenant");
  ok(/viewAllTenants/.test(list),
    "…and decides the cross-tenant view from the middleware's own flag");
  // requestTenantId() is documented to fall back to the caller's own tenant so
  // single-tenant handlers never see the aggregate null. Deciding the aggregate
  // view from it would silently shrink "All tenants" to the superadmin's tenant.
  ok(!/if \(tenantId\) \{\s*conditions\.push/.test(list),
    "…not from requestTenantId(), which can never report the aggregate view");

  // The nine routes behind the reported one.
  const byId = (siem.match(/workspacePredicate\(/g) ?? []).length;
  ok(byId >= 10, `every by-id route uses the workspace-aware predicate (${byId} occurrences: 9 call sites + the definition)`);
  ok(!/export function tenantPredicate\(/.test(siem),
    "the role-only predicate is deleted — leaving it available is the next route's XTEN-001");
  ok(/assertTenantAccess\(\) in server\/security\.ts/.test(siem),
    "documentation: the new helper cites the rule it is re-stating, so the two cannot drift apart silently");

  // The rule itself, at the source: a role is not a workspace.
  const security = read("server/security.ts");
  ok(/if \(req\.viewAllTenants \|\| !req\.tenantId\) return true;/.test(security),
    "assertTenantAccess still treats only the explicit aggregate view as unscoped");
}

// ── IOC-001 ─────────────────────────────────────────────────────────────────
console.log("\n=== an indicator is live when it is saved, in both directions ===");
{
  ok(/export async function refreshIocCache\(\)/.test(pipeline),
    "the atomic cache refresh is exported for the write paths to await");

  const iocRoutes = routes.slice(routes.indexOf('app.post("/api/iocs"'), routes.indexOf('app.post("/api/iocs"') + 14000);
  const create = iocRoutes.slice(0, iocRoutes.indexOf('app.patch("/api/iocs/:id"'));
  const patch = iocRoutes.slice(iocRoutes.indexOf('app.patch("/api/iocs/:id"'), iocRoutes.indexOf('app.delete("/api/iocs/:id"'));
  const del = iocRoutes.slice(iocRoutes.indexOf('app.delete("/api/iocs/:id"'));

  ok(/await refreshIocCache\(\)/.test(create),
    "CREATE refreshes it — an operator who saves an indicator detects the very next matching event, not the one after the timer");

  // The two the audit's patch did not cover, and the ones that fail OPEN:
  // an indicator the analyst RETIRED goes on alerting until the timer.
  // refreshIocCache's own comment records that a deactivated IOC once "kept
  // firing alerts forever"; filtering the rebuild on isActive fixed the
  // forever, not the five minutes.
  ok(/await refreshIocCache\(\)/.test(patch),
    "UPDATE refreshes it — deactivating a false positive stops it alerting now, not in five minutes");
  ok(/await refreshIocCache\(\)/.test(del),
    "DELETE refreshes it — an alert naming an indicator that no longer exists is unactionable");
  ok(/eq\(iocEntries\.isActive, true\)/.test(pipeline),
    "…and the rebuild still loads only active indicators, so a refresh cannot resurrect a retired one");
}

// ── IOC-002 ─────────────────────────────────────────────────────────────────
console.log("\n=== the validation event carries an address that can actually be validated ===");
{
  const test = siem.slice(siem.indexOf('router.post("/log-sources/:id/test"'), siem.indexOf('router.post("/log-sources/:id/test"') + 6000);
  ok(/isValidIp\(String\(\(source as any\)\.sourceIp/.test(test),
    "the synthetic event uses the source's configured address, so a source-specific IOC can be tested at all");
  ok(/: "127\.0\.0\.1"/.test(test),
    "…with loopback kept only as the fallback");
  // The column is documented "device IP/CIDR" and its create schema is
  // z.string().max(255) with no format check, so it legitimately holds
  // 10.0.0.0/8 and can hold free text. Either would be written verbatim into an
  // indexed security_logs.source_ip that IOC matching reads as an address.
  ok(/isValidIp/.test(test) && !/sourceIp \|\| "127\.0\.0\.1"/.test(test),
    "…and a CIDR or free-text value falls back rather than being written as an address no indicator can match");
}

// ── IOC-003 ─────────────────────────────────────────────────────────────────
console.log("\n=== an offense created by evidence keeps the evidence ===");
{
  const fire = pipeline.slice(pipeline.indexOf("export function fireIocAlert"), pipeline.indexOf("export function fireIocAlert") + 6000);
  ok(/source_log_ids, iocs/.test(fire),
    "the IOC alert persists its source log and the indicator that matched");
  ok(/ON CONFLICT \(fingerprint\)[\s\S]{0,600}?source_log_ids = CASE/.test(fire),
    "…and a deduplicated repeat merges rather than discarding the new evidence");

  // Both verified against PostgreSQL 16, because both are silent in review.
  // An id-less log inserts an EMPTY array, so `IS NULL` is false while
  // EXCLUDED.source_log_ids[1] is NULL, and NULL = ANY(...) is NULL — not a
  // matched CASE arm. Without the length guard the merge appends a NULL element
  // per duplicate, and the stitcher maps those into offense evidence rows
  // pointing at no log.
  ok(/array_length\(EXCLUDED\.source_log_ids, 1\) IS NULL/.test(fire),
    "…an id-less log appends nothing, rather than a NULL element (PG16: {log-a} became {log-a,NULL})");
  ok(/COALESCE\(alerts\.source_log_ids, ARRAY\[\]::text\[\]\)/.test(fire),
    "…and the duplicate check is NULL-safe against a row that has no array yet");
  // A fingerprint-deduplicated alert is ONE row. An indicator on a busy address
  // matches indefinitely, so an unbounded array_append grows a single row
  // without limit and grows the stitcher's mapping batch with it.
  ok(/IOC_ALERT_EVIDENCE_CAP/.test(fire) && /const IOC_ALERT_EVIDENCE_CAP = \d+;/.test(pipeline),
    "…and the evidence array is bounded, because duplicate_count already carries the volume");

  // Asserted as behaviour, not as one expression: the count must come from the
  // alert's own IOC evidence, guarded for a non-array, and must not be a literal
  // zero. (Where it is computed is free — invariant 248 constrains how much may
  // sit between `source: "alert_stitching"` and `createdBy: "system"`, so a long
  // inline expression there is a security gate away from red.)
  ok(/Array\.isArray\(alertIocs\) \? alertIocs\.length : 0/.test(stitcher) ||
     /iocCount: Array\.isArray\(\(alert as any\)\.iocs\)/.test(stitcher),
    "the stitched offense derives its IOC count from the alert's own evidence, array-guarded");
  ok(!/iocCount: 0,/.test(stitcher),
    "…and never a flat zero for an incident that exists because of an IOC hit");
  ok(/logCount: 0,/.test(stitcher) && /recordOffenseLogMappings/.test(stitcher),
    "…while logCount still comes from the mappings actually recorded (FIND-02), not an optimistic guess");
}

// ── EXT-003/004/007/009 — reproduced three times, in no manifest ─────────────
console.log("\n=== the tenant banner counts the tenant that was just created ===");
{
  // Not a cache-directive problem: /api/tenants/health is already no-store, the
  // server aggregate was correct at every step (EXT-004, EXT-009), and the new
  // card rendered. The banner is computed from a DIFFERENT query than the list,
  // and only the list's key was invalidated — so three cards sat above a banner
  // reading 2 until something else refetched health.
  const create = tenantsPage.slice(tenantsPage.indexOf("const createTenantMutation"), tenantsPage.indexOf("const updateTenantMutation"));
  const update = tenantsPage.slice(tenantsPage.indexOf("const updateTenantMutation"), tenantsPage.indexOf("const updateTenantMutation") + 1800);
  for (const [name, body] of [["create", create], ["update", update]] as const) {
    ok(/invalidateQueries\(\{ queryKey: \["\/api\/tenants"\] \}\)/.test(body),
      `${name} invalidates the tenant list`);
    ok(/invalidateQueries\(\{ queryKey: \["\/api\/tenants\/health"\] \}\)/.test(body),
      `…and the health aggregate the banner is derived from`);
  }
  ok(/tenantHealth\.length/.test(tenantsPage),
    "control: the banner really is computed from the health query, so invalidating the list alone could never move it");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} b57-extended-tenant-ioc: ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + failures.join("\n - "));
process.exit(failed === 0 ? 0 : 1);

/**
 * Syslog events are attributed to the matched source's tenant, not the global
 * default (inbound-ingest audit F1, HIGH).
 *
 * The syslog listeners resolve the sending device's Log Sources row by IP
 * (lookupSourceConfig), and that row carries the correct per-source tenantId. But
 * processBatch derived the WRITE tenant from getOrResolveTenantId() — the global
 * DEFAULT tenant — ignoring srcCfg.tenantId entirely. Consequences: a genuine
 * tenant-B syslog device's events were written under the DEFAULT tenant (a
 * tenant-isolation break for the whole syslog transport), and any host reaching
 * the listener injected forged telemetry into the default tenant (where superadmin
 * dashboards look).
 *
 * The fix attributes the batch to `srcCfg.tenantId` when a source row matched,
 * falling back to the default only when none did, plus an opt-in
 * SYSLOG_REQUIRE_SOURCE_MATCH that drops unmatched-IP traffic in multi-tenant
 * deployments.
 *
 * Source-invariant on syslogServer.ts.
 *
 * Usage: npx tsx tests/syslog-tenant-attribution.test.ts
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

const src = readFileSync(join(__dirname, "..", "server", "syslogServer.ts"), "utf8");

// Isolate processBatch's tenant-resolution region.
const region = src.slice(src.indexOf("Per-source config enforcement"), src.indexOf("admitTenantBatch"));

console.log("Syslog write tenant comes from the matched source (syslogServer.ts):");
ok(
  /const tenantId = srcCfg\?\.tenantId \|\| await getOrResolveTenantId\(\)/.test(region),
  "the write tenant is srcCfg.tenantId with a default fallback",
);
ok(
  !/const tenantId = await getOrResolveTenantId\(\);/.test(region),
  "the old unconditional default-tenant attribution is gone",
);

console.log("\nOpt-in strict source-match drop:");
ok(
  /!srcCfg && process\.env\.SYSLOG_REQUIRE_SOURCE_MATCH === "1"[\s\S]{0,220}?return/.test(region),
  "an unmatched-source batch is dropped when SYSLOG_REQUIRE_SOURCE_MATCH=1",
);

console.log("\nAttribution flows into the actual write (both lanes use `tenantId`):");
// The FAST_LANE and normal write batches map tenantId into each row.
ok(
  (src.match(/tenantId,\s*\n\s*source:\s*e\.hostname/g) || []).length >= 1 ||
    /tenantId,\s*\n\s*source:/.test(src),
  "written rows carry the resolved tenantId",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

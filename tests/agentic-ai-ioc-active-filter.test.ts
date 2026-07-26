/**
 * agenticAI IOC lookups must scope to ACTIVE indicators (deactivated false-positive
 * IOCs must not resurface in AI investigation).
 *
 * The documented convention (realtimePipeline.ts refreshIocCache) is: "Only ACTIVE
 * indicators may match ... an analyst deactivating a false-positive IOC (PATCH sets
 * isActive=false) had zero effect ... Every other IOC matcher (threatIntelHub,
 * alertEnrichmentPipeline, ipReputationEngine, exqlEngine) already scopes to
 * isActive=true." agenticAI's four IOC lookups — enrich_ip, enrich_domain, enrich_cve,
 * and check_ioc — queried iocEntries by (tenantId, value) with NO isActive filter, so an
 * indicator an analyst had deactivated as a false positive still came back as a "match"
 * in the AI analyst's investigation context, contradicting the deactivation and every
 * other matcher.
 *
 * Source-invariant on server/agenticAI.ts: every iocEntries.value lookup must also
 * constrain isActive=true. Reverting any lookup drops the count parity.
 *
 * Usage: npx tsx tests/agentic-ai-ioc-active-filter.test.ts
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

console.log("Every agenticAI IOC lookup scopes to active indicators:");

// Every value-keyed iocEntries lookup must carry an isActive=true constraint in the
// same and(...) predicate. Match each `.where(and( ... eq(iocEntries.value, X) ... ))`
// where-body and require isActive within it.
const valueLookups = [...src.matchAll(/eq\(iocEntries\.value,\s*\w+\)/g)];
ok(valueLookups.length >= 4, `found the IOC value lookups (${valueLookups.length}, expected >= 4)`);

// For each value lookup, the surrounding and(...) must include the isActive filter.
// The lookups are written as and(eq(tenantId,...), eq(value,X), eq(isActive,true)),
// so require isActive within a short window after each value clause.
let unfiltered = 0;
for (const m of valueLookups) {
  const start = m.index ?? 0;
  const window = src.slice(start, start + 60);
  if (!/eq\(iocEntries\.isActive,\s*true\)/.test(window)) unfiltered++;
}
ok(unfiltered === 0, `no IOC value lookup is missing the isActive=true filter (${unfiltered} unfiltered)`);

// Named-path spot checks so a revert names the exact lookup that regressed.
ok(/eq\(iocEntries\.value,\s*ip\),\s*eq\(iocEntries\.isActive,\s*true\)/.test(src), "enrich_ip scopes to isActive=true");
ok(/eq\(iocEntries\.value,\s*domain\),\s*eq\(iocEntries\.isActive,\s*true\)/.test(src), "enrich_domain scopes to isActive=true");
ok(/eq\(iocEntries\.value,\s*cve\),\s*eq\(iocEntries\.isActive,\s*true\)/.test(src), "enrich_cve scopes to isActive=true");
ok(/eq\(iocEntries\.value,\s*value\),\s*eq\(iocEntries\.isActive,\s*true\)/.test(src), "check_ioc scopes to isActive=true");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

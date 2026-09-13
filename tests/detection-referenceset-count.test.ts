/**
 * Regression for the reference-set threshold-count defect (v11 audit FIND-2):
 * firstConditionCountClause had no case for in_referenceset / not_in_referenceset,
 * so a first-condition reference-set rule fell through to `default: ILIKE
 * '%<set-name>%'` — filtering on the SET NAME, which real rows never contain, so
 * the window count stayed under threshold and a multi-event reference-set rule
 * SILENTLY NEVER FIRED. The clause must now count actual set membership.
 *
 * Pure SQL-fragment test (renders the drizzle fragment, no DB needed).
 * Run:  npx tsx tests/detection-referenceset-count.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:u@127.0.0.1:5432/none";

// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so the assignment ran too late and this test
// died on its own import graph with "DATABASE_URL must be set" — it was never
// runnable as written and never wired into CI. Dynamic imports run in order.
const { firstConditionCountClause, buildReferenceSetCache, __setReferenceSetCacheForTests } = await import("../server/realtimePipeline");

import { PgDialect } from "drizzle-orm/pg-core";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const dialect = new PgDialect();
const render = (frag: any) => dialect.sqlToQuery(frag);

const TENANT = "rs-tenant";
// Cache: tenant → set "threat_intel_ips" with two member IPs (stored lowercased).
__setReferenceSetCacheForTests(buildReferenceSetCache([
  { tenantId: TENANT, name: "threat_intel_ips", value: "10.0.0.5" },
  { tenantId: TENANT, name: "threat_intel_ips", value: "10.0.0.6" },
]));

// ── in_referenceset: precise membership count, NOT an ILIKE on the set name ──
{
  const q = render(firstConditionCountClause(
    { field: "sourceIp", operator: "in_referenceset", value: "threat_intel_ips" } as any, TENANT));
  ok(/= ANY\(ARRAY\[/.test(q.sql), "in_referenceset must emit a membership ANY(ARRAY[...]) count");
  ok(!/ILIKE/i.test(q.sql), "in_referenceset must NOT ILIKE the set name (the FIND-2 bug)");
  ok(q.params.includes("10.0.0.5") && q.params.includes("10.0.0.6"),
    "in_referenceset count must bind the set's actual member values");
  ok(!q.params.includes("threat_intel_ips") && !/threat_intel_ips/.test(q.sql),
    "in_referenceset must not reference the set NAME as a match value");
}

// ── not_in_referenceset: NULL-inclusive NOT-membership count ──
{
  const q = render(firstConditionCountClause(
    { field: "sourceIp", operator: "not_in_referenceset", value: "threat_intel_ips" } as any, TENANT));
  ok(/IS NULL OR NOT/.test(q.sql) && /= ANY\(ARRAY\[/.test(q.sql),
    "not_in_referenceset must be NULL-inclusive NOT-membership, not an ILIKE");
  ok(!/ILIKE/i.test(q.sql), "not_in_referenceset must NOT ILIKE the set name");
}

// ── missing/empty set → count-all (never-miss), not a name ILIKE ──
{
  const q = render(firstConditionCountClause(
    { field: "sourceIp", operator: "in_referenceset", value: "no_such_set" } as any, TENANT));
  ok(q.sql.trim() === "" , "unknown reference set → empty clause (count-all, never-miss)");
}

// ── no tenant context → count-all (can't resolve members), never a name ILIKE ──
{
  const q = render(firstConditionCountClause(
    { field: "sourceIp", operator: "in_referenceset", value: "threat_intel_ips" } as any, undefined));
  ok(q.sql.trim() === "", "no tenant → empty clause (count-all), never ILIKE on the set name");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  reference-set threshold-count: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("✅ reference-set threshold-count regression holds!");

/**
 * Reference-set membership (Tier 3) — the consumer that made the feature real.
 *
 * A reference set used to hold metadata but no values, and nothing tested
 * membership (inert). Now: values live in reference_set_entries, and detection
 * rules test them with the in_referenceset / not_in_referenceset operators
 * against a per-tenant, per-node membership cache. This pins the pure cache
 * builder, the O(1) membership test, and the two compiled-rule operators
 * end-to-end (a log matching a rule that references a set by name).
 *
 * Env must be set before the server module loads.
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const rp = await import("../server/realtimePipeline.ts");
  const { buildReferenceSetCache, referenceSetHas, __setReferenceSetCacheForTests, compileRule } = rp;

  console.log("\n=== buildReferenceSetCache (pure) ===");
  const cache = buildReferenceSetCache([
    { tenantId: "t1", name: "Malicious IPs", value: "203.0.113.9" },
    { tenantId: "t1", name: "Malicious IPs", value: "198.51.100.7" },
    { tenantId: "t1", name: "VIP Users", value: "Alice" },
    { tenantId: "t2", name: "Malicious IPs", value: "10.0.0.5" },
    { tenantId: "", name: "x", value: "y" },       // blank tenant → skipped
    { tenantId: "t1", name: "", value: "z" },       // blank name → skipped
    { tenantId: "t1", name: "Empty", value: "  " }, // blank value → skipped
  ]);
  ok(cache.get("t1")!.get("malicious ips")!.size === 2, "set folded, keyed by lowercased name");
  ok(cache.get("t2")!.get("malicious ips")!.has("10.0.0.5"), "tenant isolation: t2 has its own set");
  ok(!cache.has(""), "blank tenant row skipped");
  ok(!cache.get("t1")!.has(""), "blank name row skipped");
  ok(!cache.get("t1")!.has("empty"), "a set with only a blank value contributes nothing");

  console.log("\n=== referenceSetHas (O(1), case-insensitive, tenant-scoped) ===");
  __setReferenceSetCacheForTests(cache);
  ok(referenceSetHas("t1", "malicious ips", "203.0.113.9") === true, "member present → true");
  ok(referenceSetHas("t1", "malicious ips", "8.8.8.8") === false, "non-member → false");
  ok(referenceSetHas("t1", "vip users", "alice") === true, "value matched case-insensitively (Alice→alice)");
  ok(referenceSetHas("t2", "vip users", "alice") === false, "t2 does not see t1's VIP Users set");
  ok(referenceSetHas("t1", "nonexistent set", "x") === false, "unknown set name → false (no throw)");
  ok(referenceSetHas("", "malicious ips", "203.0.113.9") === false, "blank tenant → false");
  ok(referenceSetHas("t1", "malicious ips", "") === false, "blank value → false");

  console.log("\n=== compiled-rule operators: in_referenceset / not_in_referenceset ===");
  const inRule = compileRule({
    id: "r1", name: "src in malicious set", tenantId: "t1", severity: "high", enabled: true,
    conditions: [{ field: "sourceIp", operator: "in_referenceset", value: "Malicious IPs" }],
    timeWindowMs: 0, threshold: 1, groupByField: null,
  } as any);
  ok(inRule({ sourceIp: "203.0.113.9" } as any, {}) === true, "in_referenceset fires when the field value is a member");
  ok(inRule({ sourceIp: "8.8.8.8" } as any, {}) === false, "in_referenceset does not fire for a non-member");
  // A rule for tenant t2 must not match t1's set members (tenant scope on the rule).
  const inRuleT2 = compileRule({
    id: "r2", name: "t2 rule", tenantId: "t2", severity: "high", enabled: true,
    conditions: [{ field: "sourceIp", operator: "in_referenceset", value: "Malicious IPs" }],
    timeWindowMs: 0, threshold: 1, groupByField: null,
  } as any);
  ok(inRuleT2({ sourceIp: "203.0.113.9" } as any, {}) === false, "the rule's own tenant scopes membership (t2 rule, t1 member → no match)");

  const notInRule = compileRule({
    id: "r3", name: "src NOT in allowlist", tenantId: "t1", severity: "low", enabled: true,
    conditions: [{ field: "sourceIp", operator: "not_in_referenceset", value: "Malicious IPs" }],
    timeWindowMs: 0, threshold: 1, groupByField: null,
  } as any);
  ok(notInRule({ sourceIp: "8.8.8.8" } as any, {}) === true, "not_in_referenceset fires for a non-member");
  ok(notInRule({ sourceIp: "203.0.113.9" } as any, {}) === false, "not_in_referenceset does not fire for a member");

  console.log("\n=== empty cache → operators are a strict no-op (default inert-safe) ===");
  __setReferenceSetCacheForTests(new Map());
  ok(inRule({ sourceIp: "203.0.113.9" } as any, {}) === false, "with no sets loaded, in_referenceset never matches");
  ok(notInRule({ sourceIp: "203.0.113.9" } as any, {}) === true, "with no sets loaded, not_in_referenceset matches everything (allowlist empty)");

  console.log(`\n=== reference-set-membership: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Reference sets hold values and detection rules test membership.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

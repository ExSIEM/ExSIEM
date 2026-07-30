/**
 * Reference-set membership — EXACT-match / over-broad guard (Lane B regression).
 *
 * The existing reference-set-membership.test.ts pins the happy path (a member
 * matches, an unrelated non-member does not). This guard locks the two failure
 * MODES the reference-set FOCUS calls out explicitly and that are otherwise
 * un-asserted:
 *
 *   1. OVER-BROAD: membership must be EXACT, never a substring/prefix match. A
 *      member "203.0.113.9" must NOT match a log whose field is the superstring
 *      "203.0.113.90" (a different host). If referenceSetHas ever regressed to a
 *      substring test (e.g. Array.some(v => value.includes(v))), an in_referenceset
 *      allowlist/denylist would silently match adjacent-but-different IPs — a
 *      false-positive storm (denylist) or a detection blind spot (allowlist).
 *
 *   2. NEGATION is NULL-INCLUSIVE and EXACT: not_in_referenceset must fire for a
 *      log whose field is a superstring of a member (it is genuinely "not in" the
 *      set) and for a log whose field is absent/empty — matching both the compiled
 *      matcher and the window-count SQL (col IS NULL OR NOT (...)).
 *
 *   3. Case-insensitivity is bounded to case ONLY (not whitespace-substring), so
 *      "AbC" matches member "abc" but "xabcx" does not.
 *
 * Pure unit test — no DB. Uses only exported hooks.
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(48);
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const rp = await import("../server/realtimePipeline.ts");
  const { buildReferenceSetCache, referenceSetHas, __setReferenceSetCacheForTests, compileRule } = rp as any;

  const cache = buildReferenceSetCache([
    { tenantId: "t1", name: "Denylist", value: "203.0.113.9" },
    { tenantId: "t1", name: "Denylist", value: "10.0.0.5" },
    { tenantId: "t1", name: "VIP", value: "Alice" },
  ]);
  __setReferenceSetCacheForTests(cache);

  console.log("\n=== referenceSetHas is EXACT, never substring/prefix ===");
  ok(referenceSetHas("t1", "denylist", "203.0.113.9") === true, "exact member → true");
  // The over-broad guard: a superstring of a member must NOT match.
  ok(referenceSetHas("t1", "denylist", "203.0.113.90") === false, "superstring of a member (…9 vs …90) → false (no substring over-match)");
  ok(referenceSetHas("t1", "denylist", "203.0.113.") === false, "prefix of a member → false (no prefix over-match)");
  ok(referenceSetHas("t1", "denylist", "10.0.0.50") === false, "10.0.0.5 member must NOT match 10.0.0.50");
  ok(referenceSetHas("t1", "denylist", "110.0.0.5") === false, "10.0.0.5 member must NOT match 110.0.0.5");

  console.log("\n=== case-insensitive is bounded to CASE only ===");
  ok(referenceSetHas("t1", "vip", "alice") === true, "case-folded member match (Alice→alice)");
  ok(referenceSetHas("t1", "vip", "xalicex") === false, "case-fold must not become a substring match");

  console.log("\n=== in_referenceset compiled op: exact, over-broad-safe ===");
  const inRule = compileRule({
    id: "g1", name: "src in denylist", tenantId: "t1", severity: "high", enabled: true,
    conditions: [{ field: "sourceIp", operator: "in_referenceset", value: "Denylist" }],
    timeWindowMs: 0, threshold: 1, groupByField: null,
  } as any);
  ok(inRule({ sourceIp: "203.0.113.9" } as any, {}) === true, "in_referenceset fires on the exact member");
  ok(inRule({ sourceIp: "203.0.113.90" } as any, {}) === false, "in_referenceset does NOT fire on a superstring (over-broad guard)");

  console.log("\n=== not_in_referenceset compiled op: null-inclusive + exact ===");
  const notInRule = compileRule({
    id: "g2", name: "src NOT in allowlist", tenantId: "t1", severity: "low", enabled: true,
    conditions: [{ field: "sourceIp", operator: "not_in_referenceset", value: "Denylist" }],
    timeWindowMs: 0, threshold: 1, groupByField: null,
  } as any);
  ok(notInRule({ sourceIp: "203.0.113.90" } as any, {}) === true, "not_in fires for a superstring of a member (it is genuinely NOT in the set)");
  ok(notInRule({ sourceIp: "203.0.113.9" } as any, {}) === false, "not_in does NOT fire for the exact member");
  ok(notInRule({} as any, {}) === true, "not_in is null-inclusive: an ABSENT field is 'not in' the set → fires");
  ok(notInRule({ sourceIp: "" } as any, {}) === true, "not_in is empty-inclusive: an EMPTY field → fires");

  console.log(`\n=== reference-set-exact-match-guard: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES:\n  - " + failures.join("\n  - ")); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

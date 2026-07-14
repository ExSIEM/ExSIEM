/**
 * Sigma OR-collapse must flatten a nested contains_any, not needle its JSON text.
 *
 * When a top-level OR (`sel_a or sel_b`) combines same-field branches, orCollapseToRegex
 * folds them into one alternation regex. If that regex exceeds the correlation engine's
 * 500-char safe-regex cap, it falls back to an engine-level `contains_any` (an OR of
 * ILIKE substrings, uncapped). The fallback built its needle list with
 * `conds.map(c => c.value)` — but a branch that was ALREADY a contains_any carries a
 * JSON array of substrings in `value`, so that whole array became ONE literal needle
 * (`["a","b",…]`) that can never match a log — silently killing all its members.
 * It now flattens a nested contains_any back to its raw substrings.
 *
 * Usage: npx tsx tests/sigma-contains-any-recollapse.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@127.0.0.1:1/t";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { orCollapseToRegex } = await import("../server/sigmaImporter.ts");

  // 20 long members → the folded alternation blows past the 500-char safe-regex cap,
  // forcing the contains_any fallback. One branch is ALREADY a contains_any.
  const members = Array.from({ length: 20 }, (_, i) => `suspicious_command_pattern_number_${i}`);
  const condA = { field: "message", operator: "contains_any", value: JSON.stringify(members) };
  const condB = { field: "message", operator: "contains", value: "another_long_distinct_literal_needle_value" };

  const result: any = orCollapseToRegex("message", [condA, condB]);

  console.log("\n=== a too-long OR value-list falls back to contains_any ===");
  ok(result.operator === "contains_any", "the over-cap OR collapses to an engine-level contains_any (not a rejected/dead regex)");

  const needles: string[] = JSON.parse(result.value);
  console.log("\n=== the nested contains_any's members are flattened, not JSON-needled ===");
  ok(members.every((m) => needles.includes(m)), "every member of the nested contains_any survives as its own needle");
  ok(needles.includes(condB.value), "the sibling contains literal is preserved");
  ok(needles.length === members.length + 1, `needle count = 20 members + 1 literal (got ${needles.length})`);
  ok(!needles.includes(condA.value), "the raw JSON-array string is NOT a needle (the old silent-dead bug)");
  ok(!needles.some((n) => n.startsWith("[") && n.endsWith("]")), "no needle is a JSON array literal");

  console.log("\n=== a plain same-field OR still folds to one alternation regex (short case) ===");
  const shortRes: any = orCollapseToRegex("message", [
    { field: "message", operator: "contains", value: "mimikatz" },
    { field: "message", operator: "contains", value: "rubeus" },
  ]);
  ok(shortRes.operator === "regex" && /mimikatz/.test(shortRes.value) && /rubeus/.test(shortRes.value),
    "a short literal OR still becomes one case-insensitive alternation regex");

  console.log(`\n=== sigma-contains-any-recollapse: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("A re-collapsed contains_any keeps all its members detectable.");
  process.exit(0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });

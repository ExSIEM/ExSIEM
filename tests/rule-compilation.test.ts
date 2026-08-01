// Every shipped detection rule must actually COMPILE. safeRegex() returns
// undefined for a pattern the ReDoS guard rejects, and a rule whose positive
// regex failed to compile is silently dead — it loads, it displays in the UI, it
// reports as enabled, and it can never fire. There is no operator-visible signal
// for that, so it is caught here instead: a rule that cannot fire is a hole in
// the customer's coverage, not a style issue.
import { isSafeRegexShape } from "../server/customParserEngine";
import { OUT_OF_BOX_RULES } from "../server/outOfBoxRules";

let rejected = 0, uncompilable = 0, checked = 0;
for (const rule of OUT_OF_BOX_RULES as any[]) {
  for (const c of (rule.conditions ?? [])) {
    if (c.operator !== "regex" && c.operator !== "not_regex") continue;
    checked++;
    const cleaned = String(c.value ?? "").replace(/^\(\?[imsx]+\)/i, "");
    if (!isSafeRegexShape(cleaned)) {
      rejected++;
      console.error(`  ✗ ReDoS-guard REJECTED (rule can never fire): "${rule.name}"`);
      console.error(`      ${cleaned.slice(0, 120)}`);
      continue;
    }
    try { new RegExp(cleaned, "i"); }
    catch (e: any) {
      uncompilable++;
      console.error(`  ✗ INVALID regex in "${rule.name}": ${e?.message}`);
    }
  }
}

console.log("═══════════════════════════════════════════════════");
console.log(`  Rule compilation: ${checked} regex conditions checked`);
console.log(`  ReDoS-guard rejected: ${rejected}   invalid: ${uncompilable}`);
console.log("═══════════════════════════════════════════════════");
if (rejected + uncompilable > 0) {
  console.error(`\n❌ ${rejected + uncompilable} shipped rule condition(s) can never match. Fix the pattern or the rule is dead weight.`);
  process.exit(1);
}
console.log("✅ Every shipped rule regex compiles and passes the ReDoS guard");
process.exit(0);

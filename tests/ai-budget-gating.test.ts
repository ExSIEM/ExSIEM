/**
 * Every AI model call must respect the tenant's monthly token budget.
 *
 * The DB-backed budget (aiTokenBudget) gates spend by checking isOverBudget before
 * a call and recordUsage after. Two platform-key callsites bypassed it — the
 * executive security brief (routes.ts, claude-haiku) and the scheduled-report
 * narrative (reportGenerator.ts, claude-opus) instantiated Anthropic and called
 * messages.create directly, so a tenant past its cap kept incurring live cost that
 * was never counted. Both now check isOverBudget (falling back to a template) and
 * record the tokens consumed. Source-invariant (both need a DB + a real API key).
 *
 * Usage: npx tsx tests/ai-budget-gating.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(__dirname, "..", p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Window of source around a marker (to assert ordering of gate → call → record).
function around(src: string, marker: string, before = 1200, after = 1200): string {
  const i = src.indexOf(marker);
  return i < 0 ? "" : src.slice(Math.max(0, i - before), i + after);
}

console.log("\n=== reportGenerator narrative gates on the budget ===");
const rg = read("server/reportGenerator.ts");
const narr = rg.slice(rg.indexOf("async function generateNarrative"), rg.indexOf("function generateTemplateNarrative"));
ok(/generateNarrative\([\s\S]*?tenantId:\s*string/.test(narr), "generateNarrative receives tenantId (threaded from generateReport)");
ok(/aiIsOverBudget\(tenantId\)/.test(narr), "it checks isOverBudget(tenantId) before calling the model");
const overIdx = narr.indexOf("aiIsOverBudget(tenantId)");
const callIdx = narr.indexOf("messages.create");
ok(overIdx > 0 && callIdx > overIdx, "the budget check precedes messages.create");
ok(/aiRecordUsage\(tenantId/.test(narr), "it records usage against the tenant's budget after the call");
ok(/generateNarrative\(metrics, config\.periodDays, config\.tenantName, config\.tenantId\)/.test(rg),
  "the caller passes config.tenantId into generateNarrative");

console.log("\n=== executive security brief gates on the budget ===");
const rt = read("server/routes.ts");
const brief = around(rt, "claude-haiku-4-5-20251001", 700, 700);
ok(/aiIsOverBudget\(tenantId\)/.test(brief), "the executive-brief handler checks isOverBudget(tenantId) before the haiku call");
const bOver = brief.indexOf("aiIsOverBudget(tenantId)");
const bCall = brief.indexOf("messages.create");
ok(bOver >= 0 && bCall > bOver, "the budget check precedes the model call");
ok(/aiRecordUsage\(tenantId/.test(brief), "the executive-brief handler records usage after the call");

console.log(`\n=== ai-budget-gating: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); process.exit(1); }
console.log("Both platform-key AI callsites now respect (and count toward) the tenant budget.");
process.exit(0);

/**
 * Every AI model call must respect the tenant's monthly token budget.
 *
 * The DB-backed budget (aiTokenBudget) gates spend by checking isOverBudget
 * before a call and recordUsage after. Two callsites bypassed it — the executive
 * security brief (routes.ts) and the executive-report narrative
 * (reportGenerator.ts) — so a tenant past its cap kept incurring live cost that
 * was never counted.
 *
 * WHAT THIS FILE USED TO ASSERT, AND WHY IT CHANGED.
 *
 * It pinned the SHAPE of the bypass as the expected design: it searched for
 * `messages.create`, anchored the brief's window on the literal model id
 * `claude-haiku-4-5-20251001`, and required a manual `aiIsOverBudget(tenantId)`
 * / `aiRecordUsage(tenantId)` pair around each. Its closing line read "Both
 * platform-key AI callsites now respect (and count toward) the tenant budget" —
 * accepting a platform-key callsite as the design and bolting cost accounting
 * onto it.
 *
 * That made it a gate which passed while the two routes bypassed every model and
 * task ACL in the product (B62-CODE-002 / B62-CODE-003), and which would have
 * gone RED the moment they were routed through aiModelProvider correctly. A gate
 * that pins how the code is written rather than what must be true breaks when the
 * code is fixed — the same lesson as the Wazuh parser assertion one release ago.
 *
 * So it now asserts the PROPERTY: neither callsite reaches a model except through
 * a path that is budget-governed, and no direct-SDK escape hatch has come back.
 * aiModelProvider.chat() checks isOverBudget and calls recordUsage itself, so the
 * manual pair is gone rather than double-counted; that the chokepoint really does
 * both is asserted here too, since the callsites now depend on it.
 *
 * Usage: npx tsx tests/ai-budget-gating.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(__dirname, "..", p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// Line-based: a `/\/\*[\s\S]*?\*\//g` sweep over routes.ts runs past a `/*`
// inside a string or regex literal and deletes live code between it and the next
// real `*/`, which silently removes whole handlers.
const strip = (s: string) => s.split("\n").filter((l) => !/^\s*(\/\/|\/\*|\*)/.test(l)).join("\n");

const rg = strip(read("server/reportGenerator.ts"));
const rt = strip(read("server/routes.ts"));
const provider = strip(read("server/aiModelProvider.ts"));

console.log("\n=== the chokepoint both callsites now rely on is budget-governed ===");
{
  const chat = provider.slice(provider.indexOf("async chat("), provider.indexOf("async chat(") + 9000);
  ok(chat.length > 0, "aiModelProvider.chat is located");
  ok(/isOverBudget\(options\.tenantId\)/.test(chat),
    "chat() refuses when the tenant is over its budget");
  ok(/recordUsage\(options\.tenantId/.test(chat),
    "…and records what a completed call consumed");
  const overIdx = chat.indexOf("isOverBudget(options.tenantId)");
  const recIdx = chat.indexOf("recordUsage(options.tenantId");
  ok(overIdx >= 0 && recIdx > overIdx, "…in that order: gate, then call, then record");
}

console.log("\n=== the executive report narrative cannot spend outside the budget ===");
{
  const narr = rg.slice(rg.indexOf("async function generateNarrative"), rg.indexOf("function generateTemplateNarrative"));
  ok(narr.length > 0, "generateNarrative is located");
  ok(/aiModelProvider\.chat\(/.test(narr),
    "it reaches the model only through the budget-governed chokepoint");
  ok(/tenantId/.test(narr),
    "…passing the tenant, without which no budget could be applied");
  ok(!/messages\.create/.test(rg) && !/new Anthropic\(/.test(rg),
    "no direct SDK call remains in the file to bypass it");
  ok(!/@anthropic-ai\/sdk/.test(rg),
    "…and the SDK is not imported, so one cannot be added by accident");
  ok(/generateTemplateNarrative\(/.test(narr),
    "an over-budget or denied call falls back to the deterministic template rather than failing the report");
}

console.log("\n=== the executive security brief likewise ===");
{
  const i = rt.indexOf('app.get("/api/security-brief"');
  ok(i > 0, "the security-brief handler is located");
  const brief = rt.slice(i, i + 6000);
  ok(/aiModelProvider\.chat\(/.test(brief),
    "it reaches the model only through the budget-governed chokepoint");
  ok(/tenantId/.test(brief), "…passing the tenant");
  ok(!/messages\.create/.test(brief),
    "no direct messages.create remains — this was the anchor the old version of this test required");
  ok(!/@anthropic-ai\/sdk/.test(brief),
    "…and no dynamic SDK import, which was how it reached the platform key");
  ok(!/claude-haiku-4-5-20251001/.test(brief),
    "…nor a hard-coded model id, which the tenant's configuration could not override");
  ok(/if \(!narrative\)/.test(brief),
    "an over-budget or denied call falls back to the deterministic summary");
}

console.log("\n=== no callsite anywhere quietly re-opens a direct path ===");
{
  // The budget and the ACLs are both enforced at the provider. A file that
  // imports the SDK directly is outside both, which is the shape of every
  // finding this gate now exists for.
  const offenders: string[] = [];
  for (const f of ["server/reportGenerator.ts", "server/routes.ts", "server/reportScheduler.ts"]) {
    if (/@anthropic-ai\/sdk/.test(strip(read(f)))) offenders.push(f);
  }
  ok(offenders.length === 0,
    `neither report nor brief code imports the Anthropic SDK directly${offenders.length ? ` — ${offenders.join(", ")}` : ""}`);
}

console.log(`\n=== ai-budget-gating: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); failures.forEach((f) => console.log(`  • ${f}`)); process.exit(1); }
console.log("Both executive AI callsites reach a model only through the governed, budget-counted chokepoint.");
process.exit(0);

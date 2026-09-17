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
import { readRouteSource } from "./_route-source";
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
const rt = strip(readRouteSource());
const provider = strip(read("server/aiModelProvider.ts"));

// Slice a class member by its declaration, bounded by the NEXT member.
//
// This block used to take a fixed 9000 characters from `async chat(` and look
// for `recordUsage(options.tenantId` inside it. Two things were wrong with that,
// and only the second one was visible when it finally went red:
//
//   1. It OVER-reached. `chat()` runs 826–1000; the recordUsage it was matching
//      lives at 1125, inside `chatWithModel` — a different method. The assertion
//      "chat() records what it consumed" was being satisfied by code chat() does
//      not run. It passed for the wrong reason.
//   2. It was 103 characters from breaking. The real distance was 8,897 of the
//      9,000 allowed, so the next few lines added anywhere earlier in the method
//      pushed it out and the gate reported a budget hole in code that has none.
//      (2.1209.0 added them. It stayed invisible for six releases because
//      `http-integration` was aborting further up.)
//
// Both are the same root cause: a character count is not a scope. The real
// shape is a DELEGATION — chat() gates, then calls this.invokeOnce(), and
// invokeOnce() is where the response, and therefore the token count, exists:
//
//   chat() 826  →  isOverBudget() 884  →  this.invokeOnce() 914
//   invokeOnce() 710  →  recordUsage() 756, 785
//
// So each half is asserted where it actually lives, and the delegation between
// them is asserted too — which is stronger than the old window, because a
// future chat() that stopped going through invokeOnce would now fail here
// instead of silently matching some other method's accounting.
function member(src: string, decl: string): string {
  const start = src.indexOf(decl);
  if (start < 0) return "";
  const rest = src.slice(start + 1);
  const end = rest.search(/\n  (?:async |private |public |protected |static )*[A-Za-z_][A-Za-z0-9_]*\s*[(<]/);
  return end >= 0 ? src.slice(start, start + 1 + end) : src.slice(start);
}

console.log("\n=== the chokepoint both callsites now rely on is budget-governed ===");
{
  const chat = member(provider, "async chat(");
  const invokeOnce = member(provider, "private async invokeOnce(");
  ok(chat.length > 0, "aiModelProvider.chat is located");
  ok(invokeOnce.length > 0, "…and invokeOnce, the helper it calls the model through, is located");
  ok(!chat.includes("private async invokeOnce("),
    "…and the chat() slice stops at its own end rather than running into the next method");

  ok(/isOverBudget\(options\.tenantId\)/.test(chat),
    "chat() refuses when the tenant is over its budget");
  ok(/this\.invokeOnce\(/.test(chat),
    "…and reaches the model only through invokeOnce, where the response — and so the token count — exists");
  ok(/recordUsage\(options\.tenantId/.test(invokeOnce),
    "…and records what a completed call consumed");

  const overIdx = chat.indexOf("isOverBudget(options.tenantId)");
  const callIdx = chat.indexOf("this.invokeOnce(");
  ok(overIdx >= 0 && callIdx > overIdx, "…in that order: gate, then call, then record");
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

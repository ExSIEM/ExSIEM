/**
 * The Detection Rules page says that nothing evaluates what it stores.
 *
 * WHAT WAS WRONG. server/routes.ts (seedDefaultDetectionRules) says it
 * itself: detection_rules is a content/authoring table. The realtime pipeline
 * compiles correlation_rules, endpoint pre-detection uses
 * agent_detection_rules, and the only other reader is a stateless test-match
 * route. autoCreateOffense is stored and never acted on. Yet every tenant was
 * seeded with six ENABLED rows with severities, and the page
 * (client/src/pages/detection-rules.tsx) showed them under "Active Rules" with
 * no word that they examine no event. An operator reading that page
 * reasonably concluded the platform was detecting those six things.
 *
 * WHAT THIS PINS. The page carries a prominent banner stating that these
 * rules are not evaluated by the pipeline and linking to Correlation Rules;
 * the seeder marks the six samples disabled (a disabled rule makes no claim)
 * and names them samples; the navigation description says the same; and the
 * README's row for the page says it. No DB: these are source pins over the
 * page, the seeder and the navigation entry.
 *
 * Run: npx tsx tests/detection-rules-page-says-nothing-runs-them.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the page says so, above the fold, and points at the rules that do run ===");
{
  const page = read("client/src/pages/detection-rules.tsx");
  const bannerAt = page.indexOf('data-testid="banner-detection-rules-not-evaluated"');
  const statsAt = page.indexOf('Total Rules');
  ok(bannerAt > 0, "the page carries the banner");
  ok(bannerAt > 0 && statsAt > bannerAt, "…above the stat tiles, not under the list");
  ok(/not evaluated by the detection pipeline/.test(page), "…stating that these rules are not evaluated by the detection pipeline");
  ok(/href="\/correlation-rules"/.test(page.slice(bannerAt, bannerAt + 1500)), "…and linking to Correlation Rules, where live detection is authored");
  ok(/Auto-create offense[^<]*not acted on|autoCreateOffense[^<]{0,200}not acted on|is stored and never acted on/.test(page),
    "…and the Auto-create offense switch says it is stored and never acted on");
}

console.log("\n=== 2. the seeded samples make no claim: disabled, and named as samples ===");
{
  const routes = read("server/routes.ts");
  const seedAt = routes.indexOf("async function seedDefaultDetectionRules(");
  const seedSrc = seedAt >= 0 ? routes.slice(seedAt, seedAt + 900) : "";
  ok(seedAt >= 0, "seedDefaultDetectionRules exists in server/routes.ts");
  ok(/isEnabled: false/.test(seedSrc) && !/isEnabled: true/.test(seedSrc), "the seeder inserts the six samples DISABLED");
  const listAt = routes.indexOf("const DEFAULT_DETECTION_RULES = [");
  const listSrc = listAt >= 0 ? routes.slice(listAt, routes.indexOf("] as const;", listAt)) : "";
  const names = [...listSrc.matchAll(/name: "([^"]+)"/g)].map((m) => m[1]);
  ok(names.length === 6, `six samples are seeded  [${names.length}]`);
  ok(names.every((n) => /^\[Sample\] /.test(n)), `…and every one is named as a sample  [${names[0]}]`);
}

console.log("\n=== 3. the navigation entry and the README say the same ===");
{
  const nav = read("client/src/lib/navigation.ts");
  const at = nav.indexOf('href: "/detection-rules"');
  const entry = at >= 0 ? nav.slice(at, at + 400) : "";
  ok(/description: "Drafts and templates — not evaluated by the pipeline; open one in the rule builder \(Correlation Rules\) to make it live"/.test(entry),
    "the navigation description says these are drafts nothing evaluates, and where they become live");
  const readme = read("README.md");
  ok(/\| \*\*Detection Rules\*\* \(`\/detection-rules`\) \| \*\*Drafts and templates that no engine evaluates — each one opens in the live rule builder\.\*\*/.test(readme),
    "README's Detection Rules row leads with the fact");

  // ── 4. Nothing on the page ends in a rule that does not run ────────────────
  // Saying "this does nothing" in a banner was honest and still left a Create
  // button that made another row that does nothing, and an enable switch that
  // flipped a flag no engine reads. Now the page's actions lead to live rules.
  console.log("\n=== 4. the page's actions lead to rules that run ===");
  const page = read("client/src/pages/detection-rules.tsx");
  ok(/setLocation\("\/correlation-rules\?new=1"\)/.test(page) && /Create a live rule/.test(page) && !/>\s*Create Rule\s*</.test(page.slice(page.indexOf("<PageContainer"), page.indexOf("banner-detection-rules-not-evaluated"))),
    "the main button opens the live rule editor instead of creating another draft");
  ok(/button-use-in-rule-builder-/.test(page) && /draftFromDetectionRule\(rule\)/.test(page) && /setLocation\("\/correlation-rules\?draft=1"\)/.test(page),
    "every row can be opened in the rule builder as a draft");
  ok(!/toggleMutation/.test(page) && !/apiJson\(`\/api\/detection-rules\/\$\{id\}`, "PATCH", \{ isEnabled \}\)/.test(page),
    "the list has no enable switch for a flag nothing reads");
  const cr = read("client/src/pages/correlation-rules.tsx");
  ok(/q\.get\("draft"\) !== "1"/.test(cr) && /RULE_DRAFT_STORAGE_KEY/.test(cr) && /panel-rule-draft-notes/.test(cr), "the rule editor opens the draft it is handed, with what needs review");
}

console.log(`\n=== detection-rules-page-says-nothing-runs-them: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }

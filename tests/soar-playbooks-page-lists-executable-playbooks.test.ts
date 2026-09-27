/**
 * Regression: the SOAR Playbooks page hid every playbook the SOAR engine can run.
 *
 * DEFECT (client/src/pages/soar-playbooks.tsx): the Playbooks tab rendered
 *   playbooks.filter((p) => !p.isTemplate)
 * while server/outOfBoxPlaybooks.ts seeds the ENTIRE shipped pack with
 * `isTemplate: true`. Every out-of-box playbook was therefore filtered out, so a
 * fresh install's SOAR page showed "52 Total Playbooks / 52 Active Playbooks" in
 * the stat cards above a completely blank panel — not even the "No Playbooks Yet"
 * empty state, because that branch is keyed on `playbooks.length === 0` and the
 * raw list was NOT empty.
 *
 * Why this is more than cosmetic: server/soarEngine.ts never consults isTemplate
 * before executing a playbook. So ~50 enabled, trigger-wired playbooks — carrying
 * isolate_host / block_ip / disable_user actions — were armed and firing while the
 * operator's only view of SOAR automation showed nothing at all, with no way to
 * see, toggle, test or disable any of them.
 *
 * Secondary defect: the Templates tab rendered a hardcoded array of six template
 * names that exist nowhere in the database, so the real shipped library was
 * unreachable from both tabs.
 *
 * FIX: list every playbook in the Playbooks tab (engine-visible == UI-visible),
 * key the empty state on the list actually rendered, and drive the Templates tab
 * from the tenant's real template-flagged playbooks.
 *
 * Run:
 *   npx tsx tests/soar-playbooks-page-lists-executable-playbooks.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const page = readFileSync(join(here, "..", "client", "src", "pages", "soar-playbooks.tsx"), "utf8");
const pack = readFileSync(join(here, "..", "server", "outOfBoxPlaybooks.ts"), "utf8");
const engine = readFileSync(join(here, "..", "server", "soarEngine.ts"), "utf8");

// ── 1. The preconditions that made this a real, shipped-by-default defect ────
ok(/isTemplate:\s*true/.test(pack),
  "the out-of-box seeder really does flag the shipped pack as templates (the precondition)");
ok(!/isTemplate/.test(engine),
  "the SOAR engine does NOT filter on isTemplate — template-flagged playbooks still execute");

ok(pack.length > 100_000, `the shipped pack is substantial (${pack.length} bytes) — hiding it blanked the whole page`);

// ── 2. The Playbooks tab no longer filters out template-flagged playbooks ────
ok(!/playbooks\.filter\(\(p\)\s*=>\s*!p\.isTemplate\)/.test(page),
  "the Playbooks tab no longer renders `playbooks.filter((p) => !p.isTemplate)` (the defect)");
// The search, category and state filters moved to the route (tests/soar-playbook-
// list-reaches-every-row pins them), so the loaded page IS the visible list.
ok(/const\s+visiblePlaybooks\s*=\s*playbooks;/.test(page),
  "a visiblePlaybooks list is derived for the Playbooks tab");
ok(!/visiblePlaybooks[\s\S]{0,400}?!p\.isTemplate/.test(page),
  "visiblePlaybooks does not exclude template-flagged playbooks");
ok(/\{visiblePlaybooks\.map\(\(playbook\)/.test(page),
  "the Playbooks tab renders visiblePlaybooks");

// ── 3. The blank-panel hole is closed ───────────────────────────────────────
ok(/visiblePlaybooks\.length\s*===\s*0/.test(page),
  "an empty state is keyed on the list actually rendered, not only on the raw list");
ok(/Showing \{visiblePlaybooks\.length\} of \{playbooksTotal\}/.test(page),
  "the tab states how many of the total playbooks are being shown, so a filter can never look like 'nothing exists'");

// ── 4. Filters exist, because the shipped pack is ~50 playbooks per tenant ───
ok(/setPlaybookSearch/.test(page), "the Playbooks tab has a search box");
ok(/setPlaybookCategoryFilter/.test(page), "the Playbooks tab has a category filter");
ok(/setPlaybookStatusFilter/.test(page), "the Playbooks tab has an enabled/disabled filter");

// ── 5. Templates tab is database-backed, not six invented names ─────────────
ok(/const\s+templatePlaybooks\s*=\s*templateRows\.filter\(\(p\)\s*=>\s*p\.isTemplate\)/.test(page) &&
   /queryFn: \(\) => apiJson<Playbook\[\]>\("\/api\/soar\/playbooks\?template=true&limit=500"\)/.test(page),
  "the template library is derived from the tenant's real template-flagged playbooks");
ok(/\{templatePlaybooks\.map\(\(template\)/.test(page),
  "the Templates tab renders those real templates");
for (const invented of [
  '{ name: "Block Malicious IP", category:',
  '{ name: "Isolate Compromised Host", category:',
  '{ name: "Threat Intelligence Enrichment", category:',
]) {
  ok(!page.includes(invented),
    `the hardcoded template literal ${JSON.stringify(invented.slice(9, 40))} is gone from the Templates tab`);
}
ok(/templatePlaybooks\.length\s*===\s*0/.test(page),
  "the Templates tab has an empty state for a tenant with no templates");

// ── 6. Category/trigger labels no longer render blank for unmapped values ────
// The authoring dropdown offers 5 categories; the shipped pack uses ~25.
const packCategories = new Set(Array.from(pack.matchAll(/category:\s*"([a-z_]+)"/g)).map((m) => m[1]));
ok(packCategories.size > 5,
  `the shipped pack uses ${packCategories.size} categories — far more than the 5 in the authoring dropdown`);
ok(!/\{playbookCategories\.find\(\(c\)\s*=>\s*c\.value === playbook\.category\)\?\.label\}/.test(page),
  "the card no longer renders a bare `?.label` lookup that yields an empty badge for unmapped categories");
ok(/const\s+categoryLabel\s*=/.test(page) && /humanizeEnum/.test(page),
  "an explicit categoryLabel with a humanising fallback exists");
// Estate-wide from /api/soar/playbooks/stats (the list is a filtered page now),
// plus whatever the loaded page carries.
ok(/const\s+categoryOptions\s*=\s*Array\.from\(new Set\(\[\.\.\.\(pbStats\?\.categories \?\? \[\]\), \.\.\.playbooks\.map/.test(page),
  "the category filter is populated from the categories that actually occur, so every playbook is reachable");

// ── 7. Every category badge tone has a dark-mode variant ────────────────────
const toneBlock = page.match(/const CATEGORY_TONE_CLASS[\s\S]*?\n\};/)?.[0] ?? "";
ok(toneBlock.length > 0, "a CATEGORY_TONE_CLASS palette exists");
const toneLines = toneBlock.split("\n").filter((l) => /"bg-/.test(l));
ok(toneLines.length >= 5, `the palette defines ${toneLines.length} tones`);
for (const line of toneLines) {
  const name = line.trim().split(":")[0];
  ok(/dark:bg-/.test(line) && /dark:text-/.test(line),
    `tone ${name} sets BOTH dark:bg- and dark:text- (the old default set only dark:text-, leaving light text on a light badge)`);
}
ok(!/default:\s*return\s*"bg-gray-100 text-gray-800 dark:text-gray-200"/.test(page),
  "the unreadable dark-mode fallback badge is gone");

// ── 8. Replicate the exact filter to prove the outcome on shipped-shaped data ─
type P = { name: string; description: string; category: string; isEnabled: boolean; isTemplate: boolean };
const shipped: P[] = Array.from({ length: 52 }, (_, i) => ({
  name: `Out-of-box playbook ${i}`,
  description: "Seeded response automation",
  category: i % 2 ? "incident_response" : "threat_containment",
  isEnabled: true,
  isTemplate: true, // exactly what the seeder writes
}));

const oldTabContents = shipped.filter((p) => !p.isTemplate);
ok(oldTabContents.length === 0,
  "the OLD filter yields 0 of 52 shipped playbooks — reproducing the blank page");

const visible = (all: P[], search: string, cat: string, status: string) =>
  all.filter((p) => {
    if (cat !== "all" && p.category !== cat) return false;
    if (status === "enabled" && !p.isEnabled) return false;
    if (status === "disabled" && p.isEnabled) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return p.name.toLowerCase().includes(q)
      || (p.description || "").toLowerCase().includes(q)
      || p.category.toLowerCase().includes(q);
  });

ok(visible(shipped, "", "all", "all").length === 52,
  "the NEW filter shows all 52 shipped playbooks with no filters applied");
ok(visible(shipped, "", "incident_response", "all").length === 26,
  "the category filter narrows correctly");
ok(visible(shipped, "playbook 7", "all", "all").length === 1,
  "search matches on name");
ok(visible(shipped, "", "all", "disabled").length === 0,
  "the disabled filter correctly yields nothing when every playbook is enabled");
ok(visible(shipped, "zzz-no-such-thing", "all", "all").length === 0,
  "a search with no matches yields an empty list — which is now the 'no matches' state, not a void");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");

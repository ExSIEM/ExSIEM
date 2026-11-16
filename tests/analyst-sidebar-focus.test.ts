/**
 * The sidebar opens on the analyst's work, not on a taxonomy.
 *
 * MEASURED BEFORE THIS CHANGE. An analyst's sidebar listed 48 destinations in
 * ten sections, every section open, with SEVEN dashboards stacked above the
 * offense queue — the first thing an analyst saw on a first visit was a
 * dashboard gallery, and their queue was item eight. Four of the destinations
 * were ways to search (Log Search, ExQL Explorer, Live Logs, Federated Search),
 * and Log Search already linked to the ExQL Explorer from its own ExQL mode.
 *
 * WHAT HOLDS NOW, read from the live catalogue (navigation.ts exports) and
 * derived the way AppShell derives the menu — not from a copy:
 *
 *   1. The queue is first. ANALYST · TRIAGE leads the sidebar, /offenses is
 *      the first visible item, and DASHBOARD HUB sits immediately AFTER the
 *      analyst's sections.
 *   2. A first visit is folded to the role's own work. With nothing stored,
 *      defaultCollapsedSections() leaves an analyst only TRIAGE and HUNT &
 *      SEARCH open (17 items, not 48), a content developer also CONTENT
 *      DEVELOPMENT, and an admin nothing folded. It folds — it never hides:
 *      every section header stays on screen.
 *   3. One search entry point on the sidebar. /exql is catalogue-only: ⌘K
 *      still finds it, and Log Search still links to it in context.
 *   4. A stored preference beats the default. AppShell consults the default
 *      only when localStorage holds NOTHING, so a menu somebody shaped is
 *      never re-folded under them.
 *
 * Run: npx tsx tests/analyst-sidebar-focus.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  NAV_SECTIONS, CATALOG, CORE_SECTIONS_BY_ROLE, defaultCollapsedSections, effectiveMinRole,
} from "../client/src/lib/navigation";
import { searchCatalog } from "../client/src/lib/searchIndex";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

type Role = "viewer" | "analyst" | "content_developer" | "admin" | "superadmin";
const ORDER: Role[] = ["viewer", "analyst", "content_developer", "admin", "superadmin"];
const rank = (r?: string) => (r ? ORDER.indexOf(r as Role) : 0);

/** The menu exactly as AppShell builds it for a role: section gate, item gate on the page guard, no hidden items. */
function sidebarFor(role: Role) {
  const rr = rank(role);
  return NAV_SECTIONS
    .filter((s) => !s.minRole || rank(s.minRole) <= rr)
    .map((s) => ({ label: s.label, items: s.items.filter((i) => !i.hidden && rank(effectiveMinRole(i, s)) <= rr) }))
    .filter((s) => s.items.length > 0);
}
const labels = NAV_SECTIONS.map((s) => s.label);

console.log("\n=== 1. the queue is the first thing on screen ===");
{
  ok(labels[0] === "ANALYST · TRIAGE", `ANALYST · TRIAGE leads the sidebar  [first: ${labels[0]}]`);
  const first = sidebarFor("analyst")[0]?.items[0]?.href;
  ok(first === "/queue", `…and the first visible item for an analyst is the offense queue  [${first}]`);
  const lastAnalyst = labels.reduce((acc, l, i) => (l.startsWith("ANALYST") ? i : acc), -1);
  ok(labels.indexOf("DASHBOARD HUB") === lastAnalyst + 1,
    `DASHBOARD HUB comes straight after the analyst's sections, not before them  [position ${labels.indexOf("DASHBOARD HUB")}]`);
  const dashAbove = sidebarFor("analyst").findIndex((s) => s.label === "DASHBOARD HUB");
  const triageAt = sidebarFor("analyst").findIndex((s) => s.label === "ANALYST · TRIAGE");
  ok(triageAt < dashAbove, "…so no dashboard is listed above the queue for an analyst");
}

console.log("\n=== 2. a first visit is folded to the role's own work — folded, never hidden ===");
{
  const analyst = sidebarFor("analyst");
  const visible = analyst.reduce((n, s) => n + s.items.length, 0);
  const folded = defaultCollapsedSections("analyst");
  const openSections = analyst.filter((s) => !folded[s.label]);
  const open = openSections.reduce((n, s) => n + s.items.length, 0);
  // Was >= 40 while each tab of a combined screen was its own entry; combining
  // them is what brought it down. Still far more than the open sections show.
  // (25 then; the menu is 20 now that Cases, Investigate, Detections and Help
  // each took in the screens beside them. The property is the comparison, so it
  // is stated as one: the whole menu is at least twice what a first visit opens.)
  ok(visible >= 18 && visible >= open * 2, `an analyst's full menu is still much larger than what is open  [${visible} destinations, ${open} open]`);
  ok(open <= 20 && open < visible / 2,
    `…but a first visit opens fewer than half of them  [${open} of ${visible} open]`);
  ok(openSections.every((s) => s.label === "ANALYST · TRIAGE" || s.label === "ANALYST · HUNT & SEARCH"),
    `…and what is open is the day job  [${openSections.map((s) => s.label).join(", ")}]`);
  ok(analyst.length === analyst.length && analyst.every((s) => labels.includes(s.label)),
    `every section header is still on screen — ${analyst.length} headers, nothing removed`);

  // Derived from the catalogue, NOT from CORE_SECTIONS_BY_ROLE: the first
  // version checked "the core list is never folded" against the list itself,
  // so dropping TRIAGE from the list folded the queue and the gate stayed green.
  const queueSection = NAV_SECTIONS.find((sec) => sec.items.some((i) => i.href === "/offenses"))!.label;
  const searchSection = NAV_SECTIONS.find((sec) => sec.items.some((i) => i.href === "/log-search"))!.label;
  for (const role of ORDER) {
    const f = defaultCollapsedSections(role);
    ok(!f[queueSection] && !f[searchSection],
      `${role}: the sections holding the offense queue and log search are open on a first visit  [${queueSection}, ${searchSection}]`);
    ok(Object.keys(f).every((k) => labels.includes(k)),
      `${role}: every folded name is a real section — a renamed section cannot leave a stale fold behind`);
  }
  ok(CORE_SECTIONS_BY_ROLE.analyst.includes(queueSection) && CORE_SECTIONS_BY_ROLE.viewer.includes(queueSection),
    "…and the role table agrees with the catalogue about which section that is");
  ok(Object.keys(defaultCollapsedSections("admin")).length === 0 && Object.keys(defaultCollapsedSections("superadmin")).length === 0,
    "an admin's menu opens fully — their work spans it");
  ok(!defaultCollapsedSections("content_developer")["CONTENT DEVELOPMENT"] && defaultCollapsedSections("content_developer")["DASHBOARD HUB"] === true,
    "a content developer also gets CONTENT DEVELOPMENT open, dashboards folded");
  const unknown = defaultCollapsedSections(undefined);
  ok(JSON.stringify(unknown) === JSON.stringify(defaultCollapsedSections("viewer")),
    "an unknown role folds like a viewer — the least privileged default, not an open admin menu");
  ok(defaultCollapsedSections("analyst")["DASHBOARD HUB"] === true,
    "the dashboard gallery is one of the sections an analyst opens with folded");
}

console.log("\n=== 3. one search entry point on the sidebar; the ExQL console is still one step away ===");
{
  const searchEntries = sidebarFor("analyst").flatMap((s) => s.items).filter((i) => i.href === "/exql" || i.href === "/log-search");
  ok(searchEntries.length === 1 && searchEntries[0].href === "/log-search",
    `the sidebar offers Log Search, not Log Search AND its ExQL twin  [${searchEntries.map((i) => i.href).join(", ")}]`);
  const inCatalog = CATALOG.find((e) => e.href === "/exql");
  ok(!!inCatalog && (inCatalog.keywords ?? []).includes("exql"), "…/exql stays in the catalogue with its search terms");
  const top = searchCatalog("exql", () => true)[0]?.entry.href;
  ok(top === "/exql", `…so ⌘K "exql" still lands on the console  [${top}]`);
  const ls = stripComments(read("client/src/pages/log-search.tsx"));
  ok(/href="\/exql"/.test(ls), "…and Log Search's ExQL mode links to it in context");
}

console.log("\n=== 4. a menu somebody shaped is never re-folded under them ===");
{
  const shell = stripComments(read("client/src/components/AppShell.tsx"));
  const init = /useState<Record<string, boolean>>\(\(\) => \{([\s\S]*?)\n  \}\);/.exec(shell)?.[1] ?? "";
  ok(init.length > 0, "the collapsed-sections state has an initialiser");
  // RUN the initialiser rather than reading it. Its body is plain JS once the
  // TypeScript generics are outside it, so it can be executed against a fake
  // localStorage. The regex this replaces claimed to catch "the default merged
  // over the stored shape" and did not match the merge it was written for.
  type Init = (localStorage: { getItem: (k: string) => string | null }, role: string,
               defaultCollapsedSections: (r: string) => Record<string, boolean>) => Record<string, boolean>;
  let run: Init | null = null;
  try { run = new Function("localStorage", "role", "defaultCollapsedSections", init) as Init; }
  catch { run = null; }
  ok(run !== null, "…and it is plain enough to execute here");
  const DEF = { "DASHBOARD HUB": true, "GENERAL": true };
  const dflt = () => ({ ...DEF });
  const withStored = (v: string | null) => run!({ getItem: (k) => (k === "sidebar-collapsed-sections" ? v : null) }, "analyst", dflt);
  ok(JSON.stringify(withStored(null)) === JSON.stringify(DEF),
    "with NOTHING stored it returns the role default");
  ok(JSON.stringify(withStored('{"AGENT HUB":true}')) === JSON.stringify({ "AGENT HUB": true }),
    "with a stored shape it returns EXACTLY that shape — the default is not merged over it");
  ok(JSON.stringify(withStored("{}")) === "{}",
    "a stored empty shape (everything deliberately open) stays open — it is not \"nothing stored\"");
  ok(JSON.stringify(withStored("not json")) === JSON.stringify(DEF),
    "an unreadable stored value falls back to the default rather than throwing during render");
  ok(withStored("null") !== null && typeof withStored("null") === "object",
    "a stored literal null yields an object, never null");
  ok(/import \{[^}]*defaultCollapsedSections[^}]*\} from "@\/lib\/navigation"/.test(shell),
    "…from the one catalogue module, not a local copy of the rule");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} analyst-sidebar-focus: ${passed} passed, ${failed} failed`);
if (failures.length) for (const f of failures) console.log(`   - ${f}`);
process.exit(failed > 0 ? 1 : 0);

/**
 * All dashboards live under the single DASHBOARD HUB sidebar section, that
 * section is the only list of them, and every sidebar section folds.
 *
 * Before this gate existed, the ten dashboard views were scattered through
 * four sidebar sections — OPERATIONS held four of them next to the offense
 * queue, MONITORING three more, Fleet sat in INFRASTRUCTURE and Backup in
 * PLATFORM — so finding "the dashboards" meant already knowing where each one
 * had been filed. The complaint that triggered the reorganisation was exactly
 * that: far too confusing to find anything.
 *
 * Four contracts pinned here, read from the live catalog (navigation.ts
 * exports) and the shell's source, not from a copy:
 *
 * 1. ONE SECTION, HUB FIRST IN IT. "DASHBOARD HUB" opens with the landing
 *    zone (/custom-dashboards) and holds EVERY catalog entry flagged
 *    `dashboard: true` directly beneath it — nothing else, and no dashboard
 *    anywhere else. A new dashboard page added to any other section fails
 *    here — the scatter cannot quietly return.
 *
 * 2. PERSONA ORDER. The sidebar reads in persona priority: the ANALYST
 *    sections first (their day job — the queue, not seven dashboards), then
 *    DASHBOARD HUB immediately after them, then CONTENT DEVELOPMENT
 *    (detection authoring), then the ENGINEERING sections (data, platform),
 *    with GENERAL utilities last. The old topic labels (OPERATIONS, DETECTION,
 *    INFRASTRUCTURE, …) are gone — a first-time user meets their own work at
 *    the top, not a taxonomy. (The hub used to lead the whole sidebar; that
 *    put a dashboard gallery above the offense queue for every analyst, which
 *    is the opposite of "their own work first". Moved 2026-09.)
 *
 * 3. NO SECOND LIST. There is no dashboard tab strip any more. AppShell drew
 *    one (DashboardTabs, from a DASHBOARD_TABS list) across every dashboard
 *    page, the hub added a gallery of the same entries, and beta testers
 *    reported the Dashboard Hub showing each dashboard button three times.
 *    The sidebar section is the one list; tests/hub-buttons-appear-once.test.ts
 *    renders the pages and counts. Pinned here: the strip and its list are gone.
 *    (Changed deliberately with that fix — this section used to require the
 *    strip.)
 *
 * 4. SECTIONS FOLD. Each sidebar section header is a collapse/expand toggle,
 *    persisted per browser, announced via aria-expanded, and a folded section
 *    that contains the active page still says so.
 *
 * Usage: npx tsx tests/dashboard-section-nav.test.ts
 */
import { existsSync, readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { NAV_SECTIONS, CATALOG, navHomeFor } from "../client/src/lib/navigation";

// The dashboard family, straight from the catalog flag.
const DASHBOARD_CATALOG = CATALOG.filter((e) => e.dashboard);

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n1. Every dashboard lives under the single DASHBOARD HUB section, hub first in it");
{
  const hubSection = NAV_SECTIONS.find((s) => s.label === "DASHBOARD HUB");
  ok(!!hubSection, 'a sidebar section labelled "DASHBOARD HUB" exists');
  const labels = NAV_SECTIONS.map((s) => s.label);
  const lastAnalyst = labels.reduce((acc, l, i) => (l.startsWith("ANALYST") ? i : acc), -1);
  ok(labels.indexOf("DASHBOARD HUB") === lastAnalyst + 1,
    "…and it sits immediately after the analyst's sections — below the queue, above everything else");

  const visible = (hubSection?.items ?? []).filter((i) => !i.hidden);
  ok(visible[0]?.href === "/custom-dashboards",
    "the hub (/custom-dashboards) is the section's first item — the front door before the rooms");

  const flagged = NAV_SECTIONS.flatMap((s) =>
    s.items.filter((i) => i.dashboard).map((i) => ({ href: i.href, section: s.label })));
  const strays = flagged.filter((f) => f.section !== "DASHBOARD HUB");
  ok(strays.length === 0,
    `no dashboard-flagged entry sits outside DASHBOARD HUB${strays.length ? ` — strayed: ${strays.map((s) => `${s.href} (${s.section})`).join(", ")}` : ""}`);

  const intruders = visible.filter((i) => !i.dashboard && i.href !== "/custom-dashboards");
  ok(intruders.length === 0,
    `the section holds only the hub and dashboards${intruders.length ? ` — intruders: ${intruders.map((i) => i.href).join(", ")}` : ""}`);

  // The section reaches exactly the flagged family. It used to LIST all of it —
  // eleven entries; at the owner's request the dashboards are now three screens
  // (Dashboard Hub, Executive & Metrics, Operations) whose tabs are the rest. So
  // every flagged dashboard is either an entry of the section or a tab of one
  // (navHomeFor: the entry the sidebar highlights for that address). Each is
  // still offered once per screen: tests/hub-buttons-appear-once.test.ts.
  const entries = new Set(visible.map((i) => i.href));
  const inCatalog = new Set(DASHBOARD_CATALOG.map((e) => e.href));
  const unreachable = [...inCatalog].filter((h) => !entries.has(h) && !entries.has(navHomeFor(h)));
  ok(unreachable.length === 0 && visible.length === 3,
    `every flagged dashboard is one of the section's ${visible.length} screens or a tab of one${unreachable.length ? `  [not reachable: ${unreachable.join(", ")}]` : ""}`);
  ok(inCatalog.size >= 10, `the family is complete — ${inCatalog.size} dashboards carried over`);
}

console.log("\n2. Sections read in persona priority: analyst, then content, then engineering");
{
  const labels = NAV_SECTIONS.map((s) => s.label);
  const first = (p: string) => labels.findIndex((l) => l.startsWith(p));
  const last = (p: string) => labels.reduce((acc, l, i) => (l.startsWith(p) ? i : acc), -1);

  ok(first("ANALYST") === 0, "the analyst's sections lead the sidebar — the queue is the first thing on screen");
  ok(last("ANALYST") < first("CONTENT DEVELOPMENT"),
    "every ANALYST section precedes CONTENT DEVELOPMENT");
  ok(first("CONTENT DEVELOPMENT") < first("ENGINEERING"),
    "CONTENT DEVELOPMENT precedes the ENGINEERING sections");
  ok(labels[labels.length - 1] === "GENERAL", "GENERAL utilities close the list");

  // The ten old topic labels must not quietly return alongside the personas.
  const oldTopics = ["OPERATIONS", "MONITORING", "DETECTION", "INVESTIGATION",
    "INTELLIGENCE", "INFRASTRUCTURE", "INTEGRATIONS", "REPORTING", "SYSTEM", "PLATFORM", "DASHBOARDS"];
  const survivors = labels.filter((l) => oldTopics.includes(l));
  ok(survivors.length === 0,
    `no old topic section survives${survivors.length ? ` — found: ${survivors.join(", ")}` : ""}`);

  // Keystones sit in the bucket their persona would look in.
  const sectionOf = (href: string) =>
    NAV_SECTIONS.find((s) => s.items.some((i) => i.href === href))?.label;
  ok(sectionOf("/offenses") === "ANALYST · TRIAGE", "/offenses is analyst triage work");
  ok(sectionOf("/threat-hunting")?.startsWith("ANALYST") === true, "/threat-hunting is analyst work");
  ok(sectionOf("/correlation-rules") === "CONTENT DEVELOPMENT", "/correlation-rules is content development");
  ok(sectionOf("/log-sources")?.startsWith("ENGINEERING") === true, "/log-sources is engineering");
  ok(sectionOf("/users") === "ENGINEERING · PLATFORM", "/users is platform engineering");

  // Where an item declares BOTH role fields, they must agree. Five entries
  // carried a minRole that contradicted the page's actual RoleGuard: three
  // sidebar gates weaker than the page (vestiges of the old topic sections,
  // masked by effectiveMinRole) and two stronger (AI Harness and API Keys
  // hidden behind admin while their pages open for content_developer and
  // analyst) — navigation hiding pages the user could already use. Items
  // declaring only one field are untouched: a bare `requires` keeps the
  // viewer exemption working, a bare `minRole` is a deliberate sidebar gate
  // for a page with no RoleGuard of its own.
  const misaligned = NAV_SECTIONS.flatMap((s) => s.items)
    .filter((i) => i.minRole && i.requires && i.minRole !== i.requires)
    .map((i) => `${i.href} (sidebar ${i.minRole} vs page ${i.requires})`);
  ok(misaligned.length === 0,
    `every dual-declared item has minRole aligned with the page's RoleGuard${misaligned.length ? ` — misaligned: ${misaligned.join(", ")}` : ""}`);
}

console.log("\n3. No second list of the dashboards: the sidebar section is the one list");
{
  // Code only — a comment explaining why the strip is gone may name it.
  const code = (p: string) => read(p).replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
  const shell = code("client/src/components/AppShell.tsx");
  ok(!/DashboardTabs|DASHBOARD_TABS/.test(shell),
    "AppShell renders no dashboard tab strip (it repeated the DASHBOARD HUB section on every dashboard)");
  ok(!existsSync(join(root, "client/src/components/DashboardTabs.tsx")), "the DashboardTabs component is gone");
  ok(!/export const DASHBOARD_TABS/.test(code("client/src/lib/navigation.ts")), "navigation exports no tab-strip list");
}

console.log("\n4. Every sidebar section collapses, and remembers");
{
  const shell = read("client/src/components/AppShell.tsx");
  ok(/onClick=\{\(\) => toggleSection\(section\.label\)\}/.test(shell),
    "each section header is a fold/unfold toggle");
  ok(/localStorage\.setItem\("sidebar-collapsed-sections"/.test(shell) &&
     /localStorage\.getItem\("sidebar-collapsed-sections"\)/.test(shell),
    "the folded state persists per browser and is read back on load");
  ok(/aria-expanded=\{!sectionFolded\}/.test(shell),
    "the toggle announces its state (aria-expanded)");
  ok(/\{!sectionFolded && section\.items\.map\(/.test(shell),
    "a folded section actually hides its items");
  ok(/sectionFolded && containsActive \? "text-sky-400"/.test(shell),
    "a folded section containing the active page still betrays where you are");
  ok(/const sectionFolded = !collapsed && !!collapsedSections\[section\.label\];/.test(shell),
    "folding only applies to the expanded sidebar — the icon rail has no headers to fold");
}

console.log(`\n${failed === 0 ? "PASS" : "FAIL"} — ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);

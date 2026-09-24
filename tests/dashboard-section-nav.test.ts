/**
 * All dashboards live under the single DASHBOARD HUB sidebar section, every
 * dashboard page carries the tab strip, and every sidebar section folds.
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
 * 3. TABS ON EVERY DASHBOARD. DASHBOARD_TABS is the hub plus DASHBOARD_CATALOG
 *    in catalog order, AppShell renders the strip shell-wide, and the strip
 *    gates each tab on the same effectiveRole contract as the sidebar (viewer
 *    exempt) and renders nothing off dashboard routes.
 *
 * 4. SECTIONS FOLD. Each sidebar section header is a collapse/expand toggle,
 *    persisted per browser, announced via aria-expanded, and a folded section
 *    that contains the active page still says so.
 *
 * Usage: npx tsx tests/dashboard-section-nav.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import {
  NAV_SECTIONS, DASHBOARD_CATALOG, DASHBOARD_TABS,
} from "../client/src/lib/navigation";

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

  // The set the section shows is exactly the set the hub gallery and the tab
  // strip render — one flag, three surfaces, no drift.
  const inSection = new Set(visible.filter((i) => i.dashboard).map((i) => i.href));
  const inCatalog = new Set(DASHBOARD_CATALOG.map((e) => e.href));
  ok(inSection.size === inCatalog.size && [...inCatalog].every((h) => inSection.has(h)),
    `the section and DASHBOARD_CATALOG agree (${inSection.size} dashboards)`);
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

console.log("\n3. The tab strip covers hub + every dashboard, shell-wide, role-gated");
{
  ok(DASHBOARD_TABS[0]?.href === "/custom-dashboards", "the hub is the first tab");
  const rest = DASHBOARD_TABS.slice(1).map((t) => t.href);
  ok(rest.length === DASHBOARD_CATALOG.length &&
     rest.every((h, i) => h === DASHBOARD_CATALOG[i].href),
    "the remaining tabs are DASHBOARD_CATALOG, in catalog order");

  const shell = read("client/src/components/AppShell.tsx");
  ok(/import \{ DashboardTabs \} from "@\/components\/DashboardTabs"/.test(shell) &&
     /<DashboardTabs \/>/.test(shell),
    "AppShell renders the strip once for every page (each dashboard need not remember to)");

  const tabs = read("client/src/components/DashboardTabs.tsx");
  ok(/DASHBOARD_TABS/.test(tabs), "the strip renders from DASHBOARD_TABS — no hand list");
  ok(/role !== "viewer" \? t\.effectiveRole : t\.minRole/.test(tabs),
    "tabs gate on effectiveRole with the viewer exemption — the sidebar's exact contract");
  ok(/if \(!tabs\.some\(\(t\) => isActive\(t\.href\)\)\) return null;/.test(tabs),
    "off dashboard routes the strip renders nothing");
  ok(/href === "\/custom-dashboards" && location === "\/dashboards"/.test(tabs),
    "the /dashboards alias route lights the hub tab");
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

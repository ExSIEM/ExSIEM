/**
 * Dashboards live in ONE sidebar section, with a tab strip across every
 * dashboard page.
 *
 * Before this gate existed, the ten dashboard views were scattered through
 * four sidebar sections — OPERATIONS held four of them next to the offense
 * queue, MONITORING three more, Fleet sat in INFRASTRUCTURE and Backup in
 * PLATFORM — so finding "the dashboards" meant already knowing where each one
 * had been filed. The complaint that triggered the reorganisation was exactly
 * that: far too confusing to find anything.
 *
 * Three contracts pinned here, all read from the live catalog (navigation.ts
 * exports), not from a copy of it:
 *
 * 1. ONE SECTION. Every catalog entry flagged `dashboard: true` sits in the
 *    "DASHBOARDS" sidebar section, that section contains nothing else, and no
 *    other section carries a dashboard. A new dashboard page added to any
 *    other section fails here — the scatter cannot quietly return.
 *
 * 2. THE HUB IS ITS OWN SECTION. "DASHBOARD HUB" holds the landing zone
 *    (/custom-dashboards) as its only visible item, directly above DASHBOARDS
 *    — the hub is the front door to the dashboards, not one more row lost in
 *    an operations list.
 *
 * 3. TABS ON EVERY DASHBOARD. DASHBOARD_TABS is the hub plus DASHBOARD_CATALOG
 *    in catalog order, AppShell renders the strip shell-wide, and the strip
 *    gates each tab on the same effectiveRole contract as the sidebar (viewer
 *    exempt) and renders nothing off dashboard routes.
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

console.log("\n1. Every dashboard lives in the single DASHBOARDS section");
{
  const dashboards = NAV_SECTIONS.find((s) => s.label === "DASHBOARDS");
  ok(!!dashboards, 'a sidebar section labelled "DASHBOARDS" exists');

  const flagged = NAV_SECTIONS.flatMap((s) =>
    s.items.filter((i) => i.dashboard).map((i) => ({ href: i.href, section: s.label })));
  const strays = flagged.filter((f) => f.section !== "DASHBOARDS");
  ok(strays.length === 0,
    `no dashboard-flagged entry sits outside DASHBOARDS${strays.length ? ` — strayed: ${strays.map((s) => `${s.href} (${s.section})`).join(", ")}` : ""}`);

  const nonDash = (dashboards?.items ?? []).filter((i) => !i.dashboard);
  ok(nonDash.length === 0,
    `DASHBOARDS holds only dashboards${nonDash.length ? ` — intruders: ${nonDash.map((i) => i.href).join(", ")}` : ""}`);

  // The set the section shows is exactly the set the hub gallery and the tab
  // strip render — one flag, three surfaces, no drift.
  const inSection = new Set((dashboards?.items ?? []).map((i) => i.href));
  const inCatalog = new Set(DASHBOARD_CATALOG.map((e) => e.href));
  ok(inSection.size === inCatalog.size && [...inCatalog].every((h) => inSection.has(h)),
    `the section and DASHBOARD_CATALOG agree (${inSection.size} dashboards)`);
  ok(inCatalog.size >= 10, `the family is complete — ${inCatalog.size} dashboards carried over`);
}

console.log("\n2. The Dashboard Hub is its own section, above the dashboards");
{
  const hubIdx = NAV_SECTIONS.findIndex((s) => s.label === "DASHBOARD HUB");
  const dashIdx = NAV_SECTIONS.findIndex((s) => s.label === "DASHBOARDS");
  ok(hubIdx >= 0, 'a sidebar section labelled "DASHBOARD HUB" exists');

  const hubVisible = (NAV_SECTIONS[hubIdx]?.items ?? []).filter((i) => !i.hidden);
  ok(hubVisible.length === 1 && hubVisible[0].href === "/custom-dashboards",
    "its only visible item is the hub itself (/custom-dashboards)");
  ok(hubIdx >= 0 && dashIdx === hubIdx + 1,
    "DASHBOARD HUB sits directly above DASHBOARDS — the front door before the rooms");

  // The old arrangement buried both the hub and half the dashboards inside
  // OPERATIONS; operations is operational work again.
  const ops = NAV_SECTIONS.find((s) => s.label === "OPERATIONS");
  ok(!!ops, "OPERATIONS is still its own section");
  ok((ops?.items ?? []).every((i) => !i.dashboard && i.href !== "/custom-dashboards"),
    "OPERATIONS carries no dashboards and not the hub");
  ok(!NAV_SECTIONS.some((s) => s.label === "MONITORING"),
    "the MONITORING remnant (three dashboards + one page) is gone, not left as a stub");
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

console.log(`\n${failed === 0 ? "PASS" : "FAIL"} — ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);

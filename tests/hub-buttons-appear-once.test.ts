/** ExSIEM — release regression test. */
/**
 * A section's pages are offered once per screen — never as the same button
 * two or three times over.
 *
 * Beta report (relayed by the project owner): "Agent hub and dashboard hub
 * double/triple up the same buttons 3 times." Reproduced on 8f383feb in a real
 * browser and here: on the Dashboard Hub every dashboard was a control three
 * times — the DASHBOARD HUB sidebar section, a tab strip AppShell drew across
 * every dashboard page (DashboardTabs), and the hub's "Built-in dashboards"
 * gallery — and on the Agent Hub every agent page twice (sidebar + an "Agent
 * pages" gallery). The Vulnerability Overview repeated its section the same
 * way. All three extra lists were rendered from the same catalog flags as the
 * sidebar on purpose ("one flag, three surfaces"), so they could never drift —
 * and so they could never not be on screen together.
 *
 * The sidebar is now the one list of a section's pages. This gate does not
 * look for the removed components by name; it RENDERS what a user gets and
 * counts:
 *
 *   · every page routed in App.tsx whose catalog entry belongs to a sidebar
 *     section (ground truth: App.tsx for route → module, navigation.ts for
 *     section membership) is rendered inside the real AppShell with
 *     react-dom/server,
 *   · as analyst, admin and superadmin,
 *   · with the sidebar in its first-visit shape for that role, with every
 *     section unfolded, and collapsed to the icon rail (the phone default),
 *   · and for each page of that page's own section, the controls that lead to
 *     it are counted: an <a href> to it, or a button / role="link" / role="tab"
 *     named after it ("Agents", "Open Agents").
 *
 * Two assertions per render, so the gate cannot pass by rendering nothing:
 *   1. no section page is offered by more than one control, and
 *   2. with the sidebar unfolded (or on the icon rail), every section page the
 *      role may open IS offered — exactly once.
 *
 * A page that cannot be server-rendered is reported by name and still has its
 * shell checked; it is not silently skipped.
 *
 * Run: npx tsx tests/hub-buttons-appear-once.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";

// The client compiles JSX against the automatic runtime under Vite; tsx uses
// the classic one, which needs React in scope. AppShell prints the build's
// version, which Vite defines at build time.
(globalThis as any).React = React;
(globalThis as any).__APP_VERSION__ = "test";

// Per-render browser storage: the sidebar reads its fold state from here.
let STORE: Record<string, string> = {};
(globalThis as any).localStorage = {
  getItem: (k: string) => (Object.hasOwn(STORE, k) ? STORE[k] : null),
  setItem: () => undefined,
  removeItem: () => undefined,
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const { NAV_SECTIONS, effectiveMinRole } = await import("../client/src/lib/navigation");
const { QueryClient, QueryClientProvider } = await import("@tanstack/react-query");
const { Router } = await import("wouter");
const { ThemeProvider } = await import("../client/src/contexts/ThemeContext");
const { TooltipProvider } = await import("../client/src/components/ui/tooltip");
const AppShell = (await import("../client/src/components/AppShell")).default;

// ── ground truth: which module renders which route (App.tsx) ────────────────
const app = readFileSync(join(ROOT, "client/src/App.tsx"), "utf8");
const moduleOf = new Map<string, string>();
for (const m of app.matchAll(/const (\w+)\s*=\s*lazyWithReload\(\(\) => import\("(?:@\/pages\/|\.\/pages\/)([\w-]+)"\)\)/g)) moduleOf.set(m[1], m[2]);
for (const m of app.matchAll(/^import (\w+) from "@\/pages\/([\w-]+)";/gm)) moduleOf.set(m[1], m[2]);
const routeModule = new Map<string, string>();
for (const m of app.matchAll(/<Route path="(\/[\w-]*)" component=\{(\w+)\} \/>/g)) {
  const mod = moduleOf.get(m[2]);
  if (mod) routeModule.set(m[1], mod);
}
ok(routeModule.size > 80, `App.tsx parsed: ${routeModule.size} routed pages`);

type Role = "analyst" | "admin" | "superadmin";
const ROLES: Role[] = ["analyst", "admin", "superadmin"];
const RANK: Record<string, number> = { viewer: 0, analyst: 1, content_developer: 2, admin: 3, superadmin: 4 };
const can = (role: Role, need?: string) => !need || RANK[role] >= RANK[need];

// The pages to render: every routed page a sidebar section lists, plus a
// hidden entry that is another address for one of them (/dashboards is the
// Dashboard Hub). Other hidden entries — the operations home, profile pages,
// wizards — belong to no section's navigation; their links are content.
const pages: { route: string; section: (typeof NAV_SECTIONS)[number] }[] = [];
for (const section of NAV_SECTIONS) {
  const listedModules = new Set(section.items.filter((i) => !i.hidden).map((i) => routeModule.get(i.href)));
  for (const item of section.items) {
    if (!routeModule.has(item.href)) continue;
    if (item.hidden && !listedModules.has(routeModule.get(item.href))) continue;
    pages.push({ route: item.href, section });
  }
}
ok(pages.length > 80, `${pages.length} section pages to render`);
ok(pages.some((p) => p.route === "/dashboards"), "the /dashboards alias of the Dashboard Hub is rendered too");

// ── render ──────────────────────────────────────────────────────────────────
const pageCache = new Map<string, any>();
async function pageComponent(route: string): Promise<any> {
  const mod = routeModule.get(route)!;
  if (!pageCache.has(mod)) pageCache.set(mod, (await import(`../client/src/pages/${mod}`)).default);
  return pageCache.get(mod);
}

function render(route: string, role: Role, Page: any | null): string {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false, queryFn: async () => null } } });
  qc.setQueryData(["/api/auth/user"], { id: "u-gate", email: "gate@example.test", role, effectiveRole: role });
  return renderToStaticMarkup(
    React.createElement(QueryClientProvider, { client: qc },
      React.createElement(ThemeProvider, null,
        React.createElement(TooltipProvider, null,
          React.createElement(Router, { ssrPath: route },
            React.createElement(AppShell, null, Page ? React.createElement(Page) : null))))));
}

// ── count ───────────────────────────────────────────────────────────────────
const decode = (s: string) => s.replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#x27;|&#39;/g, "'");
const attr = (attrs: string, name: string) => { const m = new RegExp(`\\s${name}="([^"]*)"`).exec(attrs); return m ? decode(m[1]) : undefined; };
const squash = (s: string) => s.toLowerCase().replace(/\s+/g, " ").trim();

interface Control { href?: string; name?: string }

/**
 * Every navigating control in a stretch of markup: an <a href>, or a button /
 * role="link" element (named by aria-label, title or its text). Disclosure
 * toggles (aria-expanded — the sidebar's own section headers, menus) and
 * in-page tabs (role="tab" without an href switch a panel, they go nowhere) are
 * not navigation and are left out.
 */
function controls(html: string): Control[] {
  const out: Control[] = [];
  for (const m of html.matchAll(/<(a|button|div|li|span|tr|td|section|article)\b([^>]*)>/g)) {
    const [whole, tag, attrs] = m;
    const role = attr(attrs, "role");
    const href = tag === "a" ? attr(attrs, "href") : undefined;
    if (href !== undefined) { out.push({ href: href.split(/[?#]/)[0] }); continue; }
    if (attr(attrs, "aria-expanded") !== undefined || role === "tab") continue;
    if (!(tag === "button" || role === "link" || role === "menuitem")) continue;
    let name = attr(attrs, "aria-label") ?? attr(attrs, "title");
    if (!name && tag === "button") {
      const close = html.indexOf("</button>", m.index! + whole.length);
      if (close > 0) name = decode(html.slice(m.index! + whole.length, close).replace(/<[^>]+>/g, " "));
    }
    out.push({ name: name ? squash(name) : undefined });
  }
  return out;
}

/** The sidebar (AppShell's first <nav>, matched to its own close) and everything else on screen. */
function splitSidebar(html: string): { sidebar: string; rest: string } {
  const start = html.indexOf("<nav");
  if (start < 0) return { sidebar: "", rest: html };
  let depth = 0;
  const re = /<nav\b|<\/nav>/g;
  re.lastIndex = start;
  for (let m = re.exec(html); m; m = re.exec(html)) {
    depth += m[0] === "</nav>" ? -1 : 1;
    if (depth === 0) {
      const end = m.index + m[0].length;
      return { sidebar: html.slice(start, end), rest: html.slice(0, start) + html.slice(end) };
    }
  }
  return { sidebar: html.slice(start), rest: html.slice(0, start) };
}

type Dest = { href: string; label: string; description?: string };
/**
 * Which section page a control leads to: its href, or — for a control with no
 * href — a name that IS the page's catalog entry: its label, "Open <label>",
 * or its label followed by its catalog description (a gallery card). A
 * contextual link ("Go to AI Models", the top bar's risk light) leads where
 * its href says and is counted by that, never by its wording.
 */
function destinationOf(c: Control, dests: Dest[]): string | undefined {
  if (c.href !== undefined) return dests.some((d) => d.href === c.href) ? c.href : undefined;
  if (!c.name) return undefined;
  for (const d of dests) {
    const label = squash(d.label);
    if (c.name === label || c.name === `open ${label}` || (d.description && c.name === squash(`${d.label} ${d.description}`))) return d.href;
  }
  return undefined;
}
const isCard = (c: Control, dests: Dest[]) =>
  !!c.name && c.href === undefined && dests.some((d) => c.name === `open ${squash(d.label)}` || (!!d.description && c.name === squash(`${d.label} ${d.description}`)));

function tally(html: string, dests: Dest[]): Map<string, number> {
  const counts = new Map<string, number>(dests.map((d) => [d.href, 0]));
  for (const c of controls(html)) {
    const d = destinationOf(c, dests);
    if (d !== undefined) counts.set(d, counts.get(d)! + 1);
  }
  return counts;
}

// What the sidebar shows this role: the AppShell contract (effectiveMinRole,
// viewer exempt — no viewer here), hidden items never.
const shownTo = (role: Role, section: (typeof NAV_SECTIONS)[number]) =>
  section.items.filter((i) => !i.hidden && (!section.minRole || can(role, section.minRole)) && can(role, effectiveMinRole(i, section)));

const STATES = {
  "first-visit": () => ({}),
  "all-open": () => ({ "sidebar-collapsed-sections": "{}", "sidebar-collapsed": "false" }),
  "icon-rail": () => ({ "sidebar-collapsed": "true" }),
} as const;

const unrendered = new Set<string>();
let renders = 0, worst = { n: 0, where: "" };
for (const { route, section } of pages) {
  let Page: any = null;
  try { Page = await pageComponent(route); } catch (e) { unrendered.add(`${route} (import: ${String(e).slice(0, 80)})`); }
  const dests: Dest[] = section.items.map((i) => ({ href: i.href, label: i.label, description: i.description }));
  for (const role of ROLES) {
    for (const [state, store] of Object.entries(STATES)) {
      STORE = store();
      let html: string;
      try { html = render(route, role, Page); }
      catch (e) { unrendered.add(`${route} (render: ${String(e).split("\n")[0].slice(0, 80)})`); html = render(route, role, null); }
      renders++;
      const where = `${route} as ${role}, sidebar ${state}`;
      const { sidebar, rest } = splitSidebar(html);
      const inSidebar = tally(sidebar, dests);
      const elsewhere = tally(rest, dests);
      for (const d of dests) {
        const n = inSidebar.get(d.href)! + elsewhere.get(d.href)!;
        if (n > worst.n) worst = { n, where: `${d.href} on ${where}` };
      }

      // 1. The sidebar offers each of the section's pages at most once — and,
      //    unfolded or on the icon rail, every one the role may open exactly once.
      const sbDupes = [...inSidebar].filter(([, n]) => n > 1);
      ok(sbDupes.length === 0, `${where}: the sidebar offers ${sbDupes.map(([h, n]) => `${h} ×${n}`).join(", ")}`);
      if (state !== "first-visit") {
        const missing = shownTo(role, section).filter((i) => inSidebar.get(i.href) !== 1).map((i) => i.href);
        ok(missing.length === 0, `${where}: the sidebar should offer ${missing.join(", ")} exactly once and does not`);
      }
      // 2. Nothing else on the screen re-lists the section: a tab strip, a
      //    gallery or a button row offering two or more of its pages.
      const listed = [...elsewhere].filter(([, n]) => n > 0).map(([h]) => h);
      ok(listed.length <= 1, `${where}: ${section.label} is listed again outside the sidebar — ${listed.join(", ")}`);
      // 3. …and no section page appears outside the sidebar as a card of its
      //    own catalog entry ("Open X", or X with its catalog description) —
      //    the sidebar's button over again, even when it is the only one.
      const cards = controls(rest).filter((c) => isCard(c, dests)).map((c) => c.name);
      ok(cards.length === 0, `${where}: catalog card(s) outside the sidebar — ${cards.join(" | ")}`);
    }
  }
}

console.log(`\n${pages.length} section pages × ${ROLES.length} roles × ${Object.keys(STATES).length} sidebar states = ${renders} renders`);
console.log(`most controls leading to one section page on one screen: ${worst.n}${worst.where ? ` (${worst.where})` : ""}`);
if (unrendered.size) {
  console.log(`\n${unrendered.size} page(s) could not be server-rendered; their shell was still counted:`);
  for (const u of unrendered) console.log(`  · ${u}`);
}
// The hubs the report named must have been rendered for real, not shell-only.
for (const hub of ["/custom-dashboards", "/agent-hub", "/vulnerability-overview", "/dashboard"]) {
  ok(![...unrendered].some((u) => u.startsWith(`${hub} `)), `${hub} was rendered with its page content (not shell-only)`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} hub-buttons-appear-once: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.slice(0, 40).forEach((f) => console.log(`  • ${f}`)); if (failures.length > 40) console.log(`  … and ${failures.length - 40} more`); }
process.exit(failed === 0 ? 0 : 1);

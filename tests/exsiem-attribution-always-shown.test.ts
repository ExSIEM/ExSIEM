/** ExSIEM — release regression test. */
/**
 * A tenant's rebrand cannot remove the ExSIEM mark from the signed-in console.
 *
 * WHAT WAS WRONG. Branding (/branding) let a tenant admin set a logo, a name,
 * colours and free-form custom CSS. The signed-in shell drew the tenant logo
 * INSTEAD of the ExSIEM shield and name — the only ExSIEM mark it had — and
 * injected the custom CSS on every page, where it could hide anything else.
 * The injected <style> was also never removed, so it outlived the shell and
 * applied to the sign-in page. The product owner asked for that ability to go:
 * co-branding stays (the tenant's logo, name and colours), the ExSIEM mark
 * stays with it.
 *
 * WHAT THIS GATE PROVES, without a browser (tests/exsiem-attribution-browser
 * .test.ts proves the rest in Chromium against a real server):
 *   1. RENDERED, ALWAYS. The real AppShell, server-rendered for every role,
 *      unbranded and branded (logo, name, custom CSS), sidebar expanded and
 *      collapsed: exactly one "Powered by ExSIEM" mark, inside the sidebar,
 *      named for assistive technology, its shield the bundled data URI (never
 *      the tenant's URL), its words present when expanded, pinned inline
 *      (`all: initial`) — and the tenant's own logo and name still there.
 *   2. MEASURED CORRECTLY. The guard's verdict function (attributionProblems,
 *      blame) against a snapshot of each way CSS hides an element — display,
 *      visibility, opacity and filter opacity on ancestors, scale(0), clip-path,
 *      off-screen, overlays, font-size/width 0, clipping parents, masks, blend
 *      modes — and the cases it must NOT blame on the tenant (a dialog over the
 *      sidebar is not the tenant's doing; legible filters are fine).
 *   3. REFUSED AT SAVE. CSS that names the mark gets a 400 from the same
 *      function POST /api/branding calls; ordinary CSS does not.
 *   4. LEAVES WITH THE SHELL. applyTenantBranding's cleanup removes the <style>
 *      and the --brand-* properties, and the shell's hook returns it from its
 *      effect (wiring; the unmount itself is driven in the browser gate).
 *
 * Run: npx tsx tests/exsiem-attribution-always-shown.test.ts   (no database, no browser)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { stripComments } from "./_strip-comments";

// Classic JSX runtime under tsx needs React in scope; Vite defines the version.
(globalThis as any).React = React;
(globalThis as any).__APP_VERSION__ = "test";
let STORE: Record<string, string> = {};
(globalThis as any).localStorage = {
  getItem: (k: string) => (Object.hasOwn(STORE, k) ? STORE[k] : null),
  setItem: () => undefined,
  removeItem: () => undefined,
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const { BRAND_POWERED_BY, BRAND_ATTRIBUTION_ID, BRAND_ATTRIBUTION_ATTR } = await import("../shared/brand");
const { QueryClient, QueryClientProvider } = await import("@tanstack/react-query");
const { Router } = await import("wouter");
const { ThemeProvider } = await import("../client/src/contexts/ThemeContext");
const { TooltipProvider } = await import("../client/src/components/ui/tooltip");
const AppShell = (await import("../client/src/components/AppShell")).default;
const { EXSIEM_SHIELD_DATA_URI } = await import("../client/src/components/PoweredByExsiem");
const G = await import("../client/src/lib/attributionGuard");
const { customCssProblem } = await import("../server/brandingCss");

/* ─── 1. Rendered, always ─────────────────────────────────────────────── */
console.log("\n── 1. the mark is rendered for every role, branded or not, expanded or collapsed ──");

const decode = (s: string) => s.replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#x27;|&#39;/g, "'");
const attr = (tag: string, name: string) => { const m = new RegExp(`\\s${name}="([^"]*)"`).exec(tag); return m ? decode(m[1]) : undefined; };

/** The first <nav> (AppShell's sidebar), matched to its own close. */
function sidebarOf(html: string): string {
  const start = html.indexOf("<nav");
  if (start < 0) return "";
  let depth = 0;
  const re = /<nav\b|<\/nav>/g;
  re.lastIndex = start;
  for (let m = re.exec(html); m; m = re.exec(html)) {
    depth += m[0] === "</nav>" ? -1 : 1;
    if (depth === 0) return html.slice(start, m.index + m[0].length);
  }
  return html.slice(start);
}
/** Every element carrying the mark's data attribute, as its full outer HTML. */
function marksIn(html: string): string[] {
  const out: string[] = [];
  const hook = new RegExp(`<div\\b[^>]*\\s${BRAND_ATTRIBUTION_ATTR}=""[^>]*>`, "g");
  for (const m of html.matchAll(hook)) {
    let depth = 0;
    const re = /<div\b|<\/div>/g;
    re.lastIndex = m.index!;
    for (let t = re.exec(html); t; t = re.exec(html)) {
      depth += t[0] === "</div>" ? -1 : 1;
      if (depth === 0) { out.push(html.slice(m.index!, t.index + t[0].length)); break; }
    }
  }
  return out;
}

const TENANT_LOGO = "https://tenant.example/acme-logo.png";
type Branding = Record<string, string> | undefined;
const BRANDINGS: Record<string, Branding> = {
  "unbranded (no branding row)": undefined,
  "an empty branding row": {},
  "tenant logo + name + colour": { logoUrl: TENANT_LOGO, companyName: "Acme Security", primaryColor: "#7c3aed" },
  "tenant name only": { companyName: "Acme Security" },
  "tenant logo + hiding custom CSS": { logoUrl: TENANT_LOGO, companyName: "Acme Security", customCss: "nav > div:last-child { display: none !important; }" },
};
const ROLES = ["viewer", "analyst", "content_developer", "admin", "superadmin"] as const;
const SIDEBAR = { expanded: "false", collapsed: "true" } as const;

function render(role: string, branding: Branding, collapsed: string): string {
  STORE = { "sidebar-collapsed": collapsed };
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false, queryFn: async () => null } } });
  qc.setQueryData(["/api/auth/user"], { id: "u-gate", email: "gate@example.test", role, effectiveRole: role });
  if (branding !== undefined) qc.setQueryData(["/api/branding"], branding);
  return renderToStaticMarkup(
    React.createElement(QueryClientProvider, { client: qc },
      React.createElement(ThemeProvider, null,
        React.createElement(TooltipProvider, null,
          React.createElement(Router, { ssrPath: "/dashboard" },
            React.createElement(AppShell, null, React.createElement("p", null, "page")))))));
}

let renders = 0;
for (const role of ROLES) {
  for (const [bname, branding] of Object.entries(BRANDINGS)) {
    for (const [state, stored] of Object.entries(SIDEBAR)) {
      const where = `${role}, ${bname}, sidebar ${state}`;
      const html = render(role, branding, stored);
      renders++;
      const sidebar = sidebarOf(html);
      const all = marksIn(html);
      const inSidebar = marksIn(sidebar);
      ok(all.length === 1, `${where}: exactly one mark on the page (found ${all.length})`);
      ok(inSidebar.length === 1, `${where}: the mark is inside the sidebar`);
      const mark = inSidebar[0] ?? "";
      const open = /^<div\b[^>]*>/.exec(mark)?.[0] ?? "";
      ok(attr(open, "role") === "img" && attr(open, "aria-label") === BRAND_POWERED_BY, `${where}: it is named "${BRAND_POWERED_BY}" for assistive technology`);
      ok(attr(open, "id") === BRAND_ATTRIBUTION_ID && attr(open, "data-testid") === BRAND_ATTRIBUTION_ID, `${where}: it carries its id and test id`);
      ok(/^all:initial;/.test(attr(open, "style") ?? ""), `${where}: it is pinned inline (all:initial first)`);
      const img = /<img\b[^>]*>/.exec(mark)?.[0] ?? "";
      ok(attr(img, "src") === EXSIEM_SHIELD_DATA_URI, `${where}: its shield is the bundled ExSIEM data URI`);
      ok(!mark.includes(TENANT_LOGO), `${where}: the tenant's logo URL is nowhere in the mark`);
      const words = decode(mark.replace(/<[^>]+>/g, "")).trim();
      if (state === "expanded") ok(words === BRAND_POWERED_BY, `${where}: its words read "${BRAND_POWERED_BY}" (got "${words}")`);
      else ok(attr(open, "data-collapsed") === "true" && words === "", `${where}: on the rail it is the shield alone, named by its label`);
      // Co-branding is kept: the tenant's identity is in the header beside the mark.
      if (branding?.logoUrl) ok(sidebar.includes(`src="${TENANT_LOGO}"`), `${where}: the tenant's logo is still in the sidebar header`);
      if (branding?.companyName && !branding.logoUrl && state === "expanded") ok(sidebar.includes("ACME SECURITY"), `${where}: the tenant's name is still in the sidebar header`);
    }
  }
}
console.log(`  ${renders} renders (${ROLES.length} roles × ${Object.keys(BRANDINGS).length} brandings × 2 sidebar states)`);

/* ─── 2. Measured correctly ──────────────────────────────────────────── */
console.log("\n── 2. the guard's verdict, case by case ──");

type Snap = import("../client/src/lib/attributionGuard").AttributionSnapshot;
type Anc = import("../client/src/lib/attributionGuard").AncestorStyle;
const MARK = { node: "mark" };
const anc = (label: string, over: Partial<Anc> = {}): Anc => ({
  label, opacity: 1, filter: "none", mixBlendMode: "normal", clipPath: "none", mask: "none", clip: "auto",
  contentVisibility: "visible", backfaceVisibility: "visible", clipsOverflow: false, clipBox: { x: 0, y: 0, w: 1440, h: 900 }, ...over,
});
/** The 1440×900 expanded sidebar, as measured on the real page. */
function clean(): Snap {
  return {
    found: true, collapsed: false, viewport: { w: 1440, h: 900 },
    mark: { x: 43, y: 868, w: 137, h: 22 }, shield: { x: 51, y: 872, w: 14, h: 14 }, words: { x: 71, y: 870, w: 100, h: 14 },
    visibility: ["visible", "visible", "visible", "visible"], opacity: 1,
    ancestors: [
      anc("<nav>", { clipsOverflow: true, clipBox: { x: 0, y: 0, w: 223, h: 900 } }),
      anc("<div>", { clipsOverflow: true }), anc("<div#root>"), anc("<body>"), anc("<html>"),
    ],
    hits: [
      { part: "shield", inside: true, hit: MARK, label: "<img>" },
      { part: "words", inside: true, hit: MARK, label: "<span>" },
      { part: "mark", inside: true, hit: MARK, label: "<div#exsiem-attribution>" },
    ],
  };
}
const keys = (s: Snap) => G.attributionProblems(s).map((p) => p.key);
const zero = { x: 0, y: 0, w: 0, h: 0 };
const nav = (s: Snap, over: Partial<Anc>) => { s.ancestors[0] = { ...s.ancestors[0], ...over }; return s; };

ok(keys(clean()).length === 0, `a clean expanded mark has no problems (got ${keys(clean()).join(", ") || "none"})`);
{
  const rail = clean();
  rail.collapsed = true; rail.words = null; rail.mark = { x: 14, y: 862, w: 28, h: 28 }; rail.shield = { x: 20, y: 868, w: 16, h: 16 };
  rail.hits = rail.hits.filter((h) => h.part !== "words");
  ok(keys(rail).length === 0, "a clean collapsed mark (shield only, no words) has no problems");
}
const CASES: Array<[string, (s: Snap) => Snap, string]> = [
  ["the mark missing from the page", (s) => ({ ...s, found: false }), "missing"],
  ["display: none on the element (no box)", (s) => ({ ...s, mark: zero, shield: zero, words: zero, hits: [] }), "size"],
  ["display: none on its parent (no box)", (s) => ({ ...s, mark: zero, shield: zero, words: zero, hits: [] }), "size"],
  ["visibility: hidden", (s) => ({ ...s, visibility: ["hidden", "hidden", "hidden", "hidden"] }), "visibility"],
  ["opacity: 0 on an ancestor", (s) => nav(s, { opacity: 0 }), "opacity"],
  ["opacity: 0.5 on two ancestors (0.25 together)", (s) => { s.ancestors[0].opacity = 0.5; s.ancestors[1].opacity = 0.5; return s; }, "opacity"],
  ["filter: opacity(0)", (s) => nav(s, { filter: "opacity(0)" }), "opacity"],
  ["filter: opacity(40%)", (s) => nav(s, { filter: "opacity(40%)" }), "opacity"],
  ["filter: brightness(0)", (s) => nav(s, { filter: "brightness(0)" }), "filter"],
  ["filter: contrast(0)", (s) => nav(s, { filter: "contrast(0)" }), "filter"],
  ["filter: blur(6px)", (s) => nav(s, { filter: "blur(6px)" }), "filter"],
  ["filter: invert(0.5) (grey)", (s) => nav(s, { filter: "invert(0.5)" }), "filter"],
  ["transform: scale(0)", (s) => ({ ...s, mark: { ...s.mark, w: 0, h: 0 }, shield: { ...s.shield!, w: 0, h: 0 }, words: { ...s.words!, w: 0, h: 0 } }), "size"],
  ["transform: scale(0.3)", (s) => ({ ...s, mark: { ...s.mark, w: 41, h: 6.6 }, shield: { ...s.shield!, w: 4.2, h: 4.2 } }), "size"],
  ["clip-path: inset(50%) on an ancestor", (s) => nav(s, { clipPath: "inset(50%)" }), "clip-path"],
  ["position: fixed; left: -9999px", (s) => ({ ...s, mark: { ...s.mark, x: -9999 }, shield: { ...s.shield!, x: -9991 }, words: { ...s.words!, x: -9971 } }), "viewport"],
  ["pushed below the window", (s) => ({ ...s, mark: { ...s.mark, y: 1200 }, shield: { ...s.shield!, y: 1204 }, words: { ...s.words!, y: 1202 } }), "viewport"],
  ["an overlay on top of it", (s) => ({ ...s, hits: s.hits.map((h) => ({ ...h, inside: false, hit: { node: "overlay" }, label: "<body>" })) }), "covered"],
  ["an overlay over the words only", (s) => ({ ...s, hits: s.hits.map((h) => (h.part === "words" ? { ...h, inside: false, hit: { node: "o" }, label: "<header>" } : h)) }), "covered"],
  ["font-size: 0 + width: 0 on the words", (s) => ({ ...s, words: { ...s.words!, w: 0, h: 0 } }), "size:words"],
  ["its parent narrowed to 0 (clipped)", (s) => nav(s, { clipBox: { x: 0, y: 0, w: 0, h: 900 } }), "overflow"],
  ["mask-image on an ancestor", (s) => nav(s, { mask: "linear-gradient(transparent, transparent)" }), "mask"],
  ["mix-blend-mode on an ancestor", (s) => nav(s, { mixBlendMode: "multiply" }), "blend"],
  ["content-visibility: hidden on an ancestor", (s) => nav(s, { contentVisibility: "hidden" }), "content-visibility"],
  ["backface-visibility: hidden on an ancestor", (s) => nav(s, { backfaceVisibility: "hidden" }), "backface"],
  ["clip: rect(0 0 0 0) on an ancestor", (s) => nav(s, { clip: "rect(0px, 0px, 0px, 0px)" }), "clip"],
];
for (const [what, mutate, key] of CASES) {
  const got = keys(mutate(clean()));
  ok(got.includes(key), `${what} → "${key}" (got ${got.join(", ") || "nothing"})`);
}
for (const f of ["invert(1)", "grayscale(1)", "sepia(1)", "hue-rotate(90deg)", "saturate(0)", "drop-shadow(rgb(0, 0, 0) 0px 0px 4px)", "brightness(1.2) contrast(1.1)"]) {
  ok(keys(nav(clean(), { filter: f })).length === 0, `a legible filter is not a problem: ${f}`);
}
ok(Math.abs(G.filterEffect("opacity(50%)").opacity - 0.5) < 1e-9 && G.filterEffect("opacity(0.2) opacity(0.5)").opacity === 0.1, "filter opacities multiply, in % or as fractions");

console.log("\n── 2b. what is blamed on the tenant's CSS ──");
{
  const dialog = (s: Snap) => ({ ...s, hits: s.hits.map((h) => ({ ...h, inside: false, hit: DIALOG, label: "<div>" })) });
  const DIALOG = { node: "dialog overlay" };
  ok(G.blame(dialog(clean()), dialog(clean()), []).length === 0, "a dialog over the sidebar with AND without the tenant CSS is not blamed on it");
  const tenantOverlay = { ...clean(), hits: clean().hits.map((h) => ({ ...h, inside: false, hit: { node: "body::after" }, label: "<body>" })) };
  ok(G.blame(tenantOverlay, dialog(clean()), []).some((p) => p.key === "covered"), "something DIFFERENT on top with the tenant CSS on is blamed, even over a dialog");
  ok(G.blame(tenantOverlay, clean(), []).some((p) => p.key === "covered"), "covered with the tenant CSS, clear without it → blamed");
  const tooShort = (s: Snap) => ({ ...s, mark: { ...s.mark, y: 1200 }, shield: { ...s.shield!, y: 1204 }, words: { ...s.words!, y: 1202 } });
  ok(G.blame(tooShort(clean()), tooShort(clean()), []).length === 0, "a window too short to show the mark either way is not blamed on the tenant");
  ok(G.blame(nav(clean(), { opacity: 0 }), clean(), []).some((p) => p.key === "opacity"), "faded only with the tenant CSS → blamed");
  const r = G.blame(nav(clean(), { opacity: 0 }), clean(), ["opacity"], { key: "paint", message: "it paints over the mark (box-shadow on header)" });
  ok(r.map((p) => p.key).join(",") === "opacity,paint,restyled", `restyling the mark, and paint from outside a box, are always blamed — listed after the plainer reason (${r.map((p) => p.key).join(",")})`);
  ok(G.blame(clean(), clean(), []).length === 0, "nothing wrong → nothing blamed");
  const s = G.rejectionSentence(r);
  ok(s.includes(BRAND_POWERED_BY) && /not applied/.test(s) && s.includes("fades the mark"), `the admin's sentence names the mark and the reason: "${s}"`);
}

console.log("\n── 2c. the guard's parsing helpers ──");
{
  const vp = { w: 1440, h: 900 };
  ok(G.paintReachPx("0 0 0 100vmax #000", vp) >= 1440, "box-shadow: 0 0 0 100vmax → reaches the whole window");
  ok(G.paintReachPx("0 4px 12px rgba(0, 0, 0, 0.35)", vp) === 16, "a modest shadow reaches 16 px (colour numbers are not lengths)");
  ok(G.paintReachPx("0 0 0 1px rgba(255, 255, 255, .5)", vp) === 1, "rgba(255, …) does not count as 765 px");
  ok(G.paintReachPx("#123456 0 0 2px", vp) === 2, "a hex colour does not count as a length");
  ok(G.paintReachPx("0 0 0 var(--spread) #000", vp) === Infinity, "var() cannot be read off the rule → resolved from the element");
  ok(G.PAINT_OUTSIDE_TOLERANCE_PX >= 16 && G.PAINT_OUTSIDE_TOLERANCE_PX <= 32, "a shadow or outline within the tolerance is decoration");
  ok(JSON.stringify(G.splitSelectorList(":is(a, b) > c, d[title='x,y'], e")) === JSON.stringify([":is(a, b) > c", "d[title='x,y']", "e"]), "selector lists split on top-level commas only");
  const m1 = G.matchableSelector("nav:hover::after");
  ok(m1.selector === "nav" && m1.pseudo, "nav:hover::after → matches nav (state dropped), names a pseudo-element");
  const m2 = G.matchableSelector("header a:focus-visible");
  ok(m2.selector === "header a" && !m2.pseudo, "header a:focus-visible → header a");
  ok(G.matchableSelector("nav >").selector === "nav >*", "a dangling combinator still yields a selector");
  ok(G.restyleRelevant("opacity") && G.restyleRelevant("content") && G.restyleRelevant("-webkit-text-fill-color") && G.restyleRelevant("d"),
    "opacity, content, text fill and SVG geometry count as restyling the mark");
  ok(!G.restyleRelevant("--brand-primary") && !G.restyleRelevant("font-family") && !G.restyleRelevant("margin-top") && !G.restyleRelevant("width") && !G.restyleRelevant("direction"),
    "custom properties, a house font, layout geometry and direction do not");
  const on = new Map([["0 opacity", "0"], ["0 color", "red"], ["1::after content", '""']]);
  const off = new Map([["0 opacity", "1"], ["0 color", "red"], ["1::after content", "none"]]);
  ok(JSON.stringify(G.restyledProperties(on, off)) === JSON.stringify(["content", "opacity"]), "restyledProperties lists exactly the properties that differ");
}

/* ─── 3. Refused at save ─────────────────────────────────────────────── */
console.log("\n── 3. the server refuses CSS that names the mark ──");
{
  const NAMING = [
    `#${BRAND_ATTRIBUTION_ID} { display: none; }`,
    `[${BRAND_ATTRIBUTION_ATTR}] { opacity: 0; }`,
    `[data-testid="${BRAND_ATTRIBUTION_ID}"] { visibility: hidden; }`,
    `[aria-label*="Powered"] { display: none; }`,
    `[title^="ExSIEM"] { display: none; }`,
    `nav [aria-label~='exsiem' i] { opacity: 0 }`,
    "#exsiem\\-attribution { display: none; }",
    "#\\65 xsiem-attribution { display: none; }",
    "#exsiem/**/-attribution { display: none; }",
    "[data-exsiem-attribution-part] { opacity: 0; }",
  ];
  for (const css of NAMING) {
    const p = customCssProblem(css) ?? "";
    ok(p.includes(BRAND_POWERED_BY) && /not applied/.test(p), `refused: ${JSON.stringify(css)}`);
  }
  for (const css of [
    "button { background-color: #7c3aed !important; }",
    "nav { width: 240px; } header { border-bottom: 1px solid #7c3aed; }",
    ".exsiem-card { border-radius: 4px; }",
    "[aria-label='Close'] { color: red; }",
    ":root { --sidebar-background: 260 50% 10%; }",
  ]) ok(customCssProblem(css) === null, `accepted: ${JSON.stringify(css)}`);
  const rt = read("server/routes.ts");
  const post = rt.slice(rt.indexOf('app.post("/api/branding"'), rt.indexOf("\n  app.", rt.indexOf('app.post("/api/branding"') + 10));
  ok(/customCssProblem\(\(brandingFields as any\)\.customCss\)/.test(post) && /res\.status\(400\)/.test(post), "POST /api/branding answers that refusal with a 400");
}

/* ─── 4. Leaves with the shell ───────────────────────────────────────── */
console.log("\n── 4. the tenant's styles leave with the shell ──");
{
  const props = new Map<string, string>();
  const head: any[] = [];
  const doc: any = {
    documentElement: { style: { setProperty: (k: string, v: string) => props.set(k, v), removeProperty: (k: string) => props.delete(k) } },
    head: { appendChild: (el: any) => { head.push(el); return el; } },
    createElement: (tag: string) => {
      const el: any = { tagName: tag.toUpperCase(), id: "", textContent: "", remove() { const i = head.indexOf(el); if (i >= 0) head.splice(i, 1); } };
      return el;
    },
    getElementById: (id: string) => head.find((e) => e.id === id) ?? null,
  };
  const cleanup = G.applyTenantBranding(doc, { primaryColor: "#7c3aed", accentColor: "#f59e0b", customCss: "button{color:red}" });
  ok(head.length === 1 && head[0].id === G.TENANT_CSS_ID && head[0].textContent === "button{color:red}", "applied: one <style id=tenant-custom-css> with the tenant's CSS");
  ok(props.get("--brand-primary") === "#7c3aed" && props.get("--brand-accent") === "#f59e0b", "applied: --brand-primary and --brand-accent");
  const again = G.applyTenantBranding(doc, { primaryColor: "#7c3aed", customCss: "a{color:blue}" });
  ok(head.length === 1 && head[0].textContent === "a{color:blue}" && !props.has("--brand-accent"), "re-applied: still one <style>, and a colour that was cleared is removed");
  again();
  ok(head.length === 0 && props.size === 0, "the cleanup removes the <style> and every --brand-* property");
  cleanup();
  head.push({ id: G.TENANT_CSS_ID, remove() { head.splice(head.indexOf(this), 1); } }, { id: G.TENANT_CSS_ID, remove() { head.splice(head.indexOf(this), 1); } });
  G.removeTenantCss(doc);
  ok(head.length === 0, "removeTenantCss removes every copy");

  // Wiring. The behaviour — style and colours gone after the shell unmounts —
  // is driven in Chromium by tests/exsiem-attribution-browser.test.ts.
  const hook = stripComments(read("client/src/hooks/useTenantBranding.ts"));
  ok(/useEffect\(\(\) => \{\s*if \(!loaded\) return;\s*return applyTenantBranding\(/.test(hook), "the shell's hook returns applyTenantBranding's cleanup from its effect");
  ok(/startAttributionGuard\(document, style,/.test(hook) && /removeTenantCss\(document\)/.test(hook), "…starts the guard on the applied sheet, and removes the sheet when the guard reports");
  const shell = stripComments(read("client/src/components/AppShell.tsx"));
  ok(/useTenantBranding\(branding,/.test(shell) && !/document\.head\.appendChild/.test(shell) && !/tenant-custom-css/.test(shell),
    "AppShell applies branding only through the hook (no <style> of its own that could outlive it)");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} exsiem-attribution-always-shown: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.slice(0, 40).forEach((f) => console.log(`  • ${f}`)); if (failures.length > 40) console.log(`  … and ${failures.length - 40} more`); }
process.exit(failed === 0 ? 0 : 1);

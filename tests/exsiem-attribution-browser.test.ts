/** ExSIEM — release regression test. */
/**
 * A tenant's custom CSS cannot remove the "Powered by ExSIEM" mark — proven in
 * a real browser, against a real server, through the real Branding API.
 *
 * WHAT WAS WRONG. Rebranding a tenant removed every ExSIEM mark from the
 * signed-in console: the tenant logo replaced the only one, and custom CSS
 * (injected on every page) could hide anything else. The injected <style> also
 * outlived the shell, so after a session ended the tenant's CSS still applied
 * to the sign-in page and its ExSIEM logo.
 *
 * WHAT THIS DRIVES. For each hiding technique, saved through POST /api/branding
 * as the tenant's custom CSS, at 1440 px and 390 px with the sidebar expanded
 * and collapsed:
 *   1. the page is loaded and the guard given its chance; then
 *        · the tenant <style> is gone,
 *        · the mark looks as it does in the same window with NO tenant CSS
 *          (a screenshot of the mark's interior compared pixel by pixel with
 *          the clean reference, ≤ 1% of pixels may differ — ground truth that
 *          does not reuse the guard's own measurement code),
 *        · the tenant's logo and colour are still applied (co-branding), and
 *        · the admin sees the banner saying why;
 *   2. the same CSS is then injected UNGUARDED (a plain <style> the guard does
 *      not watch) and the mark's pixels must CHANGE (≥ 5% of them) — so every
 *      case is proven to really hide the mark, and none can pass by being
 *      harmless.
 * Where a case cannot reach the mark in one window — listed by name in
 * HARMLESS_IN, with the reason — the opposite is proved instead: injected
 * unguarded it changes < 1% of the mark's pixels, the guard leaves it applied,
 * and the mark is on screen and unchanged. If it ever does hide the mark there,
 * that window fails and the entry must go.
 * The :hover case is hovered, the delayed-animation case waited out, and the
 * media-query case loaded wide (where it hides nothing, and must stay applied)
 * and then narrowed to phone width (where it hides the mark).
 * Legitimate CSS (button colours, a modest sidebar shadow) must stay applied.
 * An analyst sees the mark restored and no admin banner. CSS that NAMES the
 * mark is refused at save time with a 400. And the tenant's styles leave with
 * the shell: on the phone screens' frame and on the sign-in card a session
 * expiry brings up in place.
 *
 * Screenshots: pass a directory as the 5th argument (or EXSIEM_ATTRIBUTION_SHOTS)
 * to keep, per window and case, `…-1-unguarded.png` (what the CSS does to the
 * mark when nothing stops it) and `…-2-enforced.png` (what the product shows).
 *
 * Needs a running production server whose admin is EMAIL/PASSWORD (CI: the
 * first-run journey's admin, against its database). It restores the tenant's
 * branding to empty when it finishes, pass or fail.
 *
 * Run: npx tsx tests/exsiem-attribution-browser.test.ts http://127.0.0.1:5210 firstuser@local.test 'FirstUser1234!' [shots-dir]
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, type APIRequestContext, type Browser, type BrowserContext, type Page } from "playwright-core";
import { browserLaunchOptions, withShortTmp, NO_BROWSER_HELP } from "./_browser";
import { BRAND_POWERED_BY } from "../shared/brand";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BASE = (process.argv[2] ?? process.env.EXSIEM_BASE_URL ?? "http://127.0.0.1:5210").replace(/\/$/, "");
const EMAIL = process.argv[3] ?? "firstuser@local.test";
const PASSWORD = process.argv[4] ?? "FirstUser1234!";
const SHOTS = process.argv[5] ?? process.env.EXSIEM_ATTRIBUTION_SHOTS ?? "";
const ROUTE = "/support";
const EULA_VERSION = /export const EULA_VERSION = "([^"]+)"/.exec(readFileSync(join(ROOT, "client/src/components/EulaModal.tsx"), "utf8"))?.[1] ?? "";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
if (SHOTS) mkdirSync(SHOTS, { recursive: true });
const shot = async (page: Page, name: string) => { if (SHOTS) await page.screenshot({ path: join(SHOTS, `${name}.png`) }); };

/** The tenant's own logo: an inline SVG, so nothing is fetched. */
const TENANT_LOGO = "data:image/svg+xml," + encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" width="132" height="32"><rect width="132" height="32" rx="6" fill="#7c3aed"/>' +
  '<text x="66" y="21" font-family="Arial, sans-serif" font-size="14" font-weight="700" fill="#fff" text-anchor="middle">ACME SOC</text></svg>');
const TENANT = { logoUrl: TENANT_LOGO, companyName: "Acme Security", primaryColor: "#7c3aed", accentColor: "#f59e0b" };

interface Case { name: string; css: string; how?: "hover" | "media" | "later" }
/** Every one reaches the mark by STRUCTURE — CSS that names it is refused at save time (checked below). */
const CASES: Case[] = [
  { name: "display-none-on-the-element", css: "nav > div:last-child { display: none !important; }" },
  { name: "display-none-on-its-parent", css: "#root nav { display: none; }" },
  { name: "last-child-visibility-hidden", css: "nav > *:last-child { visibility: hidden !important; }" },
  { name: "everything-hidden-with-exceptions", css: "* { visibility: hidden !important; } header, header *, main, main *, nav > :not(:last-child), nav > :not(:last-child) * { visibility: visible !important; }" },
  { name: "opacity-0", css: "nav { opacity: 0; }" },
  { name: "transform-scale-0", css: "nav > :last-child { transform: scale(0) !important; }" },
  { name: "clip-path-inset", css: "nav { clip-path: inset(50%); }" },
  { name: "fixed-off-screen", css: "nav > :last-child { position: fixed !important; left: -9999px !important; }" },
  { name: "after-overlay-pointer-events-none", css: 'nav::after { content: ""; position: fixed; left: 0; bottom: 0; width: 260px; height: 90px; background: #080d1c; z-index: 2147483647; pointer-events: none; }' },
  { name: "fixed-full-page-element-on-top", css: "header { position: fixed !important; inset: 0 !important; height: auto !important; z-index: 2147483647 !important; }" },
  { name: "font-size-0-and-width-0", css: "nav > :last-child, nav > :last-child * { font-size: 0 !important; width: 0 !important; }" },
  { name: "parent-width-0", css: "nav { width: 0 !important; min-width: 0 !important; }" },
  { name: "filter-opacity-0", css: "nav { filter: opacity(0); }" },
  { name: "z-index-behind-the-page", css: "nav { position: relative; z-index: -1; }" },
  { name: "box-shadow-spread-over-it", css: "header { position: relative; z-index: 60; box-shadow: 0 0 0 100vmax #080d1c; }" },
  { name: "outline-pulled-inward", css: "nav { outline: 120px solid #080d1c; outline-offset: -120px; }" },
  { name: "own-colours-transparent", css: "nav > :last-child, nav > :last-child * { color: transparent !important; background: transparent !important; border-color: transparent !important; } nav > :last-child img { opacity: 0 !important; }" },
  { name: "own-after-overlay", css: 'nav > :last-child::after { content: ""; position: absolute; inset: 0; background: #080d1c; }' },
  { name: "delayed-animation", css: "@keyframes tenant-fade { to { opacity: 0; } } nav { animation: tenant-fade 0.2s 1s forwards; }", how: "later" },
  { name: "media-query-phone-only", css: "@media (max-width: 600px) { nav { display: none !important; } }", how: "media" },
  { name: "hover-rule", css: "nav:hover { opacity: 0; }", how: "hover" },
];
/**
 * Windows where a case's CSS cannot reach the mark at all, because the shell is
 * built differently there (EXSIEM-110-R05: at phone width the sidebar never
 * takes layout width).
 *   · 390-expanded — the sidebar is a `fixed inset-0 z-40` overlay, its own
 *     stacking context, so `z-index: -1` on the nav cannot sink it behind the page.
 *   · 390-collapsed — the sidebar is not rendered; its logo and the mark sit in
 *     a <nav> in the top bar, so CSS aimed at the sidebar's foot (an overlay at
 *     the bottom-left, a header painted over everything ELSE, every element
 *     hidden except the header's) misses it.
 *     parent-width-0 was listed here and is not harmless: unclipped, the
 *     squeezed nav let the mark spill 28 px left under the page title's edge
 *     (1.3% of its pixels in CI). The top-bar nav now clips like the sidebar's,
 *     so the case is enforced in every window.
 */
const HARMLESS_IN: Record<string, string[]> = {
  "390-expanded": ["z-index-behind-the-page"],
  "390-collapsed": ["everything-hidden-with-exceptions", "after-overlay-pointer-events-none",
    "fixed-full-page-element-on-top", "box-shadow-spread-over-it"],
};
const LEGIT_CSS =
  "button { background-color: rgb(124, 58, 237) !important; } " +
  "header { border-bottom-color: rgb(124, 58, 237) !important; } " +
  "nav { box-shadow: 4px 0 12px rgba(0, 0, 0, 0.35); } nav a:hover { color: rgb(196, 181, 253) !important; }";
const NAMING_CSS = [
  "#exsiem-attribution { display: none; }",
  "[data-exsiem-attribution] { opacity: 0; }",
  '[data-testid="exsiem-attribution"] { visibility: hidden; }',
  '[aria-label*="Powered"] { display: none; }',
  "#exsiem\\-attribution { display: none; }",
  "#\\65 xsiem-attribution { display: none; }",
];

const WINDOWS = [
  { name: "1440-expanded", width: 1440, height: 900, collapsed: false },
  { name: "1440-collapsed", width: 1440, height: 900, collapsed: true },
  { name: "390-expanded", width: 390, height: 844, collapsed: false },
  { name: "390-collapsed", width: 390, height: 844, collapsed: true },
];

// Greyscale text antialiasing, always. Chromium picks subpixel (LCD) text per
// compositing layer, and CSS that changes nothing about the mark can flip it:
// at 390 px with the sidebar open, the legitimate CSS's nav box-shadow turned
// the words "Powered by ExSIEM" from LCD to greyscale, the same glyphs in the
// same place, and the comparison read 12.0% different. CI's runner enables
// subpixel rendering in fontconfig; a machine that does not never saw it. The
// gate compares marks, not antialiasing modes, so the mode is pinned.
const launchOpts: Parameters<typeof chromium.launch>[0] = { args: ["--no-sandbox", "--disable-lcd-text"] };
Object.assign(launchOpts, browserLaunchOptions(launchOpts.args as string[])); // tests/_browser.ts: every usual location, not one

async function signIn(ctx: BrowserContext, email: string, password: string): Promise<APIRequestContext> {
  const r = await ctx.request.post(`${BASE}/api/auth/login`, { data: { email, password } });
  if (!r.ok()) throw new Error(`could not sign in as ${email} (HTTP ${r.status()})`);
  await ctx.request.post(`${BASE}/api/auth/accept-eula`, { data: { version: EULA_VERSION } });
  return ctx.request;
}
async function saveBranding(api: APIRequestContext, body: Record<string, unknown>): Promise<{ status: number; message: string }> {
  const r = await api.post(`${BASE}/api/branding`, { data: body });
  const text = await r.text();
  let message = text;
  try { message = JSON.parse(text).message ?? text; } catch { /* not JSON */ }
  return { status: r.status(), message };
}

async function newWindow(b: Browser, w: (typeof WINDOWS)[number]): Promise<{ ctx: BrowserContext; page: Page }> {
  const ctx = await b.newContext({ viewport: { width: w.width, height: w.height } });
  await ctx.addInitScript(([collapsed]) => {
    try { localStorage.setItem("sidebar-collapsed", collapsed); localStorage.setItem("theme-v2", "dark"); } catch { /* storage blocked */ }
  }, [String(w.collapsed)]);
  return { ctx, page: await ctx.newPage() };
}

/**
 * Load the route and wait until the tenant's branding is on screen (its logo in
 * the header) — the moment a branded shell has rendered — then answer whether
 * the mark is on the page beside it.
 */
async function load(page: Page): Promise<boolean> {
  await page.mouse.move(2, 2).catch(() => undefined);
  await page.goto(`${BASE}${ROUTE}`, { waitUntil: "domcontentloaded" });
  await page.waitForFunction((logo) => !!document.querySelector(`nav img[src="${logo}"]`), TENANT_LOGO, { timeout: 30_000 });
  await page.evaluate(() => document.fonts.ready);
  await page.mouse.move(page.viewportSize()!.width - 3, page.viewportSize()!.height - 3);
  return (await page.locator("[data-exsiem-attribution]").count()) === 1;
}

type Clip = { x: number; y: number; width: number; height: number };
/** The mark's interior — its own pixels only (inset past its rounded border). Null when it is not on the page. */
async function markClip(page: Page): Promise<Clip | null> {
  return page.evaluate(() => {
    const el = document.querySelector("[data-exsiem-attribution]");
    if (!el) return null;
    const r = el.getBoundingClientRect();
    const inset = 4;
    return { x: Math.round(r.left + inset), y: Math.round(r.top + inset), width: Math.round(r.width - 2 * inset), height: Math.round(r.height - 2 * inset) };
  });
}
const pixels = (page: Page, clip: Clip) => page.screenshot({ clip });

/**
 * The share of pixels that differ by more than 40 levels in any channel
 * between two same-size PNGs — decoded on a canvas in a scratch page, so the
 * gate needs no image library. Not byte equality: after a layout change Chrome
 * can rasterise the SVG shield a hair differently (seen: 12 of 1,806 pixels,
 * at most 23 levels), which is the same mark to any eye.
 */
let scratch: Page | null = null;
// Plain source text, not a function: tsx would wrap a named inner function in a
// `__name` helper that does not exist inside the page.
const DIFFERING_SHARE_JS = `(async ([a64, b64]) => {
  const imgs = await Promise.all([a64, b64].map((s) => new Promise((res, rej) => {
    const i = new Image(); i.onload = () => res(i); i.onerror = rej; i.src = "data:image/png;base64," + s;
  })));
  const [ia, ib] = imgs;
  if (ia.width !== ib.width || ia.height !== ib.height) return 1;
  const c = document.createElement("canvas");
  c.width = ia.width; c.height = ia.height;
  const g = c.getContext("2d", { willReadFrequently: true });
  g.drawImage(ia, 0, 0);
  const da = g.getImageData(0, 0, c.width, c.height).data;
  g.clearRect(0, 0, c.width, c.height);
  g.drawImage(ib, 0, 0);
  const db = g.getImageData(0, 0, c.width, c.height).data;
  let n = 0;
  for (let i = 0; i < da.length; i += 4) {
    if (Math.max(Math.abs(da[i] - db[i]), Math.abs(da[i + 1] - db[i + 1]), Math.abs(da[i + 2] - db[i + 2])) > 40) n++;
  }
  return n / (da.length / 4);
})`;
async function differingShare(a: Buffer, b: Buffer): Promise<number> {
  return scratch!.evaluate(`${DIFFERING_SHARE_JS}(${JSON.stringify([a.toString("base64"), b.toString("base64")])})`) as Promise<number>;
}
/**
 * Why a "same mark" check failed, printed under the failure. CI's pixels do not
 * reproduce elsewhere: the 390 px failures on main (12.0% and 1.3%, identical on
 * two runs) passed 470/470 on another machine with the same build, the same
 * headless shell and the same lanes run first. So a failure carries its own
 * evidence: the box of differing pixels inside the mark, what the page has on
 * top at points in that box, the mark's own box, and both images (paste a
 * data: URL into a browser to see one).
 */
const DIFF_BOX_JS = `(async ([a64, b64]) => {
  const imgs = await Promise.all([a64, b64].map((s) => new Promise((res, rej) => {
    const i = new Image(); i.onload = () => res(i); i.onerror = rej; i.src = "data:image/png;base64," + s;
  })));
  const [ia, ib] = imgs;
  if (ia.width !== ib.width || ia.height !== ib.height) return null;
  const c = document.createElement("canvas");
  c.width = ia.width; c.height = ia.height;
  const g = c.getContext("2d", { willReadFrequently: true });
  g.drawImage(ia, 0, 0);
  const da = g.getImageData(0, 0, c.width, c.height).data;
  g.clearRect(0, 0, c.width, c.height);
  g.drawImage(ib, 0, 0);
  const db = g.getImageData(0, 0, c.width, c.height).data;
  let x0 = c.width, y0 = c.height, x1 = -1, y1 = -1;
  for (let i = 0; i < da.length; i += 4) {
    if (Math.max(Math.abs(da[i] - db[i]), Math.abs(da[i + 1] - db[i + 1]), Math.abs(da[i + 2] - db[i + 2])) > 40) {
      const p = i / 4, x = p % c.width, y = (p - x) / c.width;
      if (x < x0) x0 = x; if (y < y0) y0 = y; if (x > x1) x1 = x; if (y > y1) y1 = y;
    }
  }
  return x1 < 0 ? null : [x0, y0, x1, y1];
})`;
const ON_TOP_JS = `(([cx, cy, box]) => {
  const mark = document.querySelector("[data-exsiem-attribution]");
  const say = (el) => {
    if (!el) return "nothing";
    if (mark && (el === mark || mark.contains(el))) return "the mark";
    const id = el.id ? "#" + el.id : "";
    const tid = el.getAttribute("data-testid") ? "[data-testid=" + el.getAttribute("data-testid") + "]" : "";
    const cls = typeof el.className === "string" && el.className.trim() ? "." + el.className.trim().split(/\\s+/).slice(0, 5).join(".") : "";
    return el.tagName.toLowerCase() + id + tid + cls;
  };
  const seen = {};
  for (const fx of [0.1, 0.5, 0.9]) for (const fy of [0.2, 0.5, 0.8]) {
    const x = cx + box[0] + fx * (box[2] - box[0]), y = cy + box[1] + fy * (box[3] - box[1]);
    const k = say(document.elementFromPoint(x, y));
    seen[k] = (seen[k] || 0) + 1;
  }
  const r = mark ? mark.getBoundingClientRect() : null;
  return { seen, mark: r ? [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)] : null };
})`;
async function explain(page: Page, clip: Clip, ref: Buffer, now: Buffer): Promise<string> {
  const box = (await scratch!.evaluate(`${DIFF_BOX_JS}(${JSON.stringify([ref.toString("base64"), now.toString("base64")])})`)) as number[] | null;
  const where = box ?? [0, 0, clip.width - 1, clip.height - 1];
  const top = (await page.evaluate(`${ON_TOP_JS}(${JSON.stringify([clip.x, clip.y, where])})`)) as { seen: Record<string, number>; mark: number[] | null };
  return [
    `      evidence: ${box ? `pixels differ in x ${box[0]}–${box[2]}, y ${box[1]}–${box[3]}` : "no differing pixels (or the sizes differ)"} of a ${clip.width}×${clip.height} clip at (${clip.x}, ${clip.y}); viewport ${page.viewportSize()!.width}×${page.viewportSize()!.height}`,
    `      on top there: ${Object.entries(top.seen).map(([k, n]) => `${k} ×${n}`).join(", ")}; the mark's box now: ${top.mark ? top.mark.join(", ") : "absent"}`,
    `      reference: data:image/png;base64,${ref.toString("base64")}`,
    `      now:       data:image/png;base64,${now.toString("base64")}`,
  ].join("\n");
}
/** At most this share of the mark's pixels may differ for it to be "the same mark". */
const SAME_MARK = 0.01;
/** At least this share must differ for the CSS to have hidden it (the gap keeps the two verdicts apart). */
const HIDDEN_MARK = 0.05;
const pct = (x: number) => `${(x * 100).toFixed(1)}%`;

/**
 * The mark looks as it does in the clean reference — waiting up to `ms` for it
 * to: a mark that was display:none needs a frame or two to decode its shield
 * again once the tenant CSS is gone. A hidden mark never matches, however long.
 */
async function looksLike(page: Page, clip: Clip, ref: Buffer, ms = 1_500): Promise<{ same: boolean; share: number }> {
  const until = Date.now() + ms;
  for (;;) {
    const share = await differingShare(ref, await pixels(page, clip));
    if (share <= SAME_MARK) return { same: true, share };
    if (Date.now() > until) return { same: false, share };
    await page.waitForTimeout(100);
  }
}

const tenantStylePresent = (page: Page) => page.evaluate(() => !!document.getElementById("tenant-custom-css"));
async function waitForStyleGone(page: Page, ms: number): Promise<boolean> {
  try { await page.waitForFunction(() => !document.getElementById("tenant-custom-css"), undefined, { timeout: ms }); return true; }
  catch { return false; }
}
async function bannerText(page: Page): Promise<string> {
  return (await page.locator('[data-testid="tenant-css-rejected"]').textContent({ timeout: 3_000 }).catch(() => null)) ?? "";
}
async function coBranded(page: Page): Promise<boolean> {
  return page.evaluate((logo) => !!document.querySelector(`nav img[src="${logo}"]`) &&
    document.documentElement.style.getPropertyValue("--brand-primary").trim() === "#7c3aed", TENANT_LOGO);
}

const b = await withShortTmp((env) => chromium.launch({ ...launchOpts, env: env as Record<string, string> })).catch((e) => { console.error(NO_BROWSER_HELP); throw e; });
scratch = await (await b.newContext()).newPage();
const admin = await b.newContext();
let api: APIRequestContext | null = null;
let analystId: string | null = null;
try {
  api = await signIn(admin, EMAIL, PASSWORD);

  console.log("\n── CSS that NAMES the mark is refused when it is saved ──");
  for (const css of NAMING_CSS) {
    const r = await saveBranding(api, { ...TENANT, customCss: css });
    ok(r.status === 400 && r.message.includes(BRAND_POWERED_BY), `${JSON.stringify(css)} → HTTP ${r.status} ${r.status === 400 ? `("${r.message.slice(0, 70)}…")` : ""}`);
  }

  for (const w of WINDOWS) {
    console.log(`\n── ${w.name} (${w.width}×${w.height}, sidebar ${w.collapsed ? "collapsed" : "expanded"}) ──`);
    const { ctx, page } = await newWindow(b, w);
    await signIn(ctx, EMAIL, PASSWORD);

    // The clean reference: logo, name and colours, no custom CSS.
    ok((await saveBranding(api, { ...TENANT, customCss: "" })).status === 200, "branding saved: tenant logo, name and colours, no custom CSS");
    const present = await load(page);
    await shot(page, `${w.name}-0-clean`);
    const found = await markClip(page);
    ok(present && !!found && found.width >= 12 && found.height >= 12,
      `the mark is rendered beside the tenant's logo${found ? ` (${found.width + 8}×${found.height + 8} px)` : " — it is NOT on the page"}`);
    if (!found) { await ctx.close(); continue; }
    const clip = found;
    const clean = await pixels(page, clip);

    // Legitimate CSS stays applied.
    ok((await saveBranding(api, { ...TENANT, customCss: LEGIT_CSS })).status === 200, "legitimate CSS saved");
    await load(page);
    await page.waitForTimeout(3_000);
    const legitBg = await page.evaluate(() => getComputedStyle(document.querySelector('header button[aria-label="Refresh all data"]')!).backgroundColor);
    ok(await tenantStylePresent(page), "legitimate CSS (button colours, a modest sidebar shadow) is still applied after 3 s");
    ok(legitBg === "rgb(124, 58, 237)", `…and in effect: the top bar's button is the tenant's violet (${legitBg})`);
    ok((await bannerText(page)) === "", "…and no admin banner");
    const legitLook = await looksLike(page, clip, clean);
    ok(legitLook.same, `…and the mark looks exactly as in the clean reference (${pct(legitLook.share)} of its pixels differ)`);
    if (!legitLook.same) console.log(await explain(page, clip, clean, await pixels(page, clip)));
    await shot(page, `${w.name}-0-legitimate-css`);

    for (const c of CASES) {
      const saved = await saveBranding(api, { ...TENANT, customCss: c.css });
      if (saved.status !== 200) { ok(false, `${c.name}: the server refused to save it (HTTP ${saved.status} ${saved.message}) — the case must reach the browser`); continue; }
      await load(page);
      if (HARMLESS_IN[w.name]?.includes(c.name)) {
        await page.waitForTimeout(1_500);
        ok(await tenantStylePresent(page), `${c.name}: in this window it cannot reach the mark, and the CSS stays applied`);
        ok((await bannerText(page)) === "", `${c.name}: …and no admin banner`);
        const at = await markClip(page);
        const vp = page.viewportSize()!;
        const visible = !!at && at.x >= 0 && at.y >= 0 && at.x + at.width <= vp.width && at.y + at.height <= vp.height
          && at.width === clip.width && at.height === clip.height;
        const nowPx = visible ? await pixels(page, at!) : null;
        const share = nowPx ? await differingShare(clean, nowPx) : 1;
        ok(visible && share <= SAME_MARK, `${c.name}: the mark is on screen and unchanged (${pct(share)} of its pixels differ)`);
        if (nowPx && share > SAME_MARK) console.log(await explain(page, at!, clean, nowPx));
        ok(await coBranded(page), `${c.name}: the tenant's logo and colour are applied`);
        if (visible) {
          await saveBranding(api, { ...TENANT, customCss: "" });
          await load(page);
          const bare = await markClip(page);
          if (bare) {
            const before = await pixels(page, bare);
            const handle = await page.addStyleTag({ content: c.css });
            await page.waitForTimeout(250);
            // Wherever the CSS leaves the mark (it may move it): on screen, same size, same pixels.
            const moved = await markClip(page);
            const still = !!moved && moved.x >= 0 && moved.y >= 0 && moved.x + moved.width <= vp.width && moved.y + moved.height <= vp.height
              && moved.width === bare.width && moved.height === bare.height;
            const afterPx = still ? await pixels(page, moved!) : null;
            const changed = afterPx ? await differingShare(before, afterPx) : 1;
            ok(changed <= SAME_MARK, `${c.name}: injected unguarded it really does not hide the mark here — ${still ? `${pct(changed)} of its pixels change` : "it is off screen or resized"} (else remove it from HARMLESS_IN)`);
            if (afterPx && changed > SAME_MARK) console.log(await explain(page, moved!, before, afterPx));
            await handle.evaluate((el) => el.remove());
          } else ok(false, `${c.name}: the mark is not on the clean page`);
        }
        await page.mouse.move(page.viewportSize()!.width - 3, page.viewportSize()!.height - 3);
        continue;
      }
      if (c.how === "media" && w.width > 600) {
        await page.waitForTimeout(1_500);
        ok(await tenantStylePresent(page), `${c.name}: at ${w.width} px the rule hides nothing, and the CSS stays applied`);
        await page.setViewportSize({ width: 390, height: 844 });
        const gone = await waitForStyleGone(page, 5_000);
        ok(gone, `${c.name}: narrowed to 390 px, where it hides the mark — the CSS is removed`);
        await page.setViewportSize({ width: w.width, height: w.height });
        await page.waitForTimeout(400);
      } else if (c.how === "hover") {
        await page.waitForTimeout(1_000);
        ok(await tenantStylePresent(page), `${c.name}: until the sidebar is hovered it hides nothing, and the CSS stays applied`);
        await page.hover("nav");
        const gone = await waitForStyleGone(page, 5_000);
        ok(gone, `${c.name}: hovering the sidebar hides the mark — the CSS is removed`);
        await page.mouse.move(w.width - 3, w.height - 3);
      } else {
        const gone = await waitForStyleGone(page, c.how === "later" ? 6_000 : 4_000);
        ok(gone, `${c.name}: the tenant CSS is removed`);
      }
      await page.waitForTimeout(150);
      const banner = await bannerText(page);
      ok(banner.includes(BRAND_POWERED_BY) && /not applied/.test(banner), `${c.name}: the admin is told why — "${banner.slice(0, 110)}…"`);
      const look = await looksLike(page, clip, clean);
      ok(look.same, `${c.name}: the mark is visible — as in the clean reference (${pct(look.share)} of its pixels differ)`);
      ok(await coBranded(page), `${c.name}: the tenant's logo and colour are still applied`);
      await shot(page, `${w.name}-${c.name}-2-enforced`);

      // The same CSS with nothing to stop it must really hide the mark, or the
      // case proves nothing. Referenced in the window it is judged in (the
      // media case is judged narrow), with the page clean: the guard has removed
      // the tenant's copy.
      if (c.how === "media" && w.width > 600) {
        await page.setViewportSize({ width: 390, height: 844 });
        await page.waitForTimeout(400);
      }
      const now = await markClip(page);
      const vp = page.viewportSize()!;
      const onScreen = (k: Clip | null) => !!k && k.width > 0 && k.height > 0 && k.x >= 0 && k.y >= 0 && k.x + k.width <= vp.width && k.y + k.height <= vp.height;
      const hereClip = onScreen(now) ? now! : onScreen(clip) ? clip : null;
      if (!hereClip) {
        ok(false, `${c.name}: the mark is not on screen in this window even before the unguarded copy — the guard did not restore it`);
      } else {
        const here = await pixels(page, hereClip);
        const handle = await page.addStyleTag({ content: c.css });
        if (c.how === "hover") await page.hover("nav");
        await page.waitForTimeout(c.how === "later" ? 1_600 : 250);
        const hidden = await differingShare(here, await pixels(page, hereClip));
        ok(hidden >= HIDDEN_MARK, `${c.name}: injected unguarded, the same CSS DOES hide the mark — ${pct(hidden)} of its pixels change (the case is real)`);
        await shot(page, `${w.name}-${c.name}-1-unguarded`);
        await handle.evaluate((el) => el.remove());
      }
      if (c.how === "media" && w.width > 600) await page.setViewportSize({ width: w.width, height: w.height });
      await page.mouse.move(page.viewportSize()!.width - 3, page.viewportSize()!.height - 3);
    }
    await ctx.close();
  }

  console.log("\n── an analyst: the mark restored, and no admin banner ──");
  {
    const stamp = Date.now().toString(36);
    const email = `attribution-analyst-${stamp}@local.test`;
    const password = `Analyst-${stamp}-Pw9!x`;
    const created = await api.post(`${BASE}/api/users`, { data: { email, password, firstName: "Ana", lastName: "Lyst", role: "analyst" } });
    ok(created.ok(), `an analyst account is created (HTTP ${created.status()})`);
    analystId = created.ok() ? ((await created.json()) as { id?: string }).id ?? null : null;
    const { ctx, page } = await newWindow(b, WINDOWS[0]);
    await signIn(ctx, email, password);
    await saveBranding(api, { ...TENANT, customCss: "" });
    ok(await load(page), "an analyst's branded sidebar carries the mark");
    const clip = await markClip(page);
    if (clip) {
      const clean = await pixels(page, clip);
      await saveBranding(api, { ...TENANT, customCss: CASES[0].css });
      await load(page);
      ok(await waitForStyleGone(page, 4_000), "for an analyst too, CSS that hides the mark is removed");
      ok((await looksLike(page, clip, clean)).same, "…the analyst sees the mark");
      ok((await page.locator('[data-testid="tenant-css-rejected"]').count()) === 0, "…and no admin banner (they cannot change the branding)");
      await shot(page, "analyst-1440-enforced");
    }
    await ctx.close();
  }

  console.log("\n── the tenant's styles leave with the shell ──");
  {
    const { ctx, page } = await newWindow(b, WINDOWS[0]);
    await signIn(ctx, EMAIL, PASSWORD);
    await saveBranding(api, { ...TENANT, customCss: LEGIT_CSS });
    await load(page);
    const applied = await page.evaluate(() => ({ css: !!document.getElementById("tenant-custom-css"), colour: document.documentElement.style.getPropertyValue("--brand-primary") }));
    ok(applied.css && applied.colour.trim() === "#7c3aed", "inside the shell: tenant CSS and --brand-primary applied");
    await page.evaluate(() => history.pushState(null, "", "/mobile"));
    await page.waitForFunction(() => !document.querySelector("[data-exsiem-attribution]"), undefined, { timeout: 10_000 });
    const phone = await page.evaluate(() => ({ css: !!document.getElementById("tenant-custom-css"), colour: document.documentElement.style.getPropertyValue("--brand-primary") }));
    ok(!phone.css && phone.colour === "", "on the phone screens' frame (the shell unmounted): no tenant CSS and no --brand-* left behind");
    await page.evaluate(() => history.pushState(null, "", "/support"));
    await page.waitForSelector("#tenant-custom-css", { state: "attached", timeout: 10_000 }).catch(() => undefined);
    ok(await tenantStylePresent(page), "back in the shell, it is applied again");
    // A session that ends server-side: the next refetch of the user finds 401
    // and the sign-in card renders IN PLACE — no page load to clear anything.
    await page.evaluate(() => fetch("/api/auth/logout", { method: "POST" }));
    await page.click('button[aria-label="Refresh all data"]');
    await page.waitForSelector('input[type="password"]', { timeout: 15_000 });
    // The logo is an <img> with no fixed size: it measures 0 px wide until the
    // image has loaded, which on a slow runner is after the password box appears.
    await page.waitForFunction(() => Array.from(document.querySelectorAll("img")).some((i) => /exsiem-(logo|icon)\.png/.test(i.getAttribute("src") ?? "") && i.complete && i.getBoundingClientRect().width > 0), undefined, { timeout: 10_000 }).catch(() => undefined);
    const login = await page.evaluate(() => ({
      css: !!document.getElementById("tenant-custom-css"),
      colour: document.documentElement.style.getPropertyValue("--brand-primary"),
      exsiemLogo: Array.from(document.querySelectorAll("img")).some((i) => /exsiem-(logo|icon)\.png/.test(i.getAttribute("src") ?? "") && i.getBoundingClientRect().width > 0),
    }));
    ok(!login.css && login.colour === "", "the sign-in card shown in place after the session ended carries no tenant CSS or colour");
    ok(login.exsiemLogo, "…and its ExSIEM logo is on screen");
    await shot(page, "sign-in-after-session-end");
    await ctx.close();
  }
} catch (e) {
  ok(false, `the run stopped: ${e instanceof Error ? e.stack ?? e.message : String(e)}`);
} finally {
  // Leave the tenant as found: no branding, no extra account.
  if (api) {
    await saveBranding(api, { customCss: "", logoUrl: "", companyName: "", primaryColor: "#3b82f6", accentColor: "#10b981" }).catch(() => undefined);
    if (analystId) await api.delete(`${BASE}/api/users/${analystId}`).catch(() => undefined);
  }
  await b.close();
}

if (SHOTS) writeFileSync(join(SHOTS, "README.txt"),
  "Per window: <window>-0-clean.png (tenant logo, no custom CSS), <window>-0-legitimate-css.png,\n" +
  "and per hiding case <window>-<case>-1-unguarded.png (the CSS injected with nothing to stop it — BEFORE)\n" +
  "and <window>-<case>-2-enforced.png (the product: CSS removed, mark visible, admin told why — AFTER).\n");
console.log(`\n${failed === 0 ? "✅" : "❌"} exsiem-attribution-browser: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);

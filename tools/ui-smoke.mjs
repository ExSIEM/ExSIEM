/**
 * UI smoke driver — visits every documented React route in App.tsx with a
 * headless browser, records every console error / network 4xx-5xx, and
 * dumps a single screenshot per route.
 *
 * Usage:
 *   node tools/ui-smoke.mjs [email] [password] [baseUrl]
 */
import puppeteer from "puppeteer";
import { readFileSync, mkdirSync, writeFileSync } from "fs";

const EMAIL    = process.argv[2] ?? "admin@exsiem.local";
const PASSWORD = process.argv[3] ?? "TestPassword123!";
const BASE     = process.argv[4] ?? "http://localhost:5050";
const SS_DIR   = "/tmp/ui-smoke";
mkdirSync(SS_DIR, { recursive: true });

// Pull every <Route path="..."> out of App.tsx so we don't fall behind the
// app as it grows. Skip dynamic-segment routes (we can't fill :id from here).
function listRoutes() {
  const src = readFileSync("client/src/App.tsx", "utf8");
  const re = /<Route\s+path=["']([^"']+)["']/g;
  const out = new Set();
  let m;
  while ((m = re.exec(src)) !== null) {
    const p = m[1];
    if (p.includes(":")) continue;     // dynamic
    if (p === "/license") continue;    // depends on license state
    out.add(p);
  }
  return [...out];
}

async function main() {
  const browser = await puppeteer.launch({
    headless: "new",
    args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"],
  });
  const ctx  = await browser.createBrowserContext();
  const page = await ctx.newPage();
  await page.setViewport({ width: 1400, height: 900 });

  const errorsByRoute  = new Map();
  const networkByRoute = new Map();
  let currentRoute = "/";

  page.on("pageerror", (err) => {
    const arr = errorsByRoute.get(currentRoute) ?? [];
    arr.push(`pageerror: ${err.message}`);
    errorsByRoute.set(currentRoute, arr);
  });
  page.on("console", (msg) => {
    if (msg.type() === "error" || msg.type() === "warning") {
      const text = msg.text();
      // Skip noisy/unactionable cases — known dev-server messages etc.
      if (/React DevTools|Download the React|favicon|Failed to load resource: net::ERR_BLOCKED_BY_CLIENT/.test(text)) return;
      const arr = errorsByRoute.get(currentRoute) ?? [];
      arr.push(`${msg.type()}: ${text.slice(0, 240)}`);
      errorsByRoute.set(currentRoute, arr);
    }
  });
  page.on("response", (res) => {
    if (res.status() >= 400 && res.url().includes("/api/")) {
      const arr = networkByRoute.get(currentRoute) ?? [];
      const u = new URL(res.url()).pathname;
      arr.push(`${res.status()} ${res.request().method()} ${u}`);
      networkByRoute.set(currentRoute, arr);
    }
  });

  // ── Login ─────────────────────────────────────────────────────────────────
  console.log(`[login] ${EMAIL} → ${BASE}`);
  await page.goto(`${BASE}/`, { waitUntil: "domcontentloaded", timeout: 20000 });
  await new Promise(r => setTimeout(r, 800));
  await page.type('input[type="email"], input[name="email"]', EMAIL);
  await page.type('input[type="password"], input[name="password"]', PASSWORD);
  await Promise.all([
    page.click('button[type="submit"]'),
    page.waitForNavigation({ waitUntil: "domcontentloaded", timeout: 20000 }).catch(() => {}),
  ]);
  // Give the SPA a moment to settle
  await new Promise(r => setTimeout(r, 2500));

  // ── Walk every route ──────────────────────────────────────────────────────
  const routes = listRoutes();
  console.log(`[walk] ${routes.length} routes\n`);
  const navTimings = [];

  for (const route of routes) {
    currentRoute = route;
    const url = `${BASE}${route}`;
    const t0 = Date.now();
    try {
      // domcontentloaded + fixed settle: the app keeps live SSE / websocket
      // sockets so networkidle0 NEVER fires. domcontentloaded covers the
      // initial paint; 1.5s settle lets React Query refetches surface any
      // page-load errors.
      await page.goto(url, { waitUntil: "domcontentloaded", timeout: 15000 });
      await new Promise(r => setTimeout(r, 1500));
    } catch (e) {
      const arr = errorsByRoute.get(currentRoute) ?? [];
      arr.push(`navigation: ${e.message}`);
      errorsByRoute.set(currentRoute, arr);
    }
    const dt = Date.now() - t0;
    navTimings.push({ route, ms: dt });
    const safeName = route.replace(/[^a-z0-9]+/gi, "_") || "root";
    await page.screenshot({ path: `${SS_DIR}/${safeName}.png`, fullPage: false }).catch(() => {});
    const errs = errorsByRoute.get(route) ?? [];
    const nets = networkByRoute.get(route) ?? [];
    const marker = errs.length || nets.length ? "❌" : "✓";
    console.log(`${marker} ${dt.toString().padStart(5)}ms  ${route}` +
      (errs.length ? `  [${errs.length} js]` : "") +
      (nets.length ? `  [${nets.length} net]` : ""));
  }

  // ── Report ────────────────────────────────────────────────────────────────
  navTimings.sort((a, b) => b.ms - a.ms);
  console.log("\n── Slowest 10 routes (full-load wall time) ──");
  for (const t of navTimings.slice(0, 10)) console.log(`  ${t.ms.toString().padStart(5)}ms  ${t.route}`);

  console.log("\n── Routes with errors ──");
  let bad = 0;
  for (const route of routes) {
    const errs = errorsByRoute.get(route) ?? [];
    const nets = networkByRoute.get(route) ?? [];
    if (errs.length === 0 && nets.length === 0) continue;
    bad++;
    console.log(`\n  ${route}`);
    for (const e of errs.slice(0, 6))  console.log(`    js  ${e}`);
    for (const n of nets.slice(0, 6))  console.log(`    net ${n}`);
  }

  const summary = {
    routesVisited: routes.length,
    routesWithIssues: bad,
    slowestRoutes: navTimings.slice(0, 10),
    byRoute: Object.fromEntries(
      routes.map(r => [r, {
        jsErrors: errorsByRoute.get(r) ?? [],
        networkErrors: networkByRoute.get(r) ?? [],
        navMs: navTimings.find(t => t.route === r)?.ms,
      }]),
    ),
  };
  writeFileSync(`${SS_DIR}/report.json`, JSON.stringify(summary, null, 2));
  console.log(`\nReport: ${SS_DIR}/report.json    Screenshots: ${SS_DIR}/*.png`);
  console.log(`Visited ${routes.length}, ${bad} with issues.`);

  await browser.close();
  process.exit(bad > 0 ? 1 : 0);
}

main().catch(err => { console.error("crash:", err); process.exit(2); });

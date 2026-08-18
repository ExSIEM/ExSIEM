/**
 * Page crash scanner — logs in, visits every route in a headless browser, and
 * records uncaught exceptions (white-screen crashes) and console errors per page.
 * Usage: node tools/page-crash-scan.mjs <email> <password> <baseUrl>
 *        (baseUrl may also be supplied via the EXSIEM_BASE env var)
 */
import puppeteer from "puppeteer";
import { readFileSync } from "node:fs";

const EMAIL = process.argv[2] ?? "ui@test.com";
const PASSWORD = process.argv[3] ?? "Sup3r!Pass23";
// Default matches the server's own default (server/index.ts: PORT || "5000"),
// honoring the same PORT env var, so a scan against a default install needs no
// arguments. The previous default of 5060 was doubly wrong: it is not the
// server's default, AND it sits on Chromium's restricted-ports list (SIP), so
// the browser refused it with ERR_UNSAFE_PORT before reaching the login page
// (B35 audit P3-02).
const BASE = process.argv[4] ?? process.env.EXSIEM_BASE
  ?? `http://localhost:${process.env.PORT || "5000"}`;

// If the operator DOES point the scan at a Chromium-restricted port (5060 and
// friends), explicitly allow it — harmless for already-safe ports — so the
// tool works without the operator needing to know this browser quirk.
const BASE_PORT = (() => { try { return new URL(BASE).port; } catch { return ""; } })();

// Derive the route list straight from App.tsx so the scan can NEVER drift behind
// the app: a page added without updating a hardcoded list would otherwise go
// unscanned forever. Falls back to the curated list below if App.tsx can't be read.
function routesFromApp() {
  try {
    const src = readFileSync(new URL("../client/src/App.tsx", import.meta.url), "utf8");
    const out = new Set();
    for (const m of src.matchAll(/<Route\s+path=["'`]([^"'`]+)["'`]/g)) {
      const p = m[1];
      if (p.includes(":") || p.includes("*")) continue; // skip param/wildcard routes (no valid id)
      out.add(p);
    }
    return [...out];
  } catch { return []; }
}

const FALLBACK_ROUTES = [
"/dashboard","/offenses","/siem-alerts","/attack-chains","/attack-path","/cases",
"/threat-hunting","/hunt-workbench","/log-search","/live-logs","/log-sources","/log-management",
"/ioc-management","/ioc-enrichment","/threat-intel","/community-intel","/dark-web-monitoring",
"/mitre-coverage","/ueba","/entity-profiling","/network-flow","/network-baseline","/network-hierarchy",
"/soc-command-center","/soc-metrics","/security-dashboard","/executive-dashboard",
"/operations","/roi-dashboard","/fleet-dashboard","/backup-dashboard","/billing",
"/correlation-rules","/detection-rules","/sigma-rules","/suppression-rules","/soar-playbooks",
"/zero-trust","/supply-chain","/purple-team","/deception","/breach-calculator","/compliance","/scheduled-reports",
"/ai-analyst","/ai-harness","/ai-models","/ai-task-assignments","/agents","/edr-integrations",
"/assets","/artifacts","/saved-searches","/exql","/federated-search","/observability",
"/users","/roles","/api-keys","/integrations","/branding","/tenants","/notifications",
"/security-audit-logs","/ip-access-rules","/sla-config","/retention-settings",
"/storage-settings","/data-export","/data-fields","/cluster-management","/update-center","/license",
"/mobile","/mobile-app","/api-documentation","/support",
];

// Precedence: explicit ROUTES env → live routes from App.tsx → curated fallback.
// The App-derived set is unioned with the fallback so nothing already covered is
// lost, and any newly-added page is picked up automatically.
const ROUTES = process.env.ROUTES
  ? process.env.ROUTES.split(",")
  : (() => {
      const derived = routesFromApp();
      return derived.length ? [...new Set([...derived, ...FALLBACK_ROUTES])].sort() : FALLBACK_ROUTES;
    })();

const results = [];

async function main() {
  const browser = await puppeteer.launch({
    headless: "new",
    args: [
      "--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage",
      ...(BASE_PORT ? [`--explicitly-allowed-ports=${BASE_PORT}`] : []),
    ],
  });
  const page = await browser.newPage();
  await page.setViewport({ width: 1440, height: 900 });

  // Establish session via in-page fetch (same-origin cookie).
  //
  // Land on a STATIC asset, not `/`. `/` boots the SPA, which immediately fires
  // its protected dashboard queries while still anonymous — so the scan's own
  // warm-up produced 401s on the very console-error channel the scan exists to
  // watch. An external Build 46 burn-in reported exactly two console errors and
  // had to spend a paragraph explaining that both were the harness's own doing.
  // That is the failure mode that matters here: a gate whose baseline is noisy
  // teaches its reader to discount the signal, and a genuine 401 during the
  // sweep would have been indistinguishable from this one. `manifest.json` is
  // served by the static handler, so it gives the same-origin context the login
  // fetch needs without executing a line of app code. `waitUntil: "commit"` is
  // enough for a JSON body and avoids waiting on subresources there are none of.
  await page.goto(`${BASE}/manifest.json`, { waitUntil: "commit" })
    .catch(() => page.goto(`${BASE}/`, { waitUntil: "domcontentloaded" }));
  const loginOk = await page.evaluate(async (email, pw) => {
    const r = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
      body: JSON.stringify({ email, password: pw }),
      credentials: "include",
    });
    return r.ok;
  }, EMAIL, PASSWORD);
  if (!loginOk) { console.error("LOGIN FAILED"); await browser.close(); process.exit(2); }

  for (const route of ROUTES) {
    const pageErrors = [];
    const consoleErrors = [];
    const onPageError = (err) => pageErrors.push(String(err?.message || err));
    const onConsole = (msg) => { if (msg.type() === "error") consoleErrors.push(msg.text()); };
    page.on("pageerror", onPageError);
    page.on("console", onConsole);
    let navErr = "";
    try {
      await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: 15000 });
    } catch (e2) { navErr = String(e2?.message || e2); }
    // Let React render + data-fetch effects run (catches async render crashes).
    // Poll for content rather than measuring once: lazy-loaded (React.lazy) pages
    // can sit on an empty Suspense fallback for a moment while their chunk loads,
    // which a single early measurement misreads as a white-screen crash. A GENUINE
    // crash (thrown error or a component that renders nothing) stays empty for the
    // whole window; a slow render fills in and clears the flag.
    const measure = () => page.evaluate(() => document.body?.innerText?.trim().length ?? 0);
    let bodyLen = 0;
    const deadline = Date.now() + 8000;
    do {
      await new Promise((r) => setTimeout(r, 500));
      bodyLen = await measure();
    } while (bodyLen < 20 && Date.now() < deadline);
    page.off("pageerror", onPageError);
    page.off("console", onConsole);

    const crashed = pageErrors.length > 0 || (bodyLen < 20 && !navErr);
    results.push({ route, crashed, bodyLen, pageErrors, consoleErrors, navErr });
    const tag = crashed ? "CRASH" : (consoleErrors.length ? "warn " : "ok   ");
    console.log(`  [${tag}] ${route}  body=${bodyLen}${pageErrors.length ? "  ERR: " + pageErrors[0].slice(0, 140) : ""}${navErr ? "  NAV: " + navErr.slice(0,60) : ""}`);
  }

  await browser.close();

  const crashes = results.filter((r) => r.crashed);
  console.log(`\n===== SUMMARY: ${results.length} pages, ${crashes.length} CRASHED =====`);
  for (const c of crashes) {
    console.log(`\n### ${c.route}  (body=${c.bodyLen})`);
    c.pageErrors.slice(0, 3).forEach((e) => console.log("   pageerror: " + e.slice(0, 220)));
    if (!c.pageErrors.length) c.consoleErrors.slice(0, 3).forEach((e) => console.log("   console: " + e.slice(0, 220)));
  }
  process.exit(crashes.length > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(3); });

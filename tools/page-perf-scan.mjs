/**
 * Page performance scan — loads every route against a busy instance and, within
 * a fixed observation window, measures: (1) the slowest backing API call (the
 * real lag source) and (2) time-to-content (when the page renders real content
 * vs. a spinner). Flags a page only if an API call is genuinely slow or the page
 * never renders content. Tolerant of the app's background polling.
 * Usage: node tools/page-perf-scan.mjs <email> <password> <baseUrl>
 */
import puppeteer from "puppeteer";
import { readFileSync } from "node:fs";

const EMAIL = process.argv[2] ?? "pf@test.com";
const PASSWORD = process.argv[3] ?? "Sup3r!Pass23";
const BASE = process.argv[4] ?? "http://localhost:8089";
const WINDOW_MS = 7000;      // observe each page for this long
const SLOW_REQ_MS = 2500;    // flag pages whose slowest API call exceeds this
const CONTENT_MIN = 400;     // chars of body text = "rendered real content"
const CONTENT_DEADLINE_MS = 6000; // content must appear within this

const ROUTES = process.env.ROUTES ? process.env.ROUTES.split(",") : [
"/dashboard","/offenses","/siem-alerts","/attack-chains","/cases","/threat-hunting","/hunt-workbench",
"/log-search","/live-logs","/log-sources","/ioc-management","/ioc-enrichment","/threat-intel",
"/mitre-coverage","/ueba","/entity-profiling","/network-flow","/network-baseline","/network-hierarchy",
"/soc-command-center","/soc-metrics","/security-dashboard","/executive-dashboard",
"/operations","/roi-dashboard","/fleet-dashboard","/zero-trust","/supply-chain","/purple-team",
"/deception","/compliance","/ai-analyst","/ai-harness","/ai-models","/agents","/assets",
"/artifacts","/saved-searches","/exql","/federated-search","/users","/roles","/api-keys","/integrations",
"/tenants","/notifications","/security-audit-logs","/correlation-rules","/detection-rules","/sigma-rules",
"/suppression-rules","/soar-playbooks","/cluster-management","/data-export","/billing","/scheduled-reports",
];

async function main() {
  const browser = await puppeteer.launch({ headless: "new", args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"] });
  const page = await browser.newPage();
  await page.setViewport({ width: 1440, height: 900 });
  await page.goto(`${BASE}/`, { waitUntil: "domcontentloaded" });
  const ok = await page.evaluate(async (e, p) => {
    const r = await fetch("/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" }, body: JSON.stringify({ email: e, password: p }), credentials: "include" });
    return r.ok;
  }, EMAIL, PASSWORD);
  if (!ok) { console.error("LOGIN FAILED"); await browser.close(); process.exit(2); }
  // The free-software notice (client/src/components/EulaModal.tsx) opens over every page
  // until the account has accepted it once, and a scan that never accepts reads
  // every route as "still loading" (every page STALLed on 2026-11-01). Accept it
  // the way a first-time admin does, with the version the client ships.
  const EULA_VERSION = /export const EULA_VERSION = "([^"]+)"/.exec(readFileSync(new URL("../client/src/components/EulaModal.tsx", import.meta.url), "utf8"))?.[1] ?? "";
  await page.evaluate(async (v) => {
    await fetch("/api/auth/accept-eula", { method: "POST", headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" }, body: JSON.stringify({ version: v }), credentials: "include" }).catch(() => {});
  }, EULA_VERSION);

  const reqStart = new Map();
  let slowest = { url: "", ms: 0 };
  const onReq = (req) => { if (req.url().includes("/api/")) reqStart.set(req, Date.now()); };
  const finish = (req) => {
    if (reqStart.has(req)) {
      const ms = Date.now() - reqStart.get(req); reqStart.delete(req);
      if (ms > slowest.ms) slowest = { url: req.url().replace(BASE, "").split("?")[0], ms };
    }
  };
  page.on("request", onReq);
  page.on("requestfinished", finish);
  page.on("requestfailed", finish);

  const results = [];
  for (const route of ROUTES) {
    reqStart.clear(); slowest = { url: "", ms: 0 };
    const t0 = Date.now();
    try { await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: 20000 }); } catch {}
    // Poll for content to appear; keep observing for the full window for slow APIs.
    let contentMs = -1;
    while (Date.now() - t0 < WINDOW_MS) {
      await new Promise((r) => setTimeout(r, 200));
      if (contentMs < 0) {
        const len = await page.evaluate(() => document.body?.innerText?.trim().length ?? 0);
        if (len >= CONTENT_MIN) contentMs = Date.now() - t0;
      }
    }
    const noContent = contentMs < 0 || contentMs > CONTENT_DEADLINE_MS;
    const slowApi = slowest.ms > SLOW_REQ_MS;
    const bad = noContent || slowApi;
    const tag = bad ? "SLOW " : "ok   ";
    results.push({ route, contentMs, slowest: { ...slowest }, noContent, slowApi });
    console.log(`  [${tag}] ${route}  content=${contentMs < 0 ? "NONE" : contentMs + "ms"}  slowestAPI=${slowest.ms}ms ${slowest.url}`);
  }
  await browser.close();

  const bad = results.filter((r) => r.noContent || r.slowApi);
  const maxApi = results.reduce((m, r) => Math.max(m, r.slowest.ms), 0);
  console.log(`\n===== PERF (busy instance): ${results.length} pages | ${bad.length} flagged =====`);
  console.log(`max API latency across all pages: ${maxApi}ms`);
  console.log("\n-- top 10 slowest backing API calls --");
  results.sort((a, b) => b.slowest.ms - a.slowest.ms).slice(0, 10).forEach((r) => console.log(`   ${r.slowest.ms}ms  ${r.slowest.url}  (${r.route})`));
  console.log("\n-- slowest to render content --");
  results.sort((a, b) => (b.contentMs) - (a.contentMs)).slice(0, 8).forEach((r) => console.log(`   ${r.contentMs < 0 ? "NONE" : r.contentMs + "ms"}  ${r.route}`));
  process.exit(bad.length ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(3); });

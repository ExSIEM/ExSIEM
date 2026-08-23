/**
 * Client-side CPU scan — the counterpart to tools/page-perf-scan.mjs.
 *
 * page-perf-scan measures the SERVER: how long each backing API took, and how
 * long until content appeared. That misses the case the operator actually feels
 * on a fast backend — the browser main thread pinned rendering the response.
 *
 * This measures the CLIENT. For each route it records, over a fixed settle
 * window after navigation:
 *   - long tasks (>50ms of uninterrupted main-thread work) and their total,
 *     which is what makes clicks and typing lag
 *   - scripting / layout / style-recalc time from the CDP performance counters
 *   - DOM node count and the largest single list rendered, since an unwindowed
 *     table is the usual cause of both
 *
 * A page is flagged when it blocks the main thread beyond BLOCK_MS or renders
 * more than NODE_BUDGET DOM nodes — either one means the page is slow for a
 * reason no server fix can reach.
 *
 * Usage: node tools/ui-cpu-scan.mjs <email> <password> <baseUrl> [routes,csv]
 */
import puppeteer from "puppeteer";

const EMAIL = process.argv[2] ?? "perf@test.com";
const PASSWORD = process.argv[3] ?? "Sup3r!Pass23";
const BASE = process.argv[4] ?? "http://localhost:8091";
const SETTLE_MS = 6000;    // observe each route this long after navigation
const BLOCK_MS = 400;      // total long-task time above this = flagged
const NODE_BUDGET = 6000;  // DOM nodes above this = flagged

const ROUTES = (process.argv[5] ?? process.env.ROUTES ?? [
  "/dashboard", "/offenses", "/siem-alerts", "/attack-chains", "/cases", "/threat-hunting",
  "/log-search", "/log-sources", "/ioc-management", "/ioc-enrichment", "/threat-intel",
  "/mitre-coverage", "/ueba", "/entity-profiling", "/network-flow", "/network-hierarchy",
  "/soc-command-center", "/security-dashboard", "/executive-dashboard", "/operations",
  "/roi-dashboard", "/fleet-dashboard", "/zero-trust", "/supply-chain", "/purple-team",
  "/deception", "/compliance", "/ai-models", "/agents", "/assets", "/artifacts",
  "/exql", "/users", "/roles", "/integrations", "/tenants", "/security-audit-logs",
  "/correlation-rules", "/detection-rules", "/sigma-rules", "/soar-playbooks",
  "/vulnerabilities", "/data-fields", "/storage-settings", "/community-intel",
].join(",")).split(",").filter(Boolean);

async function main() {
  const browser = await puppeteer.launch({
    headless: "new",
    args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"],
  });
  const page = await browser.newPage();
  await page.setViewport({ width: 1440, height: 900 });

  await page.goto(`${BASE}/`, { waitUntil: "domcontentloaded" });
  const ok = await page.evaluate(async (e, p) => {
    const r = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
      body: JSON.stringify({ email: e, password: p }),
      credentials: "include",
    });
    return r.ok;
  }, EMAIL, PASSWORD);
  if (!ok) { console.error("LOGIN FAILED"); await browser.close(); process.exit(2); }

  // Install a PerformanceObserver that survives navigation, collecting long tasks.
  await page.evaluateOnNewDocument(() => {
    window.__longTasks = [];
    try {
      new PerformanceObserver((list) => {
        for (const e of list.getEntries()) window.__longTasks.push(Math.round(e.duration));
      }).observe({ entryTypes: ["longtask"] });
    } catch { /* no longtask support */ }
  });

  const cdp = await page.target().createCDPSession();
  await cdp.send("Performance.enable");

  const rows = [];
  for (const route of ROUTES) {
    try {
      await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: 25000 });
    } catch { rows.push({ route, error: "navigation timeout" }); continue; }

    const before = metricMap(await cdp.send("Performance.getMetrics"));
    await new Promise((r) => setTimeout(r, SETTLE_MS));
    const after = metricMap(await cdp.send("Performance.getMetrics"));

    const shape = await page.evaluate(() => {
      // Widest repeated sibling group = the biggest list the page renders.
      let widest = 0, widestTag = "";
      for (const el of document.querySelectorAll("tbody, ul, ol, div")) {
        const n = el.children.length;
        if (n > widest) { widest = n; widestTag = el.tagName.toLowerCase() + (el.className ? "." + String(el.className).split(/\s+/)[0] : ""); }
      }
      const lt = window.__longTasks ?? [];
      return {
        nodes: document.getElementsByTagName("*").length,
        widest, widestTag,
        longTasks: lt.length,
        blockingMs: lt.reduce((a, b) => a + b, 0),
        maxTaskMs: lt.length ? Math.max(...lt) : 0,
      };
    });
    // Reset for the next route (the observer persists across navigations).
    await page.evaluate(() => { window.__longTasks = []; });

    rows.push({
      route,
      ...shape,
      scriptMs: Math.round((after.ScriptDuration - before.ScriptDuration) * 1000),
      layoutMs: Math.round((after.LayoutDuration - before.LayoutDuration) * 1000),
      styleMs: Math.round((after.RecalcStyleDuration - before.RecalcStyleDuration) * 1000),
      listeners: after.JSEventListeners,
    });
  }

  await browser.close();
  report(rows);
}

function metricMap(res) {
  const m = {};
  for (const { name, value } of res.metrics) m[name] = value;
  return m;
}

function report(rows) {
  const good = rows.filter((r) => !r.error);
  const flagged = good.filter((r) => r.blockingMs > BLOCK_MS || r.nodes > NODE_BUDGET);

  console.log(`\n${"route".padEnd(24)} ${"block".padStart(7)} ${"maxTask".padStart(8)} ${"script".padStart(7)} ${"layout".padStart(7)} ${"nodes".padStart(7)} ${"widest".padStart(7)}`);
  for (const r of [...good].sort((a, b) => b.blockingMs - a.blockingMs)) {
    const flag = r.blockingMs > BLOCK_MS || r.nodes > NODE_BUDGET ? " <<<" : "";
    console.log(
      `${r.route.padEnd(24)} ${(r.blockingMs + "ms").padStart(7)} ${(r.maxTaskMs + "ms").padStart(8)} ` +
      `${(r.scriptMs + "ms").padStart(7)} ${(r.layoutMs + "ms").padStart(7)} ` +
      `${String(r.nodes).padStart(7)} ${String(r.widest).padStart(7)}${flag}`,
    );
  }
  for (const r of rows.filter((r) => r.error)) console.log(`${r.route.padEnd(24)} ERROR ${r.error}`);

  console.log(`\n===== UI CPU: ${good.length} routes | ${flagged.length} flagged =====`);
  console.log(`(flag: >${BLOCK_MS}ms main-thread blocking, or >${NODE_BUDGET} DOM nodes)`);
  if (flagged.length) {
    console.log("\n-- flagged --");
    for (const r of flagged.sort((a, b) => b.blockingMs - a.blockingMs)) {
      console.log(`  ${r.route}: ${r.blockingMs}ms blocking over ${r.longTasks} long tasks (worst ${r.maxTaskMs}ms), ` +
        `${r.nodes} nodes, widest list ${r.widest} children in <${r.widestTag}>`);
    }
  }
  process.exit(flagged.length ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(3); });

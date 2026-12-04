/**
 * Detail-view interaction scan — for data-heavy pages, clicks the first
 * card/row to open detail modals/drawers and captures render crashes that a
 * static page-load scan misses (e.g. detail panels reading nested jsonb).
 * Usage: node tools/detail-click-scan.mjs <email> <password> <baseUrl>
 */
import puppeteer from "puppeteer";
import { readFileSync } from "node:fs";

const EMAIL = process.argv[2] ?? "ui@test.com";
const PASSWORD = process.argv[3] ?? "Sup3r!Pass23";
const BASE = process.argv[4] ?? "http://localhost:8088";

// Pages whose detail/modal views render nested data.
const PAGES = [
  "/attack-chains", "/offenses", "/cases", "/siem-alerts", "/ueba",
  "/ioc-management", "/hunt-workbench", "/saved-searches", "/threat-intel",
  "/entity-profiling", "/soc-command-center", "/network-hierarchy", "/correlation-rules",
];

// Candidate clickable selectors, in priority order.
const CLICK_SELECTORS = [
  "[data-testid*='card']", "[class*='cursor-pointer']", "table tbody tr",
  "[role='button']", ".rounded-lg.border", "li[class*='hover']",
];

const results = [];

async function main() {
  const browser = await puppeteer.launch({
    headless: "new",
    args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"],
  });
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

  for (const route of PAGES) {
    const errors = [];
    const onErr = (e) => errors.push(String(e?.message || e));
    page.on("pageerror", onErr);
    try {
      await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: 15000 });
      await new Promise((r) => setTimeout(r, 2000));
      let clicked = 0;
      for (const sel of CLICK_SELECTORS) {
        const els = await page.$$(sel);
        if (els.length > 0) {
          // Click up to 2 candidate elements to open detail/modal
          for (const el of els.slice(0, 2)) {
            try { await el.click({ delay: 10 }); await new Promise((r) => setTimeout(r, 900)); clicked++; } catch { /* not clickable */ }
            // Close any opened dialog with Escape so the next click isn't blocked
            try { await page.keyboard.press("Escape"); await new Promise((r) => setTimeout(r, 250)); } catch {}
          }
          if (clicked > 0) break;
        }
      }
      const tag = errors.length ? "CRASH" : "ok   ";
      console.log(`  [${tag}] ${route}  clicked=${clicked}${errors.length ? "  ERR: " + errors[0].slice(0, 160) : ""}`);
    } catch (e) {
      console.log(`  [navfail] ${route}  ${String(e?.message || e).slice(0, 80)}`);
    }
    page.off("pageerror", onErr);
    results.push({ route, errors });
  }
  await browser.close();
  const crashed = results.filter((r) => r.errors.length);
  console.log(`\n===== DETAIL SCAN: ${results.length} pages, ${crashed.length} CRASHED =====`);
  crashed.forEach((c) => console.log(`### ${c.route}\n   ${c.errors[0].slice(0, 240)}`));
  process.exit(crashed.length ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(3); });

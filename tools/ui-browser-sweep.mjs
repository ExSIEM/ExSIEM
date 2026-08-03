// Real-browser UI sweep: log in as an admin, visit every parameter-free route
// from client/src/App.tsx in headless Chromium, and report per page:
//   - uncaught JS errors (pageerror) and console errors
//   - HTTP responses >= 400 issued by the page
//   - React error-boundary / ChunkLoadError screens
//   - spinners still visible after the settle window (stuck-loading signal)
//   - near-empty body text (blank-page signal)
// This catches the runtime failure class ("page spins forever", "blank until
// refresh") that static analysis structurally cannot.
//
// Usage: node tools/ui-browser-sweep.mjs   (server on :5000; set EXSIEM_UI_EMAIL /
//        EXSIEM_UI_PASSWORD to override the login; EXSIEM_UI_SETTLE_MS to widen
//        the per-page settle window — heavy pages on a loaded host need ~15s,
//        and a too-tight window reports slow hydration as blank pages)
//
// Known intentional spinner: soc-command-center's auto-refresh toggle spins its
// RefreshCw icon by design while auto-refresh is active — a spin=1 there with a
// full body is the live indicator, not a stuck page.
import { chromium } from "playwright-core";
import { execSync } from "node:child_process";

const BASE = "http://localhost:5000";
const routes = execSync(`grep -oP 'path="/[^"]*"' client/src/App.tsx`)
  .toString().split("\n").map(l => l.replace(/^path="|"$/g, "")).filter(Boolean)
  .filter(r => !r.includes(":"))
  .filter((r, i, a) => a.indexOf(r) === i)
  // mobile-* are PWA install helpers; onboarding redirects; skip logout-ish none exist
  .filter(r => !["/mobile-install", "/mobile-app", "/onboarding"].includes(r));

const browser = await chromium.launch({ headless: true, executablePath: "/opt/pw-browsers/chromium-1194/chrome-linux/chrome" });
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });

// Login via the API on the shared cookie jar.
const login = await ctx.request.post(`${BASE}/api/auth/login`, {
  data: { email: process.env.EXSIEM_UI_EMAIL ?? "loadadmin@test.local", password: process.env.EXSIEM_UI_PASSWORD ?? "VerifySweep123!" },
});
if (login.status() !== 200) { console.error("LOGIN FAILED", login.status()); process.exit(1); }

const page = await ctx.newPage();
const findings = [];
let consoleErrs = [], pageErrs = [], badResponses = [];

page.on("console", m => { if (m.type() === "error") consoleErrs.push(m.text().slice(0, 300)); });
page.on("pageerror", e => pageErrs.push(String(e).slice(0, 300)));
page.on("response", r => {
  const u = r.url();
  if (r.status() >= 400 && u.startsWith(BASE)) badResponses.push(`${r.status()} ${u.replace(BASE, "").slice(0, 120)}`);
});

for (const route of routes) {
  consoleErrs = []; pageErrs = []; badResponses = [];
  let crashed = null;
  try {
    await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: 30_000 });
    await page.waitForTimeout(parseInt(process.env.EXSIEM_UI_SETTLE_MS ?? "10000", 10)); // let queries settle
  } catch (e) { crashed = String(e).slice(0, 200); }
  let spinners = 0, bodyLen = 0, errorBoundary = false;
  try {
    spinners = await page.locator(".animate-spin:visible").count();
    bodyLen = (await page.locator("body").innerText()).length;
    errorBoundary = (await page.locator("text=/something went wrong|chunkloaderror|error boundary/i").count()) > 0;
  } catch { /* page dead */ }
  const uniq = (a) => [...new Set(a)];
  const entry = {
    route, crashed, errorBoundary, spinners, bodyLen,
    pageErrs: uniq(pageErrs).slice(0, 3),
    consoleErrs: uniq(consoleErrs).slice(0, 3),
    badResponses: uniq(badResponses).slice(0, 5),
  };
  const bad = crashed || errorBoundary || entry.pageErrs.length || entry.badResponses.length || spinners > 0 || bodyLen < 50;
  if (bad) findings.push(entry);
  console.log(`${bad ? "WARN" : "ok  "} ${route}  body=${bodyLen} spin=${spinners} jsErr=${entry.pageErrs.length} http=${entry.badResponses.length}${crashed ? " CRASH" : ""}${errorBoundary ? " BOUNDARY" : ""}`);
}
console.log("\n=== FINDINGS ===");
console.log(JSON.stringify(findings, null, 1));
await browser.close();

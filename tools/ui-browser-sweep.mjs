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
//        EXSIEM_UI_RECHECK_MS (default 20000) — a page that looks stuck or blank
//        is settled again for this long and re-measured before it is reported,
//        so slow hydration does not masquerade as a broken page.
//        EXSIEM_UI_ROUTE_DEADLINE_MS (default 120000) — hard cap per route. A
//        wedged page is reported as WEDGED and replaced, instead of hanging the
//        whole sweep with no output.
//
// Exits non-zero on findings OR on an incomplete sweep. Coverage is printed
// ("swept N/M routes"), because a run that stopped a quarter of the way through
// otherwise prints the same banner as a run that checked everything.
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

let page = await ctx.newPage();
const findings = [];
let checked = 0;
let consoleErrs = [], pageErrs = [], badResponses = [];

/**
 * Hard deadline for one route's work.
 *
 * Every Playwright call below carries its own timeout, which is why it looked
 * safe — but the page/context can wedge in a way that leaves those calls simply
 * never settling. Observed: this sweep stopped emitting after route 23 of 90 and
 * sat at 0.4% CPU for nine minutes with no output and no error, while the route
 * it had stopped on (/network-hierarchy) rendered fine in 1,705 characters when
 * driven by a separate browser. So the page was wedged, not the application.
 *
 * A verification tool that hangs silently is worse than one that fails: in CI it
 * looks like "still running" until the job timeout kills it, and the run dies
 * with no summary and no findings — 67 routes never checked, and nothing saying
 * so. Bounding each route converts that into a reported finding and lets the
 * remaining routes run.
 */
const ROUTE_DEADLINE_MS = parseInt(process.env.EXSIEM_UI_ROUTE_DEADLINE_MS ?? "120000", 10);
function withDeadline(promise, ms, label) {
  let t;
  return Promise.race([
    promise.finally(() => clearTimeout(t)),
    new Promise((_, rej) => { t = setTimeout(() => rej(new Error(`route deadline exceeded after ${ms}ms (${label})`)), ms); }),
  ]);
}

/**
 * Attach the collectors. Defined as a function rather than inline because a
 * wedged page has to be replaced mid-sweep, and a replacement page with no
 * listeners would silently report zero JS errors and zero failed responses for
 * every route after the wedge — turning one hang into a run that looks cleaner
 * than the truth.
 */
function wirePage(p) {
  p.on("console", m => { if (m.type() === "error") consoleErrs.push(m.text().slice(0, 300)); });
  p.on("pageerror", e => pageErrs.push(String(e).slice(0, 300)));
  p.on("response", r => {
    const u = r.url();
    if (r.status() >= 400 && u.startsWith(BASE)) badResponses.push(`${r.status()} ${u.replace(BASE, "").slice(0, 120)}`);
  });
}
wirePage(page);

for (const route of routes) {
  consoleErrs = []; pageErrs = []; badResponses = [];
  let crashed = null;
  let spinners = 0, bodyLen = 0, errorBoundary = false;
  let wedged = false;

  try {
    await withDeadline((async () => {
      try {
        await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: 30_000 });
        await page.waitForTimeout(parseInt(process.env.EXSIEM_UI_SETTLE_MS ?? "10000", 10)); // let queries settle
      } catch (e) { crashed = String(e).slice(0, 200); }
      try {
        spinners = await page.locator(".animate-spin:visible").count();
        bodyLen = (await page.locator("body").innerText()).length;
        errorBoundary = (await page.locator("text=/something went wrong|chunkloaderror|error boundary/i").count()) > 0;
      } catch { /* page dead */ }
    })(), ROUTE_DEADLINE_MS, route);
  } catch (e) {
    // The page stopped responding entirely. Report it and replace the page so
    // the remaining routes still get checked — a wedge on route 23 must not
    // silently cost the other 67.
    wedged = true;
    crashed = String(e?.message ?? e).slice(0, 200);
    try { await page.close({ runBeforeUnload: false }).catch(() => {}); } catch { /* already gone */ }
    try { page = await ctx.newPage(); wirePage(page); }
    catch (e2) { console.error(`FATAL: could not recreate the page after a wedge on ${route}: ${e2}`); break; }
  }
  // ── Re-check the TRANSIENT signals before reporting them ──────────────────
  //
  // "still spinning" and "near-empty body" are the two signals that are also
  // what a perfectly healthy page looks like while it is still hydrating. The
  // settle window is a guess, and the header above already concedes it ("heavy
  // pages on a loaded host need ~15s, and a too-tight window reports slow
  // hydration as blank pages"). Conceding it in a comment does not stop the
  // report from saying WARN.
  //
  // Measured: /notifications reported body=0 at the default 10s window while the
  // host was busy, and rendered 2431 characters with zero JS errors and zero
  // failed requests when given 25s. That is a false alarm on a working page —
  // and a sweep that cries wolf is one an operator learns to skim, which costs
  // more than the flake itself.
  //
  // So a suspected stuck/blank page is given one more, longer settle and
  // re-measured. A genuinely blank page stays blank; a slow one fills in. Errors
  // and failed HTTP responses are NOT re-checked: those already happened, and
  // waiting longer cannot un-happen them.
  if (!crashed && (spinners > 0 || bodyLen < 50)) {
    try {
      await page.waitForTimeout(parseInt(process.env.EXSIEM_UI_RECHECK_MS ?? "20000", 10));
      const spinners2 = await page.locator(".animate-spin:visible").count();
      const bodyLen2 = (await page.locator("body").innerText()).length;
      if (spinners2 < spinners || bodyLen2 > bodyLen) {
        console.log(`     ↻ ${route}: recheck after a longer settle — body ${bodyLen}→${bodyLen2}, spinners ${spinners}→${spinners2}`);
      }
      spinners = spinners2; bodyLen = bodyLen2;
    } catch { /* page dead — leave the first reading, which is the honest one */ }
  }

  const uniq = (a) => [...new Set(a)];
  const entry = {
    route, crashed, errorBoundary, spinners, bodyLen, wedged,
    pageErrs: uniq(pageErrs).slice(0, 3),
    consoleErrs: uniq(consoleErrs).slice(0, 3),
    badResponses: uniq(badResponses).slice(0, 5),
  };
  // The one documented intentional spinner (see the header): soc-command-center
  // spins its RefreshCw icon while auto-refresh is on. Encoded here rather than
  // left as prose, because the exit code below is only useful if a clean run can
  // actually exit 0 — a gate that always fails is a gate everyone turns off. The
  // exemption is narrow: it covers ONLY the spinner, ONLY on that route, and
  // only when the page also rendered a real body. A blank soc-command-center, or
  // one with JS errors or failed requests, still reports.
  const intentionalSpinner = route === "/soc-command-center" && spinners > 0 && bodyLen >= 50;
  const bad = crashed || errorBoundary || entry.pageErrs.length || entry.badResponses.length
    || (spinners > 0 && !intentionalSpinner) || bodyLen < 50;
  if (bad) findings.push(entry);
  console.log(`${bad ? "WARN" : "ok  "} ${route}  body=${bodyLen} spin=${spinners}${intentionalSpinner ? "(by design)" : ""} jsErr=${entry.pageErrs.length} http=${entry.badResponses.length}${crashed ? " CRASH" : ""}${errorBoundary ? " BOUNDARY" : ""}${wedged ? " WEDGED" : ""}`);
  checked++;
}

// Say how much of the sweep actually ran. A run that covered 23 of 90 routes
// and a run that covered all 90 print the same "=== FINDINGS ===" banner, and
// without this line a truncated sweep reads as a clean bill of health for pages
// it never opened.
console.log(`\nswept ${checked}/${routes.length} routes${checked < routes.length ? "  ⚠️  INCOMPLETE — the remaining routes were never checked" : ""}`);
const wedgedRoutes = findings.filter(f => f.wedged).map(f => f.route);
if (wedgedRoutes.length) console.log(`wedged (page stopped responding, skipped): ${wedgedRoutes.join(", ")}`);
console.log("\n=== FINDINGS ===");
console.log(JSON.stringify(findings, null, 1));
await browser.close();
// Non-zero on an incomplete sweep as well as on findings: a hang that skips
// two thirds of the routes must not exit 0 into a green CI check.
process.exit(findings.length > 0 || checked < routes.length ? 1 : 0);

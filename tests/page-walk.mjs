/**
 * Click through EVERY page in the app as a logged-in admin, in a real browser.
 *
 * The companion to tests/first-run-journey.mjs. That one proves a new user can
 * get IN; this one proves that once in, the product is not a minefield of dead
 * pages. Both exist because a defect can be invisible to every source-level test
 * and still make the product unusable — a blank screen from a reload loop threw
 * away React's output AND the console with it, so nothing anywhere reported it.
 *
 * For each route it asserts:
 *   - the page renders real content (not an empty shell)
 *   - it does not land on the ErrorBoundary / crash screen
 *   - no uncaught JavaScript error fires while it is open
 *   - no 5xx comes back from the API calls it makes
 *   - it settles: no reload loop on that route
 *
 * A 4xx is NOT failed. Plenty of pages legitimately 401/403/404 on an install
 * with no data or for a role that lacks a permission; that is the product
 * working. A 5xx is a server fault and always fails.
 *
 * Routes come from client/src/App.tsx so this cannot silently stop covering a
 * page someone adds — a route the walker does not know about is reported.
 *
 * Usage: node tests/page-walk.mjs http://127.0.0.1:5210 [email] [password]
 */
import { chromium } from 'playwright-core';
import { existsSync } from 'node:fs';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { classifyVisit, CHUNK_RELOAD_FLAG } from './lib/page-walk-classify.mjs';

const BASE = process.argv[2] || 'http://127.0.0.1:5210';
const EMAIL = process.argv[3] || 'firstuser@local.test';
const PASS  = process.argv[4] || 'FirstUser1234!';
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

// Routes straight from the router, so coverage cannot silently drift.
const app = readFileSync(join(ROOT, 'client', 'src', 'App.tsx'), 'utf8');
const ROUTES = [...new Set([...app.matchAll(/path="(\/[a-z0-9-]*)"/g)].map(m => m[1]))].sort();

// Skipped with a stated reason, never silently.
const SKIP = {
  '/mfa-setup': 'navigates away by design once MFA is already configured',
};

let pass = 0, fail = 0; const fails = [];
const ok = (c, m) => { if (c) { pass++; } else { fail++; fails.push(m); } };

// The sandbox path is used only where it exists (Claude's remote environment
// preinstalls Chromium there); anywhere else — GitHub runners included — fall
// back to Playwright's own resolution of the browser `npx playwright install`
// provides. Hard-coding the sandbox path was exactly why this test could not
// launch on CI's first-ever real execution.
const SANDBOX_CHROMIUM = '/opt/pw-browsers/chromium';
const launchOpts = { args: ['--no-sandbox'] };
if (existsSync(SANDBOX_CHROMIUM)) launchOpts.executablePath = SANDBOX_CHROMIUM;
const b = await chromium.launch(launchOpts);
const ctx = await b.newContext();
// Registered ONCE, on the context: every document load bumps a per-route counter
// that survives a reload, so a route that reload-loops is caught the same way the
// first-run journey catches it.
await ctx.addInitScript(() => {
  try { const n = (parseInt(sessionStorage.getItem('__pl') || '0', 10) || 0) + 1; sessionStorage.setItem('__pl', String(n)); } catch (e) { }
});
let p = await ctx.newPage();

// Log in once; the session cookie carries through every route.
const login = await p.request.post(BASE + '/api/auth/login', { data: { email: EMAIL, password: PASS } });
if (!login.ok()) { console.log('✗ could not log in (HTTP ' + login.status() + ') — is this the admin created by the first-run journey?'); await b.close(); process.exit(2); }
await ctx.addCookies((await login.headersArray()).filter(h => h.name.toLowerCase() === 'set-cookie')
  .map(h => { const [kv] = h.value.split(';'); const i = kv.indexOf('='); return { name: kv.slice(0, i), value: kv.slice(i + 1), url: BASE }; }));

console.log(`\nwalking ${ROUTES.length} routes as ${EMAIL}\n`);
const broken = [];
// Queue with an attempt counter: a route that fails ONLY transiently (a NAV
// timeout or the watchdog) gets one retry at the end of the walk. On a shared
// 1-core runner the server's event loop can stall for seconds — long enough
// for one goto to time out — without the page being broken at all: CI hit
// exactly that on /artifacts while the identical production boot walks 93/93
// locally. A crash screen, JS error, 5xx, empty render or reload loop is
// never retried, and a second transient failure is recorded as real.
// A retry is only meaningful if the server is ACTUALLY responsive when it runs.
// Measured on a GitHub runner: the stalls arrive as ~2-minute windows separated
// by a few seconds of health, so re-queuing to the end of the walk lands the
// retry inside the next stall about as often as not — six routes failed twice
// and were reported "persisted across retry" while the same walk passes 93/94
// locally with zero blocking events over 2s. Wait for /api/health to answer
// promptly before spending the retry. Capped, and the cap is reported: if the
// server never becomes responsive, that IS the finding and the retry proceeds
// anyway so the walk still fails honestly rather than hanging.
async function waitForResponsive(maxWaitMs = 180000) {
  const started = Date.now();
  while (Date.now() - started < maxWaitMs) {
    const t0 = Date.now();
    try {
      const r = await p.request.get(BASE + '/api/health', { timeout: 5000 });
      if (r.ok() && Date.now() - t0 < 2000) return { waitedMs: Date.now() - started, responsive: true };
    } catch { /* still stalled */ }
    await new Promise((res) => setTimeout(res, 2000));
  }
  return { waitedMs: Date.now() - started, responsive: false };
}

/** Per-route wall-clock, kept for the end-of-walk profile. */
const timings = [];
const queue = ROUTES.map((r) => ({ route: r, attempt: 1 }));
while (queue.length) {
  const { route, attempt } = queue.shift();
  if (attempt > 1) {
    const { waitedMs, responsive } = await waitForResponsive();
    if (waitedMs > 2000) {
      console.log(`    ⏸ waited ${Math.round(waitedMs / 1000)}s for the server to answer /api/health before retrying ${route}` +
        (responsive ? '' : ' — it never did; retrying anyway so the failure is recorded honestly'));
    }
  }
  if (SKIP[route]) { console.log(`  ⊘ ${route.padEnd(26)} skipped — ${SKIP[route]}`); continue; }
  const errs = [], server5xx = [];
  const onErr = e => errs.push(String(e).split('\n')[0].slice(0, 120));
  const onRes = r => { if (r.status() >= 500) server5xx.push(r.status() + ' ' + new URL(r.url()).pathname); };
  p.on('pageerror', onErr); p.on('response', onRes);
  let info = { kids: 0, text: '', loads: '1', chunkFlag: null, crashed: false };
  // Hard per-route watchdog OUTSIDE Playwright's own timeouts: goto has one,
  // but p.evaluate does not, and a route whose page wedges the renderer (or a
  // navigation stuck beyond goto's deadline) hangs every later call. On CI the
  // first such route froze the walk for 52 minutes with zero output until the
  // job timeout killed it. The watchdog fails the ROUTE and the walk recreates
  // the page so one bad route can never take the other ninety down with it.
  let wedged = false;
  // Wall-clock per phase. The walk's whole open question is WHERE the time
  // goes on a shared runner, and until now the output carried no number at
  // all for a route that passed — so a route drifting from 1.2s to 40s was
  // invisible right up until it crossed a budget and became a hard failure.
  const t0Route = Date.now();
  const timing = { navMs: 0, contentMs: 0, evalMs: 0, totalMs: 0 };
  // A retry gets a materially longer budget than the first attempt. Measured on
  // a GitHub runner: /sso-config's retry ran at 21:52:45 immediately after five
  // other retries had each loaded in 1.2s and after /api/health answered inside
  // 2s — then it timed out at 45s. The stalls in that run arrived every ~60-75s,
  // so a window opened underneath the retry AFTER the health check passed: a race
  // the waiter cannot close, only outlast. The same page loads in 39-45ms
  // locally with zero page errors. A genuinely broken page still fails both
  // attempts — this only stops a two-minute CPU stall from being reported as one.
  const navBudget = attempt > 1 ? 120000 : 45000;
  const wedgeBudget = attempt > 1 ? 150000 : 75000;
  const watchdog = new Promise((resolve) => setTimeout(() => { wedged = true; resolve('WEDGED'); }, wedgeBudget));
  const visit = (async () => {
  try {
    // Reset the per-route load counter BEFORE navigating. The script that
    // increments it is registered ONCE, on the context — registering it per
    // iteration stacks another copy each time, so every load counts N and the
    // walker reports a reload loop that is purely its own bookkeeping.
    // Clear the app's self-heal flag together with the counter. Without this a
    // flag left behind by an EARLIER route would excuse the next route's extra
    // document load, and the reload-loop detector — the reason this walker
    // exists — would stop being able to fail.
    await p.evaluate((flagKey) => {
      try { sessionStorage.setItem('__pl', '0'); sessionStorage.removeItem(flagKey); } catch (e) { }
    }, CHUNK_RELOAD_FLAG).catch(() => { });
    const tNav = Date.now();
    await p.goto(BASE + route, { waitUntil: 'domcontentloaded', timeout: navBudget });
    timing.navMs = Date.now() - tNav;
    const tContent = Date.now();
    // Wait for the page to actually render, rather than sleeping a fixed amount.
    // A flat 2.6s reported /ueba as EMPTY purely because that page hydrates more
    // slowly than the others — a harness artefact indistinguishable, in the
    // output, from a genuinely dead page. Wait for real content with a generous
    // deadline; only a page that never produces any is reported empty.
    await p.waitForFunction(
      () => (document.body.innerText || '').trim().length > 60,
      undefined, { timeout: 15000 },
    ).catch(() => { /* fall through — the assertions below record what it is */ });
    timing.contentMs = Date.now() - tContent;
    await p.waitForTimeout(900);   // let the last render settle
    const tEval = Date.now();
    info = await p.evaluate((flagKey) => ({
      kids: document.getElementById('root')?.childElementCount ?? 0,
      text: (document.body.innerText || '').replace(/\s+/g, ' ').trim(),
      loads: sessionStorage.getItem('__pl') || '?',
      // What the APP says about any extra document load. lazyWithReload records
      // its one deliberate self-heal here; without this the walker could only
      // see "it loaded twice" and never why.
      chunkFlag: sessionStorage.getItem(flagKey),
      // A dedicated marker, never prose. Matching visible text for "application
      // error" reported /exql as crashed because that page lists a saved query
      // called "Application error rate by service" — a real page failing a real
      // check for a completely unrelated reason.
      crashed: !!document.querySelector('[data-testid="error-boundary"]'),
    }), CHUNK_RELOAD_FLAG);
    timing.evalMs = Date.now() - tEval;
  } catch (e) { errs.push('NAV: ' + e.message.slice(0, 100)); }
  })();
  await Promise.race([visit, watchdog]);
  timing.totalMs = Date.now() - t0Route;
  timings.push({ route, attempt, ...timing });
  p.off('pageerror', onErr); p.off('response', onRes);
  if (wedged) {
    errs.push('WEDGED: route did not settle within 75s — page recreated');
    try { await p.close({ runBeforeUnload: false }); } catch (e) { }
    p = await ctx.newPage();
  }

  const { bad, transient, why, stallOnly } = classifyVisit({ ...info, errs, server5xx, attempt });
  if (transient) {
    // MEASURE the stall rather than assuming its cause. Playwright's request
    // context is the Node process's own HTTP stack, not the browser's, so this
    // latency separates the two candidate explanations that budget-widening
    // cannot: a pinned SERVER event loop (health hangs too — a product defect)
    // versus a starved BROWSER or runner (health answers in milliseconds while
    // the page cannot navigate). Three rounds of widening never collected it.
    let health = 'not probed';
    let inPage = '';
    if (stallOnly) {
      const t0 = Date.now();
      try {
        const r = await p.request.get(BASE + '/api/health', { timeout: 10000 });
        health = `/api/health ${r.status()} in ${Date.now() - t0}ms`;
      } catch (e) { health = `/api/health did not answer within ${Date.now() - t0}ms`; }
      // Node saying "the server is fine" is only half the question, and it is
      // the half already answered: every recorded stall shows /api/health in
      // single-digit ms while the page cannot navigate. So ask the BROWSER the
      // same two questions in its own process:
      //   cpu — a fixed arithmetic loop. ~5-15ms on an unloaded core. If this
      //         reads hundreds of ms, the renderer is CPU-starved and no server
      //         change can help; the walk is competing with the runner.
      //   net — fetch() over the browser's own HTTP stack. If Node is fast and
      //         this is slow, the two clients differ (connection limits,
      //         keep-alive, socket exhaustion) rather than the loop being busy.
      // Bounded and best-effort: a wedged renderer cannot answer, and saying so
      // is itself the datum.
      const probe = await Promise.race([
        p.evaluate(async (base) => {
          const out = {};
          const c0 = performance.now();
          let x = 0; for (let i = 0; i < 5e6; i++) x += i;
          out.cpuMs = Math.round(performance.now() - c0);
          out.sink = x;
          const n0 = performance.now();
          try { const r = await fetch(base + '/api/health', { cache: 'no-store' }); out.net = r.status; }
          catch (e) { out.net = 'ERR'; }
          out.netMs = Math.round(performance.now() - n0);
          return out;
        }, BASE).catch((e) => ({ err: String(e).split('\n')[0].slice(0, 60) })),
        new Promise((res) => setTimeout(() => res({ err: 'renderer did not answer in 15s' }), 15000)),
      ]);
      inPage = probe?.err
        ? ` | in-page: ${probe.err}`
        : ` | in-page: cpu ${probe.cpuMs}ms, fetch ${probe.net} in ${probe.netMs}ms`;
    }
    console.log(`  ↻ ${route.padEnd(26)} transient (${why}) [${health}${inPage}] — will retry once at end of walk`);
    queue.push({ route, attempt: 2 });
    continue;
  }
  // (retries wait for a responsive server first — see waitForResponsive above)
  ok(!bad, `${route} — ${why}`);
  if (bad) { broken.push({ route, why: why + (attempt > 1 ? ' (persisted across retry)' : '') }); console.log(`  ✗ ${route.padEnd(26)} ${why}`); }
  else console.log(`  ✓ ${route.padEnd(26)} ${String((timing.totalMs / 1000).toFixed(1)).padStart(5)}s  ${info.text.slice(0, 44).replace(/\n/g, ' ')}`);
}

// A profile, not a verdict. The walk's budgets are unchanged; this only makes
// the shape of the time visible, so the next person reading a failure can see
// whether the walk is drifting toward its limits or sitting comfortably inside
// them — the thing that was missing every previous time this was investigated.
const done = timings.filter((x) => x.totalMs > 0);
if (done.length) {
  const total = done.reduce((a, x) => a + x.totalMs, 0);
  const sorted = [...done].sort((a, b) => a.totalMs - b.totalMs);
  const median = sorted[Math.floor(sorted.length / 2)].totalMs;
  console.log(`\nroute timing — ${done.length} visits, ${(total / 1000).toFixed(0)}s total, ` +
    `median ${(median / 1000).toFixed(1)}s, slowest:`);
  for (const x of sorted.slice(-8).reverse()) {
    console.log(`  ${String((x.totalMs / 1000).toFixed(1)).padStart(6)}s  ${x.route.padEnd(26)}` +
      ` nav ${x.navMs}ms · content ${x.contentMs}ms · eval ${x.evalMs}ms${x.attempt > 1 ? ' (retry)' : ''}`);
  }
}
console.log(`\n${pass} pages OK, ${fail} broken (of ${ROUTES.length} routes)`);
if (broken.length) { console.log('\nBROKEN:'); broken.forEach(x => console.log(`  ${x.route}\n      ${x.why}`)); }
await b.close();
process.exit(fail > 0 ? 1 : 0);

/**
 * Page crash scanner — logs in, visits every route in a headless browser, and
 * reports the ones that crash, never finish loading, or render a fraction of
 * what the rest of the app renders.
 *
 * Usage: node tools/page-crash-scan.mjs <email> <password> <baseUrl>
 *        (baseUrl may also be supplied via the EXSIEM_BASE env var)
 *
 * Flags / env:
 *   --strict            fail the run on THIN renders too (default: warn)
 *   --json <path>       write the full per-route report (SCAN_JSON env)
 *   SETTLE_MS=15000     how long a route may take to settle
 *   SAMPLE_MS=400       polling interval
 *   STABLE_SAMPLES=2    consecutive steady readings required to call it settled
 *   MIN_TEXT=20         below this the page counts as blank
 *   SLOW_MS=5000        settle slower than this and the route is warned as slow
 *   PROBE_MS=5000       per-probe ceiling; a tab that stops answering is replaced
 *   NAV_MS=15000        per-route navigation timeout
 *   THIN_RATIO=0.4      settled text below this fraction of the median is thin
 *
 * WHAT CHANGED AND WHY (B46)
 * This used to poll until `innerText.length >= 20` and pass anything that got
 * there. Every page in this app renders `if (isLoading) return <Loader2
 * className="animate-spin"/>` first, and that spinner clears the bar easily —
 * so a page whose data never arrived scored `[ok]`, and a route the browser
 * could not even navigate to (`bodyLen < 20 && !navErr` → false) scored `[ok]`
 * as well. The Build 46 burn-in inherited the same blind spot from the other
 * direction: it recorded body length on 465 navigations and never asserted on
 * it, while 50 of 93 routes silently rendered different amounts of DOM on
 * repeat visits (/exql 60,175 → 4,584; /correlation-rules 45,134 ↔ 4,774).
 * Nothing in the toolchain was checking that a page actually finished.
 *
 * It now waits for the page to SETTLE (loading markers gone, text length
 * stable) and reports four outcomes — ok / CRASH / STALL / NAV — plus a
 * cross-route THIN pass that compares each page against the run's own median,
 * so "this one rendered almost nothing" surfaces without hard-coding what any
 * page is supposed to weigh. Decision rules live in tools/lib/page-readiness
 * .mjs and are unit-tested in tests/page-crash-scan-readiness.test.ts.
 */
import puppeteer from "puppeteer";
import { readFileSync, writeFileSync } from "node:fs";
import {
  LOADING_SELECTOR, probeReadiness, classifyRoute, flagThinRoutes, DEFAULTS,
} from "./lib/page-readiness.mjs";

const ARGV = process.argv.slice(2);
const hasFlag = (f) => ARGV.includes(f);
const flagVal = (f, fallback) => { const i = ARGV.indexOf(f); return i >= 0 && ARGV[i + 1] ? ARGV[i + 1] : fallback; };
const numEnv = (name, fallback) => { const n = parseInt(process.env[name] ?? "", 10); return Number.isFinite(n) && n > 0 ? n : fallback; };

const STRICT         = hasFlag("--strict") || process.env.SCAN_STRICT === "true";
const JSON_OUT       = flagVal("--json", process.env.SCAN_JSON || "");
const SETTLE_MS      = numEnv("SETTLE_MS", 15000);
const SAMPLE_MS      = numEnv("SAMPLE_MS", 400);
const STABLE_SAMPLES = numEnv("STABLE_SAMPLES", DEFAULTS.stableSamples);
const MIN_TEXT       = numEnv("MIN_TEXT", DEFAULTS.minText);
const SLOW_MS        = numEnv("SLOW_MS", DEFAULTS.slowMs);
const PROBE_MS       = numEnv("PROBE_MS", 5000);
const NAV_MS         = numEnv("NAV_MS", 15000);
const THIN_RATIO     = Number(process.env.THIN_RATIO ?? DEFAULTS.thinRatio);

// Positional args, with flags and their values filtered out so
// `--json x.json admin@corp pw` and `admin@corp pw --strict` both work.
const POSITIONAL = (() => {
  const out = [];
  for (let i = 0; i < ARGV.length; i++) {
    if (ARGV[i] === "--json") { i++; continue; }
    if (ARGV[i].startsWith("--")) continue;
    out.push(ARGV[i]);
  }
  return out;
})();

const EMAIL = POSITIONAL[0] ?? "ui@test.com";
const PASSWORD = POSITIONAL[1] ?? "Sup3r!Pass23";
// Default matches the server's own default (server/index.ts: PORT || "5000"),
// honoring the same PORT env var, so a scan against a default install needs no
// arguments. The previous default of 5060 was doubly wrong: it is not the
// server's default, AND it sits on Chromium's restricted-ports list (SIP), so
// the browser refused it with ERR_UNSAFE_PORT before reaching the login page
// (B35 audit P3-02).
const BASE = POSITIONAL[2] ?? process.env.EXSIEM_BASE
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
  const newPage = async () => {
    const p = await browser.newPage();
    await p.setViewport({ width: 1440, height: 900 });
    return p;
  };
  let page = await newPage();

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
  // The free-software notice (client/src/components/EulaModal.tsx) opens over every page
  // until the account has accepted it once, and a scan that never accepts reads
  // every route as "still loading" (every page STALLed on 2026-11-01). Accept it
  // the way a first-time admin does, with the version the client ships.
  const EULA_VERSION = /export const EULA_VERSION = "([^"]+)"/.exec(readFileSync(new URL("../client/src/components/EulaModal.tsx", import.meta.url), "utf8"))?.[1] ?? "";
  await page.evaluate(async (v) => {
    await fetch("/api/auth/accept-eula", { method: "POST", headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" }, body: JSON.stringify({ version: v }), credentials: "include" }).catch(() => {});
  }, EULA_VERSION);

  // A route whose navigation never completes leaves the tab mid-load, and
  // page.evaluate() on a tab in that state does not resolve — one such route
  // used to wedge the entire scan (found by tests/fixtures/fake-app.mjs
  // /never). Every probe is now bounded, and a tab that stops answering is
  // replaced before the next route rather than poisoning the rest of the run.
  const withTimeout = (promise, ms) => Promise.race([
    promise,
    new Promise((_, rej) => setTimeout(() => rej(new Error(`probe timed out after ${ms}ms`)), ms)),
  ]);

  for (const route of ROUTES) {
    const pageErrors = [];
    const consoleErrors = [];
    const onPageError = (err) => pageErrors.push(String(err?.message || err));
    const onConsole = (msg) => { if (msg.type() === "error") consoleErrors.push(msg.text()); };
    page.on("pageerror", onPageError);
    page.on("console", onConsole);
    let navErr = "";
    let tabWedged = false;
    const t0 = Date.now();
    try {
      await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: NAV_MS });
    } catch (e2) { navErr = String(e2?.message || e2); }

    // Sample the page until it SETTLES — no loading markers left and the text
    // length has stopped changing — rather than until it merely paints
    // something. Every page here renders a spinner branch while its query is in
    // flight; stopping at first paint measures that spinner, not the page.
    const samples = [];
    let deadlineHit = true;
    const deadline = Date.now() + SETTLE_MS;
    for (;;) {
      await new Promise((r) => setTimeout(r, SAMPLE_MS));
      let probe;
      try {
        probe = await withTimeout(page.evaluate(probeReadiness, LOADING_SELECTOR), PROBE_MS);
      } catch (e3) {
        probe = { textLen: 0, htmlLen: 0, loaders: 0, title: "" };
        if (!navErr) navErr = `probe failed: ${String(e3?.message || e3)}`;
        tabWedged = true;
      }
      samples.push({ t: Date.now() - t0, ...probe });
      if (tabWedged) break;

      const n = samples.length;
      const steady = n >= STABLE_SAMPLES
        && samples.slice(-STABLE_SAMPLES).every((s) =>
          s.loaders === 0 && s.textLen === samples[n - 1].textLen && s.textLen >= MIN_TEXT);
      if (steady) { deadlineHit = false; break; }
      if (Date.now() >= deadline) break;
    }
    page.off("pageerror", onPageError);
    page.off("console", onConsole);
    if (tabWedged) {
      try { await page.close(); } catch {}
      page = await newPage();
    }

    const verdict = classifyRoute({
      samples, pageErrors, navErr, deadlineHit,
      cfg: { minText: MIN_TEXT, stableSamples: STABLE_SAMPLES, slowMs: SLOW_MS },
    });
    results.push({ route, ...verdict, pageErrors, consoleErrors, navErr, samples: samples.length });

    // `body=` keeps the historical field name (external log parsers key on it);
    // html/ready/loaders are the new evidence.
    const tag = { ok: "ok   ", crash: "CRASH", stalled: "STALL", navfail: "NAV  " }[verdict.state];
    const ready = verdict.readyMs == null ? "—" : `${(verdict.readyMs / 1000).toFixed(1)}s`;
    console.log(
      `  [${tag}] ${route}  body=${verdict.textLen} html=${verdict.htmlLen} ready=${ready}` +
      (verdict.loaders ? ` loaders=${verdict.loaders}` : "") +
      (verdict.reason ? `  ${verdict.reason}` : "") +
      (verdict.warn.length ? `  (${verdict.warn.join("; ")})` : "")
    );
  }

  await browser.close();

  // Cross-route outlier pass: a page that settled at a fraction of what every
  // other page renders is the shell-only render this scanner exists to catch.
  const { median, thin } = flagThinRoutes(results, { thinRatio: THIN_RATIO });

  const failed = results.filter((r) => r.state !== "ok");
  const crashes = failed.filter((r) => r.state === "crash");
  const stalls  = failed.filter((r) => r.state === "stalled");
  const navfails = failed.filter((r) => r.state === "navfail");

  console.log(
    `\n===== SUMMARY: ${results.length} pages, ${crashes.length} CRASHED, ` +
    `${stalls.length} STALLED, ${navfails.length} NAV-FAILED, ${thin.length} THIN =====`
  );
  for (const c of failed) {
    console.log(`\n### ${c.route}  [${c.state}]  (body=${c.textLen} html=${c.htmlLen})  ${c.reason}`);
    c.pageErrors.slice(0, 3).forEach((e) => console.log("   pageerror: " + e.slice(0, 220)));
    if (!c.pageErrors.length) c.consoleErrors.slice(0, 3).forEach((e) => console.log("   console: " + e.slice(0, 220)));
  }
  if (thin.length) {
    console.log(`\n--- THIN RENDERS (settled below ${Math.round(THIN_RATIO * 100)}% of the ${median}-char median) ---`);
    console.log(`    A page rendering a fraction of what its peers render is usually its`);
    console.log(`    shell with the content missing. ${STRICT ? "Failing (--strict)." : "Warning only; --strict to fail."}`);
    for (const t of thin) {
      console.log(`    ${t.route}  body=${t.textLen}  (${Math.round(t.ratio * 100)}% of median)`);
    }
  }

  if (JSON_OUT) {
    const payload = {
      base: BASE, generatedAt: new Date().toISOString(), routes: results.length,
      medianText: median,
      settings: { settleMs: SETTLE_MS, sampleMs: SAMPLE_MS, stableSamples: STABLE_SAMPLES,
                  minText: MIN_TEXT, slowMs: SLOW_MS, probeMs: PROBE_MS, navMs: NAV_MS,
                  thinRatio: THIN_RATIO, strict: STRICT },
      counts: { crashed: crashes.length, stalled: stalls.length, navfailed: navfails.length, thin: thin.length },
      results: results.map(({ samples, ...r }) => ({ ...r, sampleCount: samples })),
    };
    writeFileSync(JSON_OUT, JSON.stringify(payload, null, 2));
    console.log(`\n[page-crash-scan] JSON report → ${JSON_OUT}`);
  }

  const fatal = failed.length + (STRICT ? thin.length : 0);
  process.exit(fatal > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(3); });

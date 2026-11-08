// page-crash-scan — does the UI gate actually check that a page RENDERED?
//
// THE CLASS OF BUG THIS PINS
// The scanner used to poll until `innerText.length >= 20` and pass anything
// that got there. Every page in this app renders a loading branch first —
// `if (isLoading) return <Loader2 className="animate-spin"/>` — and that
// spinner clears 20 characters without trying. So the gate's own definition of
// success was "something painted", not "the page loaded", and three distinct
// failures scored [ok]:
//
//   · a page whose query never resolves (permanent spinner)
//   · a page showing only skeletons (this repo's Skeleton is `animate-shimmer`,
//     NOT tailwind's animate-pulse — a generic selector misses all 7 uses)
//   · a route the browser could not even navigate to, because the crash test
//     was `bodyLen < 20 && !navErr` — the `!navErr` made a failed navigation
//     a PASS
//
// This is not theoretical. The Build 46 UI burn-in recorded body length on 465
// navigations and never asserted on it; read afterwards, 50 of 93 routes had
// rendered different amounts of DOM on repeat visits and several had collapsed
// to the bare shell (/exql 60,175 → 4,584 bytes). All reported HTTP 200 with no
// console or page error, so every harness called them passes — while "the page
// came up empty" was the exact symptom under investigation.
//
// Two layers here: the decision rules as pure functions (always run), and the
// real scanner driven against tests/fixtures/fake-app.mjs in a real browser
// (skipped, loudly, when no Chromium is available).
//
// Run:  npx tsx tests/page-crash-scan-readiness.test.ts
//
//Stump Industries, LLC
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  classifyRoute, flagThinRoutes, probeReadiness, LOADING_SELECTOR,
} from "../tools/lib/page-readiness.mjs";
import { startFakeApp } from "./fixtures/fake-app.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}

/** samples helper: [textLen, loaders] pairs at 400 ms apart */
const series = (pairs: Array<[number, number]>) =>
  pairs.map(([textLen, loaders], i) => ({ t: (i + 1) * 400, textLen, htmlLen: textLen * 3, loaders }));

// ── 1. The three renders that used to pass ───────────────────────────────────
{
  const stalled = classifyRoute({ samples: series([[180, 1], [180, 1], [180, 1]]), deadlineHit: true });
  check("1a a spinner that never resolves is STALLED, not ok", stalled.state === "stalled", stalled.state);
  check("1b the stall reason names the evidence",
    /never finished loading/.test(stalled.reason) && /marker/.test(stalled.reason), stalled.reason);

  const skeleton = classifyRoute({ samples: series([[140, 2], [140, 2]]), deadlineHit: true });
  check("1c a permanent skeleton is STALLED", skeleton.state === "stalled", skeleton.state);

  const navfail = classifyRoute({ samples: series([[0, 0]]), navErr: "Navigation timeout of 15000 ms exceeded", deadlineHit: true });
  check("1d a route that never navigated is a failure, not a pass",
    navfail.state === "navfail", `got ${navfail.state} — the old gate scored this ok`);
  check("1e the navfail reason carries the navigation error", /Navigation timeout/.test(navfail.reason));
}

// ── 2. What must still pass ──────────────────────────────────────────────────
{
  const slow = classifyRoute({ samples: series([[120, 1], [120, 1], [3000, 0], [3000, 0]]) });
  check("2a a spinner that resolves into content passes", slow.state === "ok", slow.state);
  check("2b settle time is measured from the first steady sample", slow.readyMs === 1200, String(slow.readyMs));

  // A page that filled in but keeps a background spinner (live tails, polling)
  // is working — warn, never fail.
  const busy = classifyRoute({ samples: series([[120, 1], [4000, 1], [4000, 1]]), deadlineHit: true });
  check("2c content that arrived beside a lingering spinner is a warning, not a stall",
    busy.state === "ok" && busy.warn.some((w) => /loading marker/.test(w)), `${busy.state} ${JSON.stringify(busy.warn)}`);

  const slowSettle = classifyRoute({
    samples: Array.from({ length: 20 }, (_, i) => ({ t: (i + 1) * 400, textLen: i < 15 ? 100 : 2000, htmlLen: 6000, loaders: i < 15 ? 1 : 0 })),
  });
  check("2d a slow-but-complete render passes with a slow warning",
    slowSettle.state === "ok" && slowSettle.warn.some((w) => /slow to settle/.test(w)), JSON.stringify(slowSettle.warn));
}

// ── 3. Crashes still crash ───────────────────────────────────────────────────
{
  const blank = classifyRoute({ samples: series([[0, 0], [0, 0]]), deadlineHit: true });
  check("3a a blank page is a crash", blank.state === "crash" && /blank page/.test(blank.reason), blank.reason);

  const thrown = classifyRoute({ samples: series([[3000, 0]]), pageErrors: ["TypeError: x is not a function"] });
  check("3b an uncaught exception is a crash even with a full render",
    thrown.state === "crash" && /TypeError/.test(thrown.reason), thrown.reason);

  check("3c no samples at all is a crash, not a silent pass",
    classifyRoute({ samples: [] }).state === "crash");
}

// ── 4. Thin renders, judged against the run's own median ─────────────────────
{
  const results: any[] = [
    ...Array.from({ length: 9 }, (_, i) => ({ route: `/page-${i}`, state: "ok", textLen: 3000 + i })),
    { route: "/shell-only", state: "ok", textLen: 150 },
    { route: "/crashed", state: "crash", textLen: 0 },
  ];
  const { median, thin } = flagThinRoutes(results);
  check("4a the median comes from the passing routes", median >= 3000 && median <= 3010, String(median));
  check("4b the shell-only render is flagged thin", thin.length === 1 && thin[0].route === "/shell-only",
    JSON.stringify(thin));
  check("4c a crashed route is not double-reported as thin", !thin.some((t) => t.route === "/crashed"));
  check("4d the flag is written back onto the result row", results.find((r) => r.route === "/shell-only")?.thin === true);

  // The /soar-playbooks shape from Build 46: 4,778 beside its own 18,290.
  const b46 = [
    { route: "/soar-playbooks", state: "ok", textLen: 4778 },
    ...Array.from({ length: 8 }, (_, i) => ({ route: `/x${i}`, state: "ok", textLen: 18000 + i })),
  ];
  check("4e the Build 46 collapse would be caught", flagThinRoutes(b46 as any).thin[0]?.route === "/soar-playbooks");

  check("4f too few routes to have a norm ⇒ no thin claims",
    flagThinRoutes([{ route: "/a", state: "ok", textLen: 10 }] as any).thin.length === 0);
}

// ── 5. The in-page probe ─────────────────────────────────────────────────────
{
  // probeReadiness runs inside the browser and is serialised to source, so it
  // must not close over anything. Exercise it against a stub document.
  const g: any = globalThis;
  const prev = g.document;
  const stub = (text: string, html: string, loaderCount: number) => ({
    body: { innerText: text, innerHTML: html },
    title: "ExSIEM",
    querySelectorAll: (sel: string) => {
      check("5a the probe is handed the shared selector", sel === LOADING_SELECTOR);
      return { length: loaderCount };
    },
  });

  g.document = stub("  hello  ", "<div>hello</div>", 2);
  const r = probeReadiness(LOADING_SELECTOR);
  check("5b text length is trimmed", r.textLen === 5, String(r.textLen));
  check("5c html length is raw", r.htmlLen === 16, String(r.htmlLen));
  check("5d loaders are counted", r.loaders === 2, String(r.loaders));

  g.document = { body: null } as any;
  check("5e a missing body reads as blank rather than throwing", probeReadiness(LOADING_SELECTOR).textLen === 0);

  // What the selector matches is not always a page still loading (2026-11-01,
  // every route STALLed): the header's 8 x 8 px pulsing live dot, shadcn Progress
  // gauges (role=progressbar, dropped from the selector), a pulsing radio icon beside
  // "Waiting for log events…", a slow-spinning refresh icon beside "Auto". A
  // skeleton block, a Loader spinner, an indeterminate progress bar, an aria-busy
  // element and a layout-less pulse still count.
  const el = (tag: string, classes: string[], w: number, h: number, attrs: Record<string, string> = {}) => ({
    tagName: tag.toUpperCase(),
    classList: { contains: (c: string) => classes.includes(c) },
    getAttribute: (a: string) => (a === "class" ? classes.join(" ") : attrs[a] ?? null),
    getBoundingClientRect: () => ({ width: w, height: h }),
  });
  const cases: Array<[string, ReturnType<typeof el>, boolean]> = [
    ["8x8 pulsing status dot", el("span", ["animate-pulse", "rounded-full"], 8, 8), false],
    ["pulsing skeleton block", el("div", ["animate-pulse", "rounded-md", "bg-muted"], 200, 20), true],
    ["layout-less pulsing element", el("div", ["animate-pulse"], 0, 0), true],
    ["pulsing lucide radio icon (empty state)", el("svg", ["lucide", "lucide-radio", "animate-pulse"], 32, 32), false],
    ["spinning lucide refresh icon (auto-refresh)", el("svg", ["lucide", "lucide-refresh-cw", "animate-spin"], 18, 18), false],
    ["spinning Loader2", el("svg", ["lucide", "lucide-loader-circle", "animate-spin"], 24, 24), true],
    ["spinning custom div", el("div", ["animate-spin"], 24, 24), true],
    ["aria-busy region", el("section", [], 400, 200, { "aria-busy": "true" }), true],
  ];
  g.document = { body: { innerText: "page", innerHTML: "<div>page</div>" }, title: "ExSIEM", querySelectorAll: () => cases.map((c) => c[1]) };
  const expected = cases.filter((c) => c[2]).length;
  const probed = probeReadiness(LOADING_SELECTOR);
  check(`5g status animations and gauges are not loading markers; skeletons, Loaders and aria-busy are (${expected} of ${cases.length})`, probed.loaders === expected, String(probed.loaders));
  for (const [name, node, counts] of cases) {
    g.document = { body: { innerText: "page", innerHTML: "<div>page</div>" }, title: "ExSIEM", querySelectorAll: () => [node] };
    check(`5h ${name} ${counts ? "counts" : "does not count"}`, probeReadiness(LOADING_SELECTOR).loaders === (counts ? 1 : 0));
  }
  g.document = prev;

  for (const cls of ["animate-shimmer", "animate-spin", "animate-pulse"]) {
    check(`5f the selector covers .${cls}`, LOADING_SELECTOR.includes(`.${cls}`));
  }
  check("5g the selector covers aria-busy, and NOT role=progressbar — every progress bar here is a shadcn metric gauge that stays on the page",
    LOADING_SELECTOR.includes('[aria-busy="true"]') && !LOADING_SELECTOR.includes('[role="progressbar"]'));
  check("5h this repo's Skeleton class is the shimmer one",
    fs.readFileSync(path.join(ROOT, "client/src/components/ui/skeleton.tsx"), "utf8").includes("animate-shimmer"),
    "Skeleton no longer uses animate-shimmer — the scanner selector must follow it");
}

// ── 6. End to end: the real scanner against the fake app ─────────────────────
async function findChromium(): Promise<string | null> {
  const candidates = [
    process.env.PUPPETEER_EXECUTABLE_PATH,
    "/opt/pw-browsers/chromium-1194/chrome-linux/chrome",
    "/opt/pw-browsers/chromium",
    "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome",
  ].filter(Boolean) as string[];
  for (const c of candidates) { try { if (fs.existsSync(c)) return c; } catch {} }
  try {
    // puppeteer's own download, when present
    const pptr = require("puppeteer");
    // Awaited: puppeteer 25 made executablePath() async (a Promise is not a path).
    const p = await pptr.executablePath();
    if (p && fs.existsSync(p)) return p;
  } catch {}
  return null;
}

async function endToEnd() {
  const chrome = await findChromium();
  if (!chrome) {
    console.log("\n[skip] no Chromium found — the browser-driven half of this test did not run.");
    console.log("       Install one, or set PUPPETEER_EXECUTABLE_PATH, to exercise the scanner itself.");
    return;
  }
  const app = await startFakeApp(0);
  const routes = ["/good", "/slow", "/stalled", "/skeleton-forever", "/thin", "/blank", "/boom",
    ...Array.from({ length: 8 }, (_, i) => `/filler-${i + 1}`)];

  const out = await new Promise<{ stdout: string; stderr: string; code: number }>((resolve) => {
    execFile(process.execPath, [path.join(ROOT, "tools/page-crash-scan.mjs"), "a@b.c", "pw"], {
      encoding: "utf8", maxBuffer: 1 << 26,
      env: { ...process.env, ROUTES: routes.join(","), EXSIEM_BASE: app.url,
             SETTLE_MS: "6000", SAMPLE_MS: "300", PUPPETEER_EXECUTABLE_PATH: chrome },
    }, (err, stdout, stderr) => resolve({ stdout: stdout ?? "", stderr: stderr ?? "", code: (err as any)?.code ?? 0 }));
  });
  await app.close();

  const tagOf = (route: string) => {
    const m = new RegExp(`\\[(\\w+\\s*)\\] ${route.replace("/", "\\/")}\\s`, "").exec(out.stdout);
    return m ? m[1].trim() : "(missing)";
  };
  // Every route "(missing)" means the scanner never got as far as a page —
  // a browser that would not launch on this runner, most likely. Say so with
  // the scanner's own words, or the failure below is nine identical mysteries.
  const noResults = routes.every((r) => tagOf(r) === "(missing)");
  if (noResults) {
    console.log(`\n[scanner produced no route results] exit=${out.code} chromium=${chrome}`);
    console.log("  stdout tail: " + JSON.stringify(out.stdout.slice(-800)));
    console.log("  stderr tail: " + JSON.stringify(out.stderr.slice(-2000)));
  }

  // A browser that is PRESENT but will not start is the same fact as one that
  // is absent: the scanner was never exercised. The skip above already says so
  // for a missing binary, and this half of the check went in without it — so a
  // runner whose /usr/bin/chromium stopped launching reported nine failures
  // about scanner behaviour that never ran. Nine mysteries teach a reader to
  // discount the colour, which costs more than the check is worth.
  //
  // Deliberately narrow: it needs BOTH no results at all AND puppeteer's own
  // launch-failure words. A scanner that starts and then gets a route wrong
  // still fails, loudly, as it must.
  const launchFailed = /waiting for the WS endpoint URL|Failed to launch the browser process|spawn .* ENOENT/i.test(out.stderr);
  if (noResults && launchFailed) {
    console.log(`\n[skip] Chromium at ${chrome} would not start on this machine — the browser-driven half of this test did not run.`);
    console.log("       This is an environment fault, not a scanner fault: nothing below was exercised, so nothing below is asserted.");
    console.log("       Fix the browser (or set PUPPETEER_EXECUTABLE_PATH to one that starts) to get this coverage back.");
    return;
  }

  check("6a a page that renders passes", tagOf("/good") === "ok", tagOf("/good"));
  check("6b a spinner that resolves passes", tagOf("/slow") === "ok", tagOf("/slow"));
  check("6c a spinner that never resolves is caught", tagOf("/stalled") === "STALL", tagOf("/stalled"));
  check("6d a permanent skeleton is caught", tagOf("/skeleton-forever") === "STALL", tagOf("/skeleton-forever"));
  check("6e a blank page is caught", tagOf("/blank") === "CRASH", tagOf("/blank"));
  check("6f a thrown error is caught", tagOf("/boom") === "CRASH", tagOf("/boom"));
  check("6g a thin render is reported", /THIN RENDERS/.test(out.stdout) && /\/thin\s+body=/.test(out.stdout));
  check("6h the run fails when routes fail", out.code === 1, `exit ${out.code}`);
  check("6i the summary counts every class",
    /2 CRASHED, 2 STALLED, 0 NAV-FAILED, 1 THIN/.test(out.stdout),
    (out.stdout.match(/===== SUMMARY.*/) ?? [""])[0]);
}

(async () => {
  await endToEnd();
  console.log(`\n${"─".repeat(60)}`);
  if (failures.length === 0) {
    console.log(`✓ page-crash-scan readiness: ${passed} assertions passed`);
    process.exit(0);
  } else {
    console.log(`✗ page-crash-scan readiness: ${failures.length} failed, ${passed} passed\n`);
    for (const f of failures) console.log(`  ✗ ${f}`);
    process.exit(1);
  }
})().catch((e) => { console.error(e); process.exit(1); });

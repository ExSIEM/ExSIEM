/**
 * page-readiness — decide whether a rendered route actually FINISHED loading.
 *
 * WHY THIS EXISTS
 * The crash scanner used to accept any paint as success: it polled until
 * `innerText.length >= 20` and called that a passing page. Every page in this
 * app renders a loading branch first — `if (isLoading) return <Loader2
 * className="animate-spin"/>` (see mitre-coverage.tsx:720, correlation-rules
 * .tsx:573, soar-playbooks.tsx:1511 and 26 others) — and that branch is worth
 * far more than 20 characters. So a page whose data never arrives, or whose
 * query errors into a permanent spinner, scored `[ok]`.
 *
 * That is not hypothetical. The Build 46 UI burn-in recorded `bodyLength` on
 * 465 navigations and never asserted on it; reading those numbers afterwards,
 * 50 of 93 routes rendered a different amount of DOM on repeat visits, and
 * several collapsed to the bare shell — /exql 60,175 → 4,584 bytes, /correlation
 * -rules alternating 45,134 ↔ 4,774. Every one of those still reported HTTP 200,
 * no console error and no page error, so every harness in play called it a pass.
 * A page that comes up empty IS the user-reported symptom, and nothing was
 * looking for it.
 *
 * WHAT "READY" MEANS HERE
 *   · no loading markers left in the DOM (spinner/skeleton/aria-busy), and
 *   · the text length has stopped changing between samples.
 * A route that never reaches that state, and never grew any content while
 * trying, is STALLED — reported as a failure, not a pass.
 *
 * The thresholds that cannot be known a priori (how big is "normal" for this
 * app?) are derived from the run itself: `flagThinRoutes` compares each route's
 * settled text against the median across all routes, so a page rendering a
 * fraction of what its peers render is surfaced without hard-coding a byte
 * count that would rot the first time the UI changed.
 *
 * Kept separate from the scanner so the decision rules are unit-testable
 * without a browser: tests/page-crash-scan-readiness.test.ts exercises them.
 *
 * #StumpIndustriesLLC;)
 */

/**
 * Markers that mean "this page is still working on it".
 *
 * `animate-shimmer` is this repo's Skeleton (client/src/components/ui/skeleton
 * .tsx — NOT tailwind's animate-pulse, which is why a generic skeleton selector
 * would have missed every one of them); `animate-spin` is the lucide Loader2
 * used by the page-level loading branches; the aria/role entries catch anything
 * that announces itself properly.
 */
// `[role="progressbar"]` is deliberately NOT here: every progress bar in this
// app is a shadcn <Progress value=…> metric gauge (CPU 40 %, coverage 0 %,
// severity counts) that stays on the page for good, and Radix does not always
// write aria-valuenow for it, so it cannot be told from an indeterminate bar.
// Nothing in client/src uses a progress bar as a loading state; loading is a
// Loader spinner, a skeleton or aria-busy.
export const LOADING_SELECTOR = [
  ".animate-shimmer",
  ".animate-spin",
  ".animate-pulse",
  '[aria-busy="true"]',
  '[data-loading="true"]',
].join(",");

/**
 * Runs INSIDE the browser (page.evaluate). Must stay self-contained — it is
 * serialised to source, so it cannot close over anything in this module. The
 * selector is passed in as an argument for that reason.
 *
 * @param {string} selector
 */
export function probeReadiness(selector) {
  const body = document.body;
  if (!body) return { textLen: 0, htmlLen: 0, loaders: 0, title: "" };
  const text = (body.innerText || "").trim();
  // What the selector matches is not always a page still loading. Measured on
  // 2026-11-01, when every route STALLed: the header's live-connection indicator
  // is an 8 x 8 px `animate-pulse` span on every page; /live-logs pulses a radio
  // icon beside "Waiting for log events…"; the SOC command centre spins a
  // refresh icon beside "Auto". None of those is a loader, and a scan that
  // counts them never settles. So a match counts as LOADING unless it is:
  //   · a pulsing element laid out as a dot (16 px or less both ways),
  //   · a pulsing lucide icon (an empty-state or status animation, not a skeleton),
  //   · a spinning lucide icon that is not a Loader (refresh-cw "Auto").
  // A pulsing element with no layout box, an aria-busy element, a skeleton block
  // and a Loader spinner still count, as before.
  let loaders = 0;
  const nodes = document.querySelectorAll(selector);
  for (let i = 0; i < nodes.length; i++) {
    const el = nodes[i];
    if (el && el.classList && el.getAttribute) {
      const cls = el.classList;
      const isIcon = String(el.tagName).toLowerCase() === "svg" && cls.contains("lucide");
      const busy = el.getAttribute("aria-busy") === "true";
      if (!busy) {
        if (cls.contains("animate-pulse")) {
          if (isIcon) continue;
          const r = el.getBoundingClientRect ? el.getBoundingClientRect() : { width: 0, height: 0 };
          if (r.width > 0 && r.height > 0 && r.width <= 16 && r.height <= 16) continue;
        }
        if (cls.contains("animate-spin") && isIcon && !/(^|\s)lucide-loader/.test(String(el.getAttribute("class") || ""))) continue;
      }
    }
    loaders++;
  }
  return {
    textLen: text.length,
    htmlLen: (body.innerHTML || "").length,
    loaders,
    title: document.title || "",
  };
}

export const DEFAULTS = {
  /** below this the page is effectively blank — a white-screen crash */
  minText: 20,
  /** consecutive stable samples required before a route counts as settled */
  stableSamples: 2,
  /** text growth (chars) that proves content actually arrived */
  growthMin: 40,
  /** settle slower than this and the route is reported slow */
  slowMs: 5000,
  /** settled text below this fraction of the run's median is "thin" */
  thinRatio: 0.4,
};

/**
 * Decide what happened to one route from its sample series.
 *
 * @param {object} input
 * @param {Array<{t:number, textLen:number, htmlLen:number, loaders:number}>} input.samples
 *        readings in chronological order; at least one required
 * @param {string[]} [input.pageErrors] uncaught exceptions seen during the visit
 * @param {string}   [input.navErr]     navigation-level failure, if any
 * @param {boolean}  [input.deadlineHit] true when polling stopped on the clock
 * @param {object}   [input.cfg]        overrides for DEFAULTS
 * @returns {{state:"ok"|"crash"|"stalled"|"navfail", warn:string[], reason:string,
 *            textLen:number, htmlLen:number, loaders:number, readyMs:number|null,
 *            growth:number}}
 */
export function classifyRoute({ samples, pageErrors = [], navErr = "", deadlineHit = false, cfg = {} }) {
  const c = { ...DEFAULTS, ...cfg };
  if (!samples?.length) {
    return { state: "crash", warn: [], reason: "no samples taken", textLen: 0, htmlLen: 0, loaders: 0, readyMs: null, growth: 0 };
  }
  const first = samples[0];
  const last = samples[samples.length - 1];
  const growth = last.textLen - first.textLen;

  // When did the page settle? The first sample after which the text stopped
  // changing AND no loaders remained, for `stableSamples` readings running.
  let readyMs = null;
  for (let i = 0; i + c.stableSamples - 1 < samples.length; i++) {
    const window = samples.slice(i, i + c.stableSamples);
    const steady = window.every((s) => s.textLen === window[0].textLen && s.loaders === 0);
    if (steady && window[0].textLen >= c.minText) { readyMs = window[0].t; break; }
  }

  const warn = [];

  // 1. A thrown error is a crash whatever the DOM says.
  if (pageErrors.length) {
    return { state: "crash", warn, reason: `uncaught error: ${pageErrors[0].slice(0, 140)}`,
      textLen: last.textLen, htmlLen: last.htmlLen, loaders: last.loaders, readyMs, growth };
  }

  // 2. Nothing rendered at all — the white screen the old check looked for.
  //    A navigation that never completed is reported as its own state rather
  //    than as a crash: same severity, different fix. (The old scanner counted
  //    a failed navigation as a PASS — `bodyLen < 20 && !navErr` — so a route
  //    the browser could not even reach scored clean.)
  if (last.textLen < c.minText) {
    return {
      state: navErr ? "navfail" : "crash",
      warn,
      reason: navErr ? `navigation failed: ${navErr.slice(0, 120)}` : `blank page (${last.textLen} chars of text)`,
      textLen: last.textLen, htmlLen: last.htmlLen, loaders: last.loaders, readyMs, growth,
    };
  }

  // 3. Still loading when the clock ran out. Only a FAILURE when no content
  //    ever arrived — a page that filled in and merely kept a spinner running
  //    (live tails, background refresh) is working, and is warned about instead.
  if (last.loaders > 0 && deadlineHit) {
    const everClear = samples.some((s) => s.loaders === 0);
    if (!everClear && growth < c.growthMin) {
      return {
        state: "stalled", warn,
        reason: `never finished loading — ${last.loaders} loading marker(s) still present, text grew ${growth} chars`,
        textLen: last.textLen, htmlLen: last.htmlLen, loaders: last.loaders, readyMs, growth,
      };
    }
    warn.push(`${last.loaders} loading marker(s) still present after content arrived`);
  }

  if (navErr) warn.push(`navigation warning: ${navErr.slice(0, 120)}`);
  if (readyMs == null) warn.push("never reached a steady render");
  else if (readyMs > c.slowMs) warn.push(`slow to settle (${(readyMs / 1000).toFixed(1)}s)`);

  return { state: "ok", warn, reason: "", textLen: last.textLen, htmlLen: last.htmlLen,
    loaders: last.loaders, readyMs, growth };
}

/**
 * Cross-route outlier pass: flag routes that settled far below what the rest of
 * the app renders. This is the check that would have caught the Build 46 signal
 * — /soar-playbooks at 4,778 bytes beside its own 18,290-byte render — without
 * anyone having to know in advance what any page is supposed to weigh.
 *
 * Only routes that otherwise passed are considered; a crash is already reported.
 *
 * @param {Array<{route:string,state:string,textLen:number,thin?:boolean}>} results
 * @param {object} [cfg]
 * @returns {{median:number, thin:Array<{route:string,textLen:number,ratio:number}>}}
 */
export function flagThinRoutes(results, cfg = {}) {
  const c = { ...DEFAULTS, ...cfg };
  const passing = results.filter((r) => r.state === "ok");
  if (passing.length < 5) return { median: 0, thin: [] };   // too few to have a norm
  const sorted = passing.map((r) => r.textLen).sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  const median = sorted.length % 2 ? sorted[mid] : Math.round((sorted[mid - 1] + sorted[mid]) / 2);
  if (median <= 0) return { median: 0, thin: [] };

  const thin = [];
  for (const r of passing) {
    const ratio = r.textLen / median;
    if (ratio < c.thinRatio) {
      r.thin = true;
      r.thinRatio = ratio;
      thin.push({ route: r.route, textLen: r.textLen, ratio });
    }
  }
  thin.sort((a, b) => a.ratio - b.ratio);
  return { median, thin };
}

/**
 * Regression: two more "green by construction" spots, found by screenshotting
 * the remaining dashboards.
 *
 * DEFECT A — mobile dashboard health on failure.
 *   Server (server/routes.ts, GET /api/dashboard/metrics): the catch branch
 *   responded 500 with the body
 *     { criticalAlerts: 0, activeOffenses: 0, threatScore: 0, systemHealth: 100 }
 *   so any consumer that read the body saw a total handler failure as a clean
 *   system in perfect health.
 *   Client (client/src/pages/mobile-dashboard.tsx): the page tracked
 *   `metricsError` but never used it — the fallback object
 *   `metrics ?? { criticalAlerts: 0, ..., systemHealth: 100 }` rendered
 *   "Health 100%" in green and "0 Critical Alerts" on the on-call's phone
 *   whenever the fetch failed.
 *
 * DEFECT B — billing cost-breakdown donut.
 *   client/src/pages/billing-dashboard.tsx assigned fixed literals
 *   (45/25/20/10) gated only on "is the metric nonzero". A tenant whose sole
 *   activity was one logged-in user produced a donut drawn as a FULL circle —
 *   its only slice — labelled "Users — 10%", and the legend's percentages did
 *   not sum to 100 for any partial combination.
 *
 * FIX: the error body carries an error, not healthy numbers; the mobile cards
 * render an em dash on load/error/missing; the donut shares are normalised over
 * the categories present with largest-remainder rounding so the integers always
 * sum to exactly 100.
 *
 * Run:
 *   npx tsx tests/mobile-billing-no-invented-status.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const routes = readRouteSource();
const mobile = readFileSync(join(here, "..", "client", "src", "pages", "mobile-dashboard.tsx"), "utf8");
const billing = readFileSync(join(here, "..", "client", "src", "pages", "billing-dashboard.tsx"), "utf8");

const stripComments = (src: string) =>
  src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "").replace(/\{\/\*[\s\S]*?\*\/\}/g, "");
const routesCode = stripComments(routes);
const mobileCode = stripComments(mobile);
const billingCode = stripComments(billing);

// ── DEFECT A, server side ───────────────────────────────────────────────────
ok(!/res\.status\(500\)\.json\(\{ criticalAlerts: 0, activeOffenses: 0, threatScore: 0, systemHealth: 100 \}\)/.test(routesCode),
  "the 500 body no longer claims 0 critical alerts and 100% health");
const metricsHandler = routesCode.match(/api\/dashboard\/metrics[\s\S]{0,4000}?\n  \}\);/)?.[0] ?? "";
ok(/res\.status\(500\)\.json\(\{ error:/.test(metricsHandler),
  "the metrics handler's failure path responds with an error body");
ok(!/systemHealth: 100/.test(metricsHandler),
  "no branch of the metrics handler fabricates systemHealth: 100");

// ── DEFECT A, client side ───────────────────────────────────────────────────
ok(!/metrics \?\? \{ criticalAlerts: 0, activeOffenses: 0, threatScore: 0, systemHealth: 100 \}/.test(mobileCode),
  "the client fallback object no longer invents healthy numbers");
ok(/const statValue = \(v: number \| null\) =>/.test(mobileCode),
  "a single stat renderer handles the loading/error/missing cases");
ok(/metricsLoading \|\| metricsError \|\| v === null/.test(mobileCode),
  "a fetch ERROR renders as unknown — metricsError is finally consulted");
for (const card of ["m.criticalAlerts", "m.activeOffenses", "m.threatScore", "m.systemHealth"]) {
  ok(mobileCode.includes(`statValue(${card})`), `the ${card} card goes through that renderer`);
}
ok(!/metricsLoading \? "—" : m\.systemHealth/.test(mobileCode),
  "the old loading-only guard (which ignored errors) is gone");

// Replicate the renderer.
const statValue = (loading: boolean, error: boolean, v: number | null) =>
  loading || error || v === null ? "—" : v;
ok(statValue(false, true, null) === "—",
  "a failed fetch renders an em dash — the exact case that used to show Health 100%");
ok(statValue(false, false, 87) === 87, "real data still renders");
ok(statValue(true, false, null) === "—", "loading renders an em dash");
ok(statValue(false, false, 0) === 0,
  "a genuine measured zero still renders as 0, not as unknown");

// ── DEFECT B ────────────────────────────────────────────────────────────────
ok(!/\{ name: "Log Processing", value: usageMetrics\?\.logsProcessed \? 45 : 0/.test(billingCode),
  "the fixed 45/25/20/10 literals gated on nonzero are gone");
ok(/const costBreakdown = useMemo\(/.test(billingCode),
  "the breakdown is computed");
ok(/const total = raw\.reduce\(\(s, c\) => s \+ c\.weight, 0\)/.test(billingCode),
  "shares are normalised over the categories actually present");
ok(/Largest-remainder|remainder/.test(billing),
  "rounding keeps the displayed integers summing to 100");
ok(/if \(total === 0\) return \[\]/.test(billingCode),
  "no categories present yields an empty breakdown, not a phantom slice");

// Replicate the normalisation.
type Cat = { name: string; weight: number; present: boolean };
const breakdown = (cats: Cat[]) => {
  const raw = cats.filter(c => c.present);
  const total = raw.reduce((s, c) => s + c.weight, 0);
  if (total === 0) return [];
  const exact = raw.map(c => ({ ...c, exact: (c.weight / total) * 100 }));
  const floored = exact.map(c => ({ ...c, value: Math.floor(c.exact) }));
  let remainder = 100 - floored.reduce((s, c) => s + c.value, 0);
  const byFrac = [...floored].sort((a, b) => (b.exact - Math.floor(b.exact)) - (a.exact - Math.floor(a.exact)));
  for (const c of byFrac) { if (remainder <= 0) break; c.value += 1; remainder -= 1; }
  return floored.map(({ name, value }) => ({ name, value }));
};
const CATS = (l: boolean, s: boolean, a: boolean, u: boolean): Cat[] => [
  { name: "Log Processing", weight: 45, present: l },
  { name: "Storage", weight: 25, present: s },
  { name: "AI Analysis", weight: 20, present: a },
  { name: "Users", weight: 10, present: u },
];

const onlyUsers = breakdown(CATS(false, false, false, true));
ok(onlyUsers.length === 1 && onlyUsers[0].value === 100,
  "the sole present category is 100% — the full-circle-labelled-10% case is gone");
const logsAndUsers = breakdown(CATS(true, false, false, true));
ok(logsAndUsers.reduce((s, c) => s + c.value, 0) === 100,
  "two categories sum to exactly 100");
ok(logsAndUsers.find(c => c.name === "Log Processing")!.value === 82
  && logsAndUsers.find(c => c.name === "Users")!.value === 18,
  "45:10 normalises to 82/18");
const allFour = breakdown(CATS(true, true, true, true));
ok(allFour.reduce((s, c) => s + c.value, 0) === 100
  && allFour.map(c => c.value).join(",") === "45,25,20,10",
  "with every category present the canonical 45/25/20/10 split is preserved");
ok(breakdown(CATS(false, false, false, false)).length === 0,
  "no activity at all renders no donut rather than a fabricated one");
const threeWay = breakdown(CATS(true, true, false, true));
ok(threeWay.reduce((s, c) => s + c.value, 0) === 100,
  "an awkward 45:25:10 split still sums to exactly 100 after rounding");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");

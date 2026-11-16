/**
 * Regression: the ROI dashboard invented its headline efficiency numbers.
 *
 * DEFECT A — mean times (server/routes.ts, GET /api/calculated-roi-metrics).
 *   meanTimeToDetectMinutes fell back to 5.0 and meanTimeToRespondMinutes to
 *   15.0 whenever nothing in the period had a measurable time. The client
 *   rendered those beside a literal "99.9% faster" badge against stated industry
 *   averages of 197 and 69 days — so a tenant that had never detected or
 *   resolved a single offense was presented as beating the industry by three
 *   orders of magnitude, on the page a buyer is most likely to screenshot.
 *
 * DEFECT B — log volume (same handler).
 *   `logsProcessed: totalOffenses * 1000` — a made-up multiplier. A tenant with
 *   five offenses was told it had processed 5,000 logs, regardless of what it
 *   had actually ingested. The page labels this section "Operational Metrics"
 *   and the header claims "Calculated from actual platform activity data".
 *
 * FIX: unmeasured means are null and render as an em dash with a reason; the
 * "faster than industry" comparison is computed from the measured value only;
 * logsProcessed counts rows in security_logs for the period.
 *
 * Run:
 *   npx tsx tests/roi-dashboard-no-invented-metrics.test.ts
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
const page = readFileSync(join(here, "..", "client", "src", "pages", "roi-dashboard.tsx"), "utf8");

const stripComments = (src: string) =>
  src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "").replace(/\{\/\*[\s\S]*?\*\/\}/g, "");
const routesCode = stripComments(routes);
const pageCode = stripComments(page);

// ── DEFECT A ────────────────────────────────────────────────────────────────
ok(!/mttdCount > 0 \?[\s\S]{0,120}?:\s*5\.0/.test(routesCode),
  "the 5.0-minute MTTD fallback is gone");
ok(!/mttrCount > 0 \?[\s\S]{0,120}?:\s*15\.0/.test(routesCode),
  "the 15.0-minute MTTR fallback is gone");
ok(/mttdCount > 0 \?[\s\S]{0,120}?:\s*null/.test(routesCode),
  "MTTD is null when nothing measurable exists in the period");
ok(/mttrCount > 0 \?[\s\S]{0,120}?:\s*null/.test(routesCode),
  "MTTR is null when nothing measurable exists in the period");
ok(/meanTimeToDetectMinutes: number \| null/.test(page),
  "the client type admits a null MTTD");
ok(/meanTimeToDetectMinutes === null \? "—"/.test(pageCode),
  "an unmeasured MTTD renders as an em dash");
ok(/meanTimeToRespondMinutes === null \? "—"/.test(pageCode),
  "an unmeasured MTTR renders as an em dash");
ok(/Not enough detections/.test(pageCode) && /Not enough resolutions/.test(pageCode),
  "the card says why the value is absent");

const badgeLiterals = pageCode.match(/>99\.9% faster</g) ?? [];
ok(badgeLiterals.length === 0,
  `the hardcoded "99.9% faster" badge text is gone (found ${badgeLiterals.length})`);
ok(/function fasterThan\(actualMinutes: number, industryMinutes: number\)/.test(pageCode),
  "the comparison against the industry average is computed");
ok(/INDUSTRY_MTTD_MINUTES = 197 \* 24 \* 60/.test(pageCode),
  "the 197-day figure quoted in the card is the one used in the comparison");
ok(/INDUSTRY_MTTR_MINUTES = 69 \* 24 \* 60/.test(pageCode),
  "the 69-day figure quoted in the card is the one used in the comparison");

// Replicate the comparison.
const fasterThan = (actualMinutes: number, industryMinutes: number): string => {
  if (!(actualMinutes > 0) || actualMinutes >= industryMinutes) return "At or above industry average";
  const pct = (1 - actualMinutes / industryMinutes) * 100;
  return `${pct >= 99.95 ? "99.9" : pct.toFixed(1)}% faster`;
};
const MTTD_IND = 197 * 24 * 60;
ok(fasterThan(5, MTTD_IND) === "99.9% faster",
  "a genuinely 5-minute measured MTTD really is 99.9% faster — the claim was not wrong, it was unearned");
ok(fasterThan(MTTD_IND * 0.5, MTTD_IND) === "50.0% faster",
  "a merely-good MTTD reports its real margin instead of 99.9%");
ok(fasterThan(MTTD_IND * 2, MTTD_IND) === "At or above industry average",
  "a worse-than-industry MTTD never claims to be faster");
ok(fasterThan(0, MTTD_IND) === "At or above industry average",
  "a zero/degenerate value does not produce a 100%-faster claim");

// ── DEFECT B ────────────────────────────────────────────────────────────────
ok(!/logsProcessed: totalOffenses \* 1000/.test(routesCode),
  "logsProcessed is no longer offense count times an invented 1000x multiplier");
ok(/logsProcessed: logsProcessedCount/.test(routesCode),
  "logsProcessed reports a counted value");
ok(/FROM security_logs[\s\S]{0,120}?tenant_id = \$\{tenantId\}/.test(routesCode),
  "that count is a real, tenant-scoped query against security_logs");
ok(/timestamp >= \$\{periodStart\}/.test(routesCode),
  "the count is scoped to the selected reporting period");

// ── Dollar figures only from the configured assumptions ──────────────────────
// The server stopped inventing dollar values when the ROI_* assumptions are
// unset; the page kept three of its own. Each row of the threat summary printed
// "~$N saved": the count times $25,000 (malware), $14,800 (phishing) and
// $4,450,000 (data breaches) — literals in the page, shown whether or not any
// assumption was configured. And with nothing configured the tiles read
// "0% ROI" and a bare "h".
console.log("\n── the page computes no dollars of its own ──");
{
  // JSX comments are stripped too: the page's own note names the old literals.
  const jsx = pageCode.replace(/\{\/\*[\s\S]*?\*\/\}/g, "");
  const multiplied = [...jsx.matchAll(/formatCurrency\(([^()]*)\)/g)].map((m) => m[1]).filter((arg) => /[*+\/]\s*\d/.test(arg));
  ok(multiplied.length === 0, `no currency figure is a count times a number in the page${multiplied.length ? `  [${multiplied.join(" | ")}]` : ""}`);
  // (The labelled, sourced "Threat Cost Reference" table further down still lists industry averages; that is a reference, not a claim about this tenant.)
  ok(!/\} saved/.test(jsx) && !/~\{formatCurrency/.test(jsx), "no row claims a dollar amount \"saved\"");
  ok(/totalRoiUsd == null \? "ROI not calculated"/.test(jsx), "with no assumptions the ROI line says it was not calculated, not 0%");
  ok(/manualHoursSaved == null \? "—"/.test(jsx), "and hours saved prints a dash, not a bare \"h\"");
  ok(!/Estimated based on attack patterns/.test(jsx) && /Offenses categorised as data breach or exfiltration/.test(jsx), "the data-theft row says what it counts — offenses by category — not an estimate of breaches prevented");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");

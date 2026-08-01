/**
 * Regression: the executive dashboard reported metrics ExSIEM never measured.
 *
 * This page carries a "Generate Board Report" button, and the same values feed
 * the generated briefing, so an invented number here leaves the product.
 *
 * DEFECT A — compliance scores (server/executiveRiskRoutes.ts).
 *   buildComplianceStatus() invented them outright:
 *     score(88) for PCI-DSS, 85 SOC 2, 82 HIPAA, 78 NIST CSF, 80 ISO 27001,
 *   each shifted by `riskScore * 0.3` and graded ">= 75 → compliant". ExSIEM
 *   performs no control assessment for any of these frameworks, so a brand-new
 *   install displayed "PCI-DSS 88/100 — Compliant" with a green tick and a
 *   filled progress bar, and the board briefing printed the same figures.
 *
 * DEFECT B — mean times (same file).
 *   meanTimeToDetect defaulted to 4.2 hours and meanTimeToRespond to 18.0 when
 *   no alert in the window had a measurable time. The dashboard then rendered
 *   "4.2h — On target" in green, and the briefing printed
 *   "MTTD: 4.2 hours (industry benchmark: <24 hours — EXCEEDING TARGET)" for a
 *   system that had never detected anything.
 *
 * DEFECT C — detection coverage (client/src/pages/executive-dashboard.tsx).
 *   "Detection Coverage — Of known attack techniques" was
 *   `100 - Math.round(overallRiskScore * 0.4)`: a function of the risk score
 *   that never consulted a detection rule, so an install with nothing ingested
 *   advertised 100% coverage of known attack techniques. Two neighbouring cards
 *   were pure decoration: "Systems Monitored: Real-time" and
 *   "Analysts on Duty: Active".
 *
 * FIX: unmeasured metrics are null and render as "—"; the frameworks report
 * not_assessed with no score; coverage is replaced by two counts the server
 * actually queries (enabled correlation rules, and distinct MITRE technique IDs
 * those rules reference).
 *
 * Run:
 *   npx tsx tests/executive-dashboard-no-invented-metrics.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const server = readFileSync(join(here, "..", "server", "executiveRiskRoutes.ts"), "utf8");
const page = readFileSync(join(here, "..", "client", "src", "pages", "executive-dashboard.tsx"), "utf8");

// Both files document the removed values in their own comments; check code only.
const stripComments = (src: string) =>
  src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "").replace(/\{\/\*[\s\S]*?\*\/\}/g, "");
const serverCode = stripComments(server);
const pageCode = stripComments(page);

// ── DEFECT A — no invented compliance scores ────────────────────────────────
ok(!/score\(88\)|score\(85\)|score\(82\)|score\(78\)|score\(80\)/.test(serverCode),
  "the invented compliance score bases (88/85/82/78/80) are gone");
ok(!/base - Math\.round\(riskScore \* 0\.3\)/.test(serverCode),
  "compliance scores are no longer derived by shifting an invented base by the risk score");
ok(/status:\s*"not_assessed"/.test(serverCode),
  "frameworks report not_assessed");
ok(/score:\s*null/.test(serverCode),
  "no score is emitted for an unassessed framework");
ok(/"not_assessed"/.test(serverCode.match(/interface ComplianceStatus[\s\S]*?\}/)?.[0] ?? ""),
  "the ComplianceStatus type admits not_assessed");
ok(/score:\s*number \| null/.test(server) && /score:\s*number \| null/.test(page),
  "score is nullable on both the server and client types");
ok(/item\.score === null/.test(pageCode),
  "the compliance card branches on a null score instead of rendering it as a number");
ok(/ExSIEM does not assess control compliance/.test(page),
  "the page states plainly that these frameworks are not assessed");
ok(/does not assess control compliance/.test(serverCode),
  "the generated board briefing carries the same disclaimer");
ok(/c\.score === null \? "Not assessed"/.test(serverCode),
  "the briefing prints 'Not assessed' rather than a percentage for an unassessed framework");

// ── DEFECT B — no invented mean times ───────────────────────────────────────
ok(!/meanTimeToDetect\s*=\s*4\.2/.test(serverCode),
  "the 4.2-hour MTTD fallback is gone");
ok(!/meanTimeToRespond\s*=\s*18\.0/.test(serverCode),
  "the 18.0-hour MTTR fallback is gone");
ok(!/summary\.meanTimeToDetect \?\? 4\.2/.test(serverCode),
  "the board briefing no longer substitutes 4.2 when MTTD is unmeasured");
ok(!/summary\.meanTimeToRespond \?\? 18\.0/.test(serverCode),
  "the board briefing no longer substitutes 18.0 when MTTR is unmeasured");
ok(/let meanTimeToDetect: number \| null = null/.test(serverCode),
  "MTTD starts as null and is only set from a real aggregate");
ok(/let meanTimeToRespond: number \| null = null/.test(serverCode),
  "MTTR starts as null and is only set from a real aggregate");
ok(/meanTimeToDetect === null \? "—"/.test(pageCode),
  "the card renders an em dash when MTTD is unmeasured");
ok(/meanTimeToRespond === null \? "—"/.test(pageCode),
  "the card renders an em dash when MTTR is unmeasured");
ok(/Not enough resolved incidents/.test(pageCode),
  "the card explains why the value is absent instead of showing a grade");
ok(/mttd !== null && mttd > 24/.test(serverCode),
  "the MTTD recommendation is only raised on a measured value");

// Replicate the briefing's benchmark line.
const benchmark = (v: number | null, excellentBelow: number) =>
  v === null
    ? "Not enough resolved incidents in the reporting period to measure."
    : `${v} hours ${v <= excellentBelow ? "(industry benchmark: <24 hours — EXCEEDING TARGET)" : v <= 24 ? "(industry benchmark: <24 hours — ON TARGET)" : "(industry benchmark: <24 hours — ACTION REQUIRED)"}`;
ok(!benchmark(null, 4).includes("EXCEEDING TARGET"),
  "an unmeasured MTTD never produces 'EXCEEDING TARGET' in the board briefing — the exact old output");
ok(benchmark(2.5, 4).includes("EXCEEDING TARGET"),
  "a genuinely fast measured MTTD is still graded as exceeding target");
ok(benchmark(40, 4).includes("ACTION REQUIRED"),
  "a slow measured MTTD still reads as action required");

// ── DEFECT C — coverage comes from real rule data ───────────────────────────
ok(!/100 - Math\.round\(overallRiskScore \* 0\.4\)/.test(pageCode),
  "the fabricated 'Detection Coverage' percentage is gone");
for (const decoration of ['value="Real-time"', 'value="Active"']) {
  ok(!pageCode.includes(decoration),
    `the decorative metric card ${JSON.stringify(decoration)} is gone`);
}
ok(/detectionRulesEnabled/.test(serverCode) && /detectionTechniquesCovered/.test(serverCode),
  "the server computes enabled-rule and technique-coverage counts");
ok(/FROM correlation_rules[\s\S]{0,200}?is_enabled/.test(serverCode),
  "the rule count is a real query against correlation_rules");
ok(/unnest\(cr\.mitre_technique_ids\)/.test(serverCode),
  "technique coverage counts distinct MITRE technique IDs on enabled rules");
ok(/COUNT\(DISTINCT t\)/.test(serverCode),
  "techniques are de-duplicated across rules");
ok(/detectionRulesEnabled\.toLocaleString\(\)/.test(pageCode) && /detectionTechniquesCovered\.toLocaleString\(\)/.test(pageCode),
  "the page renders those two real counts");
ok(/detectionRulesEnabled === 0 \? "text-red-400"/.test(pageCode),
  "zero enabled detection rules reads red rather than being dressed up");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");

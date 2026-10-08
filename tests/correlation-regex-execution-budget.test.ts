/**
 * Correlation-rule regexes are MEASURED, not just shape-checked, before reaching the
 * ingest hot path.
 *
 * The runtime gate deliberately uses the weaker isSafeRegexShape rather than the strict
 * isSafeRegex, because the strict quantitative limits false-reject ~1,700 shipped vendor
 * rules (regex undefined -> `rx?.test() ?? false` -> the rule silently never fires — a
 * detection blackout). But the shape gate permits multi-anchor greedy patterns by design,
 * and one shipped rule in that family (`[0-9]+.*ports.*scanned.*version`) took ~22 SECONDS
 * on a crafted 4 KB line — an event-loop freeze reachable by any log source, which shipped
 * because seeded rules bypass the write-time strict validation entirely.
 *
 * The fix closes that gap empirically instead of statically: every regex clearing the
 * shape gate is timed against an adversarial battery and rejected if it exceeds a budget.
 * This test pins the three properties that make that trade sound:
 *   1. it REJECTS the pre-fix catastrophic pattern (so the 22 s class can't recur),
 *   2. it ACCEPTS every one of the ~1,800 shipped patterns (no vendor-rule regression —
 *      the exact failure that made the strict gate unusable),
 *   3. probing is SAFE because the shape gate rejects the exponential shapes first.
 *
 * A FOURTH property, §"clears its battery budget with margin", demands HEADROOM rather
 * than mere passing — a pattern at 90% of budget here is REJECTED on a host twice as
 * slow, so the rule is silently dead exactly where nobody re-measures it (the V86-003
 * finding). That section times ~1,400 patterns across two batteries, which is thousands
 * of wall-clock measurements on whatever else the machine is doing, and scheduling noise
 * only ever ADDS to a sample. So a first-pass reading over the line is RE-MEASURED with
 * many more trials and only a cost that reproduces fails the build. The threshold is
 * unchanged; what changed is that one unlucky draw out of thousands no longer reds a
 * build. See the comment above CONFIRM_TRIALS for the run that prompted it.
 *
 * RED-PROOF of that confirmation (each run, then reverted): an injected 5-group pattern
 * with {0,400} gaps is confirmed at 32% and FAILS; with the threshold lowered to 5%, the
 * five shipped patterns between 5% and 9% are all confirmed and FAIL — so a reproducible
 * cost near the line is not swallowed; and with first-pass readings deliberately inflated
 * 40x to stand in for noise, all 242 flagged patterns are cleared by the re-measure and
 * the gate stays green, which is the path that was missing.
 *
 * Usage: npx tsx tests/correlation-regex-execution-budget.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { withinExecutionBudget, REDOS_PROBE_LEN, REDOS_PROBE_BUDGET_MS,
        REDOS_PROBE_INPUTS, REDOS_LITERAL_BUDGET_MS, literalDerivedInputs } =
  await import("../server/realtimePipeline");
const { isSafeRegexShape } = await import("../server/customParserEngine");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const compile = (p: string) => new RegExp(p.replace(/^\(\?[imsx]+\)/i, ""), "i");
const budgetOk = (p: string) => withinExecutionBudget(compile(p), p + "|probe-test");

// ── 1. The catastrophic pattern is caught EMPIRICALLY ──────────────────────────
console.log("The 22-second pattern is rejected by measurement:");
const PRE_FIX = "(?i)(nmap.*-sV|version.*scan|service.*enum|banner.*grab.*bulk|[0-9]+.*ports.*scanned.*version)";
ok(isSafeRegexShape(PRE_FIX.replace(/^\(\?i\)/, "")),
  "…and the SHAPE gate alone ACCEPTS it (which is exactly why a static gate was not enough)");
ok(!budgetOk(PRE_FIX), "the execution budget REJECTS the pre-fix pattern that hung the worker for ~22s");

// ── 2. Legitimate patterns — including the shipped fix — are accepted ──────────
console.log("\nLegitimate patterns are not harmed:");
const POST_FIX = "(?i)(nmap.*-sV|version.*scan|service.*enum|banner.*grab.*bulk|[0-9]{1,6}.{0,40}ports.{0,60}scanned.{0,60}version)";
ok(budgetOk(POST_FIX), "the bounded replacement shipped in 2.595.0 is accepted");
for (const good of [
  "(?i)(Register.*security.*info.*RU|countryOrRegion.*RU|MFA.*registered.*new.*country)", // multi-anchor vendor rule
  "(?i)(mimikatz|sekurlsa|lsadump|hashdump)",
  "(?i)failed.{0,30}(login|auth|password)",
  "(?i)(vssadmin\\s+delete|wmic\\s+shadowcopy\\s+delete)",
]) {
  ok(budgetOk(good), `accepts: ${good.slice(0, 58)}…`);
}

// ── 2b. The chat-webhook rule passes with MARGIN, not at the boundary ──────────
// The v86 external audit (finding V86-003) hit the failure mode this pins: the
// rule's previous 425-char pattern consumed 17-22 of the 25ms budget on a fast
// machine and was REJECTED on the slower validation host — hardware-dependent
// acceptance, so the enabled rule was silently dead exactly where nobody
// re-measured it. Corpus sweep (§3) only proves "under budget HERE"; this
// section demands headroom: the shipped pattern must clear the budget with at
// least 5x margin (min CPU over 5 trials < 20% of budget), so a host several
// times slower than CI still compiles it. The rewritten pattern measures ~0.1ms.
console.log("\nThe chat-webhook exfiltration rule has real budget headroom (V86-003):");
{
  const { RULES_PACK05 } = await import("../server/rules/pack05-saas-cloud-application-security");
  const rule: any = RULES_PACK05.find((r: any) => r.name === "C2 or Exfiltration over a Chat Service Webhook");
  ok(!!rule, "the rule is still shipped under its canonical name");
  const pat: string = rule.conditions[0].value;
  const cleaned = pat.replace(/^\(\?[imsx]+\)/i, "");
  let minCpu = Infinity;
  for (let t = 0; t < 5; t++) {
    const c0 = process.cpuUsage();
    withinExecutionBudget(new RegExp(cleaned, "i"), cleaned + "|margin-probe-" + t); // suffix busts the probe cache
    const c1 = process.cpuUsage(c0);
    minCpu = Math.min(minCpu, (c1.user + c1.system) / 1000);
  }
  ok(minCpu < REDOS_PROBE_BUDGET_MS * 0.2,
    `probe cost ${minCpu.toFixed(2)}ms is under 20% of the ${REDOS_PROBE_BUDGET_MS}ms budget (slow-host headroom)`);
  const re = new RegExp(cleaned, "i");
  for (const hit of [
    "POST https://hooks.slack.com/services/T024BE7LD/B01234567/XX 1234567 python-requests/2.31",
    "GET discordapp.com/api/v10/channels/99887766 curl/8.1",
    "https://contoso.webhook.office.com/webhookb2/aa-bb 8811223344",
    "api.telegram.org/bot123456:AA document upload via powershell",
  ]) ok(re.test(hit), `fires on: ${hit.slice(0, 56)}…`);
  for (const miss of [
    "user visited https://example.com/dashboard 12345678 from Chrome",
    "GET /api/webhooks/config 200",
    "slack notification delivered to channel #ops",
  ]) ok(!re.test(miss), `stays quiet on: ${miss.slice(0, 52)}…`);
}

// ── 3. No vendor-rule regression across the ENTIRE shipped corpus ──────────────
// This is the property that made the strict gate unusable — it must hold exactly.
console.log("\nEvery shipped correlation-rule regex still compiles (no detection blackout):");
const VALUE_RE = [
  /operator:\s*["']regex["']\s*,\s*value:\s*"((?:[^"\\]|\\.)*)"/g,
  /value:\s*"((?:[^"\\]|\\.)*)"\s*,\s*operator:\s*["']regex["']/g,
];
const seen = new Set<string>();
const corpus: string[] = [];
// The shipped rule/parser content moved from single-file monoliths into the
// server/rules and server/parsers packs — scan those subdirectories too, or the
// corpus silently shrinks to the handful of regexes left in top-level engines.
const CORPUS_DIRS = ["server", "server/rules", "server/parsers"];
for (const dir of CORPUS_DIRS) for (const f of readdirSync(join(ROOT, dir)).filter((n) => n.endsWith(".ts"))) {
  let src = "";
  try { src = readFileSync(join(ROOT, dir, f), "utf8"); } catch { continue; }
  for (const rx of VALUE_RE) {
    rx.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rx.exec(src))) {
      const v = m[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\");
      if (!seen.has(v)) { seen.add(v); corpus.push(v); }
    }
  }
}
ok(corpus.length > 1000, `extracted the shipped corpus (${corpus.length} patterns)`);

const t0 = Date.now();
const rejected: string[] = [];
let probed = 0;
for (const p of corpus) {
  const cleaned = p.replace(/^\(\?[imsx]+\)/i, "");
  if (!isSafeRegexShape(cleaned)) continue; // shape gate already refuses it
  let re: RegExp;
  try { re = new RegExp(cleaned, "i"); } catch { continue; }
  probed++;
  if (!withinExecutionBudget(re, cleaned)) rejected.push(cleaned.slice(0, 100));
}
const totalMs = Date.now() - t0;
for (const r of rejected) console.log(`     ✗ would be disabled: ${r}`);
ok(rejected.length === 0,
  `all ${probed} shipped patterns pass the budget — ZERO vendor rules disabled (got ${rejected.length})`);

// ── 3b. …and they pass with HEADROOM, not on this machine's luck ───────────────
// §2b said it in 2026 and applied it to exactly one rule: "Corpus sweep (§3) only
// proves 'under budget HERE'". §3 above is that sweep, and it stayed pass/fail —
// so the guarantee it gives is "green on the CI runner", which is the weakest
// possible reading of a MEASURED limit.
//
// It recurred, in five rules at once. On a production host (8 workers each
// compiling ~1,700 rules while seeding 3,819 rules and 156 playbooks, GC charged
// to whichever probe window is open) these were all condemned at boot:
//
//     Healthcare PHI Database Access Anomaly       6.41ms  26% of budget
//     FTP Exfiltration to Unknown Server           6.41ms  26%
//     Source Code Repository IP Theft              5.84ms  23%
//     Unusual Wire Transfer Approval               4.81ms  19%
//     PCI DSS Cardholder Data Environment         (shares the PHI pattern)
//
// while everything at or below 10% survived the same boot. PCI DSS, HIPAA PHI,
// exfiltration and insider-IP-theft detections went silently dead, and CI was
// green throughout, because CI is idle and fast.
//
// So the corpus is held to the same 5x standard §2b already demands of one rule.
// The threshold sits inside the gap the reporting host measured — above the 10%
// that survived, below the 19% that did not — and the post-fix corpus maximum is
// ~4%, so a legitimate pattern clears it by 4x and a host several times slower
// than CI still compiles every shipped rule.
//
// Cost is measured as the MINIMUM of independent trials: GC pauses and
// descheduling only ever ADD to a sample, so the minimum is the best estimator of
// a pattern's true cost. A single sample ranks noise. (Measured directly: one-shot
// sampling put four different patterns in "worst" place across four consecutive
// runs of the same corpus, three of which are provably cheap.)
const HEADROOM_FRACTION = 0.16;
const HEADROOM_TRIALS = 3;
// Measured PER BATTERY, because that is what the runtime decides on. The probe
// runs two independent batteries — the static fills, and inputs built from the
// pattern's own literals (added because the static fills cannot make a
// multi-anchor `a.*b.*c` pattern backtrack at all) — and each is compared against
// its own budget, not their sum. Timing one `withinExecutionBudget` call and
// dividing by a single budget would charge every pattern for the number of
// batteries rather than for its own cost: it reported the worst shipped pattern at
// 74% of budget when no battery was above 66%, and would keep drifting with any
// future battery. Fractions below are of each battery's OWN budget.
console.log(`\nEvery shipped pattern clears its battery budget with margin (${(HEADROOM_FRACTION * 100).toFixed(0)}%):`);
{
  const costs: Array<{ frac: number; ms: number; which: string; pat: string }> = [];
  const batteries: Array<[string, (p: string) => readonly string[], number]> = [
    ["static", () => REDOS_PROBE_INPUTS, REDOS_PROBE_BUDGET_MS],
    ["literal", (p) => literalDerivedInputs(p), REDOS_LITERAL_BUDGET_MS],
  ];
  for (const p of corpus) {
    const cleaned = p.replace(/^\(\?[imsx]+\)/i, "");
    if (!isSafeRegexShape(cleaned)) continue;
    let re: RegExp;
    try { re = new RegExp(cleaned, "i"); } catch { continue; }
    for (const [which, inputsOf, budget] of batteries) {
      const inputs = inputsOf(cleaned);
      if (!inputs.length) continue;
      let minCpu = Infinity;
      for (let t = 0; t < HEADROOM_TRIALS; t++) {
        const c0 = process.cpuUsage();
        for (const input of inputs) { try { re.test(input); } catch { /* correctness, not timing */ } }
        const c1 = process.cpuUsage(c0);
        minCpu = Math.min(minCpu, (c1.user + c1.system) / 1000);
      }
      costs.push({ frac: minCpu / budget, ms: minCpu, which, pat: cleaned });
    }
  }
  costs.sort((a, b) => b.frac - a.frac);
  // CONFIRM BEFORE FAILING. The first pass is min-of-3 over ~1400 patterns × 2
  // batteries, so ~8400 timings on whatever the runner is doing at the time. Scheduling
  // noise only ever ADDS to a sample, and min-of-3 is not enough samples for the tail of
  // that many draws: on 2026-10-08 CI failed this section on
  // `(chlorine|fluoride|…)[^\n]{0,50}(setpoint|…)` at 8.77ms, 18% — a pattern that
  // measures 0.64ms (1.3%) in isolation on the same code, does not reach the local top
  // ten, and had never been flagged in any earlier run. Every other pattern in that run
  // was inside the line, so the runner was not uniformly slow; one pattern in ~8400
  // timings was descheduled through all three of its trials.
  // So an over-the-line pattern is RE-MEASURED with many more trials and only a cost that
  // survives that is a failure. This does not weaken the threshold — it is still 16% of
  // the same budget — it only refuses to fail the build on a single unlucky draw. The
  // re-measure is bounded: it runs over the handful of patterns that crossed, not the corpus.
  const CONFIRM_TRIALS = 15;
  const firstPass = costs.filter((c) => c.frac >= HEADROOM_FRACTION);
  const over: typeof costs = [];
  for (const c of firstPass) {
    const inputsOf = c.which === "static" ? () => REDOS_PROBE_INPUTS : (p: string) => literalDerivedInputs(p);
    const budget = c.which === "static" ? REDOS_PROBE_BUDGET_MS : REDOS_LITERAL_BUDGET_MS;
    const inputs = inputsOf(c.pat);
    let re: RegExp;
    try { re = new RegExp(c.pat, "i"); } catch { continue; }
    let minCpu = Infinity;
    for (let t = 0; t < CONFIRM_TRIALS; t++) {
      const c0 = process.cpuUsage();
      for (const input of inputs) { try { re.test(input); } catch { /* correctness, not timing */ } }
      const c1 = process.cpuUsage(c0);
      minCpu = Math.min(minCpu, (c1.user + c1.system) / 1000);
    }
    const frac = minCpu / budget;
    if (frac >= HEADROOM_FRACTION) over.push({ frac, ms: minCpu, which: c.which, pat: c.pat });
    else console.log(`     (${c.ms.toFixed(2)}ms = ${(c.frac * 100).toFixed(0)}% on min-of-${HEADROOM_TRIALS} did not reproduce: ${minCpu.toFixed(2)}ms = ${(frac * 100).toFixed(0)}% on min-of-${CONFIRM_TRIALS} — scheduling noise, not cost)`);
  }
  for (const c of over.slice(0, 8)) {
    console.log(`     ✗ ${c.ms.toFixed(2)}ms = ${(c.frac * 100).toFixed(0)}% of the ${c.which} budget, confirmed over min-of-${CONFIRM_TRIALS}: ${c.pat.slice(0, 80)}`);
  }
  // On a green run the headline is the first pass's worst, and says so: nothing was
  // re-measured, so calling it a confirmed cost would overstate what was proved.
  const worst = over[0] ?? costs[0];
  const how = over.length > 0 ? `confirmed over min-of-${CONFIRM_TRIALS}` : `first-pass min-of-${HEADROOM_TRIALS}`;
  ok(over.length === 0,
    `no shipped pattern is within ${(HEADROOM_FRACTION * 100).toFixed(0)}% of its battery budget — worst is ` +
    `${worst ? `${worst.ms.toFixed(2)}ms, ${(worst.frac * 100).toFixed(0)}% of the ${worst.which} budget (${how})` : "n/a"}, ` +
    `${over.length} over the line`);
}
// The whole point of doing this at compile time: it must be cheap enough to run on every
// rule refresh (120s) — and each distinct pattern is cached after the first measurement.
ok(totalMs < 20_000, `probing the entire corpus took ${totalMs}ms, once, then cached (refresh interval is 120s)`);

// ── 4. Probing is only safe because the shape gate runs FIRST ──────────────────
// Exponential-cost shapes must never reach the probe: measuring one would itself hang.
console.log("\nExponential shapes are refused BEFORE the probe (so probing can't hang):");
for (const exp of ["^(a+)+$", "^(a|a)+$", "^([\\s\\S]|[\\s\\S])+ZZZZ$", "(x+x+)+y"]) {
  ok(!isSafeRegexShape(exp), `shape gate rejects ${exp} (never measured)`);
}

// ── 5. Source-invariants: the budget is applied at compile time, after the shape gate ──
console.log("\nSource-invariant:");
const src = readFileSync(join(ROOT, "server", "realtimePipeline.ts"), "utf8");
const shapeIdx = src.indexOf("if (!isSafeRegexShape(cleaned))");
const budgetIdx = src.indexOf("if (!withinExecutionBudget(re, cleaned))");
ok(shapeIdx !== -1 && budgetIdx !== -1 && shapeIdx < budgetIdx,
  "safeRegex applies the shape gate first, then the execution budget");
ok(/regex: \(c\.operator === "regex" \|\| c\.operator === "not_regex"\) \? safeRegex\(c\.value\) : undefined/.test(src),
  "safeRegex is invoked from the rule COMPILE path (refreshRules), not per event");
ok(/redosProbeCache\.set\(source, ok\)/.test(src),
  "each distinct pattern is measured once and cached");

console.log(`\nprobe: ${REDOS_PROBE_LEN}-char inputs, ${REDOS_PROBE_BUDGET_MS}ms budget`);
console.log(`${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
process.exit(0);

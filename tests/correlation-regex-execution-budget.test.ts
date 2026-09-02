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

const { withinExecutionBudget, REDOS_PROBE_LEN, REDOS_PROBE_BUDGET_MS } =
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

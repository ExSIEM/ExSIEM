/**
 * The suite has to know which rules have actually been tested — and say so.
 *
 * Before this file, every rule gate answered a question about the library as a
 * WHOLE: the false-positive rate is 0%, 112 attack scenarios raise an alert,
 * every regex compiles. All true, all useful, and all silent on the only
 * question that matters per rule:
 *
 *     Has anyone ever shown THIS rule a log line and watched what happened?
 *
 * For 90% of the library the answer is still no, and until now nothing said so.
 * That is the dangerous part: an unexamined rule is indistinguishable in the
 * console from a working one, and a green test suite read as though it had
 * covered them. It had not. It had never looked.
 *
 * tools/rule-verification-ledger.mjs classifies every rule from measurement, and
 * this gate holds the line on that classification:
 *
 *   DEAD      must be 0.       A rule whose regex the shape gate rejects ships
 *                              enabled and inert. That is the worst failure a
 *                              SIEM has: the customer believes they are covered.
 *   NOISY     must be 0.       A single-event rule firing on clean traffic.
 *   PROVEN    must not FALL.   Losing proof is a regression even when nothing
 *                              looks broken — it means a rule that used to be
 *                              demonstrated no longer is.
 *   UNTESTED  must not RISE.   Adding a rule without a scenario is allowed only
 *                              deliberately: this number is the debt, and it can
 *                              be paid down but not quietly grown.
 *   accumulates must not RISE. Threshold rules that count benign traffic toward
 *                              their window. Not defects — but each one is a
 *                              slow false positive waiting for enough volume.
 *
 * The ratchets are the point. A single pass/fail on "is anything broken" would
 * have stayed green through every defect found this month. These four numbers
 * cannot all be satisfied by a rule that was never looked at.
 *
 * Usage: DATABASE_URL=… npx tsx tests/rule-verification.test.ts
 *        …and after a deliberate change:
 *        npx tsx tools/rule-verification-ledger.mjs --write
 */
import { readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const LEDGER = join(__dirname, "fixtures", "rule-verification-ledger.json");

let passed = 0;
const failures: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else failures.push(msg); };

if (!process.env.DATABASE_URL) {
  console.log("⚠️  DATABASE_URL not set — skipping rule verification gate.");
  process.exit(0);
}

// The gate runs the CLI rather than importing it. Importing the .mjs from this
// .ts hangs under the test loader with no output at all — and running the actual
// command is better anyway: this gate and a person typing
// `npx tsx tools/rule-verification-ledger.mjs` now execute the same code path, so
// the numbers here can never drift from the numbers on screen.
// …and it reports through a FILE, not stdout. The first attempt sliced from the
// first "{" in stdout and hit a JSON-shaped fragment of a server startup log.
const REPORT = join(tmpdir(), `exsiem-rule-ledger-${process.pid}.json`);
try {
  execFileSync("npx", ["tsx", join(ROOT, "tools", "rule-verification-ledger.mjs"), `--json-out=${REPORT}`],
    { cwd: ROOT, encoding: "utf8", stdio: "ignore" });
} catch (e: any) {
  console.error("❌ the ledger tool failed to run:", e?.message ?? String(e));
  process.exit(1);
}
const { summary, rows } = JSON.parse(readFileSync(REPORT, "utf8"));
rmSync(REPORT, { force: true });

// The checked-in ledger is the baseline. It is generated, never hand-written, so
// a reviewer can see in the diff exactly which rules changed status.
const baseline = JSON.parse(readFileSync(LEDGER, "utf8"));
const b = baseline.summary;

console.log("═══════════════════════════════════════════════════");
console.log("  Rule verification");
console.log("═══════════════════════════════════════════════════");
console.log(`  rules ${summary.rules}   PROVEN ${summary.proven}   POLICY ${summary.policy}` +
            `   NOISY ${summary.noisy}   DEAD ${summary.dead}   UNTESTED ${summary.untested}`);
console.log(`  baseline: PROVEN ${b.proven}   NOISY ${b.noisy}   DEAD ${b.dead}   UNTESTED ${b.untested}`);
console.log("───────────────────────────────────────────────────");

ok(summary.dead === 0,
  `${summary.dead} rule(s) cannot fire — a regex is rejected by the runtime shape gate, so they ship ` +
  `enabled and match nothing: ${rows.filter((r: any) => r.status === "DEAD").map((r: any) => r.name).join(", ")}`);

ok(summary.noisy === 0,
  `${summary.noisy} single-event rule(s) fire on CLEAN benign traffic: ` +
  rows.filter((r: any) => r.status === "NOISY").map((r: any) => `${r.name} ← ${r.cleanEvidence.join(", ")}`).join(" | "));

ok(summary.proven >= b.proven,
  `PROVEN fell from ${b.proven} to ${summary.proven}. A rule that used to be demonstrated on a real ` +
  `attack line no longer is — that is a regression even though nothing looks broken.`);

ok(summary.untested <= b.untested,
  `UNTESTED rose from ${b.untested} to ${summary.untested}. A rule was added without any log line ` +
  `that reaches it. Write a scenario in tests/detection-efficacy.scenarios.ts, or accept the debt ` +
  `deliberately with: npx tsx tools/rule-verification-ledger.mjs --write`);

ok(summary.accumulatesOnBenign <= b.accumulatesOnBenign,
  `Threshold rules counting benign traffic rose from ${b.accumulatesOnBenign} to ${summary.accumulatesOnBenign}. ` +
  `Each is a slow false positive waiting for volume: ` +
  rows.filter((r: any) => r.accumulatesOnBenign).map((r: any) => r.name).join(", "));

// A guard on the guard. If the ledger ever returns nothing — a bad DB, a changed
// snapshot shape — every assertion above passes vacuously and this file reports
// success while measuring an empty library.
ok(summary.rules > 1000, `expected >1000 rules in the ledger, got ${summary.rules}`);
ok(summary.attackLines > 100 && summary.benignEvents > 200,
  `expected the corpora to be intact, got ${summary.attackLines} attack lines / ${summary.benignEvents} benign events`);

// Report the debt every run, whether or not it moved. A number nobody sees is a
// number nobody pays down.
const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const untested = rows.filter((r: any) => r.status === "UNTESTED")
  .sort((a: any, c: any) => (rank[a.severity] ?? 9) - (rank[c.severity] ?? 9));
const bySev: Record<string, number> = {};
for (const r of untested) bySev[r.severity] = (bySev[r.severity] ?? 0) + 1;
console.log(`  UNTESTED debt: ${summary.untested}/${summary.rules} ` +
            `(${((100 * summary.untested) / summary.rules).toFixed(1)}%) — ` +
            Object.entries(bySev).map(([k, v]) => `${k} ${v}`).join(", "));
console.log(`  Highest-value next scenario: [${untested[0]?.severity}] ${untested[0]?.name}`);
console.log("───────────────────────────────────────────────────");
console.log(`  Rule verification: ${passed} passed, ${failures.length} failed`);

if (failures.length) {
  for (const f of failures) console.error(`\n  ✗ ${f}`);
  console.error("\n❌ Rule verification regressed.");
  process.exit(1);
}
console.log("\n✅ No dead or noisy rules; proof did not fall and untested debt did not grow.");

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
import { existsSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { requireLiveDb } from "./_require-live-db";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const LEDGER = join(__dirname, "fixtures", "rule-verification-ledger.json");

let passed = 0;
const failures: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else failures.push(msg); };

if (!requireLiveDb("the rule-verification exercise")) process.exit(0);

// The gate runs the CLI rather than importing it. Importing the .mjs from this
// .ts hangs under the test loader with no output at all — and running the actual
// command is better anyway: this gate and a person typing
// `npx tsx tools/rule-verification-ledger.mjs` now execute the same code path, so
// the numbers here can never drift from the numbers on screen.
// …and it reports through a FILE, not stdout. The first attempt sliced from the
// first "{" in stdout and hit a JSON-shaped fragment of a server startup log.
const REPORT = join(tmpdir(), `exsiem-rule-ledger-${process.pid}.json`);
try {
  // `--env-file-if-exists=.env` keeps the child's environment resolution
  // identical to the package script that launches the parent
  // (`tsx --env-file-if-exists=.env tests/rule-verification.test.ts`), so the two
  // cannot diverge. It is NOT what supplies DATABASE_URL: a child inherits
  // process.env, and the Build 57 rule-engine audit reported this flag as the
  // repair for a ledger that "silently skips its database-backed measurements"
  // — measured here, the child sees the parent's DATABASE_URL with or without
  // it. What actually sent that investigation the wrong way is the line below.
  //
  // stdio: "pipe", not "ignore". Discarding the child's output made EVERY
  // ledger failure — an unreachable database, an unseeded one, a throw inside
  // the tool — report exactly one thing:
  //
  //   ❌ the ledger tool failed to run: Command failed: npx tsx …ledger.mjs
  //
  // and nothing else. A gate that cannot say why it failed costs more than the
  // failure does; this one cost an external audit a wrong root cause. The
  // child's own diagnosis is the most useful thing here, so it is printed.
  execFileSync("npx", ["tsx", "--env-file-if-exists=.env", join(ROOT, "tools", "rule-verification-ledger.mjs"), `--json-out=${REPORT}`],
    { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
} catch (e: any) {
  console.error("❌ the ledger tool failed to run:", e?.message ?? String(e));
  // execFileSync attaches the captured streams to the error. Print the tail of
  // each: the reason is almost always in the last few lines, and the tool is
  // chatty enough on success that the whole buffer would bury it.
  const tail = (buf: any, label: string) => {
    const text = String(buf ?? "").trimEnd();
    if (!text) return;
    const lines = text.split("\n");
    console.error(`\n── ledger ${label} (last ${Math.min(lines.length, 20)} of ${lines.length} line(s)) ──`);
    console.error(lines.slice(-20).join("\n"));
  };
  tail(e?.stderr, "stderr");
  tail(e?.stdout, "stdout");
  console.error(
    "\nRun it directly to iterate:\n" +
    "  npx tsx --env-file-if-exists=.env tools/rule-verification-ledger.mjs\n" +
    "The ledger is database-backed, so an unreachable or unseeded database fails here rather than skipping.",
  );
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

// A PROVEN count can fall two ways, and the ratchet has to tell them apart.
//
//   REGRESSION — a rule still in the library stopped being demonstrated by an
//   attack line. Nothing looks broken; a detection quietly stopped being proved.
//
//   RETIREMENT — a proven rule was DELETED on purpose. Five releases of
//   duplicate-collision work retired 51 rules that way, and the ratchet read
//   every one as the first case.
//
// Arithmetic separates them without needing per-rule history: if the library
// shrank by exactly as many rules as PROVEN and UNTESTED lost between them,
// every missing proof left with a rule. Anything unaccounted for is real.
//
// This is why it matters: the baseline shipped claiming 1,572 rules / 472 PROVEN
// while the tool measured 1,544 / 461 at the very commit that wrote it, so
// `npm run rules:verify` was red on main and the message named the wrong cause.
// A ratchet that cries regression at a deliberate deletion gets regenerated to
// silence it, which is exactly how a real regression would slip through.
const rulesLost = b.rules - summary.rules;
const proofLost = b.proven - summary.proven;
const untestedLost = b.untested - summary.untested;
const fullyExplainedByRetirement = proofLost > 0 && rulesLost === proofLost + untestedLost;

ok(summary.proven >= b.proven || fullyExplainedByRetirement,
  proofLost > 0 && rulesLost > 0
    ? `PROVEN fell from ${b.proven} to ${summary.proven} and the library shrank by ${rulesLost}, but ` +
      `${proofLost} lost proofs + ${untestedLost} lost untested = ${proofLost + untestedLost} does not ` +
      `account for it. The unexplained remainder is a rule that is STILL SHIPPING and no longer proved.`
    : `PROVEN fell from ${b.proven} to ${summary.proven}. A rule that used to be demonstrated on a real ` +
      `attack line no longer is — that is a regression even though nothing looks broken.`);

if (fullyExplainedByRetirement) {
  console.log(`  note: PROVEN ${b.proven} → ${summary.proven} is fully accounted for by ${rulesLost} ` +
              `retired rule(s) (${proofLost} proven + ${untestedLost} untested). Regenerate the baseline: ` +
              `npx tsx tools/rule-verification-ledger.mjs --write`);
}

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
// A rule that reads a COLUMN can be proven at all. The ledger built its events
// without the ExNorm document ingest attaches, so `event.outcome` resolved to
// nothing and both brute-force rules — one critical — were UNTESTED however many
// failed logins the corpus held. If that document is dropped again, these fall
// back to UNTESTED and this says why, rather than the PROVEN ratchet saying
// only that a number moved.
for (const name of ["Brute Force - 5 Failed Logins in 5 Minutes", "Brute Force - 20 Failed Logins in 10 Minutes (Critical)"]) {
  const r = rows.find((x: any) => x.name === name);
  ok(r?.status === "PROVEN",
    `"${name}" reads event.outcome and must be PROVEN by a real failed login (got ${r?.status ?? "no such rule"}) — ` +
    `is the ledger still attaching normalizedPayload to its events?`);
}
// The WScript rule matches the order a real command line has: location, then
// script name. It required the reverse and raised nothing on a .js run from Temp.
{
  const r = rows.find((x: any) => x.name === "LOLBin - WScript / CScript Execution");
  ok(r?.status === "PROVEN", `"LOLBin - WScript / CScript Execution" is PROVEN by a Sysmon process-create (got ${r?.status})`);
}
// Five rules rewritten against the record they exist to catch. Each raised
// nothing on it before: prose patterns, or the right words in the wrong order.
for (const name of [
  "Linux SUID Binary Exploitation", "Environment Variable Code Injection", "JWT Token Manipulation Attack",
  "Email Client Data Collected", "Abnormal Process Network Connection",
]) {
  const r = rows.find((x: any) => x.name === name);
  ok(r?.status === "PROVEN", `"${name}" is PROVEN by a real record (got ${r?.status ?? "no such rule — did the engine refuse it?"})`);
}
// Producer-gated rules are counted apart from the truly unexamined, and only
// when the gate that names them exists.
{
  const gated = rows.filter((r: any) => r.producerGate);
  ok(gated.every((r: any) => r.status === "UNTESTED" && existsSync(join(__dirname, r.producerGate))),
    "a producer-gated rule keeps its UNTESTED status and names a gate file that exists");
  ok(summary.untestedButProducerGated === gated.length && summary.unexamined === summary.untested - gated.length,
    `the unexamined count is UNTESTED minus the producer-gated (${summary.unexamined} = ${summary.untested} − ${gated.length})`);
}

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

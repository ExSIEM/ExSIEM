/**
 * The recorded rule-verification baseline must not claim more rules than the
 * library actually contains.
 *
 * WHY. tests/rule-verification.test.ts ratchets PROVEN and UNTESTED against a
 * checked-in ledger, and that ledger is DATABASE-BACKED: it skips entirely
 * without DATABASE_URL, which is every environment except one with a seeded
 * Postgres. So when five releases of duplicate-collision work retired 51 rules
 * and nobody regenerated the baseline, nothing noticed. The baseline went on
 * claiming 1,572 rules and 472 PROVEN while the tool measured 1,544 and 461 at
 * the very commit that last wrote it — `npm run rules:verify` was red on main,
 * and the message it printed named the wrong cause ("a rule that used to be
 * demonstrated … no longer is"), because a deletion and a lost proof look
 * identical to a counter.
 *
 * The Build 57 rule-engine audit reported "1,572 rules; 472 proven; 7
 * assertions passed" — the baseline's numbers, not a measurement.
 *
 * WHAT THIS CHECKS, WITHOUT A DATABASE. A rule must exist in the source library
 * to be seeded, so the library is an upper bound on what any ledger run can
 * count. A baseline claiming MORE rules than the source defines is therefore
 * stale by construction — it is describing a library that no longer exists.
 * That is precisely the shape a retirement-without-regeneration leaves, and it
 * is checkable from source alone, so it runs everywhere the DB-backed gate does
 * not.
 *
 * It deliberately does NOT assert equality: some rules ship disabled and the
 * ledger counts enabled ones, so the baseline is legitimately a little lower.
 *
 * Usage: npx tsx tests/rule-ledger-baseline-freshness.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { randomBytes } from "crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

// The rule library pulls in server modules that refuse to load unconfigured.
// This gate reads source only — no database, no network.
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
// The cloud pack reaches server/db, which THROWS on an unset DATABASE_URL at
// import time. A placeholder satisfies that check; nothing here queries, so no
// connection is ever opened — pg builds its pool lazily. This is what keeps the
// gate runnable in CI's database-free jobs, which is the whole point of it:
// the ratchet it guards already skips wherever there is no database.
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

async function main(): Promise<void> {
  console.log("\n=== the recorded baseline describes the library that ships ===");

  const ledger = JSON.parse(readFileSync(join(ROOT, "tests/fixtures/rule-verification-ledger.json"), "utf8"));
  const s = ledger.summary;
  ok(s && typeof s.rules === "number" && typeof s.proven === "number",
    `the baseline carries a summary  [rules ${s?.rules}, PROVEN ${s?.proven}, UNTESTED ${s?.untested}]`);

  const oob = (await import("../server/outOfBoxRules")).OUT_OF_BOX_RULES as any[];
  const cloud = (await import("../server/cloudDetectionRules")).ALL_CLOUD_RULES as any[];
  // The AI/MCP pack seeds into correlation_rules alongside the other two, and
  // the ledger tool seeds and measures it. Leaving it out of the bound made the
  // bound smaller than the thing it bounds: a correctly-regenerated baseline
  // read as 11 rules "retired", and the only way to satisfy the check was to
  // regenerate against a database missing that pack — which would have silently
  // dropped its rules from the ledger to make the gate go green. A bound that
  // can be met by measuring less is not a bound.
  const ai = (await import("../server/aiSecurityRules")).ALL_AI_SECURITY_RULES as any[];
  const libraryRules = oob.length + cloud.length + ai.length;

  ok(oob.length > 1000, `the out-of-box library loaded  [${oob.length} rules + ${cloud.length} cloud + ${ai.length} AI/MCP = ${libraryRules}]`);
  // A silently-empty pack would make the bound below trivially satisfiable, so
  // the count has to be shown to be real before it is used as a bound.
  ok(cloud.length > 20, `…and so did the cloud pack  [${cloud.length} rules]`);
  ok(ai.length > 10, `…and the AI/MCP pack  [${ai.length} rules]`);

  // THE ONE THAT MATTERS. A rule has to be in the library to be seeded, so the
  // library bounds any ledger run. More in the baseline than in the library
  // means rules left and the baseline did not.
  ok(s.rules <= libraryRules,
    s.rules <= libraryRules
      ? `the baseline claims ${s.rules} rules, within the ${libraryRules} the library defines`
      : `the baseline claims ${s.rules} rules but the library defines only ${libraryRules} — ` +
        `${s.rules - libraryRules} rule(s) were retired without regenerating it, so the ratchet is ` +
        `guarding a library that no longer exists. Regenerate with a seeded database:\n` +
        `        npx tsx --env-file-if-exists=.env tools/rule-verification-ledger.mjs --write`);

  // And the baseline should not be wildly BELOW it either: that direction means
  // a large block of rules is not being counted at all (an unseeded pack, a
  // loader that silently returned nothing), which would make the ratchet
  // vacuous rather than stale.
  const shortfall = libraryRules - s.rules;
  ok(shortfall <= 60,
    `…and is not far below it either  [${shortfall} fewer than the library; rules that ship disabled ` +
    `account for a small gap, a large one means a pack is not being counted]`);

  // The ratchet's own integrity: the counts have to partition the library.
  ok(s.proven + s.untested + (s.policy ?? 0) + (s.noisy ?? 0) + (s.dead ?? 0) === s.rules,
    `PROVEN + UNTESTED + POLICY + NOISY + DEAD accounts for every rule  ` +
    `[${s.proven} + ${s.untested} + ${s.policy ?? 0} + ${s.noisy ?? 0} + ${s.dead ?? 0} = ${s.rules}]`);

  // The corpora the proofs come from must be present, or PROVEN is unearned.
  ok((s.attackLines ?? 0) > 100 && (s.benignEvents ?? 0) > 200,
    `the attack and benign corpora are recorded intact  [${s.attackLines} attack lines / ${s.benignEvents} benign events]`);

  console.log(`\n${failed === 0 ? "✅" : "❌"} rule-ledger-baseline-freshness: ${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });

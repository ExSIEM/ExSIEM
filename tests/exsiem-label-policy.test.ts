/** ExSIEM — release regression test. */
/**
 * A NEW test file carries the ExSIEM label on its first line.
 *
 * WHERE THIS CAME FROM. The 2.1366.0 differential retest (EXSIEM-105-002) withheld an
 * unconditional GO because nine newly added test files did not carry the label the
 * release process expects. The auditor added header-only comments in an isolated
 * workspace and shipped a separately labeled source bundle, with the recommendation to
 * adopt that bundle or make the same one-line changes before release.
 *
 * WHY A GATE AND NOT NINE EDITS. The nine edits were the easy half. The policy itself
 * was written down NOWHERE — not in CLAUDE.md, not in CONTRIBUTING.md, not in docs/ —
 * and 1,172 of the repository's 1,189 test files do not carry it. A rule that lives only
 * in a reviewer's report is a rule the next session breaks again, and the next retest
 * raises again. So the rule is in CLAUDE.md now, and this gate is what remembers it.
 *
 * HOW IT AVOIDS A 1,189-FILE DIFF. tests/fixtures/exsiem-label-baseline.json lists the
 * files that predate the policy, the way the lint and env-reference ratchets do. A file
 * ON the baseline may stay unlabeled. A file NOT on the baseline must carry the label —
 * which is every file added from now on. The baseline only shrinks: label an old file
 * and the gate tells you to run --write, so the exemption list cannot outlive the files
 * it excuses or quietly re-admit one.
 *
 * WHAT COUNTS. The label is the FIRST line of the file and nothing else:
 *
 *     /** ExSIEM — release regression test. *\/      (TypeScript)
 *     # ExSIEM — release regression test.            (shell)
 *
 * A mention of ExSIEM further down a docstring does not count, and that is deliberate:
 * tests/exsiem-104-002-tailwindcss-animate-not-runtime.test.ts was reported as "already
 * labeled" when all it had was the product's name in a prose sentence on line 2. A check
 * that loose would pass files nobody labeled.
 *
 * RED-PROOF — five mutations, each run against a green baseline and then reverted, with
 * the new failures each cost: a new unlabeled test file is added (1, naming it); the
 * label is removed from one of the nine the retest named (2); the label is moved from
 * line 1 to line 2, so a near-miss is not accepted (2); a baseline entry is kept for a
 * file that now carries the label (2, asking for --write); a baseline entry is kept for
 * a file that no longer exists (1). The three that cost 2 also trip the per-file check
 * on the nine the retest named, which is the point of keeping that check separate.
 *
 * Run: npx tsx tests/exsiem-label-policy.test.ts          (needs no database)
 *      npx tsx tests/exsiem-label-policy.test.ts --write  (re-record the exemptions)
 *
 * #StumpIndustriesLLC;)
 */
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BASELINE = join(ROOT, "tests", "fixtures", "exsiem-label-baseline.json");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

/** The canonical first line, per file type. */
const LABEL_TS = "/** ExSIEM — release regression test. */";
const LABEL_SH = "# ExSIEM — release regression test.";

/** Every test file the policy covers, as a repo-relative path. */
function testFiles(): string[] {
  return readdirSync(join(ROOT, "tests"))
    .filter((n) => n.endsWith(".test.ts") || n.endsWith(".test.sh"))
    .map((n) => `tests/${n}`)
    .sort();
}

/**
 * Is the label present? FIRST line only. A shell file may carry a shebang, which must
 * come first by definition, so the label is allowed on the line after one.
 */
function isLabelled(rel: string): boolean {
  const lines = readFileSync(join(ROOT, rel), "utf8").split("\n");
  if (rel.endsWith(".test.sh")) {
    const first = lines[0]?.startsWith("#!") ? lines[1] : lines[0];
    return /^#\s*ExSIEM\b/.test(first ?? "");
  }
  return /^\/\*\*\s*ExSIEM\b/.test(lines[0] ?? "");
}

const files = testFiles();
const unlabelled = files.filter((f) => !isLabelled(f));

if (process.argv.includes("--write")) {
  // EXSIEM-106-006. The first version of this wrote `exempt: unlabelled` — the CURRENT
  // unlabelled set — so adding an unlabelled test file and running --write quietly
  // exempted it, and the only thing saying otherwise was the note in the file. That is a
  // write path that loosens what the check pins, which this repository has already been
  // burned by once (the lint ratchet's --write, which now refuses a raised cap). The
  // exemption list is pre-policy history: --write may REMOVE entries that no longer need
  // excusing and nothing else.
  const previous: string[] = JSON.parse(readFileSync(BASELINE, "utf8")).exempt ?? [];
  const wasExempt = new Set(previous);
  const wouldAdd = unlabelled.filter((f) => !wasExempt.has(f));
  if (wouldAdd.length > 0) {
    console.log(`Refusing to write ${BASELINE}.`);
    console.log(`${wouldAdd.length} test file(s) carry no ExSIEM label and are not pre-policy. --write exempts nothing new; put "${LABEL_TS}" on line 1 (shell: "${LABEL_SH}") instead:`);
    for (const f of wouldAdd) console.log(`  - ${f}`);
    process.exit(1);
  }
  const kept = previous.filter((f) => unlabelled.includes(f));
  writeFileSync(BASELINE, JSON.stringify({
    note: "Test files that predate the ExSIEM label policy (CLAUDE.md). Written by tests/exsiem-label-policy.test.ts --write, which may only REMOVE entries: a file added from now on must carry the label, and --write refuses rather than exempting it (EXSIEM-106-006).",
    exempt: kept,
  }, null, 2) + "\n");
  console.log(`Wrote ${BASELINE}: ${kept.length} exempt of ${files.length} test files (${previous.length - kept.length} no longer needed excusing).`);
  process.exit(0);
}

console.log(`\n=== the ExSIEM label policy (${files.length} test files, ${files.length - unlabelled.length} labelled) ===`);
ok(files.length > 1000, `the scan finds the test files (${files.length}; a scan that found nothing would prove nothing)`);
ok(isLabelled("tests/exsiem-label-policy.test.ts"), "this gate carries the label itself — a rule its own author skipped is not a rule");

const baseline: { exempt?: string[] } = JSON.parse(readFileSync(BASELINE, "utf8"));
const exempt = new Set(baseline.exempt ?? []);
ok(exempt.size > 0, `the baseline of pre-policy exemptions loads (${exempt.size} file(s))`);

console.log("\n=== every test file is labelled, or was already here before the policy ===");
const newUnlabelled = unlabelled.filter((f) => !exempt.has(f));
ok(newUnlabelled.length === 0,
  newUnlabelled.length === 0
    ? "no unlabelled test file is outside the baseline"
    : `${newUnlabelled.length} test file(s) carry no ExSIEM label and are not pre-policy — put "${LABEL_TS}" on line 1 (shell: "${LABEL_SH}"): ${newUnlabelled.join(", ")}`);

console.log("\n=== the baseline only shrinks, and cannot outlive what it excuses ===");
const present = new Set(files);
const gone = [...exempt].filter((f) => !present.has(f));
ok(gone.length === 0, gone.length === 0 ? "every exempt file still exists" : `${gone.length} baseline entry(ies) name a file that is gone — run --write: ${gone.join(", ")}`);
const nowLabelled = [...exempt].filter((f) => present.has(f) && isLabelled(f));
ok(nowLabelled.length === 0, nowLabelled.length === 0 ? "no exempt file has quietly become labelled" : `${nowLabelled.length} baseline entry(ies) are now labelled — run --write to lock the gain in: ${nowLabelled.join(", ")}`);

console.log("\n=== --write may only remove entries, never exempt a new file ===");
{
  // EXSIEM-106-006: a write path that can loosen what the check pins is not a ratchet.
  // Driven for real in a child process, against a planted unlabelled file, because the
  // first version of this gate carried a note saying the list may only shrink and
  // nothing that made it so.
  const planted = join(ROOT, "tests", "zz-label-policy-write-proof.test.ts");
  const before = readFileSync(BASELINE, "utf8");
  let out: string; let exit = 0;   // no dead initialiser: the lint ratchet counts one (third time this session)
  try {
    writeFileSync(planted, "/**\n * Unlabelled on purpose, for the --write refusal proof.\n */\nprocess.exit(0);\n");
    try {
      out = execFileSync(process.execPath, ["--import", "tsx", fileURLToPath(import.meta.url), "--write"],
        { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 120_000 });
    } catch (e: any) { exit = e.status ?? 1; out = String(e.stdout ?? "") + String(e.stderr ?? ""); }
    ok(exit !== 0, `--write EXITS NON-ZERO when an unlabelled file is not pre-policy (exit ${exit})`);
    ok(/Refusing to write/.test(out) && /zz-label-policy-write-proof/.test(out), "…saying it refuses, and naming the file to label");
    ok(readFileSync(BASELINE, "utf8") === before, "…and leaving the baseline byte-identical");
  } finally {
    rmSync(planted, { force: true });
    writeFileSync(BASELINE, before);
  }
}

console.log("\n=== the nine files the 2.1366.0 retest named are labelled ===");
for (const stem of [
  "a-failed-logon-is-classified-as-one-in-both-protocols", "a-sysmon-record-reaches-the-sysmon-table",
  "an-indicator-the-record-names-reaches-the-ioc-column", "exql-blade-001-where-field-coverage",
  "exql-blade-002-where-or-field-resolution", "exql-blade-003-aggregation-alias-warning",
  "exql-blade-004-pipe-numeric-correctness", "exsiem-104-001-structured-ip-wins-over-parsed-text",
  "exsiem-104-002-tailwindcss-animate-not-runtime",
]) {
  const rel = `tests/${stem}.test.ts`;
  ok(present.has(rel) && isLabelled(rel) && !exempt.has(rel), `${stem} carries the label on line 1 and is not exempt`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log(fails.map((f) => `  - ${f}`).join("\n")); process.exit(1); }
process.exit(0);

/**
 * The lint ratchet is a gate, so this proves it can fail.
 *
 * Reviews of this codebase kept finding the same defect by hand — a promise
 * created and dropped, its rejection going to the process-level handler or
 * nowhere — and TypeScript does not report it. eslint.config.js turns on
 * @typescript-eslint/no-floating-promises (type-aware) with a handful of other
 * correctness rules, and tools/lint-ratchet.mjs holds every rule and every
 * file to the count recorded in tests/fixtures/lint-baseline.json.
 *
 * Three things have to be true for that to be protection rather than
 * decoration, and each is checked here in a way that goes red when it stops
 * being true:
 *
 *   1. The config parses and resolves the rules that matter to "error" for a
 *      server file, a client file and a test file — and enables no formatting
 *      rule, because a linter that fires on indentation buries the finding
 *      that matters.
 *   2. The rule is LIVE: a copy of a small server file with one added
 *      unawaited call is reported by eslint, and a saved result carrying that
 *      one extra finding makes the ratchet exit 1 naming the file and the rule.
 *      (Red-proof by construction, so the gate does not depend on remembering
 *      to try it by hand.)
 *   3. The real ratchet, over the real tree, is green against the committed
 *      baseline. This is the expensive one (type-aware over ~670k lines) and
 *      runs last so a broken config fails in seconds, not minutes.
 *   4. The counts it produced are TOTALS, not floors. typescript-eslint stops
 *      reporting type-aware findings once a batch outgrows the host and says
 *      nothing about it, so section 5 holds the finished run to a solo lint of
 *      the three files this has actually happened to.
 *
 * Run: npx tsx tests/lint-ratchet.test.ts
 */
import { ESLint } from "eslint";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const RATCHET = join(ROOT, "tools", "lint-ratchet.mjs");
const BASELINE = join(ROOT, "tests", "fixtures", "lint-baseline.json");
const ESLINT_BIN = join(ROOT, "node_modules", "eslint", "bin", "eslint.js");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const severity = (entry: unknown): number => {
  const s = Array.isArray(entry) ? entry[0] : entry;
  return s === 2 || s === "error" ? 2 : s === 1 || s === "warn" ? 1 : 0;
};
const run = (args: string[], cwd = ROOT) =>
  spawnSync(process.execPath, args, { cwd, encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });

console.log("\n=== 1. eslint.config.js parses and the rules that matter are on ===");
{
  const eslint = new ESLint({ cwd: ROOT });
  const required = [
    "@typescript-eslint/no-floating-promises",
    "@typescript-eslint/no-misused-promises",
    "@typescript-eslint/no-unused-vars",
    "eqeqeq", "no-var", "prefer-const", "no-constant-condition", "no-debugger", "no-unreachable",
  ];
  for (const file of ["server/index.ts", "client/src/App.tsx", "tests/smoke.test.ts", "tools/verify-clickhouse.ts"]) {
    const cfg = await eslint.calculateConfigForFile(join(ROOT, file));
    ok(cfg && typeof cfg === "object", `${file}: config resolves`);
    const rules = (cfg?.rules ?? {}) as Record<string, unknown>;
    const off = required.filter((r) => severity(rules[r]) !== 2);
    ok(off.length === 0, `${file}: every required rule is "error"${off.length ? ` — not: ${off.join(", ")}` : ""}`);
    const po = cfg?.languageOptions?.parserOptions as { projectService?: unknown } | undefined;
    ok(po?.projectService === true, `${file}: parserOptions.projectService is true (type-aware)`);
    const unused = rules["@typescript-eslint/no-unused-vars"] as [unknown, { argsIgnorePattern?: string }?] | undefined;
    ok(unused?.[1]?.argsIgnorePattern === "^_", `${file}: no-unused-vars ignores ^_ arguments`);
    ok(severity(rules["no-unused-vars"]) === 0, `${file}: core no-unused-vars is off (the TS one owns it)`);
  }
  // Plain JS in scope keeps the core rules, without type information.
  const js = await eslint.calculateConfigForFile(join(ROOT, "tools/run-tests.cjs"));
  const jsRules = (js?.rules ?? {}) as Record<string, unknown>;
  ok(severity(jsRules["no-var"]) === 2 && severity(jsRules["eqeqeq"]) === 2 && severity(jsRules["no-unused-vars"]) === 2,
    "tools/run-tests.cjs: core rules apply to plain JS");
  ok(js?.languageOptions?.sourceType === "commonjs", "tools/run-tests.cjs: parsed as CommonJS");

  // No formatting: a stylistic rule anywhere in the resolved config is a defect.
  const serverCfg = await eslint.calculateConfigForFile(join(ROOT, "server/index.ts"));
  const stylistic = Object.entries((serverCfg?.rules ?? {}) as Record<string, unknown>)
    .filter(([name, v]) => severity(v) !== 0 &&
      (/^@stylistic\//.test(name) || ["indent", "semi", "quotes", "comma-dangle", "max-len", "linebreak-style",
        "object-curly-spacing", "arrow-parens", "brace-style", "eol-last", "no-trailing-spaces"].includes(name)))
    .map(([n]) => n);
  ok(stylistic.length === 0, `no formatting rule is enabled${stylistic.length ? ` — found ${stylistic.join(", ")}` : ""}`);
  ok(!existsSync(join(ROOT, ".prettierrc")) && !existsSync(join(ROOT, "prettier.config.js")) &&
     !("prettier" in ((JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")).devDependencies) ?? {})),
    "no Prettier — nothing reformats the tree");

  for (const ignored of ["client/src/components/ui/button.tsx", "agent/exsiem-agent.js", "migrations/x.sql", "dist/index.js", "test-exql-engine.ts"]) {
    ok(await eslint.isPathIgnored(join(ROOT, ignored)), `${ignored} is out of scope`);
  }
  for (const linted of ["server/index.ts", "shared/schema.ts", "client/src/App.tsx", "tests/smoke.test.ts", "tools/lint-ratchet.mjs"]) {
    ok(!(await eslint.isPathIgnored(join(ROOT, linted))), `${linted} is in scope`);
  }
}

console.log("\n=== 2. the baseline is the shape the ratchet reads, and the two named files are at zero ===");
{
  ok(existsSync(BASELINE), "tests/fixtures/lint-baseline.json exists");
  const b = JSON.parse(readFileSync(BASELINE, "utf8"));
  ok(typeof b.total === "number" && b.byRule && b.byFile, "baseline is { total, byRule, byFile }");
  const ruleSum = Object.values(b.byRule as Record<string, number>).reduce((n, v) => n + v, 0);
  const fileSum = Object.values(b.byFile as Record<string, number>).reduce((n, v) => n + v, 0);
  ok(ruleSum === b.total && fileSum === b.total, `byRule and byFile both sum to total (${ruleSum} / ${fileSum} / ${b.total})`);
  ok(!("(parse error)" in b.byRule), "no file in scope fails to parse");
  for (const f of ["server/index.ts", "server/auditSeal.ts"]) {
    ok(!(f in b.byFile), `${f} has no baseline entry — it is lint-clean and stays that way`);
  }
}

console.log("\n=== 3. red-proof: the rule is live and the ratchet goes red on one new finding ===");
{
  // A sibling copy of a small server file, so the project service places it in
  // the root tsconfig's project (server/**/*) and types the call.
  const src = join(ROOT, "server", "gateStatsRegistry.ts");
  const tmp = join(ROOT, "server", `__lint-redproof-${process.pid}.ts`);
  const cleanup = () => { try { rmSync(tmp, { force: true }); } catch { /* best effort */ } };
  process.on("exit", cleanup);
  const baselineBefore = readFileSync(BASELINE, "utf8");
  try {
    copyFileSync(src, tmp);
    writeFileSync(tmp, readFileSync(tmp, "utf8") +
      "\nasync function redproofFloating(): Promise<void> { await Promise.resolve(); }\n" +
      "redproofFloating();\n");
    const r = run([ESLINT_BIN, "--format", "json", "--no-warn-ignored", tmp]);
    ok(r.status === 1, `eslint exits 1 on the copy with an unawaited call (exit ${r.status})`);
    const results = r.stdout ? JSON.parse(r.stdout.slice(r.stdout.indexOf("["))) : [];
    const msgs = results[0]?.messages ?? [];
    const floating = msgs.filter((m: { ruleId: string | null }) => m.ruleId === "@typescript-eslint/no-floating-promises");
    ok(floating.length === 1, `…reported by @typescript-eslint/no-floating-promises exactly once (${floating.length}; ${msgs.map((m: { ruleId: string | null }) => m.ruleId).join(", ") || "no messages"})`);
    ok(floating[0]?.line === readFileSync(tmp, "utf8").split("\n").length - 1, "…on the added line, not somewhere in the original file");
    const fatal = msgs.filter((m: { fatal?: boolean }) => m.fatal);
    ok(fatal.length === 0, `…with no parse error (the copy is typed, not just tokenised)${fatal.length ? `: ${fatal[0].message}` : ""}`);
    cleanup();

    // The ratchet's comparison: one extra finding in a file the baseline holds
    // at zero must exit 1 and say which file and which rule.
    const dir = mkdtempSync(join(tmpdir(), "lint-ratchet-test-"));
    const fake = (messages: object[]) => [{
      filePath: src, messages, suppressedMessages: [], errorCount: messages.length, fatalErrorCount: 0,
      warningCount: 0, fixableErrorCount: 0, fixableWarningCount: 0, usedDeprecatedRules: [],
    }];
    const red = join(dir, "red.json");
    // The injected rule must be one the baseline holds at ZERO, or the per-rule
    // half of this check cannot fire: the ratchet compares a rule's total across
    // the whole tree, and a synthetic report carrying a single finding of a rule
    // baselined at 48 is comfortably under it. `no-debugger` is baselined at 0,
    // so one finding of it exceeds both the file's budget and the rule's — which
    // is what makes the pair of assertions below independent.
    writeFileSync(red, JSON.stringify(fake([{ ruleId: "no-debugger", severity: 2, message: "Unexpected 'debugger' statement", line: 1, column: 1 }])));
    const rr = run([RATCHET, "--from-json", red]);
    ok(rr.status === 1, `ratchet exits 1 on one new finding (exit ${rr.status})`);
    ok(/server\/gateStatsRegistry\.ts: 1 > 0/.test(rr.stdout), "…naming the file and its counts");
    ok(/no-debugger: 1 > 0/.test(rr.stdout), "…naming the rule and its counts");
    ok(readFileSync(BASELINE, "utf8") === baselineBefore, "…and left the baseline alone");

    const green = join(dir, "green.json");
    writeFileSync(green, JSON.stringify(fake([])));
    const gr = run([RATCHET, "--from-json", green]);
    ok(gr.status === 0, `ratchet exits 0 when nothing exceeds the baseline (exit ${gr.status})`);
    ok(/fewer finding\(s\) than the baseline/.test(gr.stdout) && /lint:baseline/.test(gr.stdout),
      "…and, with fewer findings than recorded, tells the developer to tighten it");

    // --write must not raise the baseline to match a worse run.
    const worse = join(dir, "worse.json");
    const baseline = JSON.parse(readFileSync(BASELINE, "utf8"));
    writeFileSync(worse, JSON.stringify(fake(Array.from({ length: baseline.total + 1 }, (_, i) => ({ ruleId: "no-var", severity: 2, message: "x", line: i + 1, column: 1 })))));
    const wr = run([RATCHET, "--from-json", worse, "--write"]);
    ok(wr.status === 1, `--write refuses a higher total (exit ${wr.status})`);
    ok(readFileSync(BASELINE, "utf8") === baselineBefore, "…and the committed baseline is byte-identical afterwards");
    rmSync(dir, { recursive: true, force: true });
  } finally {
    cleanup();
  }
}

console.log("\n=== 4. the real ratchet is green against the committed baseline ===");
const realRun = join(tmpdir(), `lint-ratchet-real-${process.pid}.json`);
{
  const t0 = Date.now();
  const r = run([RATCHET, "--json-out", realRun]);
  const secs = ((Date.now() - t0) / 1000).toFixed(0);
  const tail = (r.stdout + r.stderr).trim().split("\n").slice(-8).join("\n    ");
  ok(r.status === 0, `node tools/lint-ratchet.mjs exits 0 (${secs}s)\n    ${tail}`);
}

// ── 5. what the ratchet counts for a file is what linting that file alone finds ──
// A single eslint invocation past the host's limit silently drops the
// TYPE-AWARE findings of the files it reaches later (measured: server/routes.ts
// 54 in a whole-tree run, 771 alone; ssoLogin.ts 0 and 5). The baseline
// recorded that fraction for months. The ratchet lints in chunks and narrows
// any chunk whose sentinel comes back short; this is the check that says
// whether that worked, and it is the definition the whole tool answers to.
//
// THREE probes, because one was not enough. routes.ts is the obvious one — the
// largest file, the most to lose — and it kept its full 776 through the
// regression this check missed: at a 150-file chunk, netflowRoutes.ts reported
// 2 findings in the run and 8 alone, its six no-misused-promises gone, and the
// ratchet read the difference as progress. A probe that only watches the file
// most likely to break is not watching the tree. The other two are the files
// that actually broke — ordinary size, mid-chunk, carrying findings from rules
// that cannot fire without the checker. nodeRegistry.ts is the sharper lesson:
// it had reported ZERO for long enough that the committed baseline recorded
// zero, while ten async handlers on the cluster routes sat in it unreported.
console.log("\n=== 5. the ratchet's count for a file equals a solo lint of that file ===");
{
  const PROBES = ["server/routes.ts", "server/netflowRoutes.ts", "server/nodeRegistry.ts"];
  const inRun = existsSync(realRun) ? (JSON.parse(readFileSync(realRun, "utf8")) as any[]) : [];
  for (const PROBE of PROBES) {
    const entry = inRun.find((f) => f.filePath.endsWith("/" + PROBE));
    const inRatchet = entry ? entry.messages.filter((m: any) => m.severity === 2).length : -1;
    ok(entry !== undefined, `${PROBE} appears in the ratchet's eslint output`);
    const solo = spawnSync(process.execPath, ["--max-old-space-size=4096", ESLINT_BIN, "--format", "json", PROBE],
      { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
    const soloJson = JSON.parse(solo.stdout || "[]") as any[];
    const soloMsgs = soloJson[0] ? soloJson[0].messages.filter((m: any) => m.severity === 2) : [];
    const alone = soloJson[0] ? soloMsgs.length : -1;
    ok(alone > 0, `${PROBE} linted alone has findings to compare (${alone})`);
    // The comparison is only worth making while the file still carries findings
    // the checker has to supply. If someone fixes every type-aware finding in a
    // probe, it stops proving anything and a new probe has to be chosen.
    const TYPE_AWARE = new Set(["@typescript-eslint/no-floating-promises", "@typescript-eslint/no-misused-promises"]);
    const typed = soloMsgs.filter((m: any) => TYPE_AWARE.has(m.ruleId)).length;
    ok(typed > 0,
      `…${typed} of them from a type-aware rule, so the comparison can detect a lost checker` +
      `${typed ? "" : " — this probe is now blind; pick a file that still has some"}`);
    ok(inRatchet === alone,
      `the ratchet counted ${inRatchet} for ${PROBE}; linted alone it has ${alone} — they must agree, or the baseline is a fraction of reality`);
  }
  try { rmSync(realRun, { force: true }); } catch { /* best effort */ }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);

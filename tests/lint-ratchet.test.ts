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
 *      files the run itself says still carry type-aware findings.
 *
 * Run: npx tsx tests/lint-ratchet.test.ts
 *
 * @needs-seconds 900 — longer than a short per-file limit; the runner honours this (tools/lib/test-time-limit.cjs).
 */
import { ESLint } from "eslint";
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { memoryHeadroom } from "../tools/lib/memory-headroom.mjs";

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

  // The endpoint agent: plain CommonJS, linted without type information. It
  // was out of scope until exsiem-agent.js was found calling execFileSync()
  // without importing it — a no-undef finding the recommended set reports and
  // nothing ran. The ratchet walks LINT_ROOTS, so the config un-ignoring the
  // directory is only half of "in scope"; the root has to be listed too.
  const { LINT_ROOTS } = await import(pathToFileURL(join(ROOT, "eslint.config.js")).href) as { LINT_ROOTS: string[] };
  ok(LINT_ROOTS.includes("agent"), `LINT_ROOTS names agent/ so the ratchet enumerates it (${LINT_ROOTS.join(", ")})`);
  const agentCfg = await eslint.calculateConfigForFile(join(ROOT, "agent/exsiem-spool.js"));
  const agentRules = (agentCfg?.rules ?? {}) as Record<string, unknown>;
  ok(agentCfg?.languageOptions?.sourceType === "commonjs", "agent/exsiem-spool.js: parsed as CommonJS (agent/package.json says so; ESLint does not read it)");
  ok(severity(agentRules["no-undef"]) === 2 && severity(agentRules["no-useless-assignment"]) === 2 &&
     severity(agentRules["no-unused-vars"]) === 2 && severity(agentRules["eqeqeq"]) === 2 && severity(agentRules["prefer-const"]) === 2,
    "agent/exsiem-spool.js: no-undef, no-useless-assignment and the core rules are on");
  const agentTyped = Object.keys(agentRules).filter((r) => r.startsWith("@typescript-eslint/") && severity(agentRules[r]) !== 0);
  const agentPo = agentCfg?.languageOptions?.parserOptions as { projectService?: unknown } | undefined;
  ok(agentTyped.length === 0 && agentPo?.projectService !== true,
    `agent/exsiem-spool.js: no type-aware rule and no project service — there is no tsconfig project for the agent${agentTyped.length ? ` (on: ${agentTyped.join(", ")})` : ""}`);
  const agentGlobals = (agentCfg?.languageOptions?.globals ?? {}) as Record<string, unknown>;
  ok("require" in agentGlobals && "process" in agentGlobals && "Buffer" in agentGlobals, "agent/exsiem-spool.js: Node globals are declared");
  ok(!("__EXSIEM_SEA_CONFIG__" in agentGlobals), "agent/exsiem-spool.js: the SEA build's injected global is NOT declared here (a bare reference is a typo)");
  const seaCfg = await eslint.calculateConfigForFile(join(ROOT, "agent/exsiem-agent-sea.js"));
  ok(((seaCfg?.languageOptions?.globals ?? {}) as Record<string, unknown>).__EXSIEM_SEA_CONFIG__ === "readonly",
    "agent/exsiem-agent-sea.js: __EXSIEM_SEA_CONFIG__ is a readonly global (the single-executable build injects it)");

  for (const ignored of ["client/src/components/ui/button.tsx", "agent/exsiem-proxy.d.ts", "migrations/x.sql", "dist/index.js", "test-exql-engine.ts", "scripts/dev/test-exql-engine.ts"]) {
    ok(await eslint.isPathIgnored(join(ROOT, ignored)), `${ignored} is out of scope`);
  }
  for (const linted of ["server/index.ts", "shared/schema.ts", "client/src/App.tsx", "tests/smoke.test.ts", "tools/lint-ratchet.mjs",
                        "agent/exsiem-agent.js", "agent/exsiem-agent-sea.js", "agent/exsiem-spool.js"]) {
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

    // …and must refuse what the CHECK refuses. That guard used to read the
    // TOTAL alone, so a run that added findings to one file and fixed more
    // elsewhere wrote the higher cap for that file without a word: 2009b3a8
    // recorded first-time caps of 3, 5 and 1 for three new route modules
    // while the total fell 1430 → 1412, and f9ff57c6 raised prefer-const
    // 64 → 65 with the total down 4. `red` is exactly that shape — one
    // finding in a file and a rule both baselined at zero, for a total of 1
    // against a committed total in the thousands. The check exits 1 on it
    // (asserted above). So must --write, or the strict half of the contract
    // is writable away.
    const wf = run([RATCHET, "--from-json", red, "--write"]);
    const wfOut = wf.stdout + wf.stderr;
    ok(wf.status === 1, `--write refuses a raised FILE or RULE even when the total falls (exit ${wf.status})`);
    ok(/server\/gateStatsRegistry\.ts: 1 > 0/.test(wfOut), "…naming the file whose cap would have risen");
    ok(/no-debugger: 1 > 0/.test(wfOut), "…naming the rule whose cap would have risen");
    ok(/--allow-increase/.test(wfOut), "…and pointing at the escape hatch it did not take");
    ok(readFileSync(BASELINE, "utf8") === baselineBefore, "…leaving the committed baseline byte-identical");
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
// recorded that fraction for months. This is the check that says whether the
// chunking worked, and it is the definition the whole tool answers to.
//
// THE PROBES ARE DERIVED, NOT NAMED. They were a hard-coded list of three, and
// that list broke the moment it did its job: nodeRegistry.ts was added as a
// probe because it carried ten no-misused-promises the ratchet had been hiding,
// those ten were then FIXED, and the probe went blind — 0 findings to compare —
// so this gate failed on a commit that had improved the tree. A list of
// filenames is a snapshot, and every successful cleanup invalidates it. Same
// class of staleness as the vulnScanner gate that asserted a hard-coded "2"
// reconcile reads and could not hold a third scan path to the rule.
//
// So the probes come out of the ratchet's own output: files that carry
// type-aware findings RIGHT NOW, sampled across the enumeration order rather
// than taken from the top. Position is what matters — routes.ts kept its full
// 776 through the regression that cost netflowRoutes.ts three quarters of its
// findings, because loss hits the files a chunk reaches LATER, not the biggest
// ones. Sampling early, middle and late covers different chunks, and a file
// that gets cleaned up simply stops being chosen.
console.log("\n=== 5. the ratchet's count for a file equals a solo lint of that file ===");
{
  const TYPE_AWARE = new Set(["@typescript-eslint/no-floating-promises", "@typescript-eslint/no-misused-promises"]);
  const inRun = existsSync(realRun) ? (JSON.parse(readFileSync(realRun, "utf8")) as any[]) : [];
  const rel = (p: string) => p.startsWith(ROOT + "/") ? p.slice(ROOT.length + 1) : p;

  // Candidates keep their position in the run, which is the chunk order.
  const candidates = inRun
    .map((f, i) => ({
      file: rel(f.filePath),
      order: i,
      typed: (f.messages as any[]).filter((m) => m.severity === 2 && TYPE_AWARE.has(m.ruleId)).length,
      errors: (f.messages as any[]).filter((m) => m.severity === 2).length,
    }))
    .filter((c) => c.typed > 0);

  ok(candidates.length >= 3,
    `the run has at least 3 files carrying type-aware findings to probe (${candidates.length})`);

  // Early, middle and late in the enumeration, so the probes sit in different
  // chunks instead of clustering wherever the biggest files happen to be.
  const pick = [0.2, 0.5, 0.85]
    .map((q) => candidates[Math.min(candidates.length - 1, Math.floor(candidates.length * q))])
    .filter(Boolean);
  const PROBES = [...new Map(pick.map((c) => [c.file, c])).values()];
  console.log(`  probing ${PROBES.map((p) => `${p.file} (${p.typed} type-aware)`).join(", ")}`);

  // The solo lints are independent processes (each pays for a whole TypeScript
  // program, ~25 s), so they run side by side — as many at once as the ratchet
  // itself would run (LINT_RATCHET_JOBS; CPUs capped at one per 2.5 GB of headroom). Each is
  // still exactly one file in one eslint process: that is the definition.
  const JOBS = Math.max(1, parseInt(process.env.LINT_RATCHET_JOBS ?? "", 10) ||
    Math.min(availableParallelism(), Math.max(1, Math.floor(memoryHeadroom() / (2.5 * 1024 ** 3)))));
  const soloLint = (file: string) => new Promise<string>((resolve) => {
    const child = spawn(process.execPath, ["--max-old-space-size=4096", ESLINT_BIN, "--format", "json", file],
      { cwd: ROOT, stdio: ["ignore", "pipe", "ignore"] });
    const out: Buffer[] = [];
    child.stdout.on("data", (c: Buffer) => out.push(c));
    child.on("close", () => resolve(Buffer.concat(out).toString("utf8")));
    child.on("error", () => resolve(""));
  });
  const soloOut = new Map<string, string>();
  for (let i = 0; i < PROBES.length; i += JOBS) {
    const batch = PROBES.slice(i, i + JOBS);
    const outs = await Promise.all(batch.map((p) => soloLint(p.file)));
    batch.forEach((p, k) => soloOut.set(p.file, outs[k]));
  }

  for (const probe of PROBES) {
    const inRatchet = probe.errors;
    const soloJson = JSON.parse(soloOut.get(probe.file) || "[]") as any[];
    const soloMsgs = soloJson[0] ? soloJson[0].messages.filter((m: any) => m.severity === 2) : [];
    const alone = soloJson[0] ? soloMsgs.length : -1;
    ok(alone > 0, `${probe.file} linted alone has findings to compare (${alone})`);
    ok(soloMsgs.filter((m: any) => TYPE_AWARE.has(m.ruleId)).length > 0,
      `…including type-aware ones, so the comparison can detect a lost checker`);
    ok(inRatchet === alone,
      `the ratchet counted ${inRatchet} for ${probe.file}; linted alone it has ${alone} — they must agree, or the baseline is a fraction of reality`);
  }
  try { rmSync(realRun, { force: true }); } catch { /* best effort */ }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);

/**
 * Every dependency build script is a decision this repo has written down —
 * in the one form every pnpm the repo claims to support actually reads.
 *
 * B55-INST-001: the documented clean install, `pnpm install --no-frozen-lockfile`,
 * exited 1 with ERR_PNPM_IGNORED_BUILDS under a hardened pnpm environment —
 * naming bcrypt, bufferutil, es5-ext, esbuild and puppeteer, and directing the
 * operator to an INTERACTIVE `pnpm approve-builds` that no unattended
 * deployment can answer and no supplied documentation mentioned. Without that
 * hardening the same install "succeeds" while silently running none of those
 * scripts, which is the quieter half of the same problem: on a platform with no
 * prebuilt binary — bufferutil ships none for linux-arm64, an ordinary
 * self-hosted host — the package is simply left unbuilt.
 *
 * Then it happened a third time (2.1313.0 audit, M-13). The policy was written
 * as `onlyBuiltDependencies` / `ignoredBuiltDependencies`; pnpm 11 treats both
 * as untyped legacy keys it no longer reads, so on pnpm 11 — inside the
 * declared `engines.pnpm: >=10.33.0` — the frozen install exited 1 with the
 * same ERR_PNPM_IGNORED_BUILDS, naming the same five packages. Reproduced
 * here with pnpm 11.27.0 before the fix. The range said pnpm 11 was supported;
 * CI had only ever run 10.33.0. pnpm 10.33 reads the `allowBuilds` map too and
 * folds it into its two internal lists, so that is the only form both majors
 * honour — and the range now has an upper bound, with CI installing under
 * every major inside it.
 *
 * What this file checks, cheaply, on every run:
 *
 *   • the policy exists, is strict, and is the `allowBuilds` map — the legacy
 *     list keys are refused, and every value is a literal boolean (both pnpms
 *     switch on `true`/`false` and silently DROP anything else);
 *   • the approvals and refusals are disjoint and free of stale entries (a
 *     package that is no longer in the tree is a decision about nothing);
 *   • every package in the INSTALLED tree that carries an install /
 *     preinstall / postinstall script appears in the map;
 *   • `engines.pnpm` is a bounded range and CI's pnpm-clean-install matrix
 *     installs exactly the majors it admits, with the floor installed exactly;
 *   • the CI step that reads `pnpm ignored-builds` reads only the
 *     "Automatically ignored" block — run for real against both majors'
 *     output shapes, because pnpm 11 prints the deliberate refusals in a
 *     second block the old parse would have failed on.
 *
 * The installed-tree walk needs node_modules — so it is reported as skipped,
 * not passed, when the tree is absent. CI additionally runs the documented
 * pnpm command in a clean workspace (ci.yml: pnpm-clean-install), which is
 * the only place the end-to-end claim can actually be made.
 *
 * Usage: npx tsx tests/pnpm-build-script-policy.test.ts
 */
import { readFileSync, readdirSync, existsSync, statSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { load as loadYaml } from "js-yaml";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const workspaceYaml = readFileSync(join(ROOT, "pnpm-workspace.yaml"), "utf8");
const workspace: any = loadYaml(workspaceYaml) ?? {};
const allowBuilds: Record<string, unknown> =
  workspace.allowBuilds && typeof workspace.allowBuilds === "object" ? workspace.allowBuilds : {};
const approved = Object.entries(allowBuilds).filter(([, v]) => v === true).map(([k]) => k);
const refused = Object.entries(allowBuilds).filter(([, v]) => v === false).map(([k]) => k);

console.log("\n=== the policy is declared in the repo, in the form both pnpm majors read ===");
{
  ok(workspace.strictDepBuilds === true,
    "strictDepBuilds is on — a dependency that wants to run a build script fails the install until someone decides about it, instead of being skipped behind a warning");
  ok(Object.keys(allowBuilds).length > 0, "the policy is an `allowBuilds` map");
  // pnpm 11 does not read these at all; a policy written in them is invisible
  // to it, which is exactly the M-13 failure.
  for (const legacy of ["onlyBuiltDependencies", "ignoredBuiltDependencies", "neverBuiltDependencies", "onlyBuiltDependenciesFile"]) {
    ok(!(legacy in workspace), `${legacy} is not used — pnpm 11 ignores it as a legacy key, so a decision written there is a decision pnpm 11 cannot see`);
  }
  const notBoolean = Object.entries(allowBuilds).filter(([, v]) => typeof v !== "boolean");
  ok(notBoolean.length === 0,
    `every allowBuilds value is a literal true/false — both majors switch on the boolean and silently drop anything else${notBoolean.length ? `  [${notBoolean.map(([k, v]) => `${k}: ${JSON.stringify(v)}`).join(", ")}]` : ""}`);
  ok(approved.length > 0, `some packages are approved to build  [${approved.join(", ") || "none"}]`);
  ok(refused.length > 0, `some are deliberately refused  [${refused.join(", ") || "none"}]`);
  // The audit's own words: "Do not leave human-language placeholders in
  // executable package-manager configuration."
  const placeholder = Object.keys(allowBuilds).filter((p) => !/^(@[\w.-]+\/)?[\w.-]+$/.test(p));
  ok(placeholder.length === 0,
    `every entry is a real package name, not a placeholder or a sentence${placeholder.length ? `  [${placeholder.join(" | ")}]` : ""}`);
}

console.log("\n=== the decisions are about packages that are actually in the tree ===");
{
  const lock = readFileSync(join(ROOT, "pnpm-lock.yaml"), "utf8");
  for (const pkg of [...approved, ...refused]) {
    // pnpm-lock.yaml v9 keys each resolved package as `  name@version:` under
    // `packages:` — anchor on that, not on a bare substring, so a name that
    // merely appears inside another package's peer suffix does not count.
    ok(new RegExp(`^\\s{2}${pkg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}@[^\\s:]+:`, "m").test(lock),
      `${pkg} is resolved in pnpm-lock.yaml — a decision about a package nobody installs is dead weight`);
  }
}

console.log("\n=== every build script in the installed tree is accounted for ===");
{
  const nm = join(ROOT, "node_modules");
  if (!existsSync(nm)) {
    console.log("  ↷ SKIP: node_modules is absent — CI's pnpm-clean-install job covers this end to end");
  } else {
    // Only install/preinstall/postinstall are what a package manager blocks;
    // `prepare` runs for git/link dependencies, not for a registry install.
    const withBuildScripts = new Set<string>();

    // `e.isDirectory()` is false for a SYMLINK, and pnpm — the package manager
    // this repo ships a lockfile for, and runs a dedicated CI job for — builds
    // node_modules almost entirely out of symlinks into node_modules/.pnpm.
    // Measured here: 77 of 100 top-level entries are links, so the old walk
    // skipped them and found ZERO packages with build scripts. That did not just
    // make the count assertion fail; it made the `undeclared` check below
    // VACUOUS, because an empty set has nothing undeclared in it. The one gate
    // meant to catch an unapproved package smuggling in a postinstall script
    // could not fail under the repo's own package manager. stat() follows the
    // link, so the entry is judged by what it points at.
    const isDir = (p: string): boolean => {
      try { return statSync(p).isDirectory(); } catch { return false; }
    };
    const record = (pkgDir: string) => {
      try {
        const pkg = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8"));
        const s = pkg.scripts ?? {};
        if (s.install || s.preinstall || s.postinstall) withBuildScripts.add(pkg.name);
      } catch { /* not a package directory */ }
    };
    const walk = (dir: string, depth: number) => {
      if (depth > 3) return;
      let entries;
      try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const e of entries) {
        const p = join(dir, e.name);
        if (e.name === ".bin" || e.name === ".pnpm" || !isDir(p)) continue;
        if (e.name.startsWith("@")) { walk(p, depth); continue; }
        record(p);
        const nested = join(p, "node_modules");
        if (isDir(nested)) walk(nested, depth + 1);
      }
    };
    walk(nm, 0);

    // Under pnpm's isolated layout only DIRECT dependencies are linked at the
    // top level; every transitive package lives solely under .pnpm/. A build
    // script arriving through a transitive dependency is the more dangerous half
    // of this policy — nobody chose that package — so scan the store too when it
    // exists. On an npm/hoisted tree there is no .pnpm and this is a no-op.
    const store = join(nm, ".pnpm");
    if (isDir(store)) {
      for (const dir of readdirSync(store)) {
        const inner = join(store, dir, "node_modules");
        if (!isDir(inner)) continue;
        let entries;
        try { entries = readdirSync(inner, { withFileTypes: true }); } catch { continue; }
        for (const e of entries) {
          const p = join(inner, e.name);
          if (e.name === ".bin" || !isDir(p)) continue;
          if (e.name.startsWith("@")) {
            for (const scoped of readdirSync(p)) record(join(p, scoped));
            continue;
          }
          record(p);
        }
      }
    }

    const undeclared = [...withBuildScripts].filter((p) => !approved.includes(p) && !refused.includes(p));
    ok(withBuildScripts.size > 0, `found ${withBuildScripts.size} package(s) carrying a build script  [${[...withBuildScripts].sort().join(", ")}]`);
    ok(undeclared.length === 0,
      `every one of them is in allowBuilds, with a reason${undeclared.length ? ` — undeclared: ${undeclared.sort().join(", ")}. Add each to allowBuilds in pnpm-workspace.yaml as true (it does work the product needs) or false (it does not)` : ""}`);
  }
}

console.log("\n=== engines.pnpm admits exactly the majors CI installs under ===");
const ciYaml = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
const ci: any = loadYaml(ciYaml) ?? {};
const cleanInstall: any = ci?.jobs?.["pnpm-clean-install"];
{
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  const range = String(pkg.engines?.pnpm ?? "");
  // ">=X.Y.Z <N" — a floor and an exclusive major bound. An open floor claims
  // support for majors nothing has run, which is the claim that was false.
  const m = range.match(/^>=(\d+)\.(\d+)\.(\d+)\s+<(\d+)(?:\.0(?:\.0)?)?$/);
  ok(!!m, `engines.pnpm is a bounded range of the form ">=X.Y.Z <N"  [got "${range}"]`);
  const floor = m ? `${m[1]}.${m[2]}.${m[3]}` : "";
  const floorMajor = m ? Number(m[1]) : NaN;
  const upper = m ? Number(m[4]) : NaN;
  const admitted: number[] = [];
  for (let v = floorMajor; v < upper; v++) admitted.push(v);
  ok(admitted.length >= 1, `…that admits at least one major  [${admitted.join(", ") || "none"}]`);

  ok(!!cleanInstall, "ci.yml has the pnpm-clean-install job");
  const matrix: string[] = (cleanInstall?.strategy?.matrix?.pnpm ?? []).map(String);
  ok(matrix.length > 0, `…with a matrix of pnpm versions  [${matrix.join(", ") || "none"}]`);
  const installedMajors = [...new Set(matrix.map((v) => Number(v.split(".")[0])))].sort((a, b) => a - b);
  ok(JSON.stringify(installedMajors) === JSON.stringify(admitted),
    `CI installs exactly the majors the range admits — range ${range} → [${admitted.join(", ")}], matrix → [${installedMajors.join(", ")}]`);
  ok(matrix.includes(floor),
    `the floor ${floor} is installed EXACTLY (B56-INST-001/002 were an older pnpm behaving differently with the same repository)`);
  const steps: any[] = cleanInstall?.steps ?? [];
  ok(steps.some((s) => /npm install -g "pnpm@\$\{\{ matrix\.pnpm \}\}"/.test(String(s?.run ?? ""))),
    "the job installs pnpm@<matrix entry>");
  ok(steps.some((s) => /pnpm install --frozen-lockfile/.test(String(s?.run ?? ""))),
    "…and runs the locked install an operator runs, under each");
  ok(/engines\.pnpm/.test(ciYaml.slice(ciYaml.indexOf("pnpm-clean-install:"))),
    "…and the job text names engines.pnpm, so the two are edited together");
}

console.log("\n=== the ignored-builds check reads only the block that means 'nobody decided' ===");
{
  const step: any = (cleanInstall?.steps ?? []).find((s: any) => /pnpm ignored-builds/.test(String(s?.run ?? "")));
  ok(!!step, "the job has a step that runs `pnpm ignored-builds`");
  ok(/pnpm permissions list/.test(String(step?.run ?? "")) && /\/Awaiting approval\/,\/\^\[\[:space:\]\]\*\$\/p/.test(String(step?.run ?? "")),
    "on pnpm 12 it reads `pnpm permissions list`'s 'Awaiting approval' block, to the first blank line");
  const script = String(step?.run ?? "");
  ok(/\/Automatically ignored\/,\/\^\[\[:space:\]\]\*\$\/p/.test(script),
    "it reads from the 'Automatically ignored' heading to the first blank line — not to the end of the output");

  // Run the step's actual script against both majors' output shapes, with a
  // stub `pnpm` on PATH. These are the outputs measured on pnpm 10.33.0 and
  // pnpm 11.27.0 in a clean install of this repository.
  // pnpm 12's shapes are `pnpm permissions list` (measured on 12.29.0 in a
  // clean install): it lists every undecided request, build script or agent
  // skill, under "Awaiting approval".
  const shapes: { name: string; out: string; expectExit: number; version?: string }[] = [
    { name: "pnpm 12 — every request decided", expectExit: 0, version: "12.29.0",
      out: "Granted:\n  bcrypt      build\n  bufferutil  build\n  esbuild     build\n\nDenied:\n  @clickhouse/client  skills\n  es5-ext             build\n  puppeteer           build\n" },
    { name: "pnpm 12 — agent skills nobody decided about", expectExit: 1, version: "12.29.0",
      out: "Granted:\n  bcrypt      build\n\nDenied:\n  es5-ext    build\n\nAwaiting approval:\n  @clickhouse/client  skills\n\nRun \"pnpm approve\" to review the packages awaiting approval.\n" },
    { name: "pnpm 12 — a build script nobody decided about", expectExit: 1, version: "12.29.0",
      out: "Granted:\n  esbuild  build\n\nAwaiting approval:\n  bcrypt  build\n" },
    { name: "pnpm 12 — its ignored-builds output would be misread, so it is not the one read", expectExit: 0, version: "12.29.0",
      out: "Granted:\n  esbuild  build\n" },
    { name: "pnpm 10 — nothing undecided", expectExit: 0,
      out: "Automatically ignored builds during installation:\n  None\n" },
    { name: "pnpm 11 — nothing undecided, deliberate refusals in a second block", expectExit: 0,
      out: "Automatically ignored builds during installation:\n  None\n\nExplicitly ignored package builds (via allowBuilds):\n  es5-ext\n  puppeteer\n" },
    { name: "either — a package nobody decided about", expectExit: 1,
      out: "Automatically ignored builds during installation:\n  sharp\nhint: To allow the execution of build scripts for a package, add its name to \"allowBuilds\" and set to \"true\", then run \"pnpm rebuild\".\n" },
    { name: "pnpm 11 — undecided package AND deliberate refusals", expectExit: 1,
      out: "Automatically ignored builds during installation:\n  sharp\n\nExplicitly ignored package builds (via allowBuilds):\n  es5-ext\n" },
  ];
  const dir = mkdtempSync(join(tmpdir(), "ignored-builds-"));
  try {
    for (const shape of shapes) {
      const bin = join(dir, "bin"); const outFile = join(dir, "out.txt");
      writeFileSync(outFile, shape.out);
      try { rmSync(bin, { recursive: true, force: true }); } catch { /* fresh */ }
      mkdirSync(bin);
      // `--version` answers the shape's version (10.33.0 unless it says);
      // on 12 only `permissions list` returns the shape, and `ignored-builds`
      // returns what 12.29.0 really prints there — read it, and the step fails.
      const version = shape.version ?? "10.33.0";
      const twelve = Number(version.split(".")[0]) >= 12;
      writeFileSync(join(bin, "pnpm"), [
        "#!/usr/bin/env bash",
        `if [ "$1" = "--version" ]; then echo ${version}; exit 0; fi`,
        twelve ? `if [ "$1" = "ignored-builds" ]; then printf 'Automatically ignored builds during installation:\\n  Cannot identify as no node_modules found\\n'; exit 0; fi` : "",
        twelve ? `if [ "$1 $2" != "permissions list" ]; then echo "unexpected: $*" >&2; exit 2; fi` : "",
        `cat ${JSON.stringify(outFile)}`,
      ].join("\n") + "\n", { mode: 0o755 });
      const r = spawnSync("bash", ["-c", script], {
        encoding: "utf8",
        env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` },
      });
      ok(r.status === shape.expectExit,
        `${shape.name}: the step exits ${shape.expectExit}  [got ${r.status}${r.status !== shape.expectExit ? `; stdout: ${r.stdout.trim().split("\n").slice(-2).join(" | ")}` : ""}]`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log("\n=== the operator is told, in the docs they are actually reading ===");
{
  // The audit searched README.md, GETTING_STARTED.md and DEPLOYMENT.md for
  // "approve-builds" / "allowBuilds" / "ignored builds" and found nothing.
  for (const file of ["GETTING_STARTED.md", "DEPLOYMENT.md"]) {
    const doc = readFileSync(join(ROOT, file), "utf8");
    ok(/pnpm install/.test(doc), `${file} documents the pnpm install path an evaluator will try`);
    ok(/allowBuilds|approve-builds/.test(doc),
      `${file} explains the build-script policy rather than leaving it to a failed install log`);
    ok(!/onlyBuiltDependencies|ignoredBuiltDependencies/.test(doc),
      `${file} does not still describe the legacy list keys pnpm 11 ignores`);
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);

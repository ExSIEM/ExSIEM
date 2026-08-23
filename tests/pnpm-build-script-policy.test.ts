/**
 * Every dependency build script is a decision this repo has written down.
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
 * This is the second time a package-manager policy that lived in the auditor's
 * environment rather than in this repo produced a failed first install (the
 * first was the release-age window, B52-INST-001). The fix is the same shape:
 * declare it here, so every environment behaves identically.
 *
 * What this file checks, cheaply, on every run:
 *
 *   • the policy exists and is strict — a NEW build script must fail the
 *     install rather than go unbuilt behind a warning;
 *   • the two lists are disjoint and free of stale entries (a package that is
 *     no longer in the tree is a decision about nothing);
 *   • every package in the INSTALLED tree that carries an install /
 *     preinstall / postinstall script appears on exactly one of them.
 *
 * The last one is the real gate, and it needs node_modules — so it is reported
 * as skipped, not passed, when the tree is absent. CI additionally runs the
 * documented pnpm command in a clean workspace (ci.yml: pnpm-clean-install),
 * which is the only place the end-to-end claim can actually be made.
 *
 * Usage: npx tsx tests/pnpm-build-script-policy.test.ts
 */
import { readFileSync, readdirSync, existsSync, statSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const workspaceYaml = readFileSync(join(ROOT, "pnpm-workspace.yaml"), "utf8");

/** The entries of a top-level `key:` list in pnpm-workspace.yaml. */
function yamlList(key: string): string[] {
  const m = workspaceYaml.match(new RegExp(`^${key}:\\n((?:\\s*-\\s*.+\\n)+)`, "m"));
  if (!m) return [];
  return m[1].split("\n").map((l) => l.replace(/^\s*-\s*/, "").trim()).filter(Boolean);
}

const approved = yamlList("onlyBuiltDependencies");
const refused = yamlList("ignoredBuiltDependencies");

console.log("\n=== the policy is declared in the repo, not in the installer's environment ===");
{
  ok(/^strictDepBuilds:\s*true\s*$/m.test(workspaceYaml),
    "strictDepBuilds is on — a dependency that wants to run a build script fails the install until someone decides about it, instead of being skipped behind a warning");
  ok(approved.length > 0, `onlyBuiltDependencies names the scripts that may run  [${approved.join(", ") || "empty"}]`);
  ok(refused.length > 0, `ignoredBuiltDependencies names the ones deliberately refused  [${refused.join(", ") || "empty"}]`);
  const both = approved.filter((p) => refused.includes(p));
  ok(both.length === 0, `no package is on both lists${both.length ? `  [${both.join(", ")}]` : ""}`);
  // The audit's own words: "Do not leave human-language placeholders in
  // executable package-manager configuration."
  const placeholder = [...approved, ...refused].filter((p) => !/^(@[\w.-]+\/)?[\w.-]+$/.test(p));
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
    const walk = (dir: string, depth: number) => {
      if (depth > 3) return;
      let entries;
      try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const e of entries) {
        if (!e.isDirectory()) continue;
        const p = join(dir, e.name);
        if (e.name.startsWith("@")) { walk(p, depth); continue; }
        if (e.name === ".bin") continue;
        try {
          const pkg = JSON.parse(readFileSync(join(p, "package.json"), "utf8"));
          const s = pkg.scripts ?? {};
          if (s.install || s.preinstall || s.postinstall) withBuildScripts.add(pkg.name);
        } catch { /* not a package directory */ }
        const nested = join(p, "node_modules");
        try { if (statSync(nested).isDirectory()) walk(nested, depth + 1); } catch { /* none */ }
      }
    };
    walk(nm, 0);

    const undeclared = [...withBuildScripts].filter((p) => !approved.includes(p) && !refused.includes(p));
    ok(withBuildScripts.size > 0, `found ${withBuildScripts.size} package(s) carrying a build script  [${[...withBuildScripts].sort().join(", ")}]`);
    ok(undeclared.length === 0,
      `every one of them is on a list, with a reason${undeclared.length ? ` — undeclared: ${undeclared.sort().join(", ")}. Add each to onlyBuiltDependencies (it does work the product needs) or ignoredBuiltDependencies (it does not), in pnpm-workspace.yaml` : ""}`);
  }
}

console.log("\n=== the operator is told, in the docs they are actually reading ===");
{
  // The audit searched README.md, GETTING_STARTED.md and DEPLOYMENT.md for
  // "approve-builds" / "allowBuilds" / "ignored builds" and found nothing.
  for (const file of ["GETTING_STARTED.md", "DEPLOYMENT.md"]) {
    const doc = readFileSync(join(ROOT, file), "utf8");
    ok(/pnpm install/.test(doc), `${file} documents the pnpm install path an evaluator will try`);
    ok(/onlyBuiltDependencies|approve-builds/.test(doc),
      `${file} explains the build-script policy rather than leaving it to a failed install log`);
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);

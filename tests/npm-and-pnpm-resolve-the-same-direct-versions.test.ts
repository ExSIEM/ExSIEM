/** ExSIEM — release regression test. */
/**
 * npm and pnpm resolve the same version of each direct dependency — or the
 * difference is on a named list that only shrinks.
 *
 * 2.1402.0 audit (assessment 110), RG-09: every direct specifier matched across
 * package-lock.json and pnpm-lock.yaml, yet 53 direct dependencies (46
 * production, 7 dev) resolved to DIFFERENT versions — @clickhouse/client
 * 1.18.3 under npm and 1.23.1 under pnpm, pg 8.20.0 and 8.23.0. Both are
 * supported install paths (CLAUDE.md, "Both package managers have to work"),
 * but most runtime tests run on the npm tree while the pnpm matrix only
 * typechecks and builds — so the two are not the same tested graph, and
 * nothing said so or stopped the gap growing.
 *
 * WHAT THIS GATE DOES. It reads both lockfiles (ground truth, not a copy),
 * computes every direct dependency whose resolved versions differ, and compares
 * with tests/fixtures/npm-pnpm-direct-divergence-baseline.json:
 *   * a NEW divergent name fails — converge it (regenerate the npm lock with
 *     tools/regenerate-npm-lock.mjs, or move the pnpm pin) before merging;
 *   * a baseline name that has CONVERGED fails until `--write` drops it, so the
 *     list cannot outlive the drift it excuses;
 *   * `--write` refreshes versions for names already listed and removes
 *     converged ones; it never adds a name.
 *
 * Round 2 converged all 53: package-lock.json was moved onto pnpm's versions
 * (the graph CI typechecks and builds) under the release-age cutoff, except
 * @dsnp/parquetjs, where pnpm had taken 1.8.9 — which declares Node
 * >=24.18.0 against ExSIEM's >=22.9.0 — so both are pinned to 1.8.8 in
 * package.json instead. The baseline is now empty: any divergence is new.
 *
 * What it does not do: run the runtime suites against both trees (that was
 * done by hand for the convergence; see the commit).
 *
 * Run: npx tsx tests/npm-and-pnpm-resolve-the-same-direct-versions.test.ts [--write]
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BASELINE = join(ROOT, "tests", "fixtures", "npm-pnpm-direct-divergence-baseline.json");

type Div = Record<string, { group: string; npm: string | null; pnpm: string | null }>;

/** Pure: direct dependencies whose two lockfiles resolve different versions. */
export function directDivergence(pkg: any, npmLock: any, pnpmLock: any): Div {
  const out: Div = {};
  for (const group of ["dependencies", "devDependencies", "optionalDependencies"]) {
    for (const name of Object.keys(pkg?.[group] ?? {}).sort()) {
      const npm = npmLock?.packages?.[`node_modules/${name}`]?.version ?? null;
      const raw = pnpmLock?.importers?.["."]?.[group]?.[name]?.version ?? null;
      const pnpm = raw == null ? null : String(raw).split("(")[0];
      if (npm !== pnpm) out[name] = { group, npm, pnpm };
    }
  }
  return out;
}

console.log("\n══ the comparison sees a divergence when there is one ══");
{
  const pkg = { dependencies: { pg: "^8.13.1", ws: "^8.19.0" } };
  const npmLock = { packages: { "node_modules/pg": { version: "8.20.0" }, "node_modules/ws": { version: "8.21.3" } } };
  const pnpmLock = { importers: { ".": { dependencies: { pg: { version: "8.23.0" }, ws: { version: "8.21.3(bufferutil@4.1.0)" } } } } };
  const d = directDivergence(pkg, npmLock, pnpmLock);
  ok(d.pg?.npm === "8.20.0" && d.pg?.pnpm === "8.23.0", "pg 8.20.0 (npm) vs 8.23.0 (pnpm) is reported — the assessor's example");
  ok(!("ws" in d), "…while ws 8.21.3 vs 8.21.3(bufferutil@4.1.0) is the same version (pnpm's peer suffix is not a version)");
}

const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const npmLock = JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8"));
const pnpmLock: any = loadYaml(readFileSync(join(ROOT, "pnpm-lock.yaml"), "utf8"));
const now = directDivergence(pkg, npmLock, pnpmLock);
const base = JSON.parse(readFileSync(BASELINE, "utf8"));
const listed: Div = base.divergent ?? {};

console.log("\n══ the lockfiles' direct resolutions against the shrinking baseline ══");
{
  const names = Object.keys(now);
  const prod = names.filter((n) => now[n].group === "dependencies").length;
  console.log(`     ${names.length} direct dependencies resolve differently under npm and pnpm (${prod} production, ${names.length - prod} dev/optional)`);
  const added = names.filter((n) => !(n in listed));
  const converged = Object.keys(listed).filter((n) => !(n in now));
  if (process.argv.includes("--write")) {
    const keep: Div = {};
    for (const n of Object.keys(listed).sort()) if (n in now) keep[n] = now[n];
    writeFileSync(BASELINE, JSON.stringify({ ...base, divergent: keep }, null, 2) + "\n");
    console.log(`     --write: baseline now ${Object.keys(keep).length} name(s); ${converged.length} converged removed; NEW names are never added (${added.length}).`);
  }
  ok(added.length === 0,
    `no NEW direct dependency resolves differently under npm and pnpm${added.length ? ": " + added.map((n) => `${n} (npm ${now[n].npm}, pnpm ${now[n].pnpm})`).join(", ") + " — converge it: tools/regenerate-npm-lock.mjs, or the pnpm pin" : ""}`);
  ok(converged.length === 0 || process.argv.includes("--write"),
    `the baseline lists nothing that has converged${converged.length ? ": " + converged.join(", ") + " — run with --write to drop them" : ""}`);
  ok(Object.keys(listed).length <= 53, `the baseline holds ${Object.keys(listed).length} name(s), never more than the 53 the 2.1402.0 audit counted`);
  const both = ["@clickhouse/client", "pg"].filter((n) => n in now);
  console.log(`     still divergent among the audit's examples: ${both.map((n) => `${n} npm ${now[n].npm} / pnpm ${now[n].pnpm}`).join("; ") || "none"}`);
}

console.log(`\n  npm/pnpm direct resolutions: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ No direct dependency drifts between npm and pnpm beyond the recorded, shrinking list.");

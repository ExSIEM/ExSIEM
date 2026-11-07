/** ExSIEM — release regression test. */
/**
 * What the release says about dependency age is what is actually checked.
 *
 * 2.1402.0 audit (assessment 110) listed "unsupported assumptions about
 * release-age enforcement" among the retained release-governance risks. The
 * concrete one: release.yml's age step was named "Every locked dependency
 * predates the declared release-age window", but the tool it runs,
 * tools/supply-chain-age-audit.mjs, reads exactly two lockfiles —
 * package-lock.json and pnpm-lock.yaml. The tree also locks Go modules
 * (go-processor/go.sum, agent-addons/*\/go.sum) and, since RG-11, two Python
 * requirement locks. None of those is age-audited, so "every locked dependency"
 * claimed more than the release checks.
 *
 * DERIVED, NOT LISTED. The lockfiles the tool reads are read from the tool's
 * own source; the lockfiles that exist are read from `git ls-files`. Every
 * lockfile the tool does not read must be named in the release step's scope
 * note, and the step's name may not claim "every locked dependency" unqualified.
 * Add a Cargo.lock tomorrow and this fails until the release says it is not
 * covered (or the tool covers it).
 *
 * Also: Dependabot proposes versions on a timer of its own. Its npm and gomod
 * entries carry a `cooldown` of at least the declared window, so the bot does
 * not open PRs the CI age job must refuse — and for Go, which the audit does
 * not read, it is the only age control there is (the scope note says so).
 *
 * Run: npx tsx tests/release-age-claims-match-what-is-enforced.test.ts
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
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
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const tool = read("tools/supply-chain-age-audit.mjs");
const audited = [...tool.matchAll(/\{\s*file:\s*"([^"]+)"/g)].map((m) => m[1]);
const lockfiles = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8" }).split("\n")
  .filter((f) => /(^|\/)(go\.sum|Cargo\.lock|yarn\.lock|poetry\.lock|Pipfile\.lock|package-lock\.json|pnpm-lock\.yaml|[^/]*requirements[^/]*\.lock)$/.test(f));
const notAudited = lockfiles.filter((f) => !audited.includes(f));

console.log("\n══ what the age audit reads, and what exists ══");
ok(audited.includes("package-lock.json") && audited.includes("pnpm-lock.yaml"),
  `tools/supply-chain-age-audit.mjs reads ${audited.join(" and ")}`);
console.log(`     lockfiles in the tree: ${lockfiles.join(", ")}`);
console.log(`     not read by the age audit: ${notAudited.join(", ") || "none"}`);

console.log("\n══ release.yml's age step claims only what it checks ══");
{
  const doc: any = loadYaml(read(".github/workflows/release.yml"));
  const step = (doc?.jobs?.release?.steps ?? []).find((s: any) => /supply-chain-age-audit\.mjs/.test(String(s?.run ?? "")));
  ok(!!step, "release.yml runs tools/supply-chain-age-audit.mjs");
  const name = String(step?.name ?? "");
  ok(!/\bevery locked dependency\b/i.test(name) || /npm|pnpm|node/i.test(name),
    `its name does not claim every locked dependency unqualified ("${name}")`);
  const run = String(step?.run ?? "");
  for (const f of notAudited) {
    // Named literally, or by the one glob the note uses for the add-on modules.
    const glob = f.replace(/^agent-addons\/[^/]+\//, "agent-addons/*/");
    ok(run.includes(f) || run.includes(glob), `…and its scope note names ${f} as NOT age-audited`);
  }
}

console.log("\n══ Dependabot proposes nothing younger than the window ══");
{
  const minutes = Number(/^minimumReleaseAge:\s*(\d+)/m.exec(read("pnpm-workspace.yaml"))?.[1] ?? 0);
  const days = Math.ceil(minutes / 1440);
  ok(days >= 1, `pnpm-workspace.yaml declares a ${days}-day window`);
  const dep: any = loadYaml(read(".github/dependabot.yml"));
  for (const eco of ["npm", "gomod"]) {
    const entries = (dep?.updates ?? []).filter((u: any) => u?.["package-ecosystem"] === eco);
    ok(entries.length >= 1 && entries.every((u: any) => Number(u?.cooldown?.["default-days"] ?? 0) >= days),
      `every ${eco} Dependabot entry has cooldown.default-days >= ${days}`);
  }
}

console.log(`\n  Release-age claims: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ The release's age claim names exactly what is audited, and the bot proposing versions observes the same window.");

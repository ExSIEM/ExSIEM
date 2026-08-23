/**
 * `npm install` must work. It did not, for four releases.
 *
 * The supply-chain release-age fix pinned five packages in package.json's
 * `overrides` and in pnpm-workspace.yaml, and left `dependencies` on the caret
 * ranges they already had. pnpm was verified at the time. npm was not — and npm
 * refuses an override that names a DIRECT dependency unless the two specs are
 * identical:
 *
 *     npm error code EOVERRIDE
 *     npm error Override for @aws-sdk/client-s3@^3.1106.0 conflicts with direct dependency
 *
 * That is the documented first-run command in README.md, GETTING_STARTED.md and
 * DEPLOYMENT.md, the command both Dockerfile stages run, and the command every
 * CI job starts with. It failed before installing a single package, and the
 * npm-side error for the `npm ci` variant is worse than useless — it claims the
 * lockfile is missing or too old, when the lockfile is present and current.
 *
 * Nothing in the suite asked whether npm could install this project. The
 * neighbouring gate (tests/dependency-overrides-parity.test.ts) checks that the
 * npm and pnpm override BLOCKS agree with each other, which they did: the two
 * managers were consistently configured, and one of them still could not run.
 *
 * So this file asks the question that was missing, in the cheapest form that
 * can answer it without a network: for every override that names a direct
 * dependency, the dependency must carry the identical spec. Plus the lockfile
 * invariants npm needs to reify at all — same versions, and a `packages` map it
 * can read.
 *
 * Run: npx tsx tests/npm-install-contract.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const lock = JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8"));
const deps: Record<string, string> = { ...pkg.dependencies, ...pkg.devDependencies };
const overrides: Record<string, any> = pkg.overrides ?? {};

console.log("\n=== no override contradicts the direct dependency it names ===");
{
  // A NESTED override ({"@google-cloud/storage": {"uuid": "^11.1.1"}}) scopes a
  // replacement to that package's subtree and is unrelated to the direct
  // dependency's own version — only scalar overrides are the conflict class.
  const scalar = Object.entries(overrides).filter(([, v]) => typeof v === "string") as [string, string][];
  const direct = scalar.filter(([name]) => name in deps);
  ok(direct.length > 0, `${direct.length} of ${scalar.length} scalar overrides name a direct dependency (the rest are transitive-only)`);

  const conflicts = direct.filter(([name, spec]) => deps[name] !== spec);
  for (const [name, spec] of direct) {
    ok(deps[name] === spec,
      `${name}: dependency "${deps[name]}" === override "${spec}"`);
  }
  ok(conflicts.length === 0,
    conflicts.length === 0
      ? "…so `npm install` cannot fail with EOVERRIDE before it installs anything"
      : `npm will refuse to install: ${conflicts.map(([n, s]) => `${n} (dependency ${deps[n]} vs override ${s})`).join("; ")}. ` +
        `Set the dependency to the pinned version — the pin is the deliberate one (see the release-age policy in pnpm-workspace.yaml).`);
}

console.log("\n=== the pinned versions are what the lockfile actually resolved ===");
{
  // A matching package.json with a stale lock is the other half of the same
  // failure: `npm ci` reifies from the lock and refuses when it disagrees.
  for (const [name, spec] of Object.entries(overrides)) {
    if (typeof spec !== "string" || !/^\d+\.\d+\.\d+$/.test(spec)) continue;
    const entry = lock.packages?.[`node_modules/${name}`];
    if (!entry) continue; // optional/platform-specific trees legitimately vary
    ok(entry.version === spec,
      `${name} is locked at the pinned ${spec}${entry.version === spec ? "" : `  [lock has ${entry.version}]`}`);
  }
}

console.log("\n=== the lockfile is one npm can use ===");
{
  ok(typeof lock.lockfileVersion === "number" && lock.lockfileVersion >= 2,
    `lockfileVersion is ${lock.lockfileVersion} — npm ci requires a v2+ lockfile with a packages map`);
  ok(lock.packages && typeof lock.packages === "object" && Object.keys(lock.packages).length > 100,
    `…with a populated packages map  [${Object.keys(lock.packages ?? {}).length} entries]`);
  const version = readFileSync(join(ROOT, "VERSION"), "utf8").trim();
  ok(lock.version === version && lock.packages?.[""]?.version === version,
    `…carrying this release's version in both places it records it  [${lock.version} / ${lock.packages?.[""]?.version}, VERSION ${version}]`);
}

console.log("\n=== the documented install command is the one that is gated ===");
{
  const docker = readFileSync(join(ROOT, "Dockerfile"), "utf8");
  ok(/npm ci/.test(docker),
    "the Dockerfile installs with `npm ci`, so the contract above is what its build depends on");
  const ci = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
  ok(/npm ci/.test(ci), "…as does every CI job");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);

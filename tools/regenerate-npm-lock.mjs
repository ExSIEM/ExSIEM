/**
 * Regenerate package-lock.json under the repo's release-age policy.
 *
 * WHY THIS EXISTS. pnpm has `minimumReleaseAge`; npm has nothing like it. So an
 * ordinary `npm install --package-lock-only` resolves onto whatever the registry
 * published this morning — and package-lock.json is the file install.sh feeds to
 * `npm ci`, which makes it the one a customer installs from. Clearing the Build 57
 * EOVERRIDE blocker required regenerating that lock, and the plain command pulled
 * 21 entries inside the declared seven-day window, three of them 25 hours old.
 *
 * npm cannot express "at least N days old", but it can express "as the registry
 * stood at T": `--before` makes the resolver ignore every version published after
 * a timestamp. Passing `now - minimumReleaseAge` is the same policy in npm's own
 * mechanism, and the window comes from pnpm-workspace.yaml so the two package
 * managers cannot be told different numbers.
 *
 * This is a RESOLUTION guard, not a verifier: entries the lockfile already names
 * are not re-resolved, so it cannot retroactively age a pin that is already too
 * young. `npm run audit:age` is what checks the finished artifact, and it now
 * reads this lockfile too.
 *
 *   node tools/regenerate-npm-lock.mjs [--dry-run]   (npm run lock:npm)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const dryRun = process.argv.includes("--dry-run");

const workspaceSrc = readFileSync(join(ROOT, "pnpm-workspace.yaml"), "utf8");
const minAgeMinutes = Number(/^minimumReleaseAge:\s*(\d+)/m.exec(workspaceSrc)?.[1] ?? 0);
if (!minAgeMinutes) {
  console.error("✗ pnpm-workspace.yaml declares no minimumReleaseAge — refusing to guess a cutoff.");
  console.error("  Without a window this would be a plain `npm install`, which is the defect this tool exists to prevent.");
  process.exit(2);
}

const before = new Date(Date.now() - minAgeMinutes * 60_000).toISOString();
const args = [
  "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund",
  `--before=${before}`,
];

console.log(`\n  Release-age window : ${minAgeMinutes} minutes (${(minAgeMinutes / 1440).toFixed(1)} days)`);
console.log(`  Registry cutoff    : ${before}`);
console.log(`  npm ${args.join(" ")}\n`);

if (dryRun) {
  console.log("  --dry-run: not running. The cutoff above is what a real run would use.\n");
  process.exit(0);
}

const npm = spawnSync("npm", args, { cwd: ROOT, stdio: "inherit", shell: process.platform === "win32" });
if (npm.status !== 0) {
  console.error(`\n✗ npm exited ${npm.status ?? "on signal " + npm.signal} — package-lock.json may be unchanged.\n`);
  process.exit(npm.status || 1);
}

console.log("\n✅ package-lock.json regenerated with the cutoff above.");
console.log("   Now verify the artifact, not the intent:");
console.log("     npm run audit:age      (both lockfiles, against the registry)");
console.log("     npm ci --dry-run       (the command install.sh runs)\n");

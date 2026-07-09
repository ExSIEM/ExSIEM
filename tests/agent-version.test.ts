/**
 * Agent version comparison (shared/agentVersion.ts) — powers the Agents page
 * "outdated" badge + fleet count. Pure; locks the lenient semver rules so the
 * badge can't start mis-flagging (or missing) outdated agents.
 */

import { parseVersion, compareVersions, isAgentOutdated } from "../shared/agentVersion";

let passed = 0, failed = 0;
const failures: string[] = [];
function assertEq(got: any, exp: any, name: string) {
  const ok = JSON.stringify(got) === JSON.stringify(exp);
  if (ok) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name} — got ${JSON.stringify(got)}, expected ${JSON.stringify(exp)}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// ── parseVersion ─────────────────────────────────────────────────────────────
section("parseVersion");
assertEq(parseVersion("1.2.3"), [1, 2, 3], "plain");
assertEq(parseVersion("v1.2.3"), [1, 2, 3], "v-prefix stripped");
assertEq(parseVersion("V2.0.0"), [2, 0, 0], "uppercase V stripped");
assertEq(parseVersion("1.2.3-rc1"), [1, 2, 3], "prerelease dropped");
assertEq(parseVersion("1.2.3+build9"), [1, 2, 3], "build metadata dropped");
assertEq(parseVersion("1.2"), [1, 2, 0], "missing patch → 0");
assertEq(parseVersion("1"), [1, 0, 0], "missing minor+patch → 0");
assertEq(parseVersion(""), [0, 0, 0], "empty → zeros");
assertEq(parseVersion("garbage"), [0, 0, 0], "non-numeric → zeros");
assertEq(parseVersion("1.x.3"), [1, 0, 3], "non-numeric part → 0");

// ── compareVersions ──────────────────────────────────────────────────────────
section("compareVersions");
assertEq(compareVersions("1.2.3", "1.2.3"), 0, "equal");
assertEq(compareVersions("1.2.3", "v1.2.3"), 0, "equal ignoring v");
assertEq(compareVersions("1.2.3", "1.2.4"), -1, "older patch");
assertEq(compareVersions("1.2.3", "1.3.0"), -1, "older minor");
assertEq(compareVersions("1.2.3", "2.0.0"), -1, "older major");
assertEq(compareVersions("2.0.0", "1.9.9"), 1, "newer major beats minor/patch");
assertEq(compareVersions("1.2.0", "1.2"), 0, "1.2.0 == 1.2");
assertEq(compareVersions("1.10.0", "1.9.0"), 1, "numeric compare (10 > 9), not lexical");
assertEq(compareVersions("1.2.3-rc1", "1.2.3"), 0, "prerelease treated as equal to release");

// ── isAgentOutdated ──────────────────────────────────────────────────────────
section("isAgentOutdated");
assertEq(isAgentOutdated("1.2.3", "1.2.4"), true, "older → outdated");
assertEq(isAgentOutdated("1.2.4", "1.2.3"), false, "newer → not outdated");
assertEq(isAgentOutdated("1.2.3", "1.2.3"), false, "equal → not outdated");
assertEq(isAgentOutdated("v1.29.5", "v1.29.6"), true, "real agent versions, older");
assertEq(isAgentOutdated(null, "1.2.3"), false, "unknown reported → not flagged");
assertEq(isAgentOutdated("1.2.3", null), false, "unknown server → not flagged");
assertEq(isAgentOutdated("", ""), false, "both empty → not flagged");
assertEq(isAgentOutdated("1.10.0", "1.9.0"), false, "10 > 9 numerically → not outdated");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Agent version tests: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
console.log("\n✅ All agent version invariants hold!");

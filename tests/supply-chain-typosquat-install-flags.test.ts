// `require` is not defined in an ES module: this line threw at import time, so
// this suite had never actually run once.
import { randomBytes as _randomBytes } from "node:crypto";

/**
 * Supply-chain typosquat detector must extract the PACKAGE NAME from an install
 * log line even when the command carries leading option flags or a version
 * specifier — the two most common real-world install shapes.
 *
 * DEFECT (false negative, revert-fails):
 *   Detection 1 in detectRisksInLogs() captured the first `[\w@/.-]+` token after
 *   "install" and distance-checked THAT verbatim. So:
 *     - `npm install -g <squat>`        captured "-g"          → squat never scored
 *     - `npm install --save-dev <squat>` captured "--save-dev" → squat never scored
 *     - `pip install --user <squat>`    captured "--user"      → squat never scored
 *     - `npm install <squat>@1.2.3`     captured "<squat>@1.2.3" → out of edit-distance
 *   `-g` / `--save` / `-D` are on the majority of real npm install commands, so an
 *   attacker installing a typosquat with any flag (or a pinned version) tripped
 *   NOTHING — no risk row, no alert.
 *
 * FIX: extractInstallCandidate() skips leading flags, strips the npm scope, and cuts
 * the version specifier, returning the bare name so isTyposquat scores the spelling.
 *
 * Reverting extractInstallCandidate to the old "first token" capture makes the
 * flagged/versioned cases below return the flag / versioned string, and isTyposquat
 * on that is false → these assertions fail. Legit-package and real-squat behavior is
 * unchanged, so the existing allowlist test still passes.
 *
 * Usage: npx tsx tests/supply-chain-typosquat-install-flags.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET =
  process.env.SESSION_SECRET || _randomBytes(48).toString("hex");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { extractInstallCandidate, isTyposquat } = await import("../server/supplyChainMonitor.ts");

  console.log("\n=== extraction pulls the bare package name past flags & versions ===");
  const extractCases: Array<[string, string | null]> = [
    ["npm install lodahs", "lodahs"],
    ["npm install -g lodahs", "lodahs"],
    ["npm install --save-dev expres", "expres"],
    ["npm install -D reqeusts", "reqeusts"],
    ["pip install --user djngo", "djngo"],
    ["npm install lodahs@1.2.3", "lodahs"],
    ["npm install @acme/expres", "expres"],           // scope stripped
    ["NPM INSTALL -g Lodahs", "Lodahs"],              // case-insensitive command
    ["cargo install serrde", "serrde"],
    ["echo hello world", null],                        // not an install command
    ["npm install", null],                             // no argument
  ];
  for (const [msg, want] of extractCases) {
    const got = extractInstallCandidate(msg);
    ok(got === want, `${JSON.stringify(msg)} -> ${JSON.stringify(got)} (want ${JSON.stringify(want)})`);
  }

  console.log("\n=== flagged / versioned typosquat installs are now DETECTED ===");
  // The core defect: each of these was silently missed before the fix.
  const squatInstalls: Array<[string, string]> = [
    ["npm install -g lodahs", "lodash"],
    ["npm install --save-dev expres", "express"],
    ["npm install -D reqeusts", "requests"],
    ["pip install --user djngo", "django"],
    ["npm install lodahs@1.2.3", "lodash"],
  ];
  for (const [msg, target] of squatInstalls) {
    const cand = extractInstallCandidate(msg);
    const squat = cand ? isTyposquat(cand) : { isTyposquat: false };
    ok(squat.isTyposquat === true && (squat as any).target === target,
      `${JSON.stringify(msg)} is flagged as a typosquat of "${target}"`);
  }

  console.log("\n=== legitimate flagged installs are still NOT flagged (no new false positives) ===");
  for (const msg of [
    "npm install -g typescript",
    "npm install --save-dev vite",
    "npm install react@18.2.0",
    "pip install --user requests",
    "cargo install bazel",
  ]) {
    const cand = extractInstallCandidate(msg);
    const squat = cand ? isTyposquat(cand) : { isTyposquat: false };
    ok(squat.isTyposquat === false, `${JSON.stringify(msg)} (legit) is not flagged`);
  }

  console.log(`\n=== supply-chain-typosquat-install-flags: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES PRESENT"); process.exit(1); }
  console.log("Flagged/versioned typosquat installs are now caught; legit installs stay clean.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

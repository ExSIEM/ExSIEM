/**
 * SC-101-01 (Hotfix Bug Assessment, 2026-10-01, severity High, evidence grade
 * advisory-backed) — production dependency audit reported critical and high
 * advisories.
 *
 * `pnpm audit --prod` named one Critical direct dependency — piscina 5.3.0
 * (declared ^5.2.0), a prototype-pollution gadget in ThreadPool.options
 * reaching execArgv/loadBalancer/env, below the 5.3.2 fix — plus High-severity
 * axios (via @sendgrid/mail's axios client, now ALSO reached through
 * @slack/web-api), multer (DoS via orphaned disk writes on aborted uploads)
 * and ip-address (cross-family subnet comparison + unbounded parse-diagnostic
 * DoS), all previously known but still below their respective fixed
 * versions.
 *
 * THE FIX: direct dependency minimums bumped (piscina, multer) and the
 * transitive overrides bumped in BOTH package.json ("overrides", the npm
 * side) AND pnpm-workspace.yaml ("overrides", the pnpm side — see
 * tests/dependency-overrides-parity.test.ts for why both are required).
 * `moment` (transitive only, via winston-daily-rotate-file >
 * file-stream-rotator) gained its first override — it had none before.
 *
 * Verified separately (not re-run here — this gate is network-free, ground
 * truth from the declared ranges):
 *   - `npm ci` and `pnpm install --frozen-lockfile` both succeed on a clean
 *     extract of the regenerated lockfiles.
 *   - `npm audit --omit=dev` and `pnpm audit --prod` both report zero
 *     advisories against the regenerated lockfiles.
 *
 * This file pins the declared ranges so a future edit cannot silently widen
 * them back below the fixed versions; tests/dependency-overrides-parity.test.ts
 * covers the ip-address/axios/moment parity side.
 *
 * Run: npx tsx tests/sc-101-01-dependency-pins.test.ts
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ✗ FAIL: ${label}`); }
}

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

/** The floor of a simple "^X.Y.Z" / "X.Y.Z" range — every range in play
 * here is exactly that shape, so this avoids a dependency on the `semver`
 * package (which isn't hoisted to top-level node_modules). */
const floor = (range: string): string | null => /(\d+\.\d+\.\d+)/.exec(range)?.[1] ?? null;
/** Compares two "X.Y.Z" strings numerically, not lexically (so "10.7.1" >= "9.0.0"). */
const gte = (a: string, b: string): boolean => {
  const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) { if (pa[i] !== pb[i]) return pa[i] > pb[i]; }
  return true;
};

console.log("=== SC-101-01: direct dependency minimums are at or above the advisory fix ===");
{
  const piscinaFloor = floor(pkg.dependencies?.piscina ?? "");
  ok(piscinaFloor !== null && gte(piscinaFloor, "5.3.2"),
    `piscina's declared range floors at >= 5.3.2 (GHSA prototype-pollution gadget below 5.3.2; got ${pkg.dependencies?.piscina})`);

  const multerFloor = floor(pkg.dependencies?.multer ?? "");
  ok(multerFloor !== null && gte(multerFloor, "2.4.0"),
    `multer's declared range floors at >= 2.4.0 (DoS via orphaned disk writes below 2.4.0; got ${pkg.dependencies?.multer})`);
}

console.log("\n=== SC-101-01: the npm-side overrides floor at or above the advisory fix ===");
{
  const overrides = pkg.overrides ?? {};
  const axiosFloor = floor(overrides.axios ?? "");
  ok(axiosFloor !== null && gte(axiosFloor, "1.21.0"),
    `npm overrides.axios floors at >= 1.21.0 (the ReDoS/prototype-pollution/SSRF cluster fixed at 1.20.0; GHSA-6746-99mh-37fc, the fetch signal-cleanup crash, at 1.21.0; got ${overrides.axios})`);

  const ipAddressFloor = floor(overrides["ip-address"] ?? "");
  ok(ipAddressFloor !== null && gte(ipAddressFloor, "10.7.1"),
    `npm overrides["ip-address"] floors at >= 10.7.1 (cross-family subnet bypass + unbounded parse diagnostic fixed at 10.7.1; got ${overrides["ip-address"]})`);

  const momentFloor = floor(overrides.moment ?? "");
  ok(momentFloor !== null && gte(momentFloor, "2.31.0"),
    `npm overrides.moment floors at >= 2.31.0 (path traversal via crafted locale name fixed at 2.31.0; got ${overrides.moment})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);

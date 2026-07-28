/**
 * tools/mint-license.cjs must exit 0 on a successful mint.
 *
 * Regression: the final summary block referenced a bare identifier `exp` that was
 * never declared (the payload field is `payload.exp`). Node threw a ReferenceError
 * AFTER the license had already been printed to stdout and (with --out) written to
 * disk, so every successful mint exited non-zero and never printed the "Expires:"
 * line. An operator scripting the tool (checking $? or trusting the summary) saw a
 * spurious failure on a license that was in fact issued.
 *
 * This test mints a real support key with a throwaway Ed25519 private key and
 * asserts: process exit 0, a well-formed EXS2- token on stdout, and the expiry
 * summary on stderr. Reverting the fix (bare `exp`) makes it exit 1 → fails here.
 *
 * Usage: npx tsx tests/mint-license-exit-code.test.ts   (no DB, no network)
 */
import { spawnSync, execFileSync } from "child_process";
import { mkdtempSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const TOOL = join(__dirname, "..", "tools", "mint-license.cjs");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const dir = mkdtempSync(join(tmpdir(), "mint-license-"));
const keyPath = join(dir, "priv.pem");
try {
  // Throwaway Ed25519 private key (PKCS8 PEM), independent of the server's real key.
  const pem = execFileSync("openssl", ["genpkey", "-algorithm", "ed25519"]).toString();
  writeFileSync(keyPath, pem);

  const run = spawnSync("node", [TOOL, "--key", keyPath, "--company", "regression #1", "--hours", "24"], {
    encoding: "utf8",
  });

  console.log("mint-license.cjs --key <ed25519> --company ... --hours 24:");
  ok(run.status === 0, `exits 0 on a successful mint (got ${run.status})`);
  ok(/^EXS2-[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\s*$/m.test(run.stdout || ""),
    "prints a well-formed EXS2-<payload>.<sig> token on stdout");
  ok(/Expires:\s*\d{4}-\d{2}-\d{2}T/.test(run.stderr || ""),
    "prints the ISO 'Expires:' summary line (the block that used to throw)");
  ok(!/ReferenceError/.test(run.stderr || ""),
    "no ReferenceError in stderr");
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);

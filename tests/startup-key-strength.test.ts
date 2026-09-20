/**
 * Master keys must be strong at boot, not merely non-placeholder.
 *
 * SESSION_SECRET had a length/entropy rule (min 32, >= 8 distinct chars in
 * production); FIELD_ENCRYPTION_KEY — the scrypt master for every encrypted
 * column, the audit-seal and active-response HMACs, and the manifest-signing
 * fallback — had only the placeholder-shape check, so an eight-character
 * hand-written value passed "Startup security checks passed" and turned a
 * database dump into an offline guess. install.sh generates strong values; the
 * from-source .env path is where this bit.
 *
 * enforceStartupSecurity() exits the process in production, so each case runs
 * in a child process.
 *
 * Run: npx tsx tests/startup-key-strength.test.ts
 */
import { spawnSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const STRONG = "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
// A second strong value: the boot check also refuses FIELD_ENCRYPTION_KEY equal
// to SESSION_SECRET (tests/field-key-separation.test.ts), so the "strong key
// boots" control must use two keys, as a real install does.
const STRONG_FIELD = "0b1d3f5a7c9e2468ace1357bdf02468ace13579bdf0246ace13579bdf02468a";
const baseEnv = {
  ...process.env,
  NODE_ENV: "production",
  DATABASE_URL: "postgresql://gate:gate@127.0.0.1:1/gate_import_only",
  SESSION_SECRET: STRONG,
  FIELD_ENCRYPTION_KEY: STRONG_FIELD,
};
function boot(env: Record<string, string | undefined>): { status: number | null; out: string } {
  const r = spawnSync("npx", ["tsx", "-e", 'import("./server/securityHardening.ts").then(m => { m.enforceStartupSecurity(); console.log("__PASSED__"); })'], {
    cwd: ROOT, env: { ...baseEnv, ...env } as any, encoding: "utf8", timeout: 120000,
  });
  return { status: r.status, out: (r.stdout ?? "") + (r.stderr ?? "") };
}

console.log("\n=== FIELD_ENCRYPTION_KEY strength at boot (production) ===");
let r = boot({});
ok(r.status === 0 && /__PASSED__/.test(r.out), `a strong key boots (exit ${r.status})`);
r = boot({ FIELD_ENCRYPTION_KEY: "abc12345" });
ok(r.status !== 0 && /FIELD_ENCRYPTION_KEY is too weak/.test(r.out), `an 8-char key is refused at boot (exit ${r.status}) — it used to pass`);
r = boot({ FIELD_ENCRYPTION_KEY: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" });
ok(r.status !== 0 && /8 distinct/.test(r.out), "a 40-char single-character key is refused (distinct-character rule)");
r = boot({ ORI_ENCRYPTION_KEY: "short-ori-key" });
ok(r.status !== 0 && /ORI_ENCRYPTION_KEY is too weak/.test(r.out), "ORI_ENCRYPTION_KEY gets the same rule");
r = boot({ AGENT_MANIFEST_SIGNING_KEY: "change_me" });
ok(r.status !== 0 && /AGENT_MANIFEST_SIGNING_KEY/.test(r.out), "AGENT_MANIFEST_SIGNING_KEY: a placeholder is named and refused");
r = boot({ EXSIEM_COLD_MASTER_KEY: "f".repeat(64) });
ok(r.status !== 0 && /EXSIEM_COLD_MASTER_KEY is too weak/.test(r.out), "a 64-hex-char key made of one repeated character is refused");
r = boot({ NODE_ENV: "development", FIELD_ENCRYPTION_KEY: "abc12345" });
ok(r.status === 0 && /__PASSED__/.test(r.out) && /too weak/.test(r.out), "in development the same key boots with a warning that names it");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("✅ every master key is held to the SESSION_SECRET strength rule at boot.");

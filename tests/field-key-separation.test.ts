/**
 * Field encryption and session signing must not share a key (audit L-02).
 *
 * `getEncryptionKey()` read `FIELD_ENCRYPTION_KEY || SESSION_SECRET`, and so
 * did the audit seal, the forensic-bundle HMAC and active-response signing. A
 * deployment that never set the dedicated key ran two trust domains on one
 * secret: a leaked cookie-signing secret also decrypted every stored
 * credential, and rotating the session secret silently orphaned every
 * ciphertext and every seal. Setting both to the same value by hand is the
 * same defect spelled out.
 *
 * Now, in production:
 *   • enforceStartupSecurity refuses to boot with FIELD_ENCRYPTION_KEY unset;
 *   • …and with FIELD_ENCRYPTION_KEY equal to SESSION_SECRET;
 *   • getEncryptionKey() itself throws without the dedicated key, so a tool
 *     that skips the boot check cannot quietly use the fallback either.
 * Outside production the SESSION_SECRET fallback remains (a laptop .env with
 * the two required values still runs) and is warned about exactly once.
 *
 * enforceStartupSecurity() exits the process, so every case runs in a child —
 * the same shape as tests/startup-key-strength.test.ts.
 *
 * RED-PROOF: delete the `fieldKey.trim() === secret.trim()` branch in
 * server/securityHardening.ts and the equal-keys case goes red; restore
 * `FIELD_ENCRYPTION_KEY || SESSION_SECRET` in getEncryptionKey and the
 * production-runtime case goes red.
 *
 * Usage: npx tsx tests/field-key-separation.test.ts
 */
import { spawnSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const SESSION = "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
const FIELD = "0b1d3f5a7c9e2468ace1357bdf02468ace13579bdf0246ace13579bdf02468a";
const baseEnv: Record<string, string | undefined> = {
  ...process.env,
  NODE_ENV: "production",
  DATABASE_URL: "postgresql://gate:gate@127.0.0.1:1/gate_import_only",
  SESSION_SECRET: SESSION,
  FIELD_ENCRYPTION_KEY: FIELD,
  EXSIEM_OFFLINE: "true",
};
function child(script: string, env: Record<string, string | undefined>): { status: number | null; out: string } {
  const merged: Record<string, string> = {};
  for (const [k, v] of Object.entries({ ...baseEnv, ...env })) if (v !== undefined) merged[k] = v;
  const r = spawnSync("npx", ["tsx", "-e", script], { cwd: ROOT, env: merged, encoding: "utf8", timeout: 120_000 });
  return { status: r.status, out: (r.stdout ?? "") + (r.stderr ?? "") };
}
const boot = (env: Record<string, string | undefined>) =>
  child('import("./server/securityHardening.ts").then(m => { m.enforceStartupSecurity(); console.log("__PASSED__"); })', env);

console.log("\n=== boot check (production) ===");
let r = boot({});
ok(r.status === 0 && /__PASSED__/.test(r.out), `distinct strong keys boot (exit ${r.status})`);
r = boot({ FIELD_ENCRYPTION_KEY: undefined });
ok(r.status !== 0 && /FIELD_ENCRYPTION_KEY is not set/.test(r.out), `FIELD_ENCRYPTION_KEY unset is refused and named (exit ${r.status}) — it used to fall back to SESSION_SECRET`);
r = boot({ FIELD_ENCRYPTION_KEY: SESSION });
ok(r.status !== 0 && /FIELD_ENCRYPTION_KEY is identical to SESSION_SECRET/.test(r.out), `FIELD_ENCRYPTION_KEY equal to SESSION_SECRET is refused and named (exit ${r.status})`);
r = boot({ FIELD_ENCRYPTION_KEY: "  " + SESSION + "  " });
ok(r.status !== 0 && /identical to SESSION_SECRET/.test(r.out), "…whitespace around the same value does not disguise it");
r = boot({ NODE_ENV: "development", FIELD_ENCRYPTION_KEY: undefined });
ok(r.status === 0 && /__PASSED__/.test(r.out) && /FIELD_ENCRYPTION_KEY is not set/.test(r.out), "development boots without it, with a warning that names it");
r = boot({ NODE_ENV: "development", FIELD_ENCRYPTION_KEY: SESSION });
ok(r.status === 0 && /__PASSED__/.test(r.out) && /identical to SESSION_SECRET/.test(r.out), "development boots with equal keys, with a warning that names it");

console.log("\n=== getEncryptionKey() at runtime ===");
const useKey = 'import("./server/security.ts").then(m => { const a = m.encryptField("x"); const b = m.encryptField("y"); console.log("__ENCRYPTED__", m.decryptField(a) === "x" && m.decryptField(b) === "y"); }).catch(e => { console.log("__THREW__ " + e.message); process.exit(3); })';
r = child(useKey, {});
// On a miss, say what the child did: this case failed once in CI (run 3502,
// security-gate) with no detail and did not reproduce in 56 local runs.
const said = (x: { status: number | null; out: string }) => `exit ${x.status}; output tail: ${JSON.stringify(x.out.slice(-400))}`;
const encrypted = r.status === 0 && /__ENCRYPTED__ true/.test(r.out);
ok(encrypted, `production with a dedicated key encrypts and decrypts${encrypted ? "" : ` (${said(r)})`}`);
r = child(useKey, { FIELD_ENCRYPTION_KEY: undefined });
ok(r.status === 3 && /__THREW__ FIELD_ENCRYPTION_KEY must be set in production/.test(r.out), "production WITHOUT the dedicated key throws at first use, naming the variable (no silent SESSION_SECRET fallback)");
r = child(useKey, { NODE_ENV: "development", FIELD_ENCRYPTION_KEY: undefined });
const warnings = (r.out.match(/using SESSION_SECRET \(development fallback\)/g) ?? []).length;
ok(r.status === 0 && /__ENCRYPTED__ true/.test(r.out), "development without it still encrypts (SESSION_SECRET fallback)");
ok(warnings === 1, `…and warns exactly once across two uses (${warnings} warning lines)`);
r = child(useKey, { NODE_ENV: "development", FIELD_ENCRYPTION_KEY: undefined, SESSION_SECRET: undefined });
ok(r.status === 3 && /__THREW__/.test(r.out), "with neither key set, encryption throws rather than using a default");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("✅ FIELD_ENCRYPTION_KEY is required in production and is never the session secret.");

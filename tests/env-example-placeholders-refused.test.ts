/**
 * The secrets shipped in .env.example cannot boot a production server.
 *
 * .env.example says `SESSION_SECRET=CHANGEME_run_openssl_rand_base64_64` and
 * `FIELD_ENCRYPTION_KEY=CHANGEME_run_openssl_rand_base64_32`. Both boot guards
 * let those through: auth.ts checked only a RETIRED placeholder string plus a
 * distinct-character floor (the template value has 21 distinct characters),
 * and securityHardening's PLACEHOLDER_CRED allowed `change_me` with at most ONE
 * `_segment`. install.sh then preserved whatever .env it found. An operator
 * who copied the template and edited DATABASE_URL booted cleanly with every
 * stored credential, agent-action signature and audit seal keyed on a value
 * published in this repository. The existing gate pinned the retired string,
 * so it could not fail for this.
 *
 * This test feeds the LITERAL values from .env.example to both guards.
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

async function main() {
  const envExample = readFileSync(new URL("../.env.example", import.meta.url), "utf8");
  const val = (name: string) => envExample.match(new RegExp(`^${name}=(.*)$`, "m"))?.[1]?.trim() ?? "";
  const shippedSession = val("SESSION_SECRET");
  const shippedField = val("FIELD_ENCRYPTION_KEY");
  ok(shippedSession.length > 0 && shippedField.length > 0, `template values read (${shippedSession} / ${shippedField})`);

  console.log("\n── PLACEHOLDER_CREDENTIAL_RE (securityHardening) ──");
  const { PLACEHOLDER_CREDENTIAL_RE } = await import("../server/securityHardening");
  ok(PLACEHOLDER_CREDENTIAL_RE.test(shippedSession), "the shipped SESSION_SECRET template value is a placeholder");
  ok(PLACEHOLDER_CREDENTIAL_RE.test(shippedField), "the shipped FIELD_ENCRYPTION_KEY template value is a placeholder");
  for (const p of ["change_me", "CHANGEME", "changeme-now", "CHANGE_ME_please_1234", "your_secret_here", "placeholder", "replace-with-real-key", "example-key-123"]) {
    ok(PLACEHOLDER_CREDENTIAL_RE.test(p), `refuses ${p}`);
  }
  for (const real of ["kJ8s0dfq2Lm9xPz3vB7nRt5wYc1eHg4a", "N2Y0MWE3ZjQ4YjE3NGQ3ZDk3ZjQ4YjE3NGQ3ZDk3Zg==", "8f3c9a1e2b7d4c6a5f0e1d2c3b4a5968"]) {
    ok(!PLACEHOLDER_CREDENTIAL_RE.test(real), `accepts a generated secret ${real.slice(0, 8)}…`);
  }
  const sh = readFileSync(new URL("../server/securityHardening.ts", import.meta.url), "utf8");
  ok(/CRED_VARS = \[[\s\S]*?"SESSION_SECRET"/.test(sh), "SESSION_SECRET is in the production placeholder sweep");
  ok(/const PLACEHOLDER_CRED = PLACEHOLDER_CREDENTIAL_RE;/.test(sh), "the sweep uses the shared regex (one definition)");

  console.log("\n── SESSION_SECRET load-time guard (auth.ts) ──");
  const auth = readFileSync(new URL("../server/auth.ts", import.meta.url), "utf8");
  ok(/PLACEHOLDER_CREDENTIAL_RE\.test\(secret\.trim\(\)\)/.test(auth), "auth.ts applies the shared placeholder rule to SESSION_SECRET");
  process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
  process.env.SESSION_SECRET = shippedSession;
  try {
    await import("../server/auth.ts?placeholder=env-example");
    ok(false, "auth.ts throws on the .env.example SESSION_SECRET");
  } catch (e: any) {
    ok(/SESSION_SECRET/.test(e?.message ?? String(e)), "auth.ts throws on the .env.example SESSION_SECRET");
  }

  console.log("\n── install.sh does not preserve a placeholder from an existing .env ──");
  const install = readFileSync(new URL("../install.sh", import.meta.url), "utf8");
  ok(/session_secret" =~ \^\(CHANGE\[-_\]\?ME/.test(install) && /field_enc_key" +=~ \^\(CHANGE\[-_\]\?ME/.test(install),
    "install.sh treats a CHANGEME/placeholder value as missing and regenerates it");

  console.log(`\n  .env.example placeholders refused: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error(e); process.exit(1); });

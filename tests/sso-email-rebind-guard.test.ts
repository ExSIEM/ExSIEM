/**
 * SSO account-takeover via email-based id rebind (OIDC audit F2, HIGH).
 *
 * storage.upsertUser's email-conflict fallback did
 * `db.update(users).set({ ...userData })` where userData.id is the caller-supplied
 * OIDC `sub` — REWRITING the existing (SSO-managed) victim row's primary key to the
 * attacker's sub while keeping the victim's role/tenant. So an OIDC login
 * presenting `sub=<attacker>` + `email=<victim>` at a permissive/rogue IdP (one
 * that omits `email_verified`, which auth.ts previously accepted) could take over
 * the victim's account — inheriting their role and tenant.
 *
 * The fix keeps the password-account refusal AND gates the SSO-managed rebind on
 * `emailVerified === true`, which auth.ts now derives from
 * `claims.email_verified === true`. An unverified/absent email_verified can no
 * longer rebind an existing account.
 *
 * Source-invariant on storage.ts + auth.ts.
 *
 * Usage: npx tsx tests/sso-email-rebind-guard.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const storage = readFileSync(join(__dirname, "..", "server", "storage.ts"), "utf8");
const auth = readFileSync(join(__dirname, "..", "server", "auth.ts"), "utf8");

console.log("storage.upsertUser gates the email rebind (storage.ts):");
ok(
  /async upsertUser\(userData: UpsertUser,\s*opts\?:\s*\{\s*emailVerified\?:\s*boolean\s*\}\)/.test(storage),
  "upsertUser accepts an emailVerified option",
);

// Locate the email-conflict branch.
const branchIdx = storage.indexOf("users_email_unique");
const branch = storage.slice(branchIdx, branchIdx + 2600);

// Password accounts still refused.
ok(
  /passwordHash\)\s*\{[\s\S]{0,320}?SSO_LINK_REFUSED/.test(branch),
  "a password-based account is still never rebound by email",
);
// SSO-managed rebind now requires emailVerified === true.
ok(
  /opts\?\.emailVerified\s*!==\s*true\s*\)\s*\{[\s\S]{0,360}?SSO_LINK_REFUSED/.test(branch),
  "an SSO account is only rebound when the email is IdP-verified (else refused)",
);
// The refusal happens BEFORE the db.update that rewrites the id.
const refuseIdx = branch.indexOf("emailVerified !== true");
const updateIdx = branch.indexOf("db.update(users)");
ok(refuseIdx !== -1 && updateIdx !== -1 && refuseIdx < updateIdx, "the emailVerified guard runs before the id-rewriting update");

console.log("\nOIDC caller passes email_verified (auth.ts):");
ok(
  /storage\.upsertUser\([\s\S]{0,200}?emailVerified:\s*claims\["email_verified"\]\s*===\s*true/.test(auth),
  "auth.ts derives emailVerified from claims.email_verified === true",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

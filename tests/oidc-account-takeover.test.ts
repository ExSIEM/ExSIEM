/**
 * OIDC/OAuth SSO audit — HIGH: account-takeover of a native/password account via IdP email.
 *
 * The OIDC verify calls storage.upsertUser({ id: claims.sub, email, ... }). When the
 * EMAIL already exists (different id), the insert violates users_email_unique and the
 * catch did `UPDATE users SET ...userData WHERE email = …` — which rewrites users.id to
 * the caller-supplied sub while KEEPING the existing row's role/tenant. So an OIDC login
 * presenting sub=<attacker> + email=<victim> rebound the victim's account (including the
 * bootstrap SUPERADMIN, a password account) to the attacker's id → instant superadmin,
 * bypassing password/lockout/MFA. The SAML path already refuses this; OIDC did not.
 *
 * Fix: storage.upsertUser refuses to auto-link onto a password account (SSO_LINK_REFUSED),
 * mirroring SAML; and the OIDC verify rejects a login whose IdP marks the email
 * explicitly unverified (EMAIL_UNVERIFIED).
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Faithful model of the fixed email-collision merge.
function mergeByEmail(existing: any, incoming: any): { ok: boolean; error?: string } {
  if (existing?.passwordHash) return { ok: false, error: "SSO_LINK_REFUSED" };
  return { ok: true }; // SSO-managed account may be reconciled by email
}
// Faithful model of the fixed email_verified gate.
function verifiedGate(claims: any): { ok: boolean; error?: string } {
  if (claims.email && claims.email_verified === false) return { ok: false, error: "EMAIL_UNVERIFIED" };
  return { ok: true };
}

console.log("\n=== an OIDC login can NOT take over a password account by email ===");
{
  const victimSuperadmin = { id: "owner-1", email: "owner@corp.com", role: "superadmin", passwordHash: "$argon2..." };
  const r = mergeByEmail(victimSuperadmin, { id: "attacker-sub", email: "owner@corp.com" });
  ok(r.ok === false && r.error === "SSO_LINK_REFUSED", "SSO auto-link onto the password superadmin is REFUSED (no id rebind → no takeover)");
  const victimAnalyst = { id: "u2", email: "alice@corp.com", role: "analyst", passwordHash: "$argon2..." };
  ok(mergeByEmail(victimAnalyst, { id: "atk", email: "alice@corp.com" }).ok === false, "SSO auto-link onto ANY password account is refused");
}

console.log("\n=== a legitimately SSO-managed account (no password) still reconciles by email ===");
{
  const ssoUser = { id: "u3", email: "bob@corp.com", role: "analyst", passwordHash: null };
  ok(mergeByEmail(ssoUser, { id: "bob-new-sub", email: "bob@corp.com" }).ok === true, "an SSO-managed (no-password) account may be reconciled by email");
}

console.log("\n=== an IdP-asserted UNVERIFIED email is refused; verified/absent is allowed ===");
{
  ok(verifiedGate({ email: "x@corp.com", email_verified: false }).error === "EMAIL_UNVERIFIED", "email_verified:false → login refused");
  ok(verifiedGate({ email: "x@corp.com", email_verified: true }).ok === true, "email_verified:true → allowed");
  ok(verifiedGate({ email: "x@corp.com" }).ok === true, "email_verified absent → allowed (many IdPs omit it; password-account guard still protects)");
}

console.log("\n=== source invariants: OIDC now mirrors the SAML guard ===");
{
  // Assert against the whole file (not a brittle fixed-size window around an
  // anchor string) so an added comment or refactor near the guard can't false-fail.
  const st = read("server/storage.ts");
  ok(/if \(\(existing\[0\] as any\)\.passwordHash\)\s*\{[\s\S]{0,400}SSO_LINK_REFUSED/.test(st),
    "storage.upsertUser refuses the email-merge when the existing account has a passwordHash");
  ok(/SSO auto-link is not permitted/.test(st), "the refusal is documented as the SSO-auto-link guard");

  const auth = read("server/auth.ts");
  ok(/claims\["email_verified"\] === false/.test(auth) && /EMAIL_UNVERIFIED/.test(auth),
    "the OIDC upsert refuses an explicitly-unverified IdP email");

  // Parity anchor: the SAML path still has its equivalent guard.
  const saml = read("server/samlAuth.ts");
  ok(/passwordHash/.test(saml) && /auto-link is not permitted/.test(saml), "the SAML path retains its password-account auto-link refusal (parity)");
}

console.log(`\n=== oidc-account-takeover: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ OIDC can't rebind a password account (incl. superadmin) by email; unverified IdP email refused; SAML parity restored.");
process.exit(0);

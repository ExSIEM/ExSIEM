/**
 * SAML SSO was broken end-to-end (functional, from the RBAC audit's INFO lead).
 *
 * The SAML verify callback did `done(null, user[0])` — a RAW DB user row. But the
 * passport branch of isAuthenticated() (server/auth.ts) REQUIRES `user.expires_at`
 * (`if (!req.isAuthenticated() || !user?.expires_at) → 401`) and reads `user.claims.sub`
 * to re-read role/tenant from the DB each request. A raw row has NEITHER, so every SAML
 * request 401'd after a successful login — SAML SSO never worked.
 *
 * Fix: the SAML verify now shapes the principal like the OIDC one — `claims.sub`/`email`
 * + an `expires_at` session envelope (env-tunable TTL, default 8h). serializeUser/
 * deserializeUser pass the whole object through, so the fields persist across requests;
 * on expiry the user re-SSOs (SAML has no refresh token; the no-refresh path 401s cleanly).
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

// Faithful model of the passport branch's gate + per-request identity read.
const now = Math.floor(Date.now() / 1000);
function passesAuthGate(principal: any): boolean {
  // isAuthenticated(): `!req.isAuthenticated() || !user?.expires_at` → 401 when no expires_at.
  if (!principal?.expires_at) return false;
  // userId = user?.claims?.sub — needed for the per-request storage.getUser(userId).
  const userId = principal?.claims?.sub;
  if (!userId) return false;
  // token validity check
  return now <= principal.expires_at;
}

console.log("\n=== a raw DB row (the OLD SAML principal) fails the passport auth gate ===");
{
  const rawRow = { id: "u1", email: "a@corp.com", role: "analyst", tenantId: "t1" };
  ok(passesAuthGate(rawRow) === false, "raw DB row (no expires_at / no claims.sub) → 401 every request (the bug)");
}

console.log("\n=== the shaped SAML principal (the FIX) passes ===");
{
  const ttlSec = Math.max(300, Number(process.env.SAML_SESSION_SECONDS) || 8 * 3600);
  const row = { id: "u1", email: "a@corp.com", role: "analyst", tenantId: "t1" };
  const shaped = { ...row, claims: { sub: row.id, email: row.email }, expires_at: now + ttlSec };
  ok(passesAuthGate(shaped) === true, "shaped principal (claims.sub + future expires_at) passes the gate");
  ok(shaped.claims.sub === "u1", "claims.sub resolves to the user id (drives the per-request role/tenant re-read)");
  ok(shaped.expires_at > now, "expires_at is in the future");
  // An expired session fails closed (→ re-SSO), which is correct.
  const expired = { ...shaped, expires_at: now - 1 };
  ok(passesAuthGate(expired) === false, "an expired SAML session fails closed (user re-SSOs)");
}

console.log("\n=== source invariant: SAML verify shapes the principal like OIDC ===");
{
  const saml = read("server/samlAuth.ts");
  ok(/claims: \{ sub: row\.id, email: row\.email \}/.test(saml), "done() attaches claims.sub + claims.email");
  ok(/expires_at: Math\.floor\(Date\.now\(\) \/ 1000\) \+ ttlSec/.test(saml), "done() attaches an expires_at session envelope");
  ok(/SAML_SESSION_SECONDS/.test(saml) && /Math\.max\(300,/.test(saml), "TTL is env-tunable with a 5-minute floor");
  ok(!/done\(null, user\[0\]\);/.test(saml), "the old raw-row done(null, user[0]) is gone");
  // The passport gate this fix satisfies still exists (regression anchor).
  const auth = read("server/auth.ts");
  ok(/!req\.isAuthenticated\(\) \|\| !user\?\.expires_at/.test(auth), "isAuthenticated still requires expires_at on the passport path (what the fix now provides)");
}

console.log(`\n=== saml-session-shape: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ SAML principal carries claims.sub + expires_at → SAML SSO sessions authenticate (were 401ing every request).");
process.exit(0);

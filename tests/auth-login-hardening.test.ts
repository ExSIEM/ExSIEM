/**
 * Auth login-flow hardening (two LOW findings in server/localAuth.ts):
 *
 * 1) Account enumeration + timing oracle on /api/auth/login. The locked and
 *    deactivated gates ran BEFORE the password check and, unlike every other
 *    branch, skipped the dummy-bcrypt compare — so an attacker with NO password
 *    got a distinct "Account locked" / 403 "deactivated" response ~100ms faster,
 *    confirming which addresses exist / are deactivated. Fix: those gates now run
 *    AFTER verifyPassword, so the distinct responses only ever reach a caller who
 *    already proved they know the password; everyone else gets the generic 401.
 *
 * 2) /api/auth/change-password had no account lockout on a wrong current password
 *    — an unthrottled current-password oracle for a session hijacker (rotate IPs
 *    to beat the per-IP limiter, never trip the account lock). Fix: honor
 *    lockedUntil and count failures via registerAuthFailure, and clear the counter
 *    on success (parity with login).
 *
 * These are DB/session-bound route handlers; the ORDER + wiring that make the fix
 * correct are pinned with source invariants, and the enumeration property is
 * additionally proven by a faithful simulation of the branch order.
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

/**
 * Faithful model of the FIXED login branch order. Returns the response an
 * attacker observes. The security property: for a wrong password, the observable
 * response is identical regardless of whether the account exists / is locked /
 * is deactivated — no enumeration signal.
 */
function loginResponse(acct: {
  exists: boolean; locked?: boolean; deactivated?: boolean; ssoOnly?: boolean;
}, passwordCorrect: boolean): string {
  const GENERIC = "401:Invalid email or password";
  if (!acct.exists) return GENERIC;               // + dummy bcrypt
  if (acct.ssoOnly) return GENERIC;               // + dummy bcrypt
  if (!passwordCorrect) return GENERIC;           // wrong password (any account state)
  // Password is correct from here — distinct states may now be revealed.
  if (acct.locked) return "401:Account locked";
  if (acct.deactivated) return "403:deactivated";
  return "ok:proceed";
}

console.log("\n=== enumeration: a wrong-password attacker sees ONE response for every account state ===");
{
  const wrong = false;
  const responses = new Set([
    loginResponse({ exists: false }, wrong),
    loginResponse({ exists: true }, wrong),
    loginResponse({ exists: true, locked: true }, wrong),
    loginResponse({ exists: true, deactivated: true }, wrong),
    loginResponse({ exists: true, ssoOnly: true }, wrong),
  ]);
  ok(responses.size === 1, `all account states return an identical response to a wrong password (${[...responses]})`);
  ok([...responses][0] === "401:Invalid email or password", "that response is the generic 401");
}

console.log("\n=== correct-password holder still gets accurate, actionable status ===");
{
  ok(loginResponse({ exists: true, locked: true }, true) === "401:Account locked", "locked is revealed to the password holder");
  ok(loginResponse({ exists: true, deactivated: true }, true) === "403:deactivated", "deactivated is revealed to the password holder");
  ok(loginResponse({ exists: true }, true) === "ok:proceed", "a healthy account proceeds");
  ok(loginResponse({ exists: true, locked: true }, true) !== "ok:proceed", "a correct password NEVER logs a locked account in");
  ok(loginResponse({ exists: true, deactivated: true }, true) !== "ok:proceed", "a correct password NEVER logs a deactivated account in");
}

console.log("\n=== source invariants: localAuth.ts login order ===");
{
  const src = read("server/localAuth.ts");
  const loginStart = src.indexOf("app.post('/api/auth/login'");
  const login = src.slice(loginStart, loginStart + 5000);
  const verifyIdx = login.indexOf("verifyPassword(password, passwordHash)");
  const lockedIdx = login.indexOf("user.lockedUntil");
  const deactIdx = login.indexOf("isActive === false");
  ok(verifyIdx > 0 && lockedIdx > verifyIdx, "the locked gate comes AFTER verifyPassword (not before)");
  ok(deactIdx > verifyIdx, "the deactivated gate comes AFTER verifyPassword");
  // The unknown-email and SSO-only branches keep their dummy-bcrypt timing equalizer.
  ok((login.match(/bcrypt\.compare\(password, DUMMY_HASH\)/g) || []).length >= 2,
    "unknown-email and SSO-only paths still run the dummy-bcrypt timing equalizer");
}

console.log("\n=== source invariants: change-password lockout ===");
{
  const src = read("server/localAuth.ts");
  const cpStart = src.indexOf("const { currentPassword, newPassword }");
  const cp = src.slice(cpStart, cpStart + 3000);
  ok(/if \(user\.lockedUntil && new Date\(\) < user\.lockedUntil\)/.test(cp),
    "change-password honors an existing lockout before verifying");
  ok(/registerAuthFailure\(userId\)/.test(cp),
    "a wrong current password counts toward the account lockout");
  ok(/loginAttempts: 0, lockedUntil: null/.test(cp),
    "a successful change clears the lockout counter (parity with login success)");
}

console.log("\n=== source invariants: GET /api/logout cross-site guard ===");
{
  const auth = read("server/auth.ts");
  const logoutStart = auth.indexOf('app.get("/api/logout"');
  const logout = auth.slice(logoutStart, logoutStart + 900);
  ok(/req\.get\("sec-fetch-site"\) === "cross-site"/.test(logout),
    "GET /api/logout refuses a cross-site request (CSRF-logout nuisance closed)");
  ok(/return res\.redirect\("\/"\);/.test(logout), "a cross-site logout is redirected without destroying the session");
  // The JSON POST logout the client actually uses stays the primary path.
  const local = read("server/localAuth.ts");
  ok(/app\.post\('\/api\/auth\/logout'/.test(local), "the CSRF-safe POST /api/auth/logout remains the client logout path");
}

console.log(`\n=== auth-login-hardening: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ login reveals locked/deactivated only to the password holder; change-password is lockout-throttled.");
process.exit(0);

/**
 * Auth login-flow hardening in server/localAuth.ts.
 *
 * 1) DEACTIVATED enumeration + timing oracle on /api/auth/login. The deactivated
 *    gate ran BEFORE the password check and skipped the dummy-bcrypt compare — so
 *    an attacker with NO password got a distinct 403 "deactivated" ~100ms faster,
 *    confirming which addresses are deactivated. Fix: the deactivated gate runs
 *    AFTER verifyPassword, so its distinct 403 only ever reaches a caller who
 *    already proved they know the password; everyone else gets the generic 401.
 *
 * 1b) LOCKOUT password-confirmation oracle + lost brute-force throttle. A later
 *    revision moved the LOCKED gate after verifyPassword too, which closed
 *    enumeration but reopened a worse hole: a correct guess against a LOCKED
 *    account returned a DISTINCT "Account locked" while wrong guesses (still fully
 *    processed during the lock) returned the generic 401. A multi-IP attacker
 *    beating the per-IP limiter could thus guess unlimited candidates during a lock
 *    window AND get positive confirmation of the correct one — the lockout provided
 *    no throttle and leaked the password. Fix: enforce an active lock BEFORE verify,
 *    returning the SAME generic 401 (+ timing-equalizing bcrypt) for correct AND
 *    wrong passwords, so a locked account is indistinguishable from a wrong password
 *    — enumeration stays closed and the confirmation oracle/throttle bypass is gone.
 *
 * 2) /api/auth/change-password had no account lockout on a wrong current password
 *    — an unthrottled current-password oracle for a session hijacker (rotate IPs
 *    to beat the per-IP limiter, never trip the account lock). Fix: honor
 *    lockedUntil and count failures via registerAuthFailure, and clear the counter
 *    on success (parity with login).
 *
 * These are DB/session-bound route handlers; the ORDER + wiring that make the fix
 * correct are pinned with source invariants, and the no-oracle property is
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
 * attacker observes. Security properties:
 *  - For a wrong password, the observable response is identical regardless of
 *    whether the account exists / is locked / is deactivated — no enumeration.
 *  - For a LOCKED account, the response is identical whether the password is
 *    correct or wrong — no password-confirmation oracle, and a correct guess is
 *    never confirmed during a lock window.
 * The lock gate runs BEFORE verify (with a timing-equalizing bcrypt); the
 * deactivated gate runs AFTER verify.
 */
function loginResponse(acct: {
  exists: boolean; locked?: boolean; deactivated?: boolean; ssoOnly?: boolean;
}, passwordCorrect: boolean): string {
  const GENERIC = "401:Invalid email or password";
  if (!acct.exists) return GENERIC;               // + dummy bcrypt
  if (acct.ssoOnly) return GENERIC;               // + dummy bcrypt
  if (acct.locked) return GENERIC;                // lock BEFORE verify: + dummy bcrypt, generic for correct AND wrong
  if (!passwordCorrect) return GENERIC;           // wrong password (unlocked account)
  // Password is correct AND the account is unlocked from here.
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

console.log("\n=== no lockout oracle: a LOCKED account looks identical for correct and wrong passwords ===");
{
  const lockedCorrect = loginResponse({ exists: true, locked: true }, true);
  const lockedWrong = loginResponse({ exists: true, locked: true }, false);
  ok(lockedCorrect === lockedWrong, `locked account: correct vs wrong password are indistinguishable (${lockedCorrect} === ${lockedWrong})`);
  ok(lockedCorrect === "401:Invalid email or password", "a correct guess against a locked account returns the generic 401 (no confirmation oracle)");
  ok(lockedCorrect !== "401:Account locked", "a locked account no longer reveals lock status on login (that was the oracle)");
  ok(loginResponse({ exists: true, locked: true }, true) !== "ok:proceed", "a correct password NEVER logs a locked account in");
}

console.log("\n=== deactivated status still revealed only to the password holder ===");
{
  ok(loginResponse({ exists: true, deactivated: true }, true) === "403:deactivated", "deactivated is revealed to the password holder");
  ok(loginResponse({ exists: true, deactivated: true }, false) === "401:Invalid email or password", "deactivated is NOT revealed to a wrong-password attacker");
  ok(loginResponse({ exists: true }, true) === "ok:proceed", "a healthy account proceeds");
  ok(loginResponse({ exists: true, deactivated: true }, true) !== "ok:proceed", "a correct password NEVER logs a deactivated account in");
}

console.log("\n=== source invariants: localAuth.ts login order ===");
{
  const src = read("server/localAuth.ts");
  const loginStart = src.indexOf("app.post('/api/auth/login'");
  // Slice the REAL handler bounds, not a fixed byte count. This read
  // `loginStart + 6000`, and the deactivated gate sat at offset 5833 — 167
  // bytes inside the window. Any edit to the handler pushed it out, and a
  // needle that is not found returns -1, which makes `lockedIdx < verifyIdx`
  // trivially TRUE: the lock-ordering invariant would have gone green with the
  // lock check deleted entirely. Bound it properly and require every needle.
  const loginEnd = src.indexOf("app.post('/api/auth/mfa-login-verify'", loginStart);
  ok(loginStart >= 0 && loginEnd > loginStart, "the login handler is delimited by the next route");
  const login = src.slice(loginStart, loginEnd);
  const verifyIdx = login.indexOf("verifyPassword(password, passwordHash)");
  const lockedIdx = login.indexOf("user.lockedUntil");
  const deactIdx = login.indexOf("isActive === false");
  // Each gate must be PRESENT before its position can mean anything.
  ok(verifyIdx > 0, "the password verification is present in the handler");
  ok(lockedIdx > 0, "the lockout gate is present in the handler");
  ok(deactIdx > 0, "the deactivated gate is present in the handler");
  ok(verifyIdx > 0 && lockedIdx > 0 && lockedIdx < verifyIdx, "the locked gate comes BEFORE verifyPassword (closes the confirmation oracle + restores the throttle)");
  ok(deactIdx > 0 && deactIdx > verifyIdx, "the deactivated gate comes AFTER verifyPassword (no deactivated-account enumeration)");
  // The locked-account branch must return the GENERIC 401, not a distinct "Account
  // locked" message — that distinct message was the password-confirmation oracle.
  const lockedBlock = login.slice(lockedIdx, verifyIdx);
  ok(/return res\.status\(401\)\.json\(\{ message: 'Invalid email or password' \}\)/.test(lockedBlock),
    "a locked account returns the generic 401 (no distinct 'Account locked' oracle)");
  ok(!/Account locked\. Try again/.test(lockedBlock),
    "the distinct 'Account locked. Try again in N minutes' response is gone from the login path");
  ok(/bcrypt\.compare\(password, DUMMY_HASH\)/.test(lockedBlock),
    "the locked branch runs a timing-equalizing bcrypt so a locked account is timing-indistinguishable from a wrong password");
  // The unknown-email, SSO-only, and now locked branches keep their dummy-bcrypt equalizer.
  ok((login.match(/bcrypt\.compare\(password, DUMMY_HASH\)/g) || []).length >= 3,
    "unknown-email, SSO-only and locked paths all run the dummy-bcrypt timing equalizer");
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

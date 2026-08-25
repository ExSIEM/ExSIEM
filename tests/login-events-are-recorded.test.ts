/**
 * Nothing ever wrote the `login_events` table outside the demo seeder.
 *
 * `storage.createLoginEvent()` existed, was typed, and was exercised by
 * demoSeeder.ts — and by nothing else in the product. Every branch of
 * /api/auth/login wrote a `security_audit_events` row and stopped there. So on
 * a real install the table stayed empty forever: measured on a running node
 * with twelve live authenticated sessions,
 *
 *     SELECT COUNT(*) FROM login_events;   ->  0
 *
 * The Security Dashboard reads that table for "Login Successes (24h)", "Login
 * Failures (24h)" and the Suspicious Logins panel, so all three read 0 / 0 /
 * empty on every real deployment. The demo seeder inserts 80 rows, which is
 * exactly why the gap survived: on a seeded evaluation install the panels look
 * populated, and only a real install shows the truth.
 *
 * The two tables are NOT interchangeable. security_audit_events is a generic
 * stream keyed by an eventType string; login_events carries the fields
 * authentication analysis needs — a `success` boolean, a failure REASON, the
 * auth method and the suspicious flags. Pointing the panels at the audit
 * stream would lose all of that, so the fix is to write the real table.
 *
 * This gate pins that every terminal outcome of the login handler records one,
 * including the MFA path — miss that and every MFA-enabled user is invisible in
 * the panels, which is the subset most likely to be an administrator.
 *
 * Run: npx tsx tests/login-events-are-recorded.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✓ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const auth = readFileSync(join(ROOT, "server/localAuth.ts"), "utf8");

console.log("\n=== a recorder exists and reaches the real table ===");
ok(/function recordLoginEvent\(/.test(auth), "recordLoginEvent is defined in the auth module");
const recAt = auth.indexOf("function recordLoginEvent(");
const recBody = auth.slice(recAt, auth.indexOf("\n}", auth.indexOf("storage.createLoginEvent", recAt)));
ok(/storage\.createLoginEvent\(/.test(recBody),
  "it writes login_events via storage.createLoginEvent (not the audit stream)");
ok(/\.catch\(/.test(recBody),
  "the write is fire-and-forget with a catch — an analytics row must never fail a login");

console.log("\n=== every terminal outcome of /api/auth/login records one ===");
// Scope to the login handler. A file-wide count would be satisfied by the
// success path alone plus the MFA handler further down — the shape that lets a
// whole class of failures (locked, deactivated, unknown email) stay unrecorded
// while the gate reads green.
const loginAt = auth.indexOf("app.post('/api/auth/login'");
ok(loginAt >= 0, "/api/auth/login is registered");
const loginBody = auth.slice(loginAt, auth.indexOf("app.post('/api/auth/mfa-login-verify'", loginAt));

// Each distinct way the handler can end, and the reason it must be
// distinguishable by. A brute-force or credential-stuffing signal is exactly
// the difference between "bad_password" repeated and "unknown_user" repeated.
const REASONS = [
  "unknown_user",          // email matched no account — the stuffing signal
  "no_local_password",     // SSO-only account, password login attempted
  "account_locked",        // lockout window active
  "bad_password",          // wrong password against a real, unlocked account
  "account_deactivated",   // correct password, disabled account
];
for (const reason of REASONS) {
  // Bounded [\s\S] rather than [^)]: the calls contain `(user as any).tenantId`,
  // whose ')' would end a naive negated-paren match before failureReason.
  ok(new RegExp(`recordLoginEvent\\(\\{[\\s\\S]{0,300}?failureReason:\\s*'${reason}'`).test(loginBody),
    `the ${reason} branch records a failed login with that reason`);
}
ok(/recordLoginEvent\(\{[\s\S]{0,300}?success:\s*true/.test(loginBody),
  "the single-factor success path records a successful login");

const calls = loginBody.match(/recordLoginEvent\(/g) ?? [];
ok(calls.length >= REASONS.length + 1,
  `every outcome is covered (${calls.length} call sites for ${REASONS.length} failures + 1 success)`);

console.log("\n=== the MFA path records one too ===");
// The other way a session is granted. /api/auth/login returns {mfaRequired:true}
// WITHOUT logging anyone in, so recording a success there would be wrong; the
// real success is in mfa-login-verify.
const mfaAt = auth.indexOf("app.post('/api/auth/mfa-login-verify'");
ok(mfaAt >= 0, "/api/auth/mfa-login-verify is registered");
const mfaBody = auth.slice(mfaAt, mfaAt + 12000);
ok(/recordLoginEvent\(\{[\s\S]{0,300}?success:\s*true/.test(mfaBody),
  "completing MFA records a successful login (otherwise every MFA user is invisible)");
// The mfaRequired branch of /api/auth/login must NOT claim a success: at that
// point the second factor is still owed and no session exists.
const pendingIdx = loginBody.indexOf("return res.json({ mfaRequired: true });");
ok(pendingIdx >= 0, "the pending-MFA branch exists");
const beforePending = loginBody.slice(loginBody.lastIndexOf("if (user.mfaEnabled)"), pendingIdx);
ok(!/recordLoginEvent\(\{[\s\S]{0,300}?success:\s*true/.test(beforePending),
  "handing out an MFA challenge is NOT recorded as a successful login");

console.log("\n=== the tenant attribution stays honest ===");
// An attempt against an unknown email has no tenant. Inferring one files
// another tenant's history with an event that is not theirs — the same
// reasoning the security-audit write beside it documents at length.
ok(/tenantId:\s*fields\.tenantId\s*\|\|\s*null/.test(recBody),
  "an attempt with no known tenant is stored with a NULL tenant, never an inferred one");
const unknownCall = loginBody.match(/recordLoginEvent\(\{[\s\S]{0,300}?'unknown_user'[\s\S]{0,80}?\}\);/)?.[0] ?? "";
ok(unknownCall !== "" && !/tenantId/.test(unknownCall),
  "the unknown-email branch passes no tenant at all");

console.log(`\n${passed} passed, ${failed} failed`);
if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
process.exit(failed > 0 ? 1 : 0);

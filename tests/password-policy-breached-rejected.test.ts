/**
 * Regression: the password policy accepted the most-breached passwords.
 *
 * DEFECT: four independent call sites each carried their own bare
 * `password.length < 8` check —
 *   server/localAuth.ts  POST /api/auth/register
 *   server/localAuth.ts  POST /api/auth/change-password
 *   server/routes.ts     POST /api/users             (admin create-user)
 *   server/routes.ts     POST /api/users/:id/password (admin reset)
 * — with no shared policy and nothing beyond length. Verified live against the
 * running server before the fix: `POST /api/users` returned 201 for the
 * password `12345678` and for `password`. Those are the top entries in every
 * credential-stuffing corpus, and the accounts they guard hold SOC analyst
 * access — security telemetry plus response actions such as isolate_host and
 * block_ip.
 *
 * FIX: one shared validatePasswordStrength() (server/passwordPolicy.ts) applied
 * at all four sites. The 8-character minimum is unchanged; added on top are the
 * cheap checks a length floor misses — the well-known breached passwords
 * (including their trailing-digit variants, the usual "make it strong" move),
 * single-character repeats, straight keyboard/alphabet runs, and the account's
 * own email local-part or name. Deliberately NOT a forced symbol/digit
 * composition ruleset, which pushes users toward predictable `Password1!`
 * shapes without adding entropy.
 *
 * Verified live after the fix — 12345678 / password / qwerty123 / Password123 /
 * aaaaaaaa / abcdefgh / letmein1 / monkey12 / dragon2024 all 400 with a
 * specific reason; Tr0ub4dor-Horse-Battery and the suite's own Adm1n!Pass23
 * still 201.
 *
 * Run:
 *   npx tsx tests/password-policy-breached-rejected.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { validatePasswordStrength, PASSWORD_MIN_LENGTH } from "../server/passwordPolicy";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const localAuth = readFileSync(join(here, "..", "server", "localAuth.ts"), "utf8");
const routes = readRouteSource();

// ── 1. All four sites use the shared policy; none keeps a bare length check ──
ok(!/password\.length < 8/.test(localAuth) && !/newPassword\.length < 8/.test(localAuth),
  "localAuth.ts no longer relies on a bare length check");
ok(!/\.password\.length < 8/.test(routes) && !/newPassword\.length < 8/.test(routes),
  "routes.ts no longer relies on a bare length check");
ok((localAuth.match(/validatePasswordStrength\(/g) ?? []).length >= 2,
  "both localAuth sites (register + change-password) call the shared policy");
ok((routes.match(/validatePasswordStrength\(/g) ?? []).length >= 2,
  "both routes.ts sites (admin create + admin reset) call the shared policy");
ok(/from "\.\/passwordPolicy"/.test(localAuth) && /from "\.\/passwordPolicy"/.test(routes),
  "both modules import the shared policy");

// ── 2. The minimum length is preserved ──────────────────────────────────────
ok(PASSWORD_MIN_LENGTH === 8, "the 8-character minimum is unchanged");
ok(validatePasswordStrength("a") !== null, "a 1-character password is rejected");
ok(validatePasswordStrength("Abc123!") !== null, "a 7-character password is rejected");
ok(validatePasswordStrength(undefined) !== null, "a missing password is rejected");
ok(validatePasswordStrength(12345678 as any) !== null, "a non-string password is rejected");

// ── 3. The exact passwords that were accepted live before the fix ───────────
for (const pw of ["12345678", "password"]) {
  const err = validatePasswordStrength(pw);
  ok(err !== null, `"${pw}" is rejected — it returned 201 from POST /api/users before the fix`);
  ok(/breached/i.test(err ?? ""), `"${pw}" is rejected specifically as a breached password`);
}

// ── 4. Breached list, including trailing-digit variants ─────────────────────
for (const pw of ["qwerty123", "Password123", "letmein1", "monkey12", "dragon2024",
                  "welcome1", "iloveyou", "admin123", "changeme", "trustno1"]) {
  ok(validatePasswordStrength(pw) !== null, `breached/variant "${pw}" is rejected`);
}
ok(validatePasswordStrength("PASSWORD") !== null, "the check is case-insensitive");

// ── 5. Structural weakness a denylist alone would miss ──────────────────────
ok(/repeated character/i.test(validatePasswordStrength("aaaaaaaa") ?? ""),
  "a single repeated character is rejected with that reason");
ok(/repeated character/i.test(validatePasswordStrength("11111111") ?? ""),
  "an all-same-digit password is rejected");
ok(/sequence/i.test(validatePasswordStrength("abcdefgh") ?? ""),
  "an alphabet run is rejected with that reason");
ok(validatePasswordStrength("qwertyui") !== null, "a keyboard-row run is rejected");
ok(validatePasswordStrength("87654321") !== null, "a reversed digit run is rejected");

// ── 6. The account's own identifiers ────────────────────────────────────────
ok(validatePasswordStrength("jsmithers", { email: "jsmithers@corp.com" }) !== null,
  "the email local-part is rejected as a password");
ok(validatePasswordStrength("jsmithers123", { email: "jsmithers@corp.com" }) !== null,
  "the email local-part with a digit suffix is rejected");
ok(validatePasswordStrength("Alexander", { firstName: "Alexander" }) !== null,
  "the user's first name is rejected");
ok(validatePasswordStrength("Alexander", {}) === null,
  "…but only when it IS that user's name — no global name denylist");

// ── 7. Strong passwords still pass, including the suite's own ───────────────
for (const pw of ["Tr0ub4dor-Horse-Battery", "Adm1n!Pass23", "E2ePassw0rd!23",
                  "TAdmin!23456", "Analyst!23456", "correct horse battery staple"]) {
  ok(validatePasswordStrength(pw) === null, `strong password ${JSON.stringify(pw)} is accepted`);
}
ok(validatePasswordStrength("Tr0ub4dor-Horse-Battery", { email: "someone@corp.com", firstName: "Some" }) === null,
  "identity context does not reject an unrelated strong password");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");

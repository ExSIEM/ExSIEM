/**
 * Regenerating MFA backup codes requires a current authenticator code.
 *
 * mfa-generate refuses re-enrolment while MFA is on and mfa-disable demands a
 * current TOTP, both citing the stolen-session case. mfa-backup-codes asked
 * for nothing beyond isAuthenticated: a hijacked browser tab minted eight
 * fresh recovery codes (a persistent second factor that outlives session
 * revocation) and silently invalidated the victim's own.
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

const src = readFileSync(new URL("../server/routes.ts", import.meta.url), "utf8");
const start = src.indexOf("app.post('/api/auth/mfa-backup-codes'");
const end = src.indexOf("app.post('/api/auth/mfa-enterprise-setup'");
const h = src.slice(start, end).replace(/\/\/[^\n]*/g, "");
ok(start > 0 && end > start, "handler found");

const codeAt = h.indexOf("stepUp.validate({ token: code, window: 1 })");
const regenAt = h.indexOf("randomBytes(8)");
ok(codeAt > 0, "validates a current TOTP against the user's secret");
ok(regenAt > 0 && codeAt < regenAt, "…BEFORE any new code is minted");
ok(/claimTotpCode\(userId, code\)/.test(h), "the code is single-use (replay claim), like mfa-disable");
ok(/registerAuthFailure\(userId\)/.test(h), "a wrong code counts toward the account lockout");
ok(/lockedUntil && new Date\(\) < user\.lockedUntil/.test(h), "a locked account is refused with 429");
ok(/typeof code !== "string" \|\| code\.length !== 6/.test(h), "a missing code is a 400, never a silent bypass");

console.log(`\n  MFA backup-code step-up: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

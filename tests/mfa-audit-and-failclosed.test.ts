/**
 * MFA login gate — fail-closed + full audit coverage of the second factor.
 *
 * Two properties this SIEM must hold about its own multi-factor auth:
 *
 *  1. FAIL CLOSED on inconsistent MFA state. The login handler must gate on
 *     `user.mfaEnabled` ALONE — not `user.mfaEnabled && user.mfaSecret`. If a
 *     row has mfaEnabled=true but a missing/empty secret, the old predicate
 *     silently fell through to a single-factor session (MFA bypass). The
 *     hardened path refuses the login with a 403 instead.
 *
 *  2. AUDIT the second factor. The password step already emits
 *     login_success/login_failure audit events, but the TOTP/backup-code step
 *     was invisible to the platform's own correlation. Both the login-verify
 *     handler (localAuth.ts) and the MFA state-change routes (routes.ts:
 *     enable/disable/regenerate-backup-codes) must write audit events.
 *
 * Source-invariant: everything is asserted by reading the two server files and
 * checking the surviving code shape, so the test can't drift from the impl.
 *
 * Usage: npx tsx tests/mfa-audit-and-failclosed.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const localAuth = readFileSync(join(__dirname, "..", "server", "localAuth.ts"), "utf8");
const routes = readRouteSource();

console.log("MFA fail-closed login gate (localAuth.ts):");

// The login gate must branch on mfaEnabled alone, NOT the old
// `mfaEnabled && mfaSecret` predicate that let inconsistent rows bypass MFA.
ok(
  /if\s*\(\s*user\.mfaEnabled\s*\)\s*\{/.test(localAuth),
  "login branches on `if (user.mfaEnabled)` alone (not && mfaSecret)",
);
ok(
  !/if\s*\(\s*user\.mfaEnabled\s*&&\s*user\.mfaSecret\s*\)/.test(localAuth),
  "the old `mfaEnabled && mfaSecret` bypass predicate is gone",
);

// Inside that branch, a missing secret must produce a 403 refusal, not a
// fall-through to a single-factor session.
const gateStart = localAuth.indexOf("if (user.mfaEnabled)");
const gateWindow = localAuth.slice(gateStart, gateStart + 900);
ok(
  /if\s*\(\s*!user\.mfaSecret\s*\)/.test(gateWindow),
  "missing-secret branch present inside the mfaEnabled gate",
);
ok(
  /!user\.mfaSecret[\s\S]{0,400}?res\.status\(403\)/.test(gateWindow),
  "inconsistent MFA state fails closed with HTTP 403",
);

console.log("\nMFA verify-step audit trail (localAuth.ts):");

// A mfaAudit closure must exist and be called on the replay-failure,
// invalid-code-failure, and success paths of mfa-login-verify.
ok(
  /const\s+mfaAudit\s*=\s*\(/.test(localAuth) &&
    /createSecurityAuditEvent/.test(localAuth),
  "mfaAudit closure writes createSecurityAuditEvent",
);
ok(
  /mfaAudit\(\s*'failure',\s*'totp_replayed'/.test(localAuth),
  "replayed-TOTP failure is audited",
);
ok(
  /mfaAudit\(\s*'failure',\s*'invalid_code'/.test(localAuth),
  "invalid verification code failure is audited",
);
ok(
  /mfaAudit\(\s*'success',\s*backupCodeUsed\s*\?/.test(localAuth),
  "successful MFA verification is audited (totp vs backup_code)",
);

// The success audit must fire on the fully-authenticated path, i.e. after the
// session save, not before the code is validated.
ok(
  localAuth.indexOf("mfaAudit('success'") > localAuth.indexOf("req.session.save"),
  "success audit fires after the session is saved (true success)",
);

console.log("\nMFA state-change audit trail (routes.ts):");

for (const [action, label] of [
  ["mfa_enabled", "enabling MFA is audited"],
  ["mfa_disabled", "disabling MFA is audited"],
  ["mfa_disable_failed", "a failed MFA-disable attempt is audited"],
  ["mfa_backup_codes_regenerated", "backup-code regeneration is audited"],
] as const) {
  ok(
    new RegExp(
      `auditLog\\(\\s*SecurityEvents\\.MFA_CONFIGURATION\\s*,[\\s\\S]{0,120}?action:\\s*"${action}"`,
    ).test(routes),
    label,
  );
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

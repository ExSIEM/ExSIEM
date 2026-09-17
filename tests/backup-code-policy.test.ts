/**
 * Org backup-code policy (FEAT-005): an admin can allow/disallow one-time MFA backup
 * (recovery) codes org-wide, and it is enforced at both issuance points.
 *
 * The 2.550.0 audit flagged the Access page's "Allow backup codes" switch as a disabled
 * control advertising a policy that could not be set. It is now a real tenant flag
 * (tenants.allowBackupCodes, default true) surfaced through /api/admin/mfa-policy and
 * enforced: when disabled, MFA enrollment issues NO backup codes and the regenerate
 * endpoint is refused with 403.
 *
 * Source-invariant over schema + routes + UI (the enforcement is DB-backed).
 *
 * Usage: npx tsx tests/backup-code-policy.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const schema = readFileSync(join(ROOT, "shared", "schema.ts"), "utf8");
const routes = readRouteSource();
const ui = readFileSync(join(ROOT, "client", "src", "pages", "roles.tsx"), "utf8");

console.log("Schema carries the tenant flag (default true — allowed unless turned off):");
ok(/allowBackupCodes: boolean\("allow_backup_codes"\)\.default\(true\)/.test(schema),
  "tenants.allowBackupCodes column exists, default true");

console.log("\nmfa-policy API reads + writes the flag (admin-gated):");
ok(/allowBackupCodes: \(tenant as any\)\.allowBackupCodes !== false/.test(routes),
  "GET /api/admin/mfa-policy returns allowBackupCodes (default true)");
ok(/if \(allowBackupCodes !== undefined && typeof allowBackupCodes !== 'boolean'\)/.test(routes),
  "POST validates allowBackupCodes as a boolean");
ok(/if \(allowBackupCodes !== undefined\) policyUpdate\.allowBackupCodes = allowBackupCodes/.test(routes),
  "POST persists allowBackupCodes");
ok(/if \(mfaRequired === undefined && allowBackupCodes === undefined\) return res\.status\(400\)/.test(routes),
  "POST requires at least one of mfaRequired / allowBackupCodes (a backup-code-only save works)");

console.log("\nEnforcement at both issuance points:");
// Regenerate endpoint refuses when disabled.
ok(/allowBackupCodes === false\)\s*\{\s*return res\.status\(403\)[\s\S]{0,120}Backup codes are disabled/.test(routes),
  "POST /api/auth/mfa-backup-codes returns 403 when the org disallows backup codes");
// Enrollment issues none when disabled.
ok(/const plainCodes = backupAllowed[\s\S]{0,120}: \[\]/.test(routes),
  "MFA enrollment issues NO backup codes when the org disallows them");
ok(/if \(enTenant && \(enTenant as any\)\.allowBackupCodes === false\) backupAllowed = false/.test(routes),
  "enrollment reads the tenant policy to decide issuance");

console.log("\nUI switch is wired (no longer a dead disabled control):");
ok(/checked=\{mfaPolicy\?\.allowBackupCodes !== false\} onCheckedChange=\{\(v\) => mfaPolicyMutation\.mutate\(\{ allowBackupCodes: v \}\)\}/.test(ui),
  "the Allow-backup-codes switch is bound to the policy + mutation");
ok(!/data-testid="switch-backup-codes"[^>]*disabled title="Backup-code policy is not yet configurable"/.test(ui),
  "the old 'not yet configurable' disabled switch is gone");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

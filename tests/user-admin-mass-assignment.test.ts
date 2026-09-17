/**
 * User-administration create/update hardening (POST/PATCH /api/users).
 *
 * From the user/tenant-admin audit:
 *
 *  MEDIUM — create-time mass-assignment. `insertUserSchema` is
 *  `createInsertSchema(users).omit({id,createdAt,updatedAt})`, so it still admits
 *  the sensitive server-managed columns: mfaSecret, backupCodes, mfaEnabled,
 *  isActive, loginAttempts, lockedUntil, passwordHash. The old POST handler
 *  parsed the whole body through that schema, letting a tenant admin seed a new
 *  account with an attacker-known mfaSecret/backupCodes, a pre-set lockedUntil,
 *  etc. The create path now parses through an explicit `.strip()` whitelist
 *  (email/firstName/lastName/role only) and re-attaches only the server-forced
 *  tenantId and the server-computed passwordHash.
 *
 *  LOW — a client-supplied `passwordHash` bypassed the 8-char password policy and
 *  hashing. The handler now deletes any client passwordHash before use.
 *
 *  LOW/defense — PATCH role ceiling only special-cased the literal "superadmin".
 *  It now applies a symmetric roleAtLeast(caller, requestedRole) ceiling like POST.
 *
 * Source-invariant: asserts the surviving shape of both handlers in routes.ts.
 *
 * Usage: npx tsx tests/user-admin-mass-assignment.test.ts
 */
import { fileURLToPath } from "url";
import { dirname } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const routes = readRouteSource();

// Isolate the POST /api/users handler.
const postStart = routes.indexOf('app.post("/api/users"');
const postBody = routes.slice(postStart, routes.indexOf("app.get(", postStart));

console.log("POST /api/users — mass-assignment & passwordHash guards:");
ok(postStart !== -1, "POST /api/users handler located");

// The create path must NOT parse the whole body through insertUserSchema anymore.
ok(
  !/insertUserSchema\.safeParse/.test(postBody),
  "no longer parses the full body through insertUserSchema (mass-assignment surface)",
);

// It must use an explicit whitelist create schema (email/firstName/lastName/role)
// with .strip() so sensitive columns are dropped.
ok(
  /_createSchema\s*=\s*z\.object\(\{[\s\S]{0,400}?\}\)\.strip\(\)/.test(postBody),
  "uses an explicit .strip() whitelist create schema",
);

// The whitelist must NOT mention the sensitive columns.
for (const col of ["mfaSecret", "backupCodes", "mfaEnabled", "loginAttempts", "lockedUntil"]) {
  const schemaBlock = postBody.slice(postBody.indexOf("_createSchema"), postBody.indexOf(".strip()") + 8);
  ok(!new RegExp(`\\b${col}\\b`).test(schemaBlock), `create whitelist omits ${col}`);
}

// A client-supplied passwordHash is dropped before use.
ok(
  /delete\s+bodyForSchema\.passwordHash/.test(postBody),
  "client-supplied passwordHash is deleted (server-managed only)",
);

// The strength policy still gates the hash, and the hash is server-computed.
// The inline `length < 8` was replaced by the shared validatePasswordStrength()
// (server/passwordPolicy.ts), which keeps the 8-character minimum and also
// rejects the most-breached passwords — POST /api/users accepted "12345678"
// and "password" before it. Pin the invariant, not the old expression.
ok(
  /computedPasswordHash\s*=\s*await\s+hashPassword/.test(postBody) &&
    /validatePasswordStrength\(/.test(postBody),
  "password is hashed server-side only after the strength policy passes",
);

// tenantId is re-attached server-side (forced), not taken from the whitelist body.
ok(
  /tenantId:\s*effectiveTenantId/.test(postBody),
  "tenantId is re-attached from the server-forced effectiveTenantId",
);

// Role ceiling on create is retained.
ok(
  // (On the EFFECTIVE role — a grant-switched admin is an analyst here.)
  /roleAtLeast\(effectiveRoleFor\(req\),\s*requestedRole/.test(postBody),
  "create still enforces the role ceiling (roleAtLeast)",
);

console.log("\nPATCH /api/users/:id — symmetric role ceiling:");
const patchStart = routes.indexOf('app.patch("/api/users/:id"');
const patchBody = routes.slice(patchStart, routes.indexOf("app.delete(", patchStart));
ok(patchStart !== -1, "PATCH /api/users/:id handler located");

// Superadmin special-case retained.
ok(
  /updateData\.role\s*===\s*'superadmin'\s*&&\s*currentUser\?\.role\s*!==\s*'superadmin'/.test(patchBody),
  "superadmin-grant guard retained",
);

// Plus a general symmetric ceiling.
ok(
  /updateData\.role\s*!==\s*undefined\s*&&\s*!roleAtLeast\(effectiveRoleFor\(req\),\s*updateData\.role/.test(patchBody),
  "PATCH now applies a symmetric roleAtLeast ceiling on the requested role",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

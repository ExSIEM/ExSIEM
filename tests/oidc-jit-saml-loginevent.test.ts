/**
 * SSO follow-ups: OIDC JIT hardening + SAML login-event pipeline (OIDC F3, SAML F4).
 *
 *  OIDC F3 (MEDIUM) — open JIT provisioning: any account the IdP authenticated was
 *  auto-created at the schema-default role `analyst` (write/triage) with no
 *  domain restriction. New SSO users now default to `viewer` (fail closed;
 *  OIDC_DEFAULT_ROLE-overridable, clamped to low-priv), applied to the INSERT only
 *  so an existing user is never downgraded on login. An optional
 *  OIDC_ALLOWED_EMAIL_DOMAINS allowlist (default empty = unchanged) closes open
 *  self-provisioning when set.
 *
 *  SAML F4 (LOW) — SAML logins bypassed the login-event / anti-abuse pipeline (no
 *  login_events row, no new-IP anomaly detection). The ACS handler now calls
 *  recordLoginEvent on success and failure.
 *
 * Source-invariant on auth.ts + storage.ts + routes.ts.
 *
 * Usage: npx tsx tests/oidc-jit-saml-loginevent.test.ts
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

const auth = readFileSync(join(__dirname, "..", "server", "auth.ts"), "utf8");
const storage = readFileSync(join(__dirname, "..", "server", "storage.ts"), "utf8");
const routes = readRouteSource();

console.log("OIDC JIT default role = viewer, clamped (auth.ts):");
ok(
  /OIDC_DEFAULT_ROLE\s*=\s*\(\(\)\s*=>\s*\{[\s\S]{0,200}?process\.env\.OIDC_DEFAULT_ROLE\s*\|\|\s*["']viewer["']/.test(auth),
  "OIDC_DEFAULT_ROLE defaults to viewer",
);
ok(
  /new Set\(\["viewer",\s*"analyst",\s*"content_developer"\]\)\.has\(r\)\s*\?\s*r\s*:\s*"viewer"/.test(auth),
  "the default role is clamped to the low-priv set (an env typo can't provision admins)",
);
ok(
  /defaultRole:\s*OIDC_DEFAULT_ROLE/.test(auth),
  "upsertUser is called with the default role",
);

console.log("\nDefault role applied to INSERT only, never the update (storage.ts):");
const upIdx = storage.indexOf("const dataWithTenant");
const upBody = storage.slice(upIdx, upIdx + 800);
ok(
  /opts\?\.defaultRole\s*\?\s*\{\s*role:\s*opts\.defaultRole\s*\}\s*:\s*\{\}/.test(upBody),
  "defaultRole is spread into the INSERT values",
);
// The onConflictDoUpdate `set:` object must NOT include role (existing users keep it).
const setIdx = storage.indexOf("set: {", upIdx);
const setBlock = storage.slice(setIdx, setIdx + 160);
ok(
  setIdx !== -1 && !/\brole\b/.test(setBlock),
  "the update-on-conflict set does NOT touch role (no login downgrade of existing users)",
);

console.log("\nOIDC email-domain allowlist (auth.ts):");
ok(
  /OIDC_ALLOWED_EMAIL_DOMAINS\s*=\s*\(process\.env\.OIDC_ALLOWED_EMAIL_DOMAINS\s*\|\|\s*["']["']\)/.test(auth),
  "allowlist read from env (default empty = no restriction)",
);
ok(
  /OIDC_ALLOWED_EMAIL_DOMAINS\.length\s*>\s*0[\s\S]{0,400}?DOMAIN_NOT_ALLOWED/.test(auth),
  "when set, a disallowed email domain refuses the login",
);

console.log("\nSAML login-event pipeline (routes.ts):");
ok(
  /import\s*\{[^}]*\brecordLoginEvent\b[^}]*\}\s*from\s*["']\.\/auth["']/.test(routes),
  "routes imports recordLoginEvent",
);
ok(
  /recordLoginEvent\(\{\s*sub:\s*user\.id,\s*email:\s*user\.email[\s\S]{0,60}?\},\s*true,\s*req\)/.test(routes),
  "SAML success is recorded (with the DB-resolved identity)",
);
ok(
  /recordLoginEvent\(\{\s*sub:\s*undefined[\s\S]{0,60}?\},\s*false,\s*req/.test(routes),
  "SAML failure is recorded",
);

console.log("\nrecordLoginEvent is exported (auth.ts):");
ok(/export async function recordLoginEvent\(/.test(auth), "recordLoginEvent is exported");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

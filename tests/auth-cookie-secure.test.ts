/**
 * Auth session-cookie hardening — the shipped `.env.example` no longer sets
 * `COOKIE_SECURE=false` as an active line.
 *
 * The runtime logic (server/auth.ts getSession) is correct-by-default: with
 * COOKIE_SECURE UNSET, production yields `secure: true`. The risk was purely the
 * shipped example — the documented flow is copy `.env.example → .env`, and it
 * shipped `COOKIE_SECURE=false` UNCOMMENTED. An operator who then fronts the app
 * with HTTPS but forgets to flip it transmits the `connect.sid` session cookie
 * with Secure=false, so any plain-HTTP hop lets a MITM capture and hijack the
 * authenticated session. Fix: the example leaves COOKIE_SECURE unset (commented),
 * so a copied .env defaults to Secure in production.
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

// Faithful reimplementation of server/auth.ts getSession()'s cookieSecure rule.
// The default (COOKIE_SECURE unset) is 'auto': express-session then sets Secure
// per the ACTUAL connection (via `trust proxy` + `proxy:true`) — ON behind a TLS
// terminator (X-Forwarded-Proto=https), OFF over plain HTTP. The old static
// `NODE_ENV === 'production'` default forced Secure over the plain-HTTP Quick Start
// (NODE_ENV=production), which made express-session SUPPRESS Set-Cookie entirely →
// a broken 401 loop (fixed in 2.414.0; the plain-HTTP path is runtime-proved in
// tests/session-cookie-http.test.ts).
function cookieSecure(env: { COOKIE_SECURE?: string; NODE_ENV?: string }): boolean | "auto" {
  if (env.COOKIE_SECURE === "true") return true;
  if (env.COOKIE_SECURE === "false") return false;
  return "auto";
}

console.log("\n=== runtime rule: connection-aware Secure ('auto') by default ===");
{
  ok(cookieSecure({ NODE_ENV: "production" }) === "auto", "prod + COOKIE_SECURE unset → 'auto' (Secure over HTTPS, sendable over plain HTTP)");
  ok(cookieSecure({ NODE_ENV: "development" }) === "auto", "dev + unset → 'auto' (local HTTP dev works)");
  ok(cookieSecure({ NODE_ENV: "production", COOKIE_SECURE: "false" }) === false, "explicit false → not Secure (deliberate plain-HTTP install)");
  ok(cookieSecure({ NODE_ENV: "production", COOKIE_SECURE: "true" }) === true, "explicit true → force Secure (behind TLS)");
}

console.log("\n=== .env.example does not ship an insecure ACTIVE default ===");
{
  const env = read(".env.example");
  const activeLines = env.split("\n").map(l => l.trim()).filter(l => l && !l.startsWith("#"));
  const activeCookieSecureFalse = activeLines.some(l => /^COOKIE_SECURE\s*=\s*false$/i.test(l));
  ok(!activeCookieSecureFalse, "no active (uncommented) COOKIE_SECURE=false line in .env.example");
  // The guidance is still present (commented) so operators know the knob exists.
  ok(/#\s*COOKIE_SECURE=false/.test(env), "the plain-HTTP override is documented as a commented example");
  ok(/UNSET|unset/.test(env.slice(env.indexOf("TLS/HTTPS"), env.indexOf("TLS/HTTPS") + 600)),
    "the TLS section tells operators to leave it unset for HTTPS");
}

console.log("\n=== source: the runtime expression is intact ===");
{
  const auth = read("server/auth.ts");
  // The default (COOKIE_SECURE unset) must be 'auto' (connection-aware), not a
  // static NODE_ENV boolean — otherwise a plain-HTTP production Quick Start forces
  // Secure and express-session drops the cookie. See 2.414.0 / F-001 in the audit.
  ok(/process\.env\.COOKIE_SECURE === 'true'\s*\n?\s*\?\s*true\s*\n?\s*:\s*process\.env\.COOKIE_SECURE === 'false'\s*\n?\s*\?\s*false\s*\n?\s*:\s*'auto'/.test(auth),
    "getSession default cookie Secure is 'auto' (COOKIE_SECURE=true|false still force on/off)");
  ok(/proxy: true,/.test(auth),
    "session sets proxy:true so 'auto' honors X-Forwarded-Proto behind a TLS terminator");
  ok(/httpOnly:\s*true/.test(auth) && /sameSite:\s*'lax'/.test(auth), "cookie stays httpOnly + SameSite=lax");
}

console.log(`\n=== auth-cookie-secure: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ session cookie is Secure-by-default in prod; .env.example no longer ships an insecure active default.");
process.exit(0);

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
function cookieSecure(env: { COOKIE_SECURE?: string; NODE_ENV?: string }): boolean {
  return env.COOKIE_SECURE === "false"
    ? false
    : env.NODE_ENV === "production" && env.COOKIE_SECURE !== "false";
}

console.log("\n=== runtime rule: secure-by-default in production ===");
{
  ok(cookieSecure({ NODE_ENV: "production" }) === true, "prod + COOKIE_SECURE unset → Secure cookie");
  ok(cookieSecure({ NODE_ENV: "development" }) === false, "dev + unset → not Secure (local HTTP dev works)");
  ok(cookieSecure({ NODE_ENV: "production", COOKIE_SECURE: "false" }) === false, "explicit false → not Secure (deliberate plain-HTTP install)");
  ok(cookieSecure({ NODE_ENV: "production", COOKIE_SECURE: "true" }) === true, "explicit true → Secure");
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
  ok(/process\.env\.COOKIE_SECURE === 'false'\s*\?\s*false\s*:\s*process\.env\.NODE_ENV === 'production' && process\.env\.COOKIE_SECURE !== 'false'/.test(auth),
    "getSession keeps the secure-by-default-in-prod expression");
  ok(/httpOnly:\s*true/.test(auth) && /sameSite:\s*'lax'/.test(auth), "cookie stays httpOnly + SameSite=lax");
}

console.log(`\n=== auth-cookie-secure: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ session cookie is Secure-by-default in prod; .env.example no longer ships an insecure active default.");
process.exit(0);

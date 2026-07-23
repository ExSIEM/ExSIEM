/**
 * Session hardening — cookie Secure knob + SESSION_SECRET strength gate.
 *
 * From the session/cookie/CSRF/CORS audit (the stack was otherwise found well
 * hardened — fixation, revocation, CORS reflection, httpOnly all already closed):
 *
 *  MEDIUM/LOW — the session cookie's `Secure` flag was contingent on
 *  NODE_ENV==='production'; a prod deploy that forgets NODE_ENV serves the cookie
 *  without Secure (MITM/downgrade capture). Fix: an explicit `COOKIE_SECURE=true`
 *  forces Secure ON in any env, and a loud boot warning fires whenever the cookie
 *  will be served without Secure. Dev default (off in non-prod) is preserved.
 *
 *  LOW — the SESSION_SECRET boot gate accepted a 16-char / repeated-character /
 *  placeholder secret. This value signs both the session cookie and the WebSocket
 *  auth HMAC. Fix: reject the documented placeholder and low-distinct-character
 *  strings outright, and warn below the recommended 32-char floor.
 *
 * Source-invariant on server/auth.ts.
 *
 * Usage: npx tsx tests/session-cookie-secret-hardening.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const auth = readFileSync(join(__dirname, "..", "server", "auth.ts"), "utf8");

console.log("Cookie Secure flag (auth.ts):");

// getSession must honor an explicit COOKIE_SECURE=true force-on in any env.
const getSessIdx = auth.indexOf("export function getSession");
const getSessBody = auth.slice(getSessIdx, getSessIdx + 3000);
ok(
  /COOKIE_SECURE\s*===\s*['"]true['"]\s*\?\s*true/.test(getSessBody),
  "COOKIE_SECURE=true forces Secure ON regardless of NODE_ENV",
);
ok(
  /COOKIE_SECURE\s*===\s*['"]false['"]/.test(getSessBody),
  "COOKIE_SECURE=false still forces Secure OFF (plain-HTTP installs)",
);
ok(
  /NODE_ENV\s*===\s*['"]production['"]/.test(getSessBody),
  "default remains Secure ON in production",
);
ok(
  // The cookie can be served without Secure only in the undetermined ('auto')
  // case; that is exactly when the boot warning fires.
  /cookieSecure\s*===\s*['"]auto['"]\s*\)[\s\S]{0,200}?authLog\.warn/.test(getSessBody),
  "a boot warning fires when the cookie may be served without Secure ('auto')",
);
ok(
  /secure:\s*cookieSecure/.test(getSessBody),
  "the computed cookieSecure is applied to the cookie",
);

console.log("\nSESSION_SECRET strength gate (auth.ts):");

// The hard length floor is retained.
ok(
  /SESSION_SECRET[\s\S]{0,120}?length\s*<\s*16/.test(auth),
  "still hard-fails on a missing or <16-char secret",
);
// Placeholder + low-entropy rejection.
ok(
  /YOUR_SUPER_SECURE_SESSION_SECRET_HERE/.test(auth),
  "rejects the documented placeholder secret",
);
ok(
  /new Set\(secret\)\.size/.test(auth) && /distinct\s*<\s*8/.test(auth),
  "rejects low-distinct-character (repeated) secrets",
);
// Sub-32 warning (not a hard fail, to avoid breaking existing deploys).
ok(
  /secret\.length\s*<\s*32[\s\S]{0,160}?authLog\.warn/.test(auth),
  "warns (does not hard-fail) below the recommended 32-char floor",
);

// Behavioral: a low-entropy 16-char secret must throw at module load.
console.log("\nBehavioral: low-entropy secret is refused at load:");
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
async function expectThrow(secret: string, label: string) {
  process.env.SESSION_SECRET = secret;
  try {
    // Fresh module each time via cache-busting query.
    await import(`../server/auth.ts?secret=${encodeURIComponent(label)}`);
    ok(false, `throws on ${label}`);
  } catch (e: any) {
    ok(/SESSION_SECRET/.test(e?.message ?? String(e)), `throws on ${label}`);
  }
}
await expectThrow("aaaaaaaaaaaaaaaa", "16x repeated char");
await expectThrow("YOUR_SUPER_SECURE_SESSION_SECRET_HERE", "documented placeholder");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

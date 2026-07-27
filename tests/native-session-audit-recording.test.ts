/**
 * Native login must record a session_audit row (so the max-concurrent cap applies and
 * the session is visible/revocable) — parity with the OIDC callback.
 *
 * The tenant session policy's max-concurrent-sessions cap, the admin "active sessions"
 * list, and the bulk-revoke endpoint all key off the session_audit table, populated by
 * recordSessionCreation. That was ONLY called from the OIDC callback (auth.ts) — never
 * from native username/password login or MFA-verify in localAuth.ts. Since OIDC is gated
 * behind OIDC_DOMAINS, on the default (native-auth) install EVERY session was absent from
 * session_audit: the max-concurrent cap was inert (getActiveSessions returned nothing to
 * revoke), and native sessions were invisible in the admin session list and could not be
 * bulk-revoked.
 *
 * The fix exports recordSessionCreation and calls it (via a recordNativeSession helper
 * that dynamic-imports it, avoiding the auth<->localAuth cycle) on all three native
 * session-establishment points: register-login, password login, and MFA-verify success.
 * The partial "MFA still required" response must NOT record a session (not fully authed).
 *
 * Source-invariant over auth.ts + localAuth.ts.
 *
 * Usage: npx tsx tests/native-session-audit-recording.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const auth = readFileSync(join(ROOT, "server", "auth.ts"), "utf8");
const local = readFileSync(join(ROOT, "server", "localAuth.ts"), "utf8");

console.log("recordSessionCreation is shared, not OIDC-only:");
ok(/export async function recordSessionCreation\(sessionId: string, userId: string, tenantId: string/.test(auth),
  "recordSessionCreation is exported from auth.ts");

console.log("\nlocalAuth records native sessions via the cycle-safe helper:");
ok(/async function recordNativeSession\(req: Request, user: any\)/.test(local),
  "localAuth defines a recordNativeSession helper");
ok(/const \{ recordSessionCreation \} = await import\('\.\/auth'\)/.test(local),
  "the helper dynamic-imports recordSessionCreation (avoids the auth<->localAuth cycle)");
ok(/recordSessionCreation\(req\.sessionID, user\.id, \(user as any\)\.tenantId \|\| "", req\)/.test(local),
  "the helper records the current session for the user + tenant");

console.log("\nAll three native full-auth paths record a session:");
const calls = (local.match(/await recordNativeSession\(req, user\)/g) || []).length;
ok(calls === 3, `recordNativeSession is called on all three full-auth paths (register / login / MFA-verify) — found ${calls}`);

// The partial "MFA required" branch (session saved but user not fully authenticated)
// must NOT record a full session.
const mfaRequiredIdx = local.indexOf("mfaRequired: true");
const around = local.slice(Math.max(0, mfaRequiredIdx - 400), mfaRequiredIdx + 100);
ok(mfaRequiredIdx !== -1 && !/recordNativeSession/.test(around),
  "the partial 'MFA required' response does NOT record a session (not fully authenticated)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

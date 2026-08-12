/**
 * A fresh install must be able to reach first-admin registration.
 *
 * The sign-in page shows the registration form only when
 * GET /api/auth/setup-status answers { firstInstall: true }. Three things
 * conspired to make a clean install unable to get there:
 *
 *  1. isFirstInstall() answered `false` on ANY error — `catch { return false }`.
 *     But `false` means "an admin already exists". A failure to READ the users
 *     table (migrations not applied, database unreachable) is not evidence
 *     about how many users exist, and answering it that way presented a brand
 *     new install with a sign-in form it could never satisfy, with nothing
 *     logged to say why.
 *  2. The page requested setup-status with retry:false. On a fresh install the
 *     backend is still seeding rules for the first half-minute, so that one
 *     request failed, the page settled on the sign-in form, and stayed there
 *     until reloaded by hand — reported from the field as the registration
 *     page "finally showed up but took a while".
 *  3. Nothing rendered when the check failed, so the screen looked like a
 *     normal login, and entering credentials produced "Invalid email or
 *     password" for an account that did not exist yet.
 *
 * Usage: npx tsx tests/first-install-registration.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const AUTH  = readFileSync(join(__dirname, "../server/localAuth.ts"), "utf8");
const LOGIN = readFileSync(join(__dirname, "../client/src/pages/login.tsx"), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nFirst-install registration\n");

const fn = AUTH.slice(AUTH.indexOf("export async function isFirstInstall"),
                      AUTH.indexOf("export function setupLocalAuth"));
ok(!/catch\s*\{\s*return false;\s*\}/.test(fn),
   "isFirstInstall no longer answers 'an admin exists' when it simply could not look");
ok(/throw err;/.test(fn),
   "the failure propagates so the endpoint can report it");
ok(/authLog\.error\(/.test(fn) && /Registration state is UNKNOWN/.test(fn),
   "and it is logged with the consequence named, not just the exception");

ok(/setupStateUnknown: true/.test(AUTH),
   "setup-status marks an indeterminate result explicitly");
ok(/cannot offer first-admin registration/.test(AUTH),
   "its log line says what the operator will see, not only what threw");

ok(/isError: setupCheckFailed/.test(LOGIN),
   "the login page observes the failure state");
ok(/retry: 6/.test(LOGIN) && /retryDelay/.test(LOGIN),
   "it retries with backoff, so the form appears by itself once the server is ready");
ok(!/queryKey: \["\/api\/auth\/setup-status"\],\s*retry: false/.test(LOGIN),
   "the single-shot retry:false that stranded the page is gone");
ok(/setupCheckFailed && \(/.test(LOGIN) && /Still starting up/.test(LOGIN),
   "and while it is unresolved the page says so instead of posing as a usable login");

console.log(`\n  ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);

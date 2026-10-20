/** ExSIEM — release regression test. */
/**
 * A throttled sign-in says when to try again.
 *
 * server/security.ts's authLimiter allows five attempts per fifteen minutes and
 * answers the sixth with 429, standard RateLimit-* headers and a body of
 * `{ error: "Too many authentication attempts, …" }`. The login page read
 * `json.message` — absent on that body — and showed "Login failed", which
 * reads as a wrong password: the one failure retyping cannot fix, presented as
 * the one it can. The 2.1388.0 assessment asked for the retry time to be
 * shown. client/src/lib/loginFailure.ts is pure and is exercised here; the
 * three fetch sites in login.tsx are pinned to use it.
 *
 * Run: npx tsx tests/a-throttled-login-says-when-to-retry.test.ts   (no database)
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { loginFailureMessage, retryAfterSeconds, describeWait } from "../client/src/lib/loginFailure";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
}
const H = (h: Record<string, string>) => ({ get: (n: string) => h[n] ?? h[n.toLowerCase()] ?? null });
const limiterBody = { error: "Too many authentication attempts, please try again later" };

console.log("\n── a 429 says when to retry ──");
ok(loginFailureMessage(429, H({ "Retry-After": "600" }), limiterBody) === "Too many sign-in attempts. Try again in about 10 minutes.", "Retry-After in seconds → minutes");
ok(loginFailureMessage(429, H({ "Retry-After": "45" }), limiterBody) === "Too many sign-in attempts. Try again in 45 seconds.", "under 90 seconds is said in seconds");
ok(loginFailureMessage(429, H({ "RateLimit-Reset": "120" }), limiterBody) === "Too many sign-in attempts. Try again in about 2 minutes.", "RateLimit-Reset (express-rate-limit's standard header) is read when Retry-After is absent");
ok(loginFailureMessage(429, H({}), limiterBody) === "Too many sign-in attempts. Try again in about 15 minutes.", "no header at all → the limiter's window, named, never 'Login failed'");
const now = Date.parse("2026-10-18T12:00:00Z");
ok(retryAfterSeconds(H({ "Retry-After": "Sat, 18 Oct 2026 12:03:00 GMT" }), now) === 180, "an HTTP-date Retry-After is converted relative to now");
ok(retryAfterSeconds(H({ "Retry-After": "soon" }), now) === null && retryAfterSeconds(H({ "RateLimit-Reset": "x" }), now) === null, "garbage in either header is ignored, not NaN");
ok(describeWait(0) === "1 second" && describeWait(1) === "1 second" && describeWait(89) === "89 seconds" && describeWait(90) === "about 2 minutes" && describeWait(60 * 15) === "about 15 minutes", "describeWait wording");

console.log("\n── every other failure keeps its own message ──");
ok(loginFailureMessage(401, H({}), { message: "Invalid email or password" }) === "Invalid email or password", "a 401's message is shown as before");
ok(loginFailureMessage(403, H({}), { error: "Account locked" }) === "Account locked", "a body with only `error` is shown too (the limiter's shape, and others)");
ok(loginFailureMessage(500, H({}), {}) === "Login failed" && loginFailureMessage(500, H({}), null, "Verification failed") === "Verification failed", "no usable body → the caller's fallback");
ok(loginFailureMessage(400, H({}), { message: "" , error: "x" }) === "x", "an empty message falls through to error");

console.log("\n── login.tsx uses it at every fetch, and the limiter still sends the headers ──");
const login = readFileSync(join(process.cwd(), "client/src/pages/login.tsx"), "utf8");
ok((login.match(/throw new Error\(loginFailureMessage\(res\.status, res\.headers, json, "(Login|Registration|Verification) failed"\)\)/g) ?? []).length === 3, "login, registration and MFA verification all go through loginFailureMessage");
ok(!/json\.message \|\| "/.test(login), "no fetch site reads json.message alone any more");
const security = readFileSync(join(process.cwd(), "server/security.ts"), "utf8");
const limiter = security.match(/export const authLimiter = rateLimit\(\{[\s\S]*?\n\}\);/)?.[0] ?? "";
ok(/standardHeaders: true/.test(limiter) && /max: 5,/.test(limiter) && /windowMs: 15 \* 60 \* 1000/.test(limiter), "authLimiter: five per fifteen minutes with the standard RateLimit-* headers the page reads");
ok(readFileSync(join(process.cwd(), ".github/workflows/ci.yml"), "utf8").includes("tests/a-throttled-login-says-when-to-retry.test.ts"), "wired into ci.yml");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  A throttled sign-in says when to retry: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { for (const f of fails) console.log("  - " + f); process.exit(1); }

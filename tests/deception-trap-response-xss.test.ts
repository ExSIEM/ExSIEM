/**
 * Deception honeypot responses must not become a stored-XSS surface on the
 * shared product origin (adversarial audit: HIGH) — AND must not be
 * distinguishable from any other response on that origin.
 *
 * A tenant admin fully controls a honeypot's `responseTemplate`
 * (`{ content, contentType }`), and the dispatcher serves on the shared origin,
 * same-origin with the SPA and every tenant's session cookies. Originally
 * `sendTrapResponse` set Content-Type from that input and sent `content`
 * verbatim, so `contentType:"text/html"` + `content:"<script>…</script>"`
 * executed tenant-authored JS in the real origin.
 *
 * That was first fixed at RESPONSE time: a strict `sandbox` CSP plus
 * `Referrer-Policy: no-referrer`, overwriting the global headers. It made the
 * decoy inert — and made every trap trivially fingerprintable. `curl -I` any
 * path and the CSP told you whether it was a canary. A decoy exists to be
 * mistaken for the real thing: an attacker who identifies the fake admin login
 * will not submit credentials to it, and can map every trap in the deployment.
 *
 * So the protection moved to WRITE time. Content types are split by capability:
 *
 *   - INERT (text/plain, application/json, text/csv) cannot execute under the
 *     globally-set `nosniff`. Any tenant admin may author them.
 *   - ACTIVE (text/html, application/xml, text/xml) can. These require a
 *     SUPERADMIN author, recorded server-side as `activeContentApproved`.
 *
 * A superadmin already controls the whole deployment, so authoring script for
 * the shared origin is not an escalation for them; it is for a tenant admin.
 * The response itself now carries nothing that distinguishes it from any other
 * route — it inherits the same global `securityHeaders`.
 *
 * Source-invariant (module is DB-bound; sendTrapResponse is not exported).
 * Usage: npx tsx tests/deception-trap-response-xss.test.ts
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

const src = readFileSync(join(__dirname, "..", "server", "deceptionEngine.ts"), "utf8");
const routes = readFileSync(join(__dirname, "..", "server", "deceptionRoutes.ts"), "utf8");
const hardening = readFileSync(join(__dirname, "..", "server", "securityHardening.ts"), "utf8");
const fn = src.slice(src.indexOf("function sendTrapResponse"),
                     src.indexOf("function handleTrapTriggered"));

console.log("\n=== a trap response is indistinguishable from any other response ===");
ok(fn.length > 0, "sendTrapResponse is present");
ok(!/applyTrapSecurityHeaders/.test(src),
  "the trap-only header block is gone — it was a one-request fingerprint for every canary");
ok(!/setHeader\(\s*["']Content-Security-Policy["']/.test(src),
  "sendTrapResponse sets NO Content-Security-Policy of its own");
ok(!/setHeader\(\s*["']Referrer-Policy["']/.test(src),
  "…and no Referrer-Policy of its own (the old `no-referrer` differed from the global)");
ok(!/sandbox/.test(fn), "…and no sandbox directive");
// The global middleware still covers the trap: it is registered on the app
// before the dispatcher, so a trap gets exactly the same headers as /login.
ok(/res\.setHeader\("X-Content-Type-Options", "nosniff"\)/.test(hardening),
  "the GLOBAL securityHeaders still sets nosniff, which is what keeps an inert type inert");
ok(/res\.setHeader\(\s*\n?\s*"Content-Security-Policy",/.test(hardening),
  "…and the global CSP, which a trap now inherits unmodified");

console.log("\n=== content types are split by whether they can execute ===");
const resolver = src.slice(src.indexOf("const INERT_TRAP_CONTENT_TYPES"),
                           src.indexOf("function sendTrapResponse"));
ok(/const INERT_TRAP_CONTENT_TYPES = new Set\(\[\s*"text\/plain", "application\/json", "text\/csv",/.test(src),
  "the inert set is text/plain, application/json, text/csv");
ok(/ACTIVE_TRAP_CONTENT_TYPES = new Set\(\[\s*"text\/html", "application\/xml", "text\/xml",/.test(src),
  "the active set is text/html and the XML types (an <?xml-stylesheet?> PI is a script route)");
ok(!/["']application\/javascript["']/.test(resolver) && !/["']image\/svg\+xml["']/.test(resolver),
  "neither set contains application/javascript or image/svg+xml");
ok(/if \(INERT_TRAP_CONTENT_TYPES\.has\(base\)\) return base;/.test(resolver),
  "an inert type is served as declared");
ok(/if \(ACTIVE_TRAP_CONTENT_TYPES\.has\(base\) && activeApproved\) return base;/.test(resolver),
  "an active type is served ONLY on a row a superadmin approved");
ok(/return "text\/plain";/.test(resolver),
  "everything else — including an unapproved active type — is coerced to text/plain");
ok(/resolveTrapContentType\(tpl\.contentType,\s*\n?\s*honeypot\.activeContentApproved === true\)/.test(fn),
  "the approval is read from the ROW, not from the template");
ok(!/setHeader\(\s*["']Content-Type["']\s*,\s*tpl\.contentType/.test(fn),
  "Content-Type is never taken verbatim from the template");

console.log("\n=== approval is granted server-side, by role, at write time ===");
ok(/function authorizeTrapBody\(/.test(routes), "the routes authorize the body before persisting it");
{
  const auth = routes.slice(routes.indexOf("function authorizeTrapBody("),
                            routes.indexOf("// ── Token generators"));
  ok(/const role = \(req as any\)\.user\?\.role;/.test(auth) && /role !== "superadmin"/.test(auth),
    "…on the SERVER-side session role, not anything in the request body");
  ok(/if \(!trapContentTypeIsActive\(contentType\)\) return \{ ok: true, activeContentApproved: false \}/.test(auth),
    "an inert body is allowed for any admin, and is never marked approved");
  ok(/catch \{[\s\S]{0,200}return \{ ok: true, activeContentApproved: false \}/.test(auth),
    "an unparseable template cannot smuggle approval (it serves the generic fallback)");
}
ok(/const auth = authorizeTrapBody\(req, body\.responseTemplate\);[\s\S]{0,120}res\.status\(403\)/.test(routes),
  "POST refuses a script-capable body from a non-superadmin with 403");
ok(/activeContentApproved: auth\.activeContentApproved,/.test(routes),
  "…and persists only the flag the authorizer returned");
ok(/if \(body\.responseTemplate !== undefined\) \{[\s\S]{0,300}approvalUpdate = \{ activeContentApproved: auth\.activeContentApproved \};/.test(routes),
  "PATCH re-authorizes when it rewrites the body");
ok(/let approvalUpdate: \{ activeContentApproved: boolean \} \| Record<string, never> = \{\};/.test(routes),
  "…and leaves the column untouched otherwise, so flipping isActive neither grants nor strips approval");
ok(!/activeContentApproved: z\./.test(routes),
  "the flag is NOT part of either request schema — it can never arrive from the client");

console.log("\n=== the column itself defaults closed ===");
ok(/activeContentApproved: boolean\("active_content_approved"\)\.notNull\(\)\.default\(false\)/.test(src),
  "the column defaults to false");
ok(/ALTER TABLE honeypots ADD COLUMN IF NOT EXISTS active_content_approved BOOLEAN NOT NULL DEFAULT FALSE/.test(src),
  "an existing deployment gets it added, defaulting false — a pre-existing tenant HTML decoy degrades to text/plain rather than gaining script on the shared origin");
ok(/activeContentApproved: data\.activeContentApproved === true,/.test(src),
  "createHoneypot writes the flag explicitly, so an omitted value is false rather than undefined");
ok(/activeContentApproved: trapContentTypeIsActive\(/.test(src),
  "the platform's own built-in traps (the text/html fake admin login) are approved by the seeder");

console.log("\n=== unchanged protections ===");
ok(/MAX_TRAP_BODY_BYTES/.test(fn) && /Buffer\.byteLength\(body/.test(fn),
  "trap body is still capped at MAX_TRAP_BODY_BYTES");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

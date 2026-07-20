/**
 * Deception honeypot responses must not become a stored-XSS surface on the
 * shared product origin (adversarial audit: HIGH).
 *
 * A tenant admin fully controls a honeypot's `responseTemplate`
 * (`{ content, contentType }`). The honeypot dispatcher is mounted BEFORE helmet
 * and serves on the shared origin, same-origin with the SPA and every tenant's
 * session cookies. Previously `sendTrapResponse` set Content-Type from the
 * attacker-supplied `contentType` and sent `content` verbatim with no CSP and no
 * nosniff — so `contentType:"text/html"` + `content:"<script>…</script>"` executed
 * attacker JS in the real origin (cross-tenant phishing / credential theft).
 *
 * Fix (defense-in-depth, all set in sendTrapResponse so it doesn't depend on
 * middleware ordering): a content-type allowlist (unknown → text/plain), a strict
 * CSP with `sandbox` (opaque origin, scripts/forms/same-origin disabled), nosniff,
 * X-Frame-Options DENY, and a body size cap. text/html stays allowed because a
 * fake login/admin page is a legitimate high-value decoy — but sandbox+CSP make it
 * inert.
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
const fn = src.slice(src.indexOf("function sendTrapResponse"),
                     src.indexOf("function handleTrapTriggered"));

console.log("\n=== sendTrapResponse hardening ===");
ok(fn.length > 0, "sendTrapResponse is present");

// 1) Security headers are applied on the trap response.
ok(/applyTrapSecurityHeaders\(res\)/.test(fn),
  "applyTrapSecurityHeaders(res) is called in sendTrapResponse");
const hdr = src.slice(src.indexOf("function applyTrapSecurityHeaders"),
                      src.indexOf("function sendTrapResponse"));
ok(/Content-Security-Policy/.test(hdr) && /sandbox/.test(hdr),
  "a CSP with sandbox is set (opaque origin — scripts/forms/same-origin disabled)");
ok(/default-src 'none'/.test(hdr), "CSP is default-src 'none'");
ok(/X-Content-Type-Options["']\s*,\s*["']nosniff/.test(hdr),
  "X-Content-Type-Options: nosniff is set (text/plain can't be sniffed as HTML)");
ok(/X-Frame-Options["']\s*,\s*["']DENY/.test(hdr),
  "X-Frame-Options: DENY is set");

// 2) Content-Type is NOT taken verbatim from the attacker template.
ok(!/setHeader\(\s*["']Content-Type["']\s*,\s*tpl\.contentType/.test(fn),
  "Content-Type is no longer set verbatim from tpl.contentType");
ok(/resolveTrapContentType\(tpl\.contentType\)/.test(fn),
  "Content-Type goes through resolveTrapContentType (allowlist)");

// 3) The allowlist coerces unknown types to text/plain and does not include
//    script-executable types like application/javascript or image/svg+xml.
const resolver = src.slice(src.indexOf("const SAFE_TRAP_CONTENT_TYPES"),
                           src.indexOf("function applyTrapSecurityHeaders"));
ok(/return SAFE_TRAP_CONTENT_TYPES\.has\(base\)\s*\?\s*base\s*:\s*["']text\/plain["']/.test(resolver),
  "unknown content types are coerced to text/plain");
ok(!/["']application\/javascript["']/.test(resolver) && !/["']image\/svg\+xml["']/.test(resolver),
  "the allowlist excludes application/javascript and image/svg+xml");

// 4) Body size is capped.
ok(/MAX_TRAP_BODY_BYTES/.test(fn) && /Buffer\.byteLength\(body/.test(fn),
  "trap body is capped at MAX_TRAP_BODY_BYTES");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

/**
 * AI-model endpoint SSRF: the DNS-resolving guard must not be bypassable by a
 * request-supplied modelType.
 *
 * Creating/patching/testing an AI model runs two SSRF checks on the endpoint: a
 * literal check (isAllowedFetchUrl → isPrivateHost, blocks private-IP literals)
 * and a DNS-resolving check (isPublicFetchUrlSafe, catches a hostname that
 * resolves to an internal/metadata IP). The resolving check USED to be skipped
 * whenever `LOCAL_AI_MODEL_TYPES.has(modelType)` — but modelType is attacker-
 * supplied, so declaring modelType:"ollama" with an endpoint hostname that
 * resolves to 169.254.169.254 skipped the only check that resolves DNS, and the
 * model /test returned the internal response — an SSRF read-oracle across the
 * tenant→infra boundary.
 *
 * The resolving check is now gated on the endpoint being a loopback LITERAL
 * (isLoopbackEndpoint), not on modelType, so a hostname is always resolved and
 * re-checked regardless of the declared type. Legit local runtimes on 127.x /
 * localhost still pass. Source-invariant (routes.ts is too large to import in
 * isolation). Usage: npx tsx tests/ai-model-ssrf.test.ts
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

const src = readFileSync(join(__dirname, "..", "server", "routes.ts"), "utf8");

console.log("\n=== the DNS re-check is gated on a loopback literal, not the modelType ===");
// The three AI-model endpoint SSRF sites (test / create / patch) must resolve DNS
// for every non-loopback endpoint.
const loopbackGates = (src.match(/!isLoopbackEndpoint\([^)]*\)\s*&&\s*\n?\s*!\(await isPublicFetchUrlSafe\(/g) || []).length;
ok(loopbackGates >= 3, `all 3 AI-model endpoint DNS re-checks gate on !isLoopbackEndpoint(...) before isPublicFetchUrlSafe (found ${loopbackGates})`);

// The bypass MUST be gone: no isPublicFetchUrlSafe call may be gated on a
// modelType membership test.
ok(!/LOCAL_AI_MODEL_TYPES\.has\([^)]*\)\s*&&\s*\n?\s*!\(await isPublicFetchUrlSafe\(/.test(src),
  "no DNS-resolving SSRF check is gated on LOCAL_AI_MODEL_TYPES.has(modelType) (the attacker-controlled bypass is removed)");

console.log("\n=== isLoopbackEndpoint only permits loopback literals ===");
const fnMatch = src.match(/function isLoopbackEndpoint\([\s\S]*?\n\}/);
ok(!!fnMatch, "isLoopbackEndpoint helper exists");
const fn = fnMatch ? fnMatch[0] : "";
ok(/127\\?\./.test(fn) && /localhost/.test(fn) && /::1/.test(fn),
  "it recognizes 127.x / localhost / ::1 (the legitimate local-runtime hosts)");
// It must NOT hand back a broad allow — no RFC1918 / metadata / general private ranges.
ok(!/169\.254|192\.168|10\.|172\.|isPrivateHost|return true;\s*\}\s*$/.test(fn.replace(/isLoopback|loopback/gi, "")),
  "it does not broadly allow private/RFC1918/metadata ranges");

console.log("\n=== the literal guard still blocks private hosts even for local model types ===");
// isAllowedFetchUrl must still reject private-IP literals (defense in depth) — a
// local modelType only exempts a loopback literal, everything else → !isPrivateHost.
const allow = src.slice(src.indexOf("function isAllowedFetchUrl"), src.indexOf("function isLoopbackEndpoint"));
ok(/isLocalModelType/.test(allow) && /return !isPrivateHost\(/.test(allow),
  "isAllowedFetchUrl still routes non-loopback hosts through !isPrivateHost even for local model types");

console.log(`\n=== ai-model-ssrf: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); process.exit(1); }
console.log("AI-model endpoint SSRF: a declared local modelType can no longer skip the DNS-resolving guard.");
process.exit(0);

/**
 * Cloud-side SSRF TOCTOU: migrate raw-fetch probes to guardedFetch (cloud-metadata
 * audit F1–F4).
 *
 * These outbound test/import probes used the legacy "pre-flight check + raw
 * fetch()" pattern. The pre-flight check resolves DNS, then the raw fetch
 * re-resolves independently at connect — a DNS-rebinding window to loopback /
 * metadata. The CSV-import path was worse: it used only the LITERAL-hostname
 * `isAllowedFetchUrl`, so a hostname with an A record pointing at an internal IP
 * was a direct SSRF (no rebinding needed). guardedFetch pins the connect-time
 * resolved IP (checked IP == connected IP) and refuses redirects.
 *
 *   F1 CSV import (routes.ts processCsvImport)
 *   F2 aiService custom-endpoint inference
 *   F3 testAiModel custom endpoint
 *   F4 Okta / Duo MFA test
 *
 * Source-invariant.
 *
 * Usage: npx tsx tests/ssrf-toctou-guardedfetch.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts): the code this file pins
// moved into a split module and a read of routes.ts alone could not see it.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const routes = readRouteSource();
const aiService = readFileSync(join(__dirname, "..", "server", "aiService.ts"), "utf8");

console.log("routes.ts imports guardedFetch:");
ok(/import\s*\{[^}]*\bguardedFetch\b[^}]*\}\s*from\s*['"]\.\/lib\/ssrfGuard['"]/.test(routes), "guardedFetch imported");

console.log("\nF1 — CSV import resolves-and-pins (no literal-only bypass):");
const csvIdx = routes.indexOf("async function processCsvImport");
const csvBody = routes.slice(csvIdx, csvIdx + 900);
ok(!/isAllowedFetchUrl\(csvUrl\)/.test(csvBody), "the literal-only isAllowedFetchUrl check is gone from the CSV import");
ok(/await isPublicFetchUrlSafe\(csvUrl\)/.test(csvBody), "CSV import gates on the DNS-resolving isPublicFetchUrlSafe");
ok(/await guardedFetch\(csvUrl/.test(csvBody), "CSV import fetches via guardedFetch (connect-time pin)");

console.log("\nF3 — testAiModel uses guardedFetch:");
ok(
  // The proximity window is generous: the explanatory comment between the
  // marker and the call grew past 500 chars (B32 loopback-relaxation rationale).
  // The invariant is that the request leaves via guardedFetch, not comment size.
  /Test custom API endpoint[\s\S]{0,2000}?await guardedFetch\(model\.endpoint/.test(routes),
  "testAiModel custom-endpoint request goes through guardedFetch",
);

console.log("\nF4 — Okta & Duo MFA test use guardedFetch:");
ok(/await guardedFetch\(`\$\{oktaUrl\}\/\.well-known\/openid-configuration`/.test(routes), "Okta test uses guardedFetch");
ok(/await guardedFetch\(`\$\{duoHost\}\/auth\/v2\/check`/.test(routes), "Duo test uses guardedFetch");

console.log("\nF2 — aiService custom endpoint uses guardedFetch (+ strong shared check):");
ok(/import\s*\{\s*guardedFetch\s*\}\s*from\s*["']\.\/lib\/ssrfGuard["']/.test(aiService), "aiService imports guardedFetch");
ok(
  !/privateRanges\s*=\s*\[/.test(aiService),
  "the weak inline private-range regex is removed (guardedFetch does the blocking)",
);
ok(
  /await guardedFetch\(endpoint,[\s\S]{0,260}?allowPrivateExceptMetadata:\s*trustedLocal/.test(aiService),
  "aiService fetches via guardedFetch; private allowed only for a trusted-local endpoint (metadata still blocked)",
);
ok(
  !/await fetch\(endpoint,/.test(aiService),
  "the raw fetch(endpoint) is gone",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

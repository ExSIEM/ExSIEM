/**
 * SOC acceptance audit (2.323.0) F-08 (Medium) — world-map asset must not be silently omitted.
 *
 * The prebuild step downloaded the world-atlas TopoJSON from jsDelivr and, on any
 * failure (offline / DNS / non-200), printed a one-line "skipping" message and exited
 * 0 — so an air-gapped or restricted build could ship a successful build with a
 * missing/nonfunctional threat map. The UI also carried a runtime public-CDN fallback,
 * conflicting with strict-egress policies.
 *
 * Fix:
 *  - `tools/fetch-world-atlas.cjs` now reports an EXPLICIT result: `present` /
 *    `downloaded` (validated as real countries TopoJSON), or — when unobtainable — a
 *    prominent multi-line WARNING (not a silent skip); and `REQUIRE_WORLD_ATLAS=true`
 *    makes an unobtainable asset a HARD build failure (exit 1) for release/air-gapped
 *    packaging.
 *  - the ThreatWorldMap runtime CDN fallback is OPT-IN only (`VITE_ALLOW_MAP_CDN=true`),
 *    off by default, so a strict-egress deployment never reaches an external CDN.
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

console.log("\n=== the prebuild fetch reports an explicit result (no silent skip) ===");
{
  const s = read("tools/fetch-world-atlas.cjs");
  ok(/REQUIRE_WORLD_ATLAS === "true"/.test(s), "honors REQUIRE_WORLD_ATLAS");
  ok(/function unavailable\(/.test(s), "has an explicit unavailable() result path");
  ok(/if \(REQUIRED\)[\s\S]{0,400}process\.exit\(1\)/.test(s), "REQUIRE_WORLD_ATLAS=true makes an unobtainable asset a HARD failure (exit 1)");
  ok(/WARNING: threat-map country shapes will be MISSING/.test(s), "the non-required failure path emits a prominent WARNING, not a one-line skip");
  ok(/doc\.type !== "Topology"|objects\.countries/.test(s), "a downloaded body is validated as real countries TopoJSON before acceptance");
  // The old bare, message-less silent skips must be gone.
  ok(!/console\.error\([^)]*skipping[^)]*\);\s*\n\s*process\.exit\(0\)/.test(s), "no bare 'skipping' + exit(0) silent path remains");
}

console.log("\n=== the runtime CDN fallback is opt-in (strict-egress safe) ===");
{
  const c = read("client/src/components/ThreatWorldMap.tsx");
  ok(/import\.meta\.env\.VITE_ALLOW_MAP_CDN === "true"/.test(c), "the CDN fetch is gated on VITE_ALLOW_MAP_CDN");
  // The CDN fetch must be INSIDE the opt-in guard, not unconditional.
  const guardIdx = c.indexOf('VITE_ALLOW_MAP_CDN');
  const cdnIdx = c.indexOf('fetch(cdnUrl');
  ok(guardIdx !== -1 && cdnIdx !== -1 && guardIdx < cdnIdx, "the cdnUrl fetch sits inside the opt-in guard");
}

console.log(`\n=== world-atlas-explicit-build: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Threat-map asset build result is explicit (hard-fail opt-in); runtime CDN fallback is opt-in only.");
process.exit(0);

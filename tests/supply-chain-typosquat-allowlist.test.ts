/**
 * Supply-chain typosquat detector must NOT flag known-legitimate packages.
 *
 * isTyposquat flags any install candidate within Levenshtein distance ≤2 of a name
 * in POPULAR_PACKAGES. Several ubiquitous, real packages/tools sit that close to a
 * popular name and were fired as HIGH-severity "typosquat" risks + alerts on every
 * ordinary install:
 *     vite  → "vue"   (dist 2)     black → "flask" (dist 2)
 *     bazel → "babel" (dist 1)     bun   → "vue"   (dist 2)
 * `bazel` and `vite` are even in this module's own BUILD_TOOLS list of trusted
 * tools. The fix adds a normalized exempt set (popular list ∪ curated known-safe
 * packages ∪ trusted build tools/package managers) checked before the distance
 * scan. Because the exempt match is on the exact normalized name, a real typosquat
 * (a DIFFERENT spelling) is still caught.
 *
 * Behavioral test of the pure detector. Usage:
 *   npx tsx tests/supply-chain-typosquat-allowlist.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { isTyposquat } = await import("../server/supplyChainMonitor.ts");

  console.log("\n=== known-legitimate packages are NOT flagged as typosquats ===");
  // The exact packages that regressed, plus a spread of common ones that collide.
  for (const legit of ["vite", "black", "bazel", "bun", "esbuild", "vitest", "rollup", "next", "svelte", "poetry"]) {
    ok(isTyposquat(legit).isTyposquat === false, `"${legit}" is not flagged as a typosquat`);
  }
  // The original reqwest/requests regression stays fixed.
  ok(isTyposquat("reqwest").isTyposquat === false, `"reqwest" (real Rust crate) is not flagged (near "requests")`);
  // A package that IS on the popular list is trivially exempt.
  ok(isTyposquat("react").isTyposquat === false, `"react" (popular itself) is not flagged`);

  console.log("\n=== real typosquats are STILL flagged (allowlist didn't blunt detection) ===");
  const cases: Array<[string, string]> = [
    ["lodahs", "lodash"],
    ["expres", "express"],
    ["reqests", "requests"],
    ["axois", "axios"],
    ["momnet", "moment"],
    ["expresss", "express"],
  ];
  for (const [bad, target] of cases) {
    const r = isTyposquat(bad);
    ok(r.isTyposquat === true && r.target === target,
      `"${bad}" is flagged as a typosquat of "${target}"`);
  }

  // Over-long candidate is still short-circuited (unbounded-name DoS guard intact).
  ok(isTyposquat("a".repeat(200)).isTyposquat === false, "an over-long candidate is rejected before Levenshtein");

  console.log(`\n=== supply-chain-typosquat-allowlist: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Legit packages pass; real typosquats are still caught.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

/**
 * Supply-chain typosquat detector must NOT flag UBIQUITOUS real packages.
 *
 * isTyposquat flags any install candidate within Levenshtein distance ≤2 of a name
 * in POPULAR_PACKAGES, unless it is in the normalized KNOWN_SAFE exempt set. That
 * set existed to keep ordinary installs from firing HIGH-severity "typosquat" risks
 * + alerts, but it MISSED a batch of extremely common, legitimately-published
 * packages that sit within dist ≤2 of a popular name — so an everyday
 *   npm install cypress   npm install preact   npm install vuex
 *   pip install scrapy    pip install scapy    cargo install tonic
 * each produced a false HIGH typosquat risk + alert:
 *   preact → react (1)   vuex   → vue   (1)   cypress → express (2)
 *   scrapy → scipy (2)   scapy  → scipy (1)   tonic   → tokio   (2)
 *   surge  → serde (2)   pydash → lodash(2)   mui     → vue     (2)
 *
 * The fix adds those exact normalized names to the exempt set. Because the exempt
 * match is on the exact normalized name, a REAL typosquat (a different spelling) —
 * including short near-misses that are NOT well-known packages (numpr, panda) — is
 * still caught. This is the behavioral guarantee this test pins.
 *
 * Usage: npx tsx tests/supply-chain-typosquat-ubiquitous.test.ts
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

  console.log("\n=== ubiquitous real packages are NOT flagged as typosquats ===");
  // The exact packages that false-fired before the exempt-set additions.
  for (const legit of ["preact", "vuex", "cypress", "scrapy", "scapy", "tonic", "surge", "pydash", "mui"]) {
    ok(isTyposquat(legit).isTyposquat === false, `"${legit}" is not flagged as a typosquat`);
  }

  console.log("\n=== real typosquats (and non-famous near-misses) are STILL flagged ===");
  // These are NOT well-known packages; each is a plausible attacker squat of a
  // popular name and MUST keep firing — exempting the ubiquitous names above must
  // not have blunted detection.
  const cases: Array<[string, string]> = [
    ["expres", "express"],
    ["lodahs", "lodash"],
    ["numpr", "numpy"],
    ["panda", "pandas"],
    ["axois", "axios"],
    ["reqwst", "reqwest"],
  ];
  for (const [bad, target] of cases) {
    const r = isTyposquat(bad);
    ok(r.isTyposquat === true && r.target === target,
      `"${bad}" is still flagged as a typosquat of "${target}"`);
  }

  console.log(`\n=== supply-chain-typosquat-ubiquitous: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Ubiquitous packages pass; real typosquats are still caught.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

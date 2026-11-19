/** ExSIEM — release regression test. */
/**
 * The breach risk index is a weighted sum of ten indicators. Nothing in it was
 * learned from breach outcomes, so the weights are a judgment — and this holds
 * the judgment to its own rule: an indicator counts for more the closer it is
 * to an attacker getting what they came for, and the more directly it was
 * observed rather than derived.
 *
 * The first set of weights broke that rule at both ends. C2 and data staging
 * were the two lowest, so a host talking to its controller while data was being
 * staged and defenses evaded read "minimal"; and two ratios computed from alert
 * volume were heavy enough that a single escalated IOC alert on a quiet tenant
 * read higher than that.
 */
// The engine imports the database module, which refuses to load without a URL.
// Nothing here connects — these are pure functions over numbers — so the gate
// can run in a job that has no database.
process.env.DATABASE_URL ||= "postgres://ci:ci@localhost:5432/ci_import_only";
const { _breachScoresForTest, _breachWeightsForTest } = await import("../server/breachLikelihoodEngine");

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const idx = (f: Record<string, number>) => Math.round(_breachScoresForTest(f).probability4h * 100);

const w = _breachWeightsForTest();
const share = (re: RegExp) => { const x = w.find((f) => re.test(f.name)); if (!x) throw new Error(`no indicator matches ${re}`); return x.share; };
const pct = (n: number) => `${(n * 100).toFixed(1)} %`;

console.log("=== the weights ===");
for (const f of [...w].sort((a, b) => b.share - a.share)) console.log(`    ${pct(f.share).padStart(7)}  ${f.name}  (declared ${f.maxWeight}, freshness ×${f.decay})`);
ok(w.length === 10, "ten indicators");
ok(Math.abs(w.reduce((a, f) => a + f.maxWeight, 0) - 1) < 1e-9, "the declared weights sum to 1");
ok(Math.abs(w.reduce((a, f) => a + f.share, 0) - 1) < 1e-9, "…and the shares they really have sum to 1");

console.log("\n=== observed attacker behaviour outweighs derived numbers ===");
const behaviour = [/C2 communication/, /Data staging/, /Lateral movement/];
const derived = [/IOC match rate/, /Escalation rate/, /AI confidence/];
for (const b of behaviour) for (const d of derived) {
  ok(share(b) > share(d), `${b.source} (${pct(share(b))}) counts for more than ${d.source} (${pct(share(d))})`);
}
ok(share(/attack chains/) >= Math.max(...w.map((f) => f.share)) - 1e-9, "correlated attack chains are the heaviest single indicator");
ok(share(/AI confidence/) <= Math.min(...w.map((f) => f.share)) + 1e-9, "the model's own confidence is the lightest — it is not evidence of an attacker");
const derivedTotal = derived.reduce((a, d) => a + share(d), 0);
ok(derivedTotal < 0.25, `the three derived indicators together are under a quarter of the index (${pct(derivedTotal)})`);

console.log("\n=== the two cases the first weights got wrong ===");
const late = idx({ c2Count: 3, dataStagingCount: 5, defenseEvasionCount: 5 });
ok(late >= 15, `C2, data staging and defense evasion all saturated, nothing else: index ${late} — not "minimal" (it was 4)`);
const quiet = idx({ iocMatchRate: 1, escalationRate: 1 });
ok(quiet < 15, `one escalated IOC alert on a quiet tenant (both ratios 100 %), nothing else: index ${quiet} — "minimal" (it was 26)`);
ok(late > quiet, "…and the first reads higher than the second");

console.log("\n=== the shape is unchanged ===");
ok(idx({}) === 0, "no indicator present: 0");
const all = idx({ criticalOffenseCount: 5, chainKillChainScore: 1, dwellTimeHours: 48, lateralMovementTargets: 10, iocMatchRate: 1, aiConfidenceAvg: 1, escalationRate: 1, defenseEvasionCount: 5, dataStagingCount: 5, c2Count: 3 });
ok(all === 100, `every indicator saturated: 100 (got ${all})`);
const more = idx({ c2Count: 3, dataStagingCount: 5, defenseEvasionCount: 5, lateralMovementTargets: 10, chainKillChainScore: 1 });
ok(more >= 60, `add lateral movement across 10 assets and a complete attack chain: ${more} — "high" or above`);
for (const k of ["criticalOffenseCount", "chainKillChainScore", "dwellTimeHours", "lateralMovementTargets", "iocMatchRate", "aiConfidenceAvg", "escalationRate", "defenseEvasionCount", "dataStagingCount", "c2Count"] as const) {
  if (idx({ [k]: 1000 }) <= 0) { ok(false, `${k} alone moves the index`); }
}
ok(true, "every indicator, alone, moves the index");

console.log(`\n=== breach-weights-follow-the-evidence: ${passed} passed, ${failed} failed ===`);
process.exit(failed ? 1 : 0);

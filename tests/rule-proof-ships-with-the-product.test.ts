/** ExSIEM — release regression test. */
/**
 * A coverage cell says whether any rule behind it has ever been seen to fire.
 *
 * WHAT WAS WRONG. The coverage report refused to call a technique covered when
 * its telemetry was dark. It still called one covered when the telemetry was
 * arriving and the only rule mapped to it had never matched a record anyone had
 * fed it. 386 of 1,307 shipped rules were in that state, and the list of which
 * ones lived in tests/fixtures/rule-verification-ledger.json — a file the
 * product does not ship. So the heatmap could not tell "a rule that has fired on
 * a real CloudTrail record" from "a rule matching prose no vendor writes".
 *
 * WHAT THIS PINS.
 *   1. shared/ruleProof.generated.ts is exactly the ledger's verdicts — the same
 *      run writes both, and a copy that disagrees fails here.
 *   2. Against a real database, with telemetry arriving for all four: a technique
 *      whose live rule is PROVEN reports proof "proven"; one whose live rule is
 *      producer-gated reports "proven"; one whose only live rule is UNTESTED
 *      reports "unexamined" and says so in its reason; a tenant-authored rule
 *      reports "unlisted". The summary counts them and the caveat names the gap.
 *   3. The heatmap API carries the same verdict and its own summary figures.
 *
 * Run: npx tsx --env-file=.env tests/rule-proof-ships-with-the-product.test.ts
 */
import "../server/bootTimezone";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { sql } from "drizzle-orm";
import { db } from "../server/db";
import { tenants, correlationRules, securityLogs } from "@shared/schema";
import { RULE_PROOF } from "@shared/ruleProof.generated";
import { ruleProofOf, isObservedToFire, ruleProofCounts } from "@shared/ruleProof";
import { computeDataSourceCoverage } from "../server/detectionCoverage";
import { getTelemetryVerdict } from "../server/mitreCoverageRoutes";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) { if (cond) { passed++; console.log("  ✓ " + msg); } else { failed++; console.log("  ✗ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const ledger = JSON.parse(readFileSync(join(here, "fixtures", "rule-verification-ledger.json"), "utf8"));

console.log("\n=== 1. the shipped proof map is the ledger ===");
const expected: Record<string, string> = {};
for (const [name, raw] of Object.entries(ledger.byRule as Record<string, string>)) {
  const status = raw.split("+")[0];
  expected[name] = status === "PROVEN" ? "proven" : (status === "UNTESTED" && ledger.producerGated?.[name]) ? "producer_gated" : "unexamined";
}
{
  const names = Object.keys(expected);
  const differing = names.filter((n) => (RULE_PROOF as Record<string, string>)[n] !== expected[n]);
  ok(names.length > 1000 && Object.keys(RULE_PROOF).length === names.length,
    `the map lists every rule the ledger measured  [${Object.keys(RULE_PROOF).length} of ${names.length}]`);
  ok(differing.length === 0,
    `…with the ledger's verdict for each  [${differing.length} differ${differing.length ? ": " + differing.slice(0, 3).join(" | ") : ""}] — regenerate with tools/rule-verification-ledger.mjs --write`);
  const c = ruleProofCounts();
  ok(c.proven === ledger.summary.proven && c.producer_gated === ledger.summary.untestedButProducerGated && c.proven + c.producer_gated + c.unexamined === names.length,
    `…and the counts are the ledger's  [proven ${c.proven}, producer-gated ${c.producer_gated}, unexamined ${c.unexamined}]`);
}

const PROVEN = Object.keys(expected).find((n) => expected[n] === "proven")!;
const GATED = Object.keys(expected).find((n) => expected[n] === "producer_gated")!;
const UNEXAMINED = Object.keys(expected).find((n) => expected[n] === "unexamined" && ledger.byRule[n] === "UNTESTED")!;
const CUSTOM = "Tenant-authored rule the ledger has never heard of";
{
  ok(ruleProofOf(PROVEN) === "proven" && ruleProofOf(GATED) === "producer_gated" && ruleProofOf(UNEXAMINED) === "unexamined",
    "ruleProofOf answers from the map");
  ok(ruleProofOf(CUSTOM) === "unlisted" && ruleProofOf("constructor") === "unlisted" && ruleProofOf(null) === "unlisted",
    "…a name outside the ledger is `unlisted`, including one that is a property of Object.prototype");
  ok(isObservedToFire(PROVEN) && isObservedToFire(GATED) && !isObservedToFire(UNEXAMINED) && !isObservedToFire(CUSTOM),
    "observed-to-fire is proven or producer-gated, nothing else");
}

console.log("\n=== 2. the coverage report states what stands behind a covered cell ===");
const T = "___rule_proof_coverage_probe___";
const SRC = "proofprobe-sysmon";
const CASES: Array<[string, string, string]> = [
  [PROVEN, "T1003", "proven"],
  [GATED, "T1486", "proven"],
  [UNEXAMINED, "T1059", "unexamined"],
  [CUSTOM, "T1021", "unlisted"],
];

async function cleanup() {
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM tenants WHERE id = ${T}`);
}

async function main() {
  await cleanup();
  await db.insert(tenants).values({ id: T, name: T, slug: T, contactEmail: "probe@proof.test" } as any).onConflictDoNothing();
  for (const [name, tech] of CASES) {
    await db.insert(correlationRules).values({
      tenantId: T, name, description: name, isEnabled: true, ruleType: "pattern_match",
      // Pinned to a source that IS ingesting, so each cell is COVERED and what
      // differs between them is only whether the rule has been seen to fire.
      conditions: [{ field: "source", operator: "equals", value: SRC }],
      mitreTechniqueIds: [tech], outputSeverity: "high", outputCategory: "intrusion",
    } as any);
  }
  for (let i = 0; i < 40; i++) {
    await db.insert(securityLogs).values({
      tenantId: T, source: SRC, message: `Process Create: powershell.exe -enc ${i}`,
      level: "info", category: "process", timestamp: new Date(Date.now() - i * 60_000),
      rawPayload: { EventID: 1, Image: "powershell.exe" },
    } as any);
  }

  const report = await computeDataSourceCoverage(T);
  for (const [name, tech, want] of CASES) {
    const t: any = report.techniques.find((x: any) => x.id === tech);
    ok(t?.status === "COVERED", `${tech} is COVERED — its rule's source is ingesting  [${t?.status}]`);
    ok(t?.proof === want, `${tech} ("${name.slice(0, 40)}"): proof is "${want}"  [${t?.proof}]`);
  }
  const unex: any = report.techniques.find((x: any) => x.id === "T1059");
  ok(unex.unexaminedLiveRuleCount === 1 && unex.provenLiveRuleCount === 0 && /covered on paper only/.test(unex.reason),
    "the unexamined cell counts its rule as unexamined and its reason says the cell is covered on paper only");
  const prov: any = report.techniques.find((x: any) => x.id === "T1003");
  ok(prov.provenLiveRuleCount === 1 && !/on paper only/.test(prov.reason), "the proven cell does not carry that warning");
  const dark: any = report.techniques.find((x: any) => x.status !== "COVERED");
  ok(dark?.proof === "n/a", "a cell that is not COVERED has no proof to state");
  const s: any = report.summary;
  ok(s.coveredProven === 2 && s.coveredUnexamined === 1 && s.coveredUnlisted === 1 && s.covered === 4,
    `the summary counts them  [proven ${s.coveredProven}, unexamined ${s.coveredUnexamined}, unlisted ${s.coveredUnlisted} of ${s.covered}]`);
  ok(s.provenCoveragePercent === Math.round((2 / s.totalTechniques) * 100) && s.provenCoveragePercent <= s.realCoveragePercent,
    `…and proven coverage is its own, smaller figure  [${s.provenCoveragePercent}% ≤ ${s.realCoveragePercent}%]`);
  ok(report.caveats.some((c: string) => /1 of the 4 COVERED technique\(s\) rest only on shipped rules that no real record has ever reached/.test(c)),
    "a caveat names how many covered cells nobody has watched work");
  ok(report.caveats.some((c: string) => /AS SHIPPED, looked up by name/.test(c)), "…and one says proof is of the rule as shipped");

  console.log("\n=== 3. the heatmap carries the same verdict ===");
  const verdict = await getTelemetryVerdict(T);
  ok(verdict.verified && verdict.proofById.get("T1003") === "proven" && verdict.proofById.get("T1059") === "unexamined" && verdict.proofById.get("T1021") === "unlisted",
    "the shared telemetry verdict carries proof per technique");
  const strip = (x: string) => x.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  const mc = strip(readFileSync(join(here, "..", "server", "mitreCoverageRoutes.ts"), "utf8"));
  ok(/: s\.alertCount > 0 \? "fired"/.test(mc) && /verdict\.verified \? \(verdict\.proofById\.get\(technique\.id\) \?\? "n\/a"\) : null/.test(mc),
    "the heatmap: an alert that fired here outranks the ledger, and proof is null — not guessed — when telemetry is unverified");
  ok(/provenTechniques,\s*unexaminedTechniques,\s*provenCoveragePercent:/.test(mc), "…and its summary reports proven and unexamined cells");
  const page = strip(readFileSync(join(here, "..", "client", "src", "pages", "mitre-coverage.tsx"), "utf8"));
  ok(/tech\.proof === "unexamined"\) return "#64748b"/.test(page) && /data-testid="text-coverage-proof"/.test(page) && /never observed to fire/.test(page),
    "the page draws an unexamined cell differently, labels it, and shows the seen-to-work figure");
}

main()
  .catch((e) => { failed++; console.log("  ✗ threw: " + (e?.stack ?? e)); })
  .finally(async () => {
    try { await cleanup(); } catch { /* best effort */ }
    console.log(`\n  rule-proof-ships-with-the-product: ${passed} passed, ${failed} failed`);
    process.exit(failed ? 1 : 0);
  });

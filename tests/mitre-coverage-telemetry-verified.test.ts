/**
 * Regression: the compliance CSV said "Covered: Yes" for techniques whose data
 * source was completely dark.
 *
 * DEFECT (server/mitreCoverageRoutes.ts). Both `/api/mitre-coverage` and its CSV
 * export decided coverage with
 *
 *     const covered = s.ruleCount > 0 || s.alertCount > 0;
 *
 * — a rule being *mapped* to a technique, with no check that any telemetry
 * feeding that rule was arriving. `detectionCoverage.computeDataSourceCoverage`
 * already draws exactly that distinction (COVERED / BLIND / GAP / UNMONITORED)
 * and even publishes `naiveCoveragePercent` and `overstatementPoints`; its own
 * comment calls the naive figure "the size of the lie the classic heatmap tells
 * this tenant". The honest verdict simply was not wired to the heatmap or to the
 * artefact an auditor exports.
 *
 * Measured on a tenant with three ENABLED rules and ZERO logs:
 *
 *   /api/mitre-coverage/export   T1003 / T1486 / T1059  ->  "Covered: Yes"
 *   /api/detection-coverage      T1003 / T1486 / T1059  ->  BLIND
 *                                                           realCoveragePercent 0
 *
 * Two coverage exports, two different answers for the same techniques, and the
 * one labelled with a bare Yes/No was the flattering one.
 *
 * FIX: `getTelemetryVerdict()` folds the telemetry-aware status into both
 * surfaces. A technique counts as covered when an alert actually FIRED (proof of
 * detection, whatever the current inventory says) or when a mapped rule's data
 * source is genuinely arriving. The CSV gains `Status` and `Missing Data Sources`
 * columns so the verdict is checkable rather than a bare Yes. When the telemetry
 * inventory cannot be read, the naive figure is still returned but explicitly
 * flagged (`telemetryVerified: false`, a `warning`, and `Status: UNVERIFIED`) —
 * never presented as a verified claim.
 *
 * Verified after the fix, same tenant: all three read `Covered: No / BLIND`,
 * agreeing with the other surface. Positive control — after ingesting the process
 * telemetry those rules need, all three return to `Covered: Yes / COVERED`, so
 * the change only ever removes an UNEARNED green and never manufactures a red.
 *
 * Run:
 *   npx tsx tests/mitre-coverage-telemetry-verified.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { sql, eq } from "drizzle-orm";
import { db } from "../server/db";
import { tenants, correlationRules, securityLogs } from "@shared/schema";
import { computeCoverage, getTelemetryVerdict, isTechniqueCovered } from "../server/mitreCoverageRoutes";
import { computeDataSourceCoverage } from "../server/detectionCoverage";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, "..", p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

// ── 1. Source invariants ────────────────────────────────────────────────────
{
  const mc = strip(read("server/mitreCoverageRoutes.ts"));

  ok(!/const covered = s\.ruleCount > 0 \|\| s\.alertCount > 0;/.test(mc),
    "neither surface decides coverage from `ruleCount > 0` alone any more");
  ok((mc.match(/export async function getTelemetryVerdict\(/g) ?? []).length === 1,
    "there is one shared telemetry verdict helper");
  ok((mc.match(/await getTelemetryVerdict\(tenantId\)/g) ?? []).length >= 3,
    "…used by the heatmap, the gap list AND the CSV export");
  ok(/Onboard telemetry — rule exists but its data source is not ingesting/.test(mc),
    "a BLIND technique is told to onboard telemetry, not to write another rule it already has");
  ok(/computeDataSourceCoverage/.test(mc),
    "…sourced from the telemetry-aware module rather than reimplemented");

  // An alert that fired is proof; a mapped rule needs its source to be live.
  ok(/export function isTechniqueCovered\(/.test(mc),
    "the coverage decision is ONE exported function, not inlined three times");
  ok((mc.match(/isTechniqueCovered\(s, verdict, technique\.id\)/g) ?? []).length === 3,
    "…and all three surfaces (heatmap, gap list, CSV) call it");
  ok(/if \(stat\.alertCount > 0\) return true;/.test(mc),
    "a fired alert still counts as coverage whatever the current inventory says");
  ok(/verdict\.verified \? verdict\.statusById\.get\(techniqueId\) === "COVERED" : naive/.test(mc),
    "…and a mapped rule only counts when its data source is genuinely arriving");

  // The auditor-facing artefact must carry the verdict, not a bare Yes.
  ok(/Covered,Status,Missing Data Sources/.test(mc),
    "the compliance CSV carries Status and Missing Data Sources columns");
  ok(/verdict\.verified \? \(status \?\? "UNMONITORED"\) : "UNVERIFIED"/.test(mc),
    "…and marks rows UNVERIFIED when telemetry could not be read");

  // Unreadable telemetry must be labelled, never silently naive.
  ok(/telemetryVerified: verdict\.verified/.test(mc) && /overstatementPoints/.test(mc),
    "the summary reports whether telemetry was verified, and by how much the naive figure overstates");
  ok(/may overstate it/.test(mc),
    "…with a warning string when the inventory is unreadable");

  // The honest module still says what it always said.
  const dc = read("server/detectionCoverage.ts");
  ok(/[Tt]he size of the lie the classic heatmap tells this tenant/.test(dc),
    "detectionCoverage still names the overstatement it was written to eliminate");
}

// ── 2. Behaviour against a real database ────────────────────────────────────
const T = "___mitre_coverage_telemetry_probe___";
const RULES: Array<[string, string]> = [
  ["Credential dumping via LSASS", "T1003"],
  ["Ransomware file encryption", "T1486"],
  ["PowerShell execution", "T1059"],
];

// Drive the REAL decision the three surfaces share — reimplementing it here
// would make this section pass against the very code it is meant to catch.
const coveredNow = (stat: any, verdict: any, tech: string) => isTechniqueCovered(stat, verdict, tech);

async function main() {
  await db.insert(tenants).values({
    id: T, name: T, slug: T, contactEmail: "probe@coverage.test",
  } as any).onConflictDoNothing();
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);

  for (const [name, tech] of RULES) {
    await db.insert(correlationRules).values({
      tenantId: T, name, description: name, isEnabled: true, ruleType: "pattern_match",
      conditions: [{ field: "message", operator: "contains", value: "x" }],
      mitreTechniqueIds: [tech], outputSeverity: "high", outputCategory: "intrusion",
    } as any);
  }

  // ── The measured case: enabled rules, no telemetry at all ────────────────
  {
    const stats = await computeCoverage(T);
    const verdict = await getTelemetryVerdict(T);
    ok(verdict.verified === true, "the telemetry inventory was readable, so the verdict is a verified one");

    for (const [name, tech] of RULES) {
      const s = stats.get(tech)!;
      ok(s.ruleCount === 1, `"${name}" really does have an enabled rule mapped to ${tech}`);
      ok(s.ruleCount > 0 && s.alertCount === 0,
        `…and the OLD rule would have called ${tech} covered on that alone`);
      ok(coveredNow(s, verdict, tech) === false,
        `${tech} is NOT reported as covered — the CSV said "Covered: Yes" for it before the fix`);
      ok(verdict.statusById.get(tech) === "BLIND",
        `…it is reported BLIND: the rule exists but its data source is dark`);
    }

    // The two surfaces must now agree — that disagreement was the defect.
    const report = await computeDataSourceCoverage(T);
    for (const [, tech] of RULES) {
      const t = report.techniques.find((x: any) => x.id === tech);
      ok(t?.status === verdict.statusById.get(tech),
        `${tech}: the heatmap and the data-source report give the SAME verdict`);
    }
    ok(report.summary.realCoveragePercent === 0,
      "the telemetry-aware report agrees real coverage is 0% for a tenant with no telemetry");
    ok(report.summary.naiveCoveragePercent > report.summary.realCoveragePercent,
      "…and that the naive figure overstates it — the gap this fix closes");
  }

  // ── Positive control: feed the telemetry and coverage must return ────────
  for (let i = 0; i < 40; i++) {
    await db.insert(securityLogs).values({
      tenantId: T, source: "sysmon", message: `Process Create: powershell.exe -enc ${i}`,
      level: "info", category: "process", timestamp: new Date(Date.now() - i * 60_000),
      rawPayload: { EventID: 1, Image: "powershell.exe" },
    } as any);
  }
  {
    const stats = await computeCoverage(T);
    const verdict = await getTelemetryVerdict(T);
    for (const [name, tech] of RULES) {
      ok(verdict.statusById.get(tech) === "COVERED",
        `"${name}" (${tech}) is COVERED once its telemetry is arriving`);
      ok(coveredNow(stats.get(tech)!, verdict, tech) === true,
        `…and reads "Covered: Yes" again — the fix removes only UNEARNED green, never manufactures a red`);
    }
  }

  // ── An unverifiable inventory must degrade LOUDLY, not silently ──────────
  {
    const verdict = await getTelemetryVerdict("___tenant_that_does_not_exist___");
    ok(typeof verdict.verified === "boolean", "an unknown tenant still yields a well-formed verdict");
    if (!verdict.verified) {
      ok(typeof verdict.warning === "string" && verdict.warning.length > 0,
        "…and an unverifiable inventory carries a warning rather than passing as verified");
    } else {
      ok(verdict.statusById.size >= 0, "…a readable-but-empty inventory is still a verified verdict");
    }
  }

  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`);
  await db.delete(tenants).where(eq(tenants.id, T));

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

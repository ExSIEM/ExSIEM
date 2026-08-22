/**
 * Three places where the product asserted something it had not verified.
 *
 * All three were found by a new-administrator walkthrough of a fresh install
 * (Build 59), and all three are the same defect as the backup that reported
 * success while writing nothing: the system had the information to be honest
 * and reported a confident answer instead.
 *
 *   • **Investigation reports carried no provenance.** Every narrative field in
 *     `investigateOffense` is `aiOutput?.x || <rule-based fallback>`, and
 *     `runAIAnalysis` returns `null` when no model answers. Nothing recorded
 *     which path ran, so a report written by the correlation engine on an
 *     install with no configured model rendered identically to one written by a
 *     model — under a panel titled "AI Investigation".
 *
 *   • **The report's counts had no stated scope.** `attackPhases` and
 *     `iocMatches` are computed over the related-log window, which is a wider
 *     set than the offense's own artifact panel. A reviewer read "7 IOC
 *     matches" next to a panel showing 0 artifacts and concluded the numbers
 *     were fabricated. They were not — but nothing said what they were
 *     measuring, which is the same failure one step removed.
 *
 *   • **The ingestion probe reported OK on a platform that had never ingested
 *     anything.** It warned only when ingestion had been running and stopped
 *     (`p >= 10 && c === 0`), so "quiet" and "no source has ever delivered an
 *     event" were the same green tile — on the first day, when a new
 *     administrator most needs to be told the pipeline is unproven.
 *
 * These are pinned at the source: the investigation path needs a database and a
 * live offense, and the probe needs both. The report SHAPE is additionally
 * checked structurally, so a field that is declared but never populated does
 * not pass.
 *
 * Run: npx tsx tests/first-run-claims.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// Comments are stripped everywhere before matching. Each fix carries a note
// explaining the defect it replaced, and those notes quote the old strings; an
// assertion satisfied by the explanation of a bug is not checking the fix.
const strip = (s: string) =>
  s.replace(/\{\/\*[\s\S]*?\*\/\}/g, "")
   .replace(/\/\*[\s\S]*?\*\//g, "")
   .split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");

const investigator = strip(readFileSync(join(ROOT, "server", "autonomousInvestigator.ts"), "utf8"));
const monitor = strip(readFileSync(join(ROOT, "server", "maintenanceMonitor.ts"), "utf8"));
const offensePage = strip(readFileSync(join(ROOT, "client", "src", "pages", "offense-detail.tsx"), "utf8"));

console.log("\n=== an investigation report records which engine wrote it ===");
{
  const iface = investigator.slice(
    investigator.indexOf("export interface InvestigationReport"),
    investigator.indexOf("export interface InvestigationReport") + 2000,
  );
  ok(/analysisSource:\s*"model"\s*\|\s*"rule-based"/.test(iface),
    "InvestigationReport declares analysisSource as a closed model|rule-based union");
  ok(/analysisModel:\s*string\s*\|\s*null/.test(iface),
    "…and analysisModel, so a model-backed report names the model that answered");
  ok(/evidenceScope:\s*\{[^}]*logWindow:\s*number[^}]*indicatorsChecked:\s*number/.test(iface),
    "…and evidenceScope, so the counts state what they were computed over");

  // Declared is not populated. The assembled report must set the source from
  // whether the AI path actually returned something.
  ok(/analysisSource:\s*aiOutput\s*\?\s*"model"\s*:\s*"rule-based"/.test(investigator),
    "the completed report derives analysisSource from whether runAIAnalysis returned a result");
  ok(!/analysisSource:\s*"model"\s*,/.test(investigator),
    "…and no code path hardcodes \"model\" — that would restore the original defect with extra steps");
  ok(/analysisModel:\s*aiOutput\?\.modelUsed/.test(investigator),
    "…and the model name comes from the call that answered, not from configuration");
  ok(/evidenceScope:\s*\{\s*logWindow:\s*rawLogs\.length,\s*indicatorsChecked:\s*indicatorBatch\.length\s*\}/.test(investigator),
    "…and the evidence scope is the real log window and indicator batch");

  // runAIAnalysis has to hand the model name back, or analysisModel is always null.
  ok(/modelUsed/.test(investigator.slice(investigator.indexOf("async function runAIAnalysis"),
                                         investigator.indexOf("async function runAIAnalysis") + 4000)),
    "runAIAnalysis returns the model that produced the output");
}

console.log("\n=== the offense page shows that provenance ===");
{
  ok(/analysisSource\?:\s*"model"\s*\|\s*"rule-based"/.test(offensePage),
    "the client's report type carries analysisSource");
  ok(/report\.analysisSource === "model"/.test(offensePage),
    "…and the panel branches on it rather than assuming a model ran");
  ok(/Rule-based analysis/.test(offensePage),
    "…naming the rule-based case explicitly when no model answered");
  ok(/report\.evidenceScope/.test(offensePage) && /logWindow/.test(offensePage),
    "…and states the evidence window the counts came from");
  ok(!/Run AI-powered threat investigation/.test(offensePage),
    "the pre-run copy no longer promises AI analysis unconditionally on an install that may have no model");
}

console.log("\n=== 'never ingested' is not 'ok' ===");
{
  const probe = monitor.slice(monitor.indexOf('key: "ingestion"'), monitor.indexOf('key: "ai_failures"'));
  ok(probe.length > 0, "the ingestion probe located");
  ok(/EXISTS\s*\(SELECT 1 FROM security_logs\)/.test(probe),
    "the probe distinguishes a platform that has never ingested from one that is merely quiet");
  ok(/status:\s*"unknown"[\s\S]{0,300}No events have ever reached this platform/.test(probe),
    "…and reports that as unknown, not ok — green there asserts a log pipeline nobody has verified");

  // The ordering matters: the never-ingested branch must come BEFORE the ok
  // return, or it is unreachable.
  const neverIdx = probe.indexOf("No events have ever reached this platform");
  const okIdx = probe.indexOf('status: "ok", title: "Ingestion"');
  ok(neverIdx > 0 && okIdx > 0 && neverIdx < okIdx,
    "…and that branch is reached before the ok return, not stranded after it");

  // "unknown" is only useful if it still alerts. Reconcile maps it to warning.
  ok(/=== "unknown" \? \{ \.\.\.r0, status: "warning"/.test(monitor),
    "unknown remains an alerting status, so the never-ingested state is surfaced rather than filed as a non-event");
}

console.log("\n=== the TLS probe says what it is assuming ===");
{
  const probe = monitor.slice(monitor.indexOf('key: "certificate"'));
  ok(/not terminating TLS/.test(probe) && /not verified from here/.test(probe),
    "the unset-SSL_CERT_PATH message states the assumption instead of asserting TLS is terminated externally");
  ok(/e\?\.code === "ENOENT"[\s\S]{0,200}status:\s*"critical"/.test(probe),
    "…and a set-but-missing certificate is still critical (the earlier false-OK stays fixed)");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);

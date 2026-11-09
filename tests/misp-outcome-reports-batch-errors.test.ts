/**
 * MISP sync and import say what happened, batch errors included.
 *
 * WHAT WAS WRONG. syncFromMisp answered { success: true, message:
 * "Successfully synced N IOCs…" } even when a batch insert had thrown —
 * errors[] filled, the remaining chunks abandoned — and import-attributes
 * did the same. The IOC page toasted "MISP sync successful" whenever
 * success was true and never looked at errors; the MISP browser toasted
 * "Import successful" plus a second "IOCs imported successfully", with
 * importedCount 0.
 *
 * WHAT THIS PINS. mispOutcome() (pure, client/src/lib/mispOutcome.ts) —
 * every branch; the routes answer success only when nothing failed and mark
 * a partial write; the page derives both toasts from the helper and the
 * duplicate toast is gone. A MISP server is not exercisable here, so the
 * routes are pinned by source.
 *
 * Run: npx tsx tests/misp-outcome-reports-batch-errors.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { mispOutcome } from "../client/src/lib/mispOutcome";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. mispOutcome ===");
{
  const partial = mispOutcome("sync", { success: false, partial: true, syncedCount: 500, errors: ["Batch IOC insert failed: deadlock", "x"] });
  ok(partial.variant === "destructive" && partial.title === "Synced 500 IOCs — 2 batch errors" && /deadlock; x\. The remaining rows were not written/.test(partial.description ?? ""),
    "a partial sync is destructive, names the count and the errors, and says the rest was not written");
  const failedAll = mispOutcome("sync", { success: false, partial: false, message: "Failed to sync from MISP", syncedCount: 0 });
  ok(failedAll.variant === "destructive" && failedAll.title === "MISP sync failed" && failedAll.description === "Failed to sync from MISP", "a failed sync is destructive with the server's message");
  const clean = mispOutcome("sync", { success: true, syncedCount: 120, message: "Successfully synced 120 IOCs from MISP (3 duplicates, 0 unsupported types)" });
  ok(clean.variant === undefined && clean.title === "MISP sync successful" && /120/.test(clean.description ?? ""), "a clean sync is a success with the count");
  const nothing = mispOutcome("import", { success: true, importedCount: 0, errors: [] });
  ok(nothing.variant === undefined && nothing.title === "Nothing imported", "an import of nothing is not 'Import successful'");
  const impErr = mispOutcome("import", { success: false, partial: true, importedCount: 7, errors: ["Batch insert error: boom"] });
  ok(impErr.variant === "destructive" && impErr.title === "Imported 7 IOCs — 1 batch error", "a partial import is destructive and counts its error");
  const none = mispOutcome("import", null);
  ok(none.variant === "destructive" && none.title === "MISP import failed", "no body at all is a failure");
}

console.log("\n=== 2. source ===");
{
  const srv = read("server/routes/mispConfigs.ts");
  ok(/success: errors\.length === 0,\s*partial: errors\.length > 0 && syncedCount > 0,/.test(srv), "the sync answers success only when no batch failed, and marks a partial write");
  ok(/success: errors\.length === 0,\s*partial: errors\.length > 0 && importedCount > 0,/.test(srv), "…and so does the attribute import");
  ok(!/success: true,\s*message: `Successfully synced/.test(srv) && !/success: true,\s*message: `Imported \$\{importedCount\}/.test(srv), "the unconditional success: true answers are gone");
  const page = read("client/src/pages/ioc-management.tsx");
  ok(/import \{ mispOutcome \} from "@\/lib\/mispOutcome";/.test(page), "the page imports the helper");
  ok(/toast\(mispOutcome\("sync", data\)\);/.test(page) && /toast\(mispOutcome\("import", data\)\);/.test(page), "…and derives both toasts from it");
  ok(!/toast\(\{ title: "MISP sync successful"/.test(page) && !/title: "Import successful",\s*description: data\.message/.test(page) && !/toast\(\{ title: "IOCs imported successfully" \}\)/.test(page), "the unconditional success toasts (and the duplicate one) are gone");
  ok(/MISP sync and import say what happened, batch errors included/.test(read("README.md")), "README says so");
}

console.log(`\n${"═".repeat(60)}\n  misp-outcome-reports-batch-errors: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }

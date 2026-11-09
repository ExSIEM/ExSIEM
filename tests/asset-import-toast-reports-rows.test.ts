/**
 * The Assets CSV import toast says what happened to the rows.
 *
 * WHAT WAS WRONG. POST /api/assets/bulk-import answers 200 with per-row
 * results { success, failed, errors[] } — and a message that read
 * "Successfully imported 0 asset(s)" when every row failed. The Assets page
 * toasted title "Import Successful" with that message and never looked at
 * the counts, so an import that imported nothing was announced as a success.
 *
 * WHAT THIS PINS. importOutcome() (pure, client/src/lib/importOutcome.ts):
 * nothing imported is destructive and names the failures; a partial import
 * says "N of T" and names them; a clean import says how many. The page
 * derives its toast from it; the route's message carries the counts.
 *
 * NOT exercised here: the live route reads a remote CSV URL through the
 * object store, which this environment cannot serve — the row-processing
 * path is pinned by tests/v80-csv-records-and-telemetry-scope.test.ts.
 *
 * Run: npx tsx tests/asset-import-toast-reports-rows.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments, stripCommentsUnlessProse } from "./_strip-comments";
import { readRouteSource } from "./_route-source";
import { importOutcome } from "../client/src/lib/importOutcome";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. importOutcome ===");
{
  const none = importOutcome("assets", { success: 0, errors: ["row 2: bad IP", "row 3: missing name", "row 4: bad MAC"] });
  ok(none.variant === "destructive" && none.title === "Nothing imported" && /3 rows failed: row 2: bad IP; row 3: missing name; row 4: bad MAC/.test(none.description ?? ""),
    "every row failed → destructive, 'Nothing imported', the failures named (failed count derived from the error lines)");
  const empty = importOutcome("assets", { success: 0, failed: 0, errors: [] });
  ok(empty.variant === "destructive" && /no rows to import/.test(empty.description ?? ""), "no rows at all → destructive, says the file was empty");
  const part = importOutcome("segments", { success: 7, failed: 5, errors: ["a", "b", "c", "d", "e"] });
  ok(part.variant === undefined && part.title === "Imported 7 of 12 segments" && /5 rows failed: a; b; c \(\+2 more\)/.test(part.description ?? ""),
    "partial → 'Imported 7 of 12', first three failures and a +N more");
  const clean = importOutcome("assets", { success: 1, failed: 0, errors: [] });
  ok(clean.title === "Import Successful" && clean.description === "Imported 1 asset.", "all rows imported → Import Successful with the count (singular)");
  const noResults = importOutcome("assets", undefined, "Server said hi");
  ok(noResults.title === "Import completed" && noResults.description === "Server said hi", "no results in the response → neutral title, the server's message");
}

console.log("\n=== 2. source ===");
{
  const page = read("client/src/pages/assets.tsx");
  ok(/import \{ importOutcome \} from "@\/lib\/importOutcome";/.test(page), "the page imports the helper");
  ok(/toast\(importOutcome\(uploadType, data\?\.results, data\?\.message\)\);/.test(page), "…and derives the toast from the response's results");
  ok(!/title: "Import Successful",\s*description: data\?\.message/.test(page), "the unconditional 'Import Successful' is gone");
  const routes = stripComments(readRouteSource());
  ok(/message: `Imported \$\{results\.success\} of \$\{results\.success \+ results\.errors\.length\} \$\{importType\}\(s\)\$\{results\.errors\.length \? `; \$\{results\.errors\.length\} failed` : ""\}`,/.test(routes),
    "the route's message carries the counts (never 'Successfully imported 0')");
  const readme = read("README.md");
  ok(/CSV import toast says what happened to the rows/.test(readme), "README says so");
}

console.log(`\n${"═".repeat(60)}\n  asset-import-toast-reports-rows: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }

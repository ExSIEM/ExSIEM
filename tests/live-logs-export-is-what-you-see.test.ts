/**
 * The Live Logs export is what is on screen.
 *
 * WHAT WAS WRONG. live-logs.tsx applied the level, category, search and
 * exclude filters to `visibleLogs` but Export serialised the whole `logs`
 * buffer, so an export taken after narrowing to one host carried every
 * unrelated row the stream had buffered.
 *
 * WHAT THIS PINS: Export maps the visible rows, is disabled when none are
 * visible, and the buffer-wide form is gone.
 *
 * Run: npx tsx tests/live-logs-export-is-what-you-see.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const src = read("client/src/pages/live-logs.tsx");
console.log("\n=== export = visible rows ===");
ok(/const visibleLogs = useMemo\(\(\) => \{/.test(src), "the page derives visibleLogs from the filters on screen");
ok(/const handleExport = \(\) => \{\s*const lines = visibleLogs\.map\(l =>/.test(src), "Export serialises visibleLogs");
ok(!/const lines = logs\.map\(l =>/.test(src), "…and the buffer-wide form is gone");
ok(/onClick=\{handleExport\} disabled=\{visibleLogs\.length === 0\}/.test(src), "…and the button is disabled when nothing is on screen");
ok(/Export writes the rows on screen/.test(read("README.md")), "README says so");

console.log(`\n${"═".repeat(60)}\n  live-logs-export-is-what-you-see: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }

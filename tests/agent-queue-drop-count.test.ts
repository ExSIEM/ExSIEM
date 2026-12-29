/**
 * Agent memory-pressure spill must not lose events uncounted.
 *
 * pushToQueue bounds memory during a burst by splicing the oldest BATCH_SIZE off
 * the live queue and journaling it to the durable spool. It used to ignore
 * spoolFailedBatch's return — so when the disk append itself failed (disk full /
 * read-only FS) the spliced-out batch vanished with no totalDropped increment and
 * no spool-drop meta event: invisible loss on the very path the spool exists to
 * protect. It now honors the return and counts the drop, mirroring the flush-path
 * caller (which drops+counts when the in-memory buffer is likewise full).
 *
 * Source-invariant: the agent autostarts on require (exits without EXSIEM_URL),
 * so its internals can't be imported. Usage:
 *   npx tsx tests/agent-queue-drop-count.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readFileSync(join(__dirname, "..", "agent", "exsiem-agent.js"), "utf8");
const fn = src.slice(src.indexOf("function pushToQueue"), src.indexOf("function queueMetaEvent"));

console.log("\n=== pushToQueue honors the spool result ===");
ok(fn.length > 0, "pushToQueue is present");
// It must check spoolFailedBatch's return and count a drop on failure.
ok(/if\s*\(!spoolFailedBatch\([^)]*\)\)\s*\{[\s\S]*?stats\.totalDropped\s*\+=/.test(fn),
  "on spool failure the spliced batch is counted in stats.totalDropped (not lost silently)");
// It must NOT fire-and-forget the splice into spoolFailedBatch as a bare statement.
ok(!/^\s*spoolFailedBatch\(logQueue\.splice\([^)]*\)\);\s*$/m.test(fn),
  "the splice result is no longer passed to spoolFailedBatch fire-and-forget");
// The batch is captured so it can be counted.
ok(/const batch = logQueue\.splice\((?:0|urgentHead), BATCH_SIZE\)/.test(fn),
  "the spilled batch is captured in a variable before spooling");

console.log("\n=== the flush-path caller still drops+counts when appropriate (unchanged) ===");
const flush = src.slice(src.indexOf("while (logQueue.length > 0)"), src.indexOf("await drainSpool();"));
ok(/!spoolFailedBatch\(batch\)/.test(flush) && /stats\.totalDropped\s*\+=\s*batch\.length/.test(flush),
  "the flush path still honors spoolFailedBatch and counts a drop when the buffer is full");

console.log(`\n=== agent-queue-drop-count: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); process.exit(1); }
console.log("Memory-pressure spill failures are counted, not silently dropped.");
process.exit(0);

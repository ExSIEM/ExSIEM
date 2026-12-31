/**
 * Agent shutdown must not lose an in-flight batch (nor falsely mark a clean exit).
 *
 * On SIGTERM the agent's shutdown() awaits flushQueue() and then spools whatever
 * remains in logQueue. But flushQueue() no-ops when a flush is already in progress,
 * and that concurrent flush holds a batch it already spliced out of logQueue and may
 * be sitting in send-retry backoff (a delivery outage at shutdown). So shutdown
 * spooled only the REMAINING queue — missing the in-flight batch — wrote the
 * clean-exit marker, and exited, killing the flush before its catch could spool.
 *
 * Fix: sendWithRetry fails fast when shuttingDown (no exponential backoff), so a
 * failed in-flight flush spools its own batch quickly; and shutdown waits a bounded
 * window for flushInProgress to clear before spooling the remainder + marking clean.
 * Source-invariant: the agent autostarts on require, so its internals can't be
 * imported. Usage: npx tsx tests/agent-shutdown-inflight.test.ts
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

console.log("\n=== sendWithRetry fails fast during shutdown (no backoff) ===");
const swr = src.slice(src.indexOf("async function sendWithRetry"), src.indexOf("async function sendWithRetry") + 700);
ok(/if \(attempt >= MAX_RETRY \|\| shuttingDown\) throw err/.test(swr),
  "sendWithRetry throws immediately when shuttingDown (so the in-flight batch can be spooled, not stuck in retry)");

console.log("\n=== shutdown waits for the in-flight flush before spooling + marking clean ===");
const sd = src.slice(src.indexOf("async function shutdown"));
// The bounded wait on flushInProgress must appear BEFORE the leftover-spool and the
// clean-exit marker.
// (The loss this did not prevent — a server that reads the batch and does not
// answer — is executed against the real process in
// the-agent-keeps-every-event-it-accepted.test.ts.)
const waitIdx = sd.indexOf("await waitForFlush(1500);");
const abortIdx = sd.indexOf("abortActiveRequests(");
ok(abortIdx > waitIdx && sd.indexOf("logSpool.append(held)") > abortIdx, "…then ends the unanswered request, and spools the batch the flush still holds");
const spoolIdx = sd.indexOf("logSpool.append(leftover)");
const cleanIdx = sd.indexOf("markCleanExit");
ok(waitIdx > 0, "shutdown waits for flushInProgress to clear (bounded)");
ok(waitIdx > 0 && spoolIdx > waitIdx, "the in-flight wait precedes spooling the remaining queue");
ok(waitIdx > 0 && cleanIdx > waitIdx, "the in-flight wait precedes writing the clean-exit marker");
// shuttingDown is set at the very top of shutdown, so the fast-fail is armed before the wait.
const shuttingIdx = sd.indexOf("shuttingDown = true");
ok(shuttingIdx >= 0 && shuttingIdx < waitIdx, "shuttingDown is set before the wait (arms the sendWithRetry fast-fail)");

console.log(`\n=== agent-shutdown-inflight: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); process.exit(1); }
console.log("An in-flight batch is given a chance to deliver/spool before a clean shutdown.");
process.exit(0);

/**
 * Two sources of noise that made real problems harder to find, both taken from
 * field support bundles.
 *
 * 1. Redis was reported DOWN on installs that never ran it.
 *    The ExSIEM server holds no Redis client and reads no REDIS_URL — Redis
 *    exists only as an optional docker-compose component. The health probe
 *    nevertheless defaulted to 127.0.0.1:6379 and called an absent Redis a
 *    failure, putting a red ✗ at the TOP of the issue report: the first thing
 *    an operator reads, for a service the product does not use. Two bundles in
 *    a row opened on that false alarm. Now treated like ClickHouse — absent and
 *    unconfigured is "not configured", while a CONFIGURED Redis that is down
 *    remains a real failure.
 *
 * 2. AI timeouts were logged as errors, with stacks, one per occurrence.
 *    A local llama3 on a box at load 10/12 could not answer inside its window,
 *    and each failure wrote an ERROR with a stack of pure Node internals
 *    (AbortSignal.onAbort → listOnTimeout → processTimers) naming neither the
 *    model nor the request. 129 of them went into a 38MB error log. A timeout
 *    is a capacity signal, not a defect: it is now a WARN, without the stack,
 *    saying what to change, and repeats collapse into a periodic summary.
 *
 * Usage: npx tsx tests/optional-services-noise.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REC = readFileSync(join(__dirname, "../tools/service-health-recorder.mjs"), "utf8");
const RPT = readFileSync(join(__dirname, "../tools/exsiem-issue-report.mjs"), "utf8");
const AI  = readFileSync(join(__dirname, "../server/aiService.ts"), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nOptional-service noise\n");

// ── Redis ───────────────────────────────────────────────────────────────────
ok(/const configured = Boolean\(process\.env\.REDIS_URL\);/.test(REC),
   "probeRedis derives `configured` from REDIS_URL");
ok(/reachable: configured \? false : null/.test(REC),
   "an unconfigured Redis starts as reachable:null, the 'not configured' signal");
ok(/if \(!out\.configured\) out\.reachable = null;/.test(REC),
   "a silent 6379 with no REDIS_URL stays 'not configured' rather than becoming a failure");
ok(/if \(b\.reachable === null\) continue;/.test(REC),
   "diffSnapshots still skips null, so no finding is raised for it");
ok(/r\.configured === false \? "not configured" : "DOWN"/.test(RPT),
   "the issue report's service table says 'not configured', not 'DOWN'");
// The failure case must survive: a Redis someone DID configure and that is down
// is a genuine problem and has to keep reporting as one.
ok(/configured \? false : null/.test(REC) && !/reachable: null,\s*error: null \}/.test(REC),
   "a CONFIGURED but unreachable Redis is still reachable:false (a real failure)");

// ── AI timeouts ─────────────────────────────────────────────────────────────
ok(/error\?\.name === "TimeoutError" \|\| error\?\.name === "AbortError"/.test(AI),
   "a timeout is distinguished from a genuine AI failure");
ok(/_noteAiTimeout\(model\.name \?\? modelType, timeoutMs\)/.test(AI),
   "timeouts go to the collapsing warn path, not aiLog.error");
ok(/aiLog\.warn\(`AI analysis timed out/.test(AI),
   "they are logged at WARN");
const noteFn = AI.slice(AI.indexOf("function _noteAiTimeout"), AI.indexOf("function _noteAiTimeout") + 900);
ok(!/stack/.test(noteFn),
   "no stack is attached — the Node-internal abort stack identified nothing");
ok(/AI_TIMEOUT_VERBOSE/.test(AI) && /AI_TIMEOUT_SUMMARY_MS/.test(AI),
   "repeats collapse: first few verbatim, then a periodic summary");
ok(/raise the model's timeoutMs|smaller model|more headroom/.test(AI),
   "the message says what to actually change");
// A non-timeout failure (bad key, HTTP 500) must still be a loud error with its stack.
ok(/aiLog\.error\(`callAIForAnalysis failed/.test(AI) && /stack: error instanceof Error \? error\.stack : undefined/.test(AI),
   "genuine AI failures keep error level and their stack");

console.log(`\n  ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);

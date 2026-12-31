/**
 * SOAR action LOW fix — add_to_watchlist no longer reports a benign "skipped" (at
 * debug) when the IOC failed to persist.
 *
 * The `add_to_watchlist` executor upserts an IOC into ioc_entries. On a DB error
 * the catch logged at DEBUG and set output.action = "watchlist_update_skipped" —
 * so a genuine persistence failure was invisible and the step still reported
 * success, leaving the operator believing the IOC is being monitored when nothing
 * landed. Fix: log at WARN, and make the output honest (persisted:false + the
 * error). It deliberately still does NOT throw — a transient DB blip on this
 * non-critical enrichment step must not halt an in-flight containment playbook
 * (default onFailure is 'stop') — and the IOC is retained in run context so a
 * downstream condition can branch on `persisted`.
 *
 * The executor is DB-bound; pinned here with source invariants.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const eng = read("server/soarEngine.ts");
const start = eng.indexOf('case "add_to_watchlist":');
// The executor's own text: up to the next case (a fixed-size window cut it short
// as the step grew).
const next = eng.indexOf('\n      case "', start + 1);
const block = eng.slice(start, next > start ? next : start + 8000);

console.log("\n=== add_to_watchlist reports persistence honestly ===");
{
  ok(start > 0, "found the add_to_watchlist executor");
  // Assert behavior, not field adjacency: the success output object carries both
  // action:"added_to_watchlist" and persisted:true. Additional fields (e.g. confidence)
  // may sit between them — [^}]* keeps the match within the one object literal.
  ok(/action: "added_to_watchlist",[^}]*persisted: true/.test(block),
    "the success path marks persisted:true");
  ok(/action: "watchlist_add_failed"/.test(block),
    "a persist failure is labeled failed, not a benign 'skipped'");
  ok(/persisted: false/.test(block), "the failure output carries persisted:false");
  ok(/error: String\(err\?\.message \?\? err\)/.test(block), "the failure output includes the error");
  ok(/slog\.warn\(`SOAR add_to_watchlist failed to persist/.test(block),
    "the failure logs at WARN (was debug — effectively invisible)");
  ok(!/slog\.debug\(`SOAR watchlist upsert failed/.test(block), "the old debug-level swallow is gone");
  ok(/context\.watchlist = \[\.\.\.\(context\.watchlist \|\| \[\]\), \{ ioc, iocType \}\]/.test(block),
    "the IOC is still retained in run context on failure (non-fatal, actionable downstream)");
  // Must NOT throw inside the catch — a transient blip shouldn't halt containment.
  const catchIdx = block.indexOf("} catch (err: any) {");
  const catchBody = block.slice(catchIdx, block.indexOf("break;", catchIdx));
  ok(catchIdx > 0 && !/throw /.test(catchBody), "the catch does not throw (step stays non-fatal by design)");
}

console.log(`\n=== soar-watchlist-honest: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ add_to_watchlist surfaces a persist failure honestly (warn + persisted:false) without halting the playbook.");
process.exit(0);

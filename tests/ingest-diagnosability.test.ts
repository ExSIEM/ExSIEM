/**
 * Two defects that made a field install undiagnosable, both found in support
 * bundles rather than in tests — so they are pinned here.
 *
 * 1. The syslog diag line under-reported the gate.
 *    `_dbgGatePass` counted entries handed TO the gate, not entries that
 *    survived it, and printed as "gatePass". A real bundle showed
 *    `gatePass=380 ... enqueued=235`, which reads as "380 passed, 145 vanished"
 *    when the truth was "the gate dropped 145 as noise/duplicates". That is the
 *    single most common reason an operator reports "the SIEM is not retaining
 *    my logs", and the one line that should have answered it pointed away from
 *    the answer.
 *
 * 2. setupTimescaleDB() raised connection-killing FATALs.
 *    It gated CREATE EXTENSION on pg_available_extensions — which reports files
 *    on disk, not loadability. TimescaleDB also requires being listed in
 *    shared_preload_libraries, and creating it without that is not a soft
 *    error: PostgreSQL raises FATAL "extension timescaledb must be preloaded"
 *    and TERMINATES the backend. One call per cluster worker meant a burst of
 *    those on every start; a field PostgreSQL log carried them for days on an
 *    install where timescaledb was never preloaded.
 *
 * Source-invariant: both need a live PostgreSQL to prove behaviourally.
 *
 * Usage: npx tsx tests/ingest-diagnosability.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SYSLOG = readFileSync(join(__dirname, "../server/syslogServer.ts"), "utf8");
const TSDB   = readFileSync(join(__dirname, "../server/timescaledbSetup.ts"), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nIngest diagnosability\n");

// ── 1. Syslog diag reports the gate honestly ────────────────────────────────
ok(/gateIn=\$\{_dbgGateIn\}/.test(SYSLOG) && /gateDropped=\$\{_dbgGateDrop\}/.test(SYSLOG),
   "diag line reports gateIn and gateDropped, not a single ambiguous 'gatePass'");
ok(!/gatePass=\$\{/.test(SYSLOG),
   "the misleading 'gatePass=' field is gone from the diag line");
ok(/if \(gate\.action === 'drop'\) \{ _dbgGateDrop\+\+; continue; \}/.test(SYSLOG),
   "every gate drop is counted where it happens");
ok(/_dbgGateDrop \/ _dbgGateIn/.test(SYSLOG),
   "the drop share is shown as a percentage, so the ratio needs no arithmetic");
ok(/_dbgReceived = _dbgWorkerOk = _dbgGateIn = _dbgGateDrop = _dbgEnqueued = 0;/.test(SYSLOG),
   "both new counters are reset with the rest of the window");

// ── 2. TimescaleDB is only created when it can actually load ────────────────
const createAt  = TSDB.indexOf("CREATE EXTENSION IF NOT EXISTS timescaledb");
const preloadAt = TSDB.indexOf("shared_preload_libraries");
ok(preloadAt !== -1, "setupTimescaleDB consults shared_preload_libraries");
ok(preloadAt !== -1 && createAt !== -1 && preloadAt < createAt,
   "the preload check happens BEFORE CREATE EXTENSION (after it would be too late — the FATAL already killed the backend)");
ok(/return;/.test(TSDB.slice(preloadAt, createAt)),
   "a missing preload returns early instead of attempting the create");

// The guard must match the library name as a list entry, not as a substring:
// 'timescaledb_toolkit' present without 'timescaledb' must NOT be treated as
// preloaded, or the FATAL comes straight back.
const guard = TSDB.match(/\/\(\^\|\[,\\s\]\)timescaledb\(\[,\\s\]\|\$\)\//);
ok(guard !== null,
   "preload match is anchored to list-entry boundaries (rejects timescaledb_toolkit / mytimescaledb)");

console.log(`\n  ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);

// Test bed for the service health recorder.
//
// The recorder's value is entirely in `diffSnapshots` — the pure function that
// turns two samples into "PostgreSQL restarted". The probes are I/O and their
// correctness is whether they read the right file; the diff is logic and its
// correctness is whether it notices. So this suite feeds it synthetic snapshot
// pairs, one per real incident, and asserts on the event it produces.
//
// The scenarios are not invented. Each one is something that actually happened
// on the development container during the hardening work and was invisible at
// the time — which is why the recorder exists at all:
//
//   · PostgreSQL restarted three times unprompted
//   · the container restarted mid-run
//   · CPU count silently went 8 → 4, invalidating every timing-sensitive gate
//   · /var/log/exsiem reached 1.4 GB with a 504 MB file and 0-byte .gz archives
//
// Also covered, because they are the ways a recorder lies:
//
//   · edge-triggering — a threshold crossed once must not warn on every sample
//   · counter resets — a service restart zeroes its counters and must not read
//     as a huge negative delta or, worse, as a huge positive one
//   · the file format — health events share ExSIEM.log with winston, so they
//     must parse as winston does or they corrupt the file for everything else
//
// Run:  npx tsx tests/service-health-recorder.test.ts
//       npm run test:health
//
//Stump Industries, LLC
import fs from "fs";
import os from "os";
import path from "path";
import {
  diffSnapshots,
  formatEvent,
  winstonTimestamp,
  summariseEvents,
  tailNewLines,
  scanNodeProcesses,
  probeHost,
  probeLogs,
  HealthWriter,
  PG_LOG_PATTERN,
  THRESHOLDS,
} from "../tools/service-health-recorder.mjs";

let passed = 0;
const failures: string[] = [];

function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}

function eq(name: string, actual: unknown, expected: unknown) {
  check(name, Object.is(actual, expected), `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

function has(events: any[], event: string) {
  return events.find((e) => e.event === event);
}

// ── Snapshot fixtures ────────────────────────────────────────────────────────
// A deliberately healthy baseline. Every scenario below is this, with exactly
// one thing changed — so an assertion that fires can only be about that thing.

function healthy(overrides: any = {}) {
  const base = {
    ts: "2026-08-07T12:00:00.000Z",
    postgres: {
      service: "postgres", host: "127.0.0.1", port: 5432,
      reachable: true, queryable: true, error: null,
      connectLatencyMs: 1, queryLatencyMs: 3,
      postmasterStart: "2026-08-07T09:00:00",
      maxConnections: 100, backends: 12, idleInTxn: 0, waitingOnLock: 0,
      longestXactSec: 2, deadlocks: 0, rollbacks: 40, tempBytes: 0, dbBytes: 300 * 1024 * 1024,
    },
    redis: {
      service: "redis", host: "127.0.0.1", port: 6379, reachable: true, error: null,
      version: "7.0.15", uptimeSec: 10_000, connectedClients: 3,
      usedMemoryBytes: 8 * 1024 * 1024, maxMemoryBytes: 0,
      evictedKeys: 0, rejectedConnections: 0, blockedClients: 0,
    },
    clickhouse: { service: "clickhouse", configured: false, reachable: null },
    exsiem: {
      service: "exsiem", port: 5000, listening: true, reachable: true, error: null,
      httpStatus: 200, httpLatencyMs: 5,
      nodeProcesses: 8, nodeRssBytes: 800 * 1024 * 1024, pids: [10, 11, 12, 13, 14, 15, 16, 17],
    },
    host: {
      service: "host", cpuCount: 8, cgroupCpuLimit: 8,
      load1: 1.2, load5: 1.0, load15: 0.9,
      uptimeSec: 86_400, bootId: "aaaaaaaa-0000-0000-0000-000000000000",
      memTotalBytes: 16 * 1024 ** 3, memAvailableBytes: 10 * 1024 ** 3,
      swapTotalBytes: 0, swapFreeBytes: 0,
      oomEvents: 0, oomKills: 0,
      diskTotalBytes: 252 * 1024 ** 3, diskAvailBytes: 100 * 1024 ** 3,
    },
    logs: { service: "logs", dir: "/var/log/exsiem", totalBytes: 50 * 1024 ** 2, fileCount: 6, largest: { name: "ExSIEM-2026-08-07.log", bytes: 40 * 1024 ** 2 }, emptyArchives: 0 },
    pgLog: { path: "/var/log/postgresql/postgresql-16-main.log", lines: [], truncated: 0, rotated: false, error: null },
  };
  return deepMerge(base, overrides);
}

function deepMerge(a: any, b: any): any {
  const out: any = Array.isArray(a) ? [...a] : { ...a };
  for (const [k, v] of Object.entries(b ?? {})) {
    out[k] = v && typeof v === "object" && !Array.isArray(v) && a?.[k] && typeof a[k] === "object" && !Array.isArray(a[k])
      ? deepMerge(a[k], v) : v;
  }
  return out;
}

console.log("\n═══ service health recorder ═══\n");

// ── 1. Baseline on the first sample ──────────────────────────────────────────
// A recorder that says nothing until something breaks leaves you unable to tell
// "it was fine and then broke" from "it was already broken when I started".
{
  const events = diffSnapshots(null, healthy());
  check("1a first sample emits a baseline", events.length > 0, `got ${events.length} events`);
  check("1b baseline records postgres start time", !!has(events, "postgres_baseline"));
  check("1c baseline records the host shape", !!has(events, "host_baseline"));
  eq("1d baseline is informational, not alarming", events.every((e) => e.level === "info"), true);
  const hostBaseline = has(events, "host_baseline");
  eq("1e baseline carries the cpu count", hostBaseline?.cpuCount, 8);

  // A first sample of a BROKEN system must be loud, not a quiet baseline.
  const down = diffSnapshots(null, healthy({ postgres: { reachable: false, queryable: false, error: "ECONNREFUSED" } }));
  const ev = has(down, "postgres_down");
  check("1f a first sample of a dead service is an error", ev?.level === "error", `level=${ev?.level}`);
  eq("1g and it records why", ev?.error, "ECONNREFUSED");
}

// ── 2. PostgreSQL restarted ──────────────────────────────────────────────────
// The headline scenario. postmaster_start_time moving is unambiguous proof the
// database process changed identity, and it is the only signal that survives a
// restart fast enough that no sample ever saw it down.
{
  const before = healthy();
  const after = healthy({ postgres: { postmasterStart: "2026-08-07T12:30:00" } });
  const events = diffSnapshots(before, after);
  const ev = has(events, "postgres_restarted");
  check("2a a postmaster start-time change is detected", !!ev);
  eq("2b it is an error", ev?.level, "error");
  eq("2c it records where it came from", ev?.from, "2026-08-07T09:00:00");
  eq("2d it records where it went", ev?.to, "2026-08-07T12:30:00");

  // The restart is caught even though postgres never appeared down — this is
  // the whole point. Two samples ten seconds apart will routinely straddle a
  // restart without either one observing an outage.
  eq("2e no false 'down' event alongside it", has(events, "postgres_down"), undefined);

  // And it must not fire when nothing moved.
  eq("2f steady state is silent", diffSnapshots(healthy(), healthy()).length, 0);
}

// ── 3. Host / container restarted ────────────────────────────────────────────
{
  const bootChanged = diffSnapshots(healthy(), healthy({ host: { bootId: "bbbbbbbb-1111-1111-1111-111111111111", uptimeSec: 30 } }));
  const ev = has(bootChanged, "host_restarted");
  check("3a a boot-id change is detected", !!ev);
  eq("3b it is an error", ev?.level, "error");
  eq("3c reported once, not twice", bootChanged.filter((e) => e.event === "host_restarted").length, 1);

  // Some containers keep the boot id. Uptime going backwards is the fallback,
  // and it must work on its own.
  const uptimeOnly = diffSnapshots(healthy({ host: { bootId: null } }), healthy({ host: { bootId: null, uptimeSec: 30 } }));
  check("3d uptime going backwards is detected without a boot id", !!has(uptimeOnly, "host_restarted"));

  // Uptime rising is normal and must be silent.
  eq("3e uptime rising is not a restart",
    has(diffSnapshots(healthy(), healthy({ host: { uptimeSec: 90_000 } })), "host_restarted"), undefined);
}

// ── 4. CPU count changed ─────────────────────────────────────────────────────
// This one happened and quietly invalidated a timing-sensitive acceptance gate.
// Nothing crashed; the numbers just stopped meaning what they had meant.
{
  const events = diffSnapshots(healthy(), healthy({ host: { cpuCount: 4, cgroupCpuLimit: 4 } }));
  const ev = has(events, "cpu_count_changed");
  check("4a a cpu count change is detected", !!ev);
  eq("4b from", ev?.from, 8);
  eq("4c to", ev?.to, 4);
  check("4d the message says why it matters", /not comparable/i.test(ev?.message ?? ""), ev?.message);
  // Gaining CPUs matters just as much — results before and after still are not
  // comparable, so this is symmetric on purpose.
  check("4e gaining cpus is reported too", !!has(diffSnapshots(healthy(), healthy({ host: { cpuCount: 16 } })), "cpu_count_changed"));
}

// ── 5. Edge triggering ───────────────────────────────────────────────────────
// A threshold warning that repeats every sample is how a log becomes unreadable
// and how a real event gets buried. Crossing must fire once.
{
  const low = healthy({ postgres: { backends: 12 } });
  const high1 = healthy({ postgres: { backends: 85 } });
  const high2 = healthy({ postgres: { backends: 90 } });

  const crossing = diffSnapshots(low, high1);
  check("5a crossing the connection threshold warns", !!has(crossing, "postgres_connections_high"));
  eq("5b staying above it does NOT warn again", has(diffSnapshots(high1, high2), "postgres_connections_high"), undefined);
  check("5c coming back down is recorded as recovery", !!has(diffSnapshots(high2, low), "postgres_connections_normal"));
  // ...and re-crossing after recovery fires again. Otherwise a flapping service
  // reports its first incident and then goes silent forever.
  check("5d re-crossing fires again", !!has(diffSnapshots(low, high1), "postgres_connections_high"));

  const ev = has(crossing, "postgres_connections_high");
  eq("5e the warning carries the numbers", ev?.backends, 85);
  eq("5f and the percentage", ev?.pct, 85);
  check("5g the threshold is the documented one", THRESHOLDS.pgConnPct === 80);
}

// ── 6. Counter deltas across a restart ───────────────────────────────────────
// pg_stat_database's counters reset when the database restarts. Naive
// subtraction turns that into a nonsense negative; naive absolute reporting
// turns it into a fake spike. Neither may happen.
{
  const withDeadlocks = healthy({ postgres: { deadlocks: 7 } });
  const rose = diffSnapshots(healthy({ postgres: { deadlocks: 4 } }), withDeadlocks);
  const ev = has(rose, "postgres_deadlock");
  check("6a new deadlocks are reported", !!ev);
  eq("6b as the delta, not the total", ev?.deadlocks, 3);
  eq("6c with the running total alongside", ev?.total, 7);

  // Counter reset (restart): 7 → 0. Must not report -7, and must not report 0
  // as an event at all.
  const afterReset = diffSnapshots(withDeadlocks, healthy({ postgres: { deadlocks: 0, postmasterStart: "2026-08-07T13:00:00" } }));
  eq("6d a counter reset does not fabricate a deadlock event", has(afterReset, "postgres_deadlock"), undefined);
  check("6e but the restart that caused it IS reported", !!has(afterReset, "postgres_restarted"));

  // Same rule for redis's counters.
  const evicted = has(diffSnapshots(healthy(), healthy({ redis: { evictedKeys: 500 } })), "redis_evictions");
  eq("6f redis evictions are reported as a delta", evicted?.evicted, 500);
  const rejected = has(diffSnapshots(healthy(), healthy({ redis: { rejectedConnections: 3 } })), "redis_rejected_connections");
  eq("6g rejected connections are an error, not a warning", rejected?.level, "error");
  eq("6h redis restart detected by uptime going backwards",
    has(diffSnapshots(healthy(), healthy({ redis: { uptimeSec: 12 } })), "redis_restarted")?.level, "error");
}

// ── 7. Reachable but not queryable ───────────────────────────────────────────
// The failure mode a TCP check misses entirely: the port is open, the
// connection succeeds, and every query hangs.
{
  const sick = healthy({ postgres: { reachable: true, queryable: false, error: "timeout expired" } });
  const events = diffSnapshots(healthy(), sick);
  const ev = has(events, "postgres_not_queryable");
  check("7a a bound-but-unresponsive database is caught", !!ev);
  eq("7b it is an error", ev?.level, "error");
  eq("7c it records the driver's message", ev?.error, "timeout expired");
  eq("7d it is not miscategorised as 'down'", has(events, "postgres_down"), undefined);
  eq("7e and it does not repeat while it stays sick", has(diffSnapshots(sick, sick), "postgres_not_queryable"), undefined);

  // The same idea for the app: listening, but /api/health is not OK.
  const notServing = has(diffSnapshots(healthy(), healthy({ exsiem: { listening: true, reachable: false, httpStatus: 503 } })), "exsiem_not_serving");
  eq("7f a listening-but-unhealthy app is caught", notServing?.level, "error");
  eq("7g with the status code", notServing?.httpStatus, 503);
}

// ── 8. Worker loss ───────────────────────────────────────────────────────────
// The server clusters. Losing workers one at a time degrades throughput without
// ever failing a health check, because the survivors keep answering.
{
  const lost = diffSnapshots(healthy(), healthy({ exsiem: { nodeProcesses: 5, pids: [10, 11, 12, 13, 14] } }));
  const ev = has(lost, "exsiem_workers_lost");
  check("8a losing workers is detected", !!ev);
  eq("8b with the count lost", ev?.lost, 3);
  eq("8c a partial loss is a warning", ev?.level, "warn");
  check("8d the pids before and after are recorded", Array.isArray(ev?.pidsBefore) && Array.isArray(ev?.pidsNow));

  // All of them gone is a different severity.
  const allGone = has(diffSnapshots(healthy(), healthy({ exsiem: { nodeProcesses: 0, pids: [], listening: false, reachable: false } })), "exsiem_workers_lost");
  eq("8e losing every worker is an error", allGone?.level, "error");

  check("8f workers coming back is recorded",
    !!has(diffSnapshots(healthy({ exsiem: { nodeProcesses: 2 } }), healthy()), "exsiem_workers_started"));
}

// ── 9. The log directory as a failing service ────────────────────────────────
// Observed live: 1.4 GB total, one 504 MB file, and .gz archives of zero bytes —
// rotation "succeeding" while throwing the history away.
{
  const big = healthy({ logs: { totalBytes: 3000 * 1024 ** 2, largest: { name: "ExSIEM-2026-08-05.log", bytes: 504 * 1024 ** 2 }, emptyArchives: 3 } });
  const events = diffSnapshots(healthy(), big);
  check("9a an oversized log directory is reported", !!has(events, "log_dir_large"));
  const file = has(events, "log_file_large");
  check("9b an oversized single file is reported", !!file);
  check("9c naming the file", /ExSIEM-2026-08-05\.log/.test(file?.message ?? ""), file?.message);
  const empty = has(events, "log_archive_empty");
  check("9d zero-byte archives are reported", !!empty);
  check("9e explaining that history is being lost", /history is being lost/i.test(empty?.message ?? ""), empty?.message);
  eq("9f staying large does not re-report", has(diffSnapshots(big, big), "log_dir_large"), undefined);

  const unreadable = has(diffSnapshots(healthy(), healthy({ logs: { error: "EACCES" } })), "log_dir_unreadable");
  eq("9g an unreadable log dir is an error", unreadable?.level, "error");
}

// ── 10. Host resource pressure and OOM ───────────────────────────────────────
{
  const oom = has(diffSnapshots(healthy(), healthy({ host: { oomKills: 2 } })), "oom_kill");
  eq("10a OOM kills are an error", oom?.level, "error");
  eq("10b reported as a delta", oom?.kills, 2);

  const mem = has(diffSnapshots(healthy(), healthy({ host: { memAvailableBytes: 0.5 * 1024 ** 3 } })), "memory_low");
  check("10c low memory is reported", !!mem);
  eq("10d memory that is merely lower is not", has(diffSnapshots(healthy(), healthy({ host: { memAvailableBytes: 8 * 1024 ** 3 } })), "memory_low"), undefined);

  check("10e low disk is reported", !!has(diffSnapshots(healthy(), healthy({ host: { diskAvailBytes: 5 * 1024 ** 3 } })), "disk_low"));

  const load = has(diffSnapshots(healthy(), healthy({ host: { load1: 40 } })), "load_high");
  check("10f high load is reported", !!load);
  check("10g relative to the cpu count", /8 cpu/.test(load?.message ?? ""), load?.message);
  // 12 on 8 cpus is 1.5× — busy, not alarming. The threshold is per-cpu for a
  // reason and a fixed load number would fire constantly on a big machine.
  eq("10h load is judged per-cpu, not absolutely", has(diffSnapshots(healthy(), healthy({ host: { load1: 12 } })), "load_high"), undefined);
}

// ── 11. PostgreSQL's own log ─────────────────────────────────────────────────
{
  const lines = [
    "2026-08-07 05:12:01.001 UTC [123] FATAL:  the database system is in recovery mode",
    "2026-08-07 05:12:02.002 UTC [124] LOG:  server process (PID 991) was terminated by signal 9: Killed",
  ];
  const events = diffSnapshots(healthy(), healthy({ pgLog: { lines } }));
  const fatal = events.filter((e) => e.event === "postgres_log_fatal");
  eq("11a every matching log line becomes an event", fatal.length, 2);
  eq("11b at error level", fatal.every((e) => e.level === "error"), true);
  check("11c carrying the raw line", fatal[0]?.logLine === lines[0], fatal[0]?.logLine);

  const truncated = has(diffSnapshots(healthy(), healthy({ pgLog: { lines: [lines[0]], truncated: 14 } })), "postgres_log_truncated");
  check("11d dropped lines are declared, never silent", !!truncated);
  eq("11e with the count", truncated?.truncated, 14);

  const unreadable = has(diffSnapshots(healthy(), healthy({ pgLog: { error: "EACCES" } })), "postgres_log_unreadable");
  check("11f an unreadable pg log is itself reported", !!unreadable);
  check("11g saying what will be missed", /go unrecorded/i.test(unreadable?.message ?? ""), unreadable?.message);
  eq("11h and not repeated every sample",
    has(diffSnapshots(healthy({ pgLog: { error: "EACCES" } }), healthy({ pgLog: { error: "EACCES" } })), "postgres_log_unreadable"), undefined);
}

// ── 12. The pattern that decides what counts as a failure ────────────────────
// If this regex is wrong the recorder is blind, so it is asserted directly
// rather than only through the diff.
{
  const shouldMatch = [
    "2026-08-07 05:12:01 UTC [1] FATAL:  password authentication failed for user \"exsiem\"",
    "2026-08-07 05:12:01 UTC [1] PANIC:  could not write to file",
    "server process (PID 991) was terminated by signal 9: Killed",
    "LOG:  out of memory",
    "ERROR:  deadlock detected",
    "FATAL:  sorry, too many connections already",
    "LOG:  database system was not properly shut down; automatic recovery in progress",
    "LOG:  checkpoints are occurring too frequently (2 seconds apart)",
  ];
  for (const [i, line] of shouldMatch.entries()) {
    check(`12a.${i} pattern matches a real failure line`, PG_LOG_PATTERN.test(line), line.slice(0, 60));
  }
  const shouldNotMatch = [
    "2026-08-07 05:12:01 UTC [1] LOG:  database system is ready to accept connections",
    "2026-08-07 05:12:01 UTC [1] LOG:  checkpoint complete: wrote 42 buffers",
    "2026-08-07 05:12:01 UTC [1] LOG:  received fast shutdown request",
    "STATEMENT:  SELECT * FROM security_events WHERE tenant_id = $1",
  ];
  for (const [i, line] of shouldNotMatch.entries()) {
    check(`12b.${i} pattern ignores routine chatter`, !PG_LOG_PATTERN.test(line), line.slice(0, 60));
  }
}

// ── 13. Tailing by byte offset ───────────────────────────────────────────────
// Real file, real cursor. Each sample must see only what is new, and rotation
// must reset rather than replay.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-health-"));
  const file = path.join(dir, "pg.log");

  fs.writeFileSync(file, "LOG:  ready\nFATAL:  boom one\n");
  const first = tailNewLines(file, 0, PG_LOG_PATTERN, 10);
  eq("13a first read returns only matching lines", first.lines.length, 1);
  eq("13b and advances the cursor to EOF", first.cursor, fs.statSync(file).size);

  const nothingNew = tailNewLines(file, first.cursor, PG_LOG_PATTERN, 10);
  eq("13c re-reading with the cursor returns nothing", nothingNew.lines.length, 0);

  fs.appendFileSync(file, "LOG:  fine\nPANIC:  boom two\n");
  const second = tailNewLines(file, first.cursor, PG_LOG_PATTERN, 10);
  eq("13d only the new failure is returned", second.lines.length, 1);
  check("13e and it is the new one", /boom two/.test(second.lines[0]), second.lines[0]);

  // Rotation: the file shrinks. Replaying it from the old offset would either
  // throw or silently return garbage; it must restart from zero instead.
  fs.writeFileSync(file, "FATAL:  after rotation\n");
  const rotated = tailNewLines(file, second.cursor, PG_LOG_PATTERN, 10);
  eq("13f rotation is detected", rotated.rotated, true);
  eq("13g and the new file is read from the start", rotated.lines.length, 1);

  // The per-sample cap counts what it drops.
  fs.writeFileSync(file, Array.from({ length: 25 }, (_, i) => `FATAL:  line ${i}`).join("\n") + "\n");
  const capped = tailNewLines(file, 0, PG_LOG_PATTERN, 10);
  eq("13h the cap is enforced", capped.lines.length, 10);
  eq("13i and the overflow is counted, not hidden", capped.truncated, 15);

  const missing = tailNewLines(path.join(dir, "nope.log"), 0, PG_LOG_PATTERN, 10);
  eq("13j a missing file is an error, not a throw", missing.error, "ENOENT");
  eq("13k and returns no lines", missing.lines.length, 0);

  fs.rmSync(dir, { recursive: true, force: true });
}

// ── 14. On-disk format ───────────────────────────────────────────────────────
// Health events are appended to ExSIEM.log, which winston also writes. If the
// shape does not match, the recorder corrupts the file for every other reader —
// so this asserts against the format server/logger.ts actually emits.
{
  const now = new Date(2026, 7, 7, 13, 4, 5, 67);
  eq("14a timestamp matches winston's 'YYYY-MM-DD HH:mm:ss.SSS'", winstonTimestamp(now), "2026-08-07 13:04:05.067");

  const line = formatEvent({ level: "error", service: "postgres", event: "postgres_restarted", message: "PostgreSQL RESTARTED", from: "a", to: "b" }, now);
  const parsed = JSON.parse(line);
  eq("14b the line is a single JSON object", typeof parsed, "object");
  eq("14c with winston's timestamp field", parsed.timestamp, "2026-08-07 13:04:05.067");
  eq("14d with winston's level field", parsed.level, "error");
  eq("14e with winston's message field", parsed.message, "PostgreSQL RESTARTED");
  eq("14f namespaced service so it never collides with an app service", parsed.service, "health:postgres");
  eq("14g tagged so a reader can filter recorder lines out", parsed.recorder, "service-health-recorder");
  eq("14h detail fields survive", parsed.from, "a");
  check("14i the line contains no raw newline", !line.slice(0, -1).includes("\n"));
}

// ── 15. Writing to /var/log/exsiem ───────────────────────────────────────────
// Against a real directory, because the routing rule — everything to ExSIEM.log,
// errors ALSO to ExSIEM.error — is the user-visible contract.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-health-write-"));
  const writer = new HealthWriter(dir, { maxHealthBytes: 400 });

  writer.writeEvents([
    { level: "info", service: "host", event: "host_baseline", message: "baseline" },
    { level: "warn", service: "logs", event: "log_dir_large", message: "big" },
    { level: "error", service: "postgres", event: "postgres_restarted", message: "restarted" },
  ]);

  const main = fs.readFileSync(path.join(dir, "ExSIEM.log"), "utf8").trim().split("\n");
  const err = fs.readFileSync(path.join(dir, "ExSIEM.error"), "utf8").trim().split("\n");
  eq("15a every event goes to ExSIEM.log", main.length, 3);
  eq("15b only errors go to ExSIEM.error", err.length, 1);
  eq("15c and it is the right one", JSON.parse(err[0]).event, "postgres_restarted");
  eq("15d every main line parses as JSON", main.every((l) => { try { JSON.parse(l); return true; } catch { return false; } }), true);
  eq("15e no write failures", writer.writeFailures, 0);

  // Appending must not clobber what is already there — ExSIEM.log is shared.
  writer.writeEvents([{ level: "info", service: "host", event: "host_baseline", message: "again" }]);
  eq("15f writes append rather than truncate", fs.readFileSync(path.join(dir, "ExSIEM.log"), "utf8").trim().split("\n").length, 4);

  // The raw snapshot stream self-rotates: a recorder that fills the disk it is
  // watching has defeated itself.
  for (let i = 0; i < 12; i++) writer.writeSnapshot(healthy({ ts: `2026-08-07T12:00:${String(i).padStart(2, "0")}.000Z` }));
  check("15g the raw snapshot log rotates at its cap", fs.existsSync(path.join(dir, "ExSIEM-health.jsonl.1")));
  check("15h and the live file stays under the cap", fs.statSync(path.join(dir, "ExSIEM-health.jsonl")).size < 400 * 4);

  fs.rmSync(dir, { recursive: true, force: true });
}

// ── 16. Reading the record back ──────────────────────────────────────────────
// `npm run health:report` is the deliverable — the recorder only matters if the
// answer to "what happened?" can be got out of it afterwards.
{
  const now = new Date(2026, 7, 7, 13, 0, 0, 0);
  const lines = [
    // A winston line from the application. Must be ignored: it is not ours.
    JSON.stringify({ timestamp: "2026-08-07 12:59:00.000", level: "info", message: "ExSIEM logger initialized", service: "logger" }),
    formatEvent({ level: "error", service: "postgres", event: "postgres_restarted", message: "PostgreSQL RESTARTED (1)" }, now),
    formatEvent({ level: "error", service: "postgres", event: "postgres_restarted", message: "PostgreSQL RESTARTED (2)" }, now),
    formatEvent({ level: "warn", service: "host", event: "cpu_count_changed", message: "CPU count changed 8 → 4" }, now),
    formatEvent({ level: "info", service: "host", event: "host_baseline", message: "baseline" }, now),
    "not json at all",
  ];
  const { byEvent, timeline } = summariseEvents(lines);

  const restarts = byEvent.find((e: any) => e.key === "postgres/postgres_restarted");
  eq("16a repeated events are counted", restarts?.count, 2);
  eq("16b the summary is ordered by frequency", byEvent[0].key, "postgres/postgres_restarted");
  check("16c application log lines are not miscounted as health events",
    !byEvent.some((e: any) => e.key.includes("logger")), JSON.stringify(byEvent.map((e: any) => e.key)));
  check("16d malformed lines do not break the report", byEvent.length === 3, `got ${byEvent.length}`);
  eq("16e the problem timeline holds errors and warnings only", timeline.length, 3);
  eq("16f and excludes informational events", timeline.some((o: any) => o.level === "info"), false);
}

// ── 17. The probes run on this machine ───────────────────────────────────────
// Not asserting values — those depend on the host. Asserting that each probe
// returns a usable shape and does not throw, because a probe that throws takes
// the recorder down with it, and the recorder must outlive what it watches.
{
  const host = probeHost();
  check("17a probeHost reports a cpu count", typeof host.cpuCount === "number" && host.cpuCount > 0, JSON.stringify(host.cpuCount));
  check("17b probeHost reports load", typeof host.load1 === "number");
  check("17c probeHost reports uptime", host.uptimeSec === null || typeof host.uptimeSec === "number");

  const procs = scanNodeProcesses();
  check("17d scanNodeProcesses returns a count", typeof procs.nodeProcesses === "number");
  check("17e and a pid list of that length", procs.pids.length === procs.nodeProcesses, `${procs.pids.length} vs ${procs.nodeProcesses}`);

  // Probes must survive a /proc that is not there at all.
  const noProc = scanNodeProcesses(path.join(os.tmpdir(), "definitely-not-proc"));
  eq("17f a missing /proc yields zero, not a throw", noProc.nodeProcesses, 0);
  const noCgroup = probeHost("/proc", path.join(os.tmpdir(), "definitely-not-cgroup"));
  check("17g a missing cgroup tree is survivable", typeof noCgroup.cpuCount === "number");

  const logs = probeLogs(fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-health-empty-")));
  eq("17h an empty log dir reports zero bytes", logs.totalBytes, 0);
  eq("17i and no error", logs.error, undefined);
  const badLogs = probeLogs(path.join(os.tmpdir(), "definitely-not-a-log-dir"));
  eq("17j a missing log dir reports the errno instead of throwing", badLogs.error, "ENOENT");
}

// ── 18. The recorder is silent when nothing is wrong ─────────────────────────
// Asserted last and deliberately: every scenario above proves the recorder can
// speak. This proves it can stay quiet, which is what makes the speaking mean
// something.
{
  let prev = healthy();
  let total = 0;
  for (let i = 1; i <= 50; i++) {
    // Realistic jitter: counters climb, load wobbles, backends move around.
    const next = healthy({
      ts: `2026-08-07T12:${String(i).padStart(2, "0")}:00.000Z`,
      postgres: { backends: 10 + (i % 7), rollbacks: 40 + i, tempBytes: i * 1024 },
      redis: { uptimeSec: 10_000 + i * 60, connectedClients: 2 + (i % 4) },
      host: { uptimeSec: 86_400 + i * 60, load1: 1 + (i % 3) * 0.4 },
      exsiem: { httpLatencyMs: 4 + (i % 5) },
      logs: { totalBytes: (50 + i) * 1024 ** 2 },
    });
    total += diffSnapshots(prev, next).length;
    prev = next;
  }
  eq("18a 50 healthy samples produce zero events", total, 0);
}

// ── Result ───────────────────────────────────────────────────────────────────

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) {
  console.log(`✓ service health recorder: ${passed} assertions passed`);
  process.exit(0);
} else {
  console.log(`✗ service health recorder: ${failures.length} failed, ${passed} passed\n`);
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}

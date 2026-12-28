/**
 * What is held in memory must be written down before the process goes away.
 *
 * THE SHAPE OF THE BUG. Several hot paths coalesce in memory and write on a timer,
 * because one row-lock per request does not scale: API-key usage, IOC hit counts,
 * AI enrichment verdicts, suppressed notifications, deferred offense evidence, and
 * the durable audit row behind every compliance-critical event. Each is correct
 * while the process lives. Each used to die at SIGTERM, which is not a rare event
 * — it is every upgrade (`exsiem-update`), every redeploy, every heap recycle.
 *
 * The worst of them was the audit row. auditLog() registers its durable write
 * synchronously and never awaits it, so the row for "evidence exported", "tenant
 * locked down", "retention changed", "user deleted" lands a few milliseconds after
 * the response. A SIGTERM inside those milliseconds left the event in the rotating
 * winston file and MISSING from security_audit_events — the table the audit UI and
 * every compliance query read, which exists precisely so that an admin destroying
 * evidence leaves a queryable trace. server/security.ts had named this in a comment
 * ("a graceful shutdown has the same blind spot") and nothing had closed it.
 *
 * WHAT THIS PINS, read out of the real gracefulShutdown body with comments stripped
 * (a sentence describing a drain must not satisfy a gate — see tests/_strip-comments.ts):
 *
 *   1. every exported flush/drain/await helper in server/ is either called by the
 *      shutdown or carries a stated reason here for why it is not. The reasons are
 *      checked against live source too, so one cannot outlive the thing it excuses;
 *   2. the four that were losing data are awaited: the offense-mapping reconcile,
 *      the API-key usage window, the notification-suppression report, and the
 *      pending audit writes;
 *   3. ORDER, which is the half that silently rots: the offense-mapping reconcile
 *      runs AFTER batchLogWriter.flushAll() (its queued mappings need their logs
 *      committed, or they drop again), and the audit drain is LAST of the DB writes
 *      (every step above it can still emit an audit event);
 *   4. the OTLP alert batch is waited on rather than dropped — and, alone among the
 *      drains, against a DEADLINE: stopOtlpExporter() is synchronous and could only
 *      fire-and-forget its own flush, while processRetries() walks due entries serially
 *      at up to one destination timeout each, so an unbounded wait on a collector that
 *      has been down could spend the whole force-exit budget and turn a clean restart
 *      into an unclean one;
 *   5. flushApiKeyUsage() really is awaitable — it returns the writes instead of
 *      dropping them — because awaiting a function that returns void is the same
 *      loss one tick later.
 *
 * RED-PROOF — ten mutations, each run against a green baseline and then reverted, with
 * the new failures each one cost: the audit drain deleted (3) or moved above the IOC
 * flush so it is no longer last (1); the offense-mapping drain deleted (4) or moved
 * above flushAll (1); the API-key flush deleted (3); the suppression report deleted
 * (3); the OTLP flush left unbounded (2) or dropped entirely (2); flushApiKeyUsage
 * reverted to `: void` with un-awaited writes (3); and a stale allowlist entry for a
 * helper that no longer exists (1). Deleting a drain costs more than its own assertion
 * because the "audit is last" check also requires the drains above it to be present.
 *
 * Run: npx tsx tests/shutdown-drains-in-memory-state.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

/** gracefulShutdown's own body, brace-matched out of server/index.ts, comments gone. */
function shutdownBody(): string {
  const src = stripComments(read("server/index.ts"));
  const start = src.indexOf("const gracefulShutdown = async (signal: string) => {");
  if (start < 0) return "";
  let depth = 0, i = src.indexOf("{", start);
  const open = i;
  for (; i < src.length; i++) {
    if (src[i] === "{") depth++;
    else if (src[i] === "}" && --depth === 0) return src.slice(open, i + 1);
  }
  return "";
}

const body = shutdownBody();
console.log("1. the shutdown body can be read at all");
ok(body.length > 2000, `gracefulShutdown's body was found and is substantial (${body.length} chars)`);
ok(/process\.exit\(/.test(body), "…and it is the one that ends in process.exit");

/**
 * Helpers the shutdown does NOT call, each with the reason it does not have to.
 * Every key must still exist in server/ — a reason that outlives its function is a
 * hole the next coalescer slips through.
 */
const NOT_DRAINED: Record<string, string> = {
  drainDecisionWrites:
    "aiAgentGateway tracks a decision write only under opts.awaitPersist, which only tests pass; " +
    "the production path drops the promise, so the queue is empty at shutdown and draining it is decoration",
  drainForwardSpool:
    "ingestForwarder replays the ON-DISK spool with this; the shutdown direction is the opposite one, " +
    "and stopIngestForwarder() already calls flushBufferToSpool()",
  drainLeftoverStaging:
    "nothing in memory: the staging table is in Postgres and write-ahead logged, and each drain batch is an atomic CTE, " +
    "so rows still there at shutdown stay there; this export is the START-UP direction — it carries them into " +
    "security_logs when the mode has been turned off",
  drainEarlyIntake:
    "the stop-WHILE-STARTING direction (index.ts stopWhileStarting, and the early intake's own stop): it reads the syslog " +
    "socket's queue before a process that has no listener yet exits. gracefulShutdown is only installed once start-up " +
    "has finished, by which time the listener owns that socket and closeSyslogIntake() reads it until it is quiet",
  drainLaneWith:
    "the ingest queue lives in Postgres and the drain move is an atomic CTE, so an interrupted lane leaves " +
    "its rows queued for the next drainer; this export is the per-lane test seam",
};

console.log("\n2. every in-memory coalescer is drained, or says why not");
const serverFiles = readdirSync(join(ROOT, "server"), { recursive: true } as any)
  .map(String).filter((f) => f.endsWith(".ts"));
const helpers = new Map<string, string>();   // name -> file
for (const f of serverFiles) {
  const src = stripComments(read(join("server", f)));
  for (const m of src.matchAll(/^export (?:async )?function ((?:flush|drain|awaitPending)[A-Za-z0-9_]*)\s*\(/gm)) {
    helpers.set(m[1], f);
  }
}
ok(helpers.size >= 8, `found the coalescer drains in server/ to check (${helpers.size}: ${[...helpers.keys()].sort().join(", ")})`);
for (const [name, file] of [...helpers].sort()) {
  if (NOT_DRAINED[name]) continue;
  ok(new RegExp(`\\b${name}\\b`).test(body), `gracefulShutdown calls ${name}() (server/${file})`);
}
for (const name of Object.keys(NOT_DRAINED)) {
  ok(helpers.has(name), `the reason recorded for ${name}() still names a function that exists in server/`);
}

console.log("\n3. the four that were losing data are AWAITED");
for (const [fn, what] of [
  ["awaitPendingAuditWrites", "the durable audit row behind every compliance-critical event"],
  ["drainPendingOffenseMappings", "offense evidence links deferred by the FK race"],
  ["flushApiKeyUsage", "the API-key usage window (usage_count / last_used_at)"],
] as const) {
  ok(new RegExp(`await ${fn}\\(\\)`).test(body), `${what} is awaited, not dropped (await ${fn}())`);
}
ok(/flushNotificationSuppression\(\)/.test(body), "the notification-suppression report runs (it writes to the log, so it needs no await)");
ok(/flushOtlpExport\(\)\.then/.test(body) && body.indexOf("flushOtlpExport()") < body.indexOf("stopOtlpExporter()"),
  "the OTLP alert batch is flushed BEFORE stopOtlpExporter(), whose own flush can only be fire-and-forget");
ok(/Promise\.race\(\[\s*flushOtlpExport\(\)/.test(body) && /OTLP_SHUTDOWN_FLUSH_MS/.test(body),
  "…and that one is raced against a deadline, because its peer is a third party's server and not our database");

console.log("\n4. order: the two constraints that silently rot");
const atFlushAll = body.indexOf("batchLogWriter.flushAll()");
const atMappings = body.indexOf("await drainPendingOffenseMappings()");
const atAudit = body.indexOf("await awaitPendingAuditWrites()");
ok(atFlushAll > 0 && atMappings > atFlushAll,
  "the offense-mapping reconcile runs after batchLogWriter.flushAll() — its queued mappings need their logs committed");
const otherWrites = ["flushIocDetectionBumps()", "await flushApiKeyUsage()", "flushNotificationSuppression()", "await drainPendingOffenseMappings()"];
ok(atAudit > 0 && otherWrites.every((w) => { const i = body.indexOf(w); return i > 0 && i < atAudit; }),
  "the audit drain is the LAST of the DB writes — every step above it can still emit an audit event");

console.log("\n5. flushApiKeyUsage is really awaitable (a void flush is the same loss, one tick later)");
const keySrc = stripComments(read("server/apiKeyService.ts"));
ok(/export async function flushApiKeyUsage\(\): Promise<void>/.test(keySrc), "it is declared async and returns Promise<void>");
ok(/function writeUsage\([^)]*\): Promise<void>/.test(keySrc), "…and writeUsage hands its write back instead of swallowing it");
ok(/await Promise\.allSettled\(writes\)/.test(keySrc), "…so the flush waits for the rows to land, and one failure cannot reject the drain");
ok(/setTimeout\(\(\) => \{ void flushApiKeyUsage\(\); \}/.test(keySrc), "…while the window timer still drops it deliberately (telemetry, not policy)");
{
  // Runtime, in a child process: the module imports and the flush RESOLVES with nothing
  // pending. An import-only DATABASE_URL is never connected to — no live database here.
  const code = `const m = await import(${JSON.stringify(join(ROOT, "server", "apiKeyService.ts"))});
    const r = m.flushApiKeyUsage(); console.log(typeof r?.then); await r; console.log("resolved");`;
  let out: string; let exit = 0;
  try {
    out = execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", code], {
      env: { ...process.env, DATABASE_URL: "postgres://ci:ci@127.0.0.1:5432/ci_import_only" },
      encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 90_000,
    });
  } catch (e: any) { exit = e.status ?? 1; out = String(e.stdout ?? "") + String(e.stderr ?? e.message); }
  ok(exit === 0 && /^function$/m.test(out) && /resolved/.test(out),
    `flushApiKeyUsage() returns a thenable that resolves (${exit === 0 ? "ok" : out.replace(/\s+/g, " ").slice(0, 200)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log(fails.map((f) => `  - ${f}`).join("\n")); process.exit(1); }
process.exit(0);

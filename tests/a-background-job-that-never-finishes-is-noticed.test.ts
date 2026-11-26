/** ExSIEM — release regression test. */
/**
 * A background job whose run never finishes is noticed, reported, and run again.
 *
 * WHY. Background jobs guard against overlapping themselves with a flag:
 * `if (running) return; running = true; try { … } finally { running = false; }`.
 * One run that never settles leaves the flag set, and every later tick returns
 * at the guard — the job has stopped for the life of the process and nothing
 * anywhere says so. Twenty-seven jobs were guarded that way and none was
 * watched: the staging flush, the ingest-queue drain, the spool replay, the
 * rollups, retention, tiering, UEBA, threat-intel refresh, ticket sync…
 *
 * WHAT IS PINNED.
 *   1. server/cycleWatch.ts, on a clock the test controls: free → runs; busy
 *      within its limit → skipped; busy past its limit → reported as stuck,
 *      and that tick runs it; the report clears when a tick finds it free.
 *   2. server/nodeHealth.ts: facts from several workers merge into one
 *      summary, and a malformed fact from another process is dropped.
 *   3. Read from source: every overlap guard in server/ goes through the
 *      watch, or is on the short list below of flags that are not jobs.
 *   4. The facts reach the health endpoint and the metrics.
 *
 * Not covered: no real job is made to hang here — the watch is exercised on
 * its own, and the wiring is read from source.
 *
 * Run: npx tsx tests/a-background-job-that-never-finishes-is-noticed.test.ts
 */
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { cycleWatch, getCycleStates, setCycleWatchLogger, DEFAULT_CYCLE_LIMIT_MS } from "../server/cycleWatch";
import { getHealthFact, localHealthFacts, mergeHealthFacts, sanitiseHealthFacts, summariseNodeHealth } from "../server/nodeHealth";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const root = join(import.meta.dirname, "..");

console.log("\n1. the watch");
{
  let t = 1_000_000;
  const said: string[] = [];
  setCycleWatchLogger((m) => said.push(m));
  const w = cycleWatch("test-job", { limitMs: 60_000, now: () => t });
  let running = false;
  const tick = () => { if (w.busy(running)) return "skipped"; running = true; return "ran"; };

  ok(tick() === "ran", "a free job runs");
  t += 30_000;
  ok(tick() === "skipped", "a tick while it is running is skipped");
  ok(said.length === 0 && getHealthFact("cycle_stalled:test-job") === 0, "…and nothing is reported: it is inside its limit");
  t += 31_000;
  ok(tick() === "ran", "past its limit, the tick that finds it still running runs it");
  ok(getHealthFact("cycle_stalled:test-job") === 1 && getHealthFact("cycle_stalls:test-job") === 1, "the node's health says the job is stuck, and counts it");
  ok(said.length === 1 && /"test-job"/.test(said[0]) && /stuck/.test(said[0]), `it is said once, by name  [${said[0]?.slice(0, 80)}…]`);
  t += 10_000;
  ok(tick() === "skipped", "the new run gets a limit of its own — the next tick is skipped again");
  ok(said.length === 1, "…and not reported again");
  t += 61_000;
  ok(tick() === "ran" && getHealthFact("cycle_stalls:test-job") === 2, "a second stuck run is found and counted the same way");
  running = false; t += 5_000;
  ok(tick() === "ran" && getHealthFact("cycle_stalled:test-job") === 0, "once a tick finds it free, it is no longer reported as stuck");
  ok(getHealthFact("cycle_stalls:test-job") === 2, "the count of times it was stuck is kept");
  const st = getCycleStates().find((s) => s.name === "test-job")!;
  ok(st.runs === 4 && st.skipped === 2 && st.stalls === 2, `its history is readable  [${st.runs} runs, ${st.skipped} skipped, ${st.stalls} stalls]`);
  ok(DEFAULT_CYCLE_LIMIT_MS >= 10 * 60_000, "the default limit is far above a bounded sweep (at least ten minutes)");
  setCycleWatchLogger(() => { throw new Error("the logger is broken"); });
  const w2 = cycleWatch("test-job-2", { limitMs: 1, now: () => t });
  w2.busy(false); t += 10;
  ok(w2.busy(true) === false, "a logger that throws does not stop the job being run");
}

console.log("\n2. facts from several workers");
{
  const mine = localHealthFacts();
  ok(mine["cycle_stalls:test-job"] === 2 && !("cycle_stalled:test-job" in mine), "a process sends what is wrong and its counts, and nothing that is fine");
  const clean = sanitiseHealthFacts({ "listener_down:beats": 1, "cycle_stalls:x": "3", "<script>": 1, "listener_down:": 1, "cycle_stalled:y": -1, "listener_down:z": "abc" });
  ok(JSON.stringify(clean) === JSON.stringify({ "listener_down:beats": 1, "cycle_stalls:x": 3 }), `a fact with a malformed key or value from another process is dropped  [${JSON.stringify(clean)}]`);
  ok(Object.keys(sanitiseHealthFacts(Object.fromEntries(Array.from({ length: 500 }, (_, i) => [`cycle_stalls:j${i}`, 1])))).length === 200, "…and no more than 200 are taken from one");
  const merged = mergeHealthFacts([{ "listener_down:beats": 1, "cycle_stalls:a": 1 }, undefined, { "cycle_stalls:a": 4, "cycle_stalled:a": 1, "listener_down:syslog-tcp": 1 }]);
  const sum = summariseNodeHealth(merged);
  ok(sum.listenersDown.join(",") === "beats,syslog-tcp", `listeners that are closed on ANY worker are named  [${sum.listenersDown}]`);
  ok(sum.backgroundJobs.status === "degraded" && sum.backgroundJobs.stalled.join() === "a" && sum.backgroundJobs.stallsSinceStart === 4, "a job stuck on any worker makes background_jobs degraded, named, with the larger count");
  ok(summariseNodeHealth({}).backgroundJobs.status === "healthy" && summariseNodeHealth({ "cycle_stalls:a": 3 }).backgroundJobs.status === "healthy", "a job that was stuck and is running again is healthy; the count remains");
}

console.log("\n3. every overlap guard in server/ is watched");
{
  // Flags that guard something other than a recurring job: done-once setup
  // (…Ensured, …Ready, …Started, …Migrated, …Loaded), one-shot promise and
  // stream settlement, parser state, process lifecycle.
  const NOT_A_JOB = /Ensured|Ready|Started|Migrated|Loaded|[Ss]ettled|released|closed|aborted|^inQ$|^inStr$|inQuotes|Logged|cleaned|[Ss]huttingDown|^FAST_LANE$|^INGEST_|^recycling$|^scheduled$|[Ee]lectedFired|^this\.running$|^_loaded$/;
  // Guards that are a start()'s idempotence check, or one connection's own
  // send lock — the flag is cleared by stop() or dies with the connection.
  const LIFECYCLE = new Set(["azureEventHub.ts:_running", "cloudTrailPoller.ts:_running", "edrCollectors.ts:_running", "fileTailer.ts:_running", "routes.ts:sendInFlight"]);
  const files = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? files(join(dir, e.name)) : e.name.endsWith(".ts") ? [join(dir, e.name)] : []);
  const unwatched: string[] = [];
  let watched = 0;
  for (const f of files(join(root, "server"))) {
    const rel = relative(join(root, "server"), f);
    const L = readFileSync(f, "utf8").split("\n");
    for (let i = 0; i < L.length; i++) {
      const w = /^\s*if \(\w+\.busy\(((?:this\.)?[\w.]+)\)\)/.exec(L[i]);
      if (w) { watched++; continue; }
      const m = /^\s*if \(((?:this\.)?[\w.]+)\)\s*(?:return|\{\s*$|\{ *return)/.exec(L[i]);
      if (!m) continue;
      const flag = m[1];
      const next = L.slice(i + 1, i + 6).join("\n");
      if (!new RegExp(`${flag.replace(/[.$]/g, "\\$&")}\\s*=\\s*true`).test(next)) continue;   // not "test it, then set it"
      if (NOT_A_JOB.test(flag) || LIFECYCLE.has(`${rel}:${flag}`)) continue;
      unwatched.push(`${rel}:${i + 1}  if (${flag})`);
    }
  }
  ok(watched >= 27, `the jobs that are watched were found in the source  [${watched}]`);
  ok(unwatched.length === 0, `no job guards itself with a bare flag${unwatched.length ? ` — these do:\n      ${unwatched.join("\n      ")}` : ""}`);
}

console.log("\n4. where it is reported");
{
  const cluster = readFileSync(join(root, "server/cluster.ts"), "utf8");
  ok(/health: localHealthFacts\(\)/.test(cluster) && /health: sanitiseHealthFacts\(msg\.health\)/.test(cluster), "each worker sends its facts with its statistics, and they are checked on arrival");
  ok(/nodeHealth:\s+summariseNodeHealth\(mergeHealthFacts\(\[\.\.\.workers\.map\(\(w\) => w\.health\), localHealthFacts\(\)\]\)\)/.test(cluster), "the node's summary merges every worker's facts with this process's own");
  const metrics = readFileSync(join(root, "server/routes/metrics.ts"), "utf8");
  ok(/exsiem_background_job_stalled\{job=/.test(metrics) && /exsiem_background_job_stalls_total/.test(metrics) && /exsiem_ingest_listener_down\{listener=/.test(metrics), "metrics publish the stuck jobs and the closed listeners by name");
  const ui = readFileSync(join(root, "client/src/pages/operations-dashboard.tsx"), "utf8");
  ok(/comp\.stalled!\.join/.test(ui) && /comp\.listenersDown!\.join/.test(ui), "the health panel names the stuck job and the closed listener, not only \"degraded\"");
  ok(/setCycleWatchLogger\(/.test(readFileSync(join(root, "server/index.ts"), "utf8")), "the server gives the watch its logger");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);

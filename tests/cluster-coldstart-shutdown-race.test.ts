/**
 * A cluster primary that has begun shutting down must never fork another worker.
 *
 * The cold start forks slot 1 ALONE and holds slots 2..N until it is listening,
 * so the startup DDL runs once (see server/cluster.ts). Three one-shot triggers
 * release the hold: slot 1 listening, a 60-second fallback, and slot 1 EXITING.
 * That third one was the hole. `shutdownPrimary` signals the workers alive at
 * the instant the signal arrives; slot 1 then exits; its exit fired
 * `forkRemaining`, and the primary created slots 2..N *after* shutdown began.
 * Those workers never received the signal, so they never ran the flush/spill
 * path, and they kept the primary alive to its 35-second deadline — where an
 * orchestrator's 30-second grace period SIGKILLs both.
 *
 * The crash-supervision exit handler and the delayed-respawn callback already
 * checked `primaryShuttingDown`; the cold-start listeners did not.
 *
 * This gate does not read the source for the fix. It forks REAL processes —
 * the actual `startCluster` primary, with a worker body that deliberately never
 * listens so the stagger is still holding — counts the primary's children out
 * of /proc before the signal, sends SIGTERM, and watches the tree until the
 * primary is gone. A worker PID that appears after the signal is the defect.
 *
 * Run: npx tsx tests/cluster-coldstart-shutdown-race.test.ts
 */
import { spawn, type ChildProcess } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, what: string) {
  if (cond) { passed++; console.log(`  ✓ ${what}`); }
  else { failed++; fails.push(what); console.log(`  ✗ FAIL: ${what}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const HARNESS = join(here, "fixtures", "cluster-coldstart-harness.ts");

/**
 * The live process tree, read from /proc — the same observation the audit made
 * with `ps --ppid`, without depending on ps being installed.
 * (/proc/<pid>/task/<tid>/children needs CONFIG_PROC_CHILDREN, which this
 * kernel does not carry, so the parent link is read from each stat instead.)
 *
 * `workersOnly` keeps just the CLUSTER WORKERS: a child whose environment
 * carries the WORKER_INDEX that server/cluster.ts's `spawnWorker` passes to
 * `cluster.fork`. Without it the count also picks up the TypeScript runner's
 * own esbuild service child, which is not a worker and does not move.
 */
function childrenOf(ppid: number, workersOnly = true): number[] {
  const out: number[] = [];
  let entries: string[];
  try { entries = readdirSync("/proc"); } catch { return out; }
  for (const e of entries) {
    if (!/^\d+$/.test(e)) continue;
    let stat: string;
    try { stat = readFileSync(`/proc/${e}/stat`, "utf8"); } catch { continue; }
    // "pid (comm) state ppid ..." — comm may contain spaces and parens.
    const close = stat.lastIndexOf(")");
    if (close < 0) continue;
    const rest = stat.slice(close + 2).split(" ");
    if (Number(rest[1]) !== ppid) continue;
    if (workersOnly) {
      let env: string;
      try { env = readFileSync(`/proc/${e}/environ`, "utf8"); } catch { continue; }
      if (!env.split("\0").some((kv) => kv.startsWith("WORKER_INDEX="))) continue;
    }
    out.push(Number(e));
  }
  return out.sort((a, b) => a - b);
}

const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface Run {
  markers: string[];
  /** Markers seen BEFORE the signal, so a post-signal fork cannot backfill them. */
  markersBefore: string[];
  primaryPid: number;
  childrenBefore: number[];
  /** Every distinct child PID seen at any poll after the signal. */
  childrenAfterUnion: number[];
  /** Largest concurrent child count seen after the signal. */
  maxConcurrentAfter: number;
  primaryExitedMs: number | null;
  exitCode: number | null;
  survivors: number[];
}

async function runScenario(opts: { listen: boolean; watchMs: number; label: string }): Promise<Run> {
  const child: ChildProcess = spawn(
    process.execPath,
    [...process.execArgv, HARNESS],
    {
      cwd: join(here, ".."),
      detached: true, // its own process group, so SIGTERM below hits the PRIMARY only
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        ...process.env,
        NODE_ENV: "production",
        CLUSTER_WORKERS: "2",
        DATABASE_URL: "postgresql://unused:unused@127.0.0.1:1/unused",
        FIELD_ENCRYPTION_KEY: "0".repeat(64),
        SESSION_SECRET: "test-session-secret-at-least-32-chars-long",
        EXSIEM_OFFLINE: "true",
        HARNESS_LISTEN: opts.listen ? "1" : "",
      },
    },
  );
  const markers: string[] = [];
  let exitCode: number | null = null;
  let exitedAt: number | null = null;
  child.stdout!.on("data", (b) => {
    for (const line of String(b).split("\n")) {
      const t = line.trim();
      if (/^(PRIMARY|WORKER-ONLINE|WORKER-BODY) \d+$/.test(t)) markers.push(t);
    }
  });
  child.stderr!.on("data", () => { /* the product's own boot logging */ });
  child.on("exit", (code, signal) => { exitCode = code ?? (signal ? -1 : null); exitedAt = Date.now(); });

  const primaryPid = child.pid!;
  // Wait for the harness to reach the state this scenario is about.
  const want = opts.listen ? 2 : 1;
  const deadline = Date.now() + 45_000;
  while (Date.now() < deadline) {
    if (markers.filter((m) => m.startsWith("WORKER-BODY")).length >= want) break;
    if (exitedAt) break;
    await sleep(100);
  }
  await sleep(400); // let the last fork settle into the tree

  const childrenBefore = childrenOf(primaryPid);
  const markersBefore = [...markers];
  const signalledAt = Date.now();
  try { process.kill(primaryPid, "SIGTERM"); } catch { /* already gone */ }

  const seenAfter = new Set<number>();
  let maxConcurrentAfter = 0;
  const watchUntil = Date.now() + opts.watchMs;
  while (Date.now() < watchUntil) {
    if (!alive(primaryPid)) {
      // One last look for a worker that outlived the primary.
      for (const c of childrenOf(primaryPid)) seenAfter.add(c);
      break;
    }
    const now = childrenOf(primaryPid);
    maxConcurrentAfter = Math.max(maxConcurrentAfter, now.length);
    for (const c of now) seenAfter.add(c);
    await sleep(100);
  }
  const primaryExitedMs = exitedAt ? exitedAt - signalledAt : (alive(primaryPid) ? null : Date.now() - signalledAt);

  // Cleanup: whatever is left, including anything forked after the signal.
  const survivors = [...childrenOf(primaryPid), ...[...seenAfter].filter((p) => alive(p))];
  try { process.kill(-primaryPid, "SIGKILL"); } catch { /* group already gone */ }
  for (const p of new Set(survivors)) { try { process.kill(p, "SIGKILL"); } catch { /* gone */ } }
  await sleep(200);

  console.log(`  · [${opts.label}] primary=${primaryPid} childrenBefore=[${childrenBefore.join(", ")}] ` +
    `childrenAfter(union)=[${[...seenAfter].sort((a, b) => a - b).join(", ")}] ` +
    `maxConcurrentAfter=${maxConcurrentAfter} primaryExitedMs=${primaryExitedMs ?? "never"}`);

  return {
    markers, markersBefore, primaryPid, childrenBefore,
    childrenAfterUnion: [...seenAfter].sort((a, b) => a - b),
    maxConcurrentAfter,
    primaryExitedMs,
    exitCode,
    survivors: [...new Set(survivors)],
  };
}

// ── 1. SIGTERM DURING the cold-start stagger — the M-09 window ───────────────
console.log("\n── 1. SIGTERM while the cold-start stagger is still holding slots 2..N ──");
{
  const r = await runScenario({ listen: false, watchMs: 12_000, label: "cold-start" });

  ok(/^PRIMARY \d+$/.test(r.markers[0] ?? ""), `the real startCluster primary came up  [${r.markers[0] ?? "no marker"}]`);
  ok(r.markersBefore.filter((m) => m.startsWith("WORKER-BODY")).length === 1,
    `exactly one worker was started before the signal — the stagger is holding slot 2  [${r.markersBefore.filter((m) => m.startsWith("WORKER-BODY")).length}]`);
  ok(r.childrenBefore.length === 1,
    `the process tree confirms it: the primary has 1 child before SIGTERM  [${r.childrenBefore.length}]`);

  const appeared = r.childrenAfterUnion.filter((p) => !r.childrenBefore.includes(p));
  ok(appeared.length === 0,
    `NO worker process appears after SIGTERM — the cold-start exit trigger did not fork one  [appeared: ${appeared.join(", ") || "none"}]`);
  ok(r.maxConcurrentAfter <= r.childrenBefore.length,
    `the live worker count never rises after the signal  [max ${r.maxConcurrentAfter} ≤ ${r.childrenBefore.length}]`);
  ok(r.primaryExitedMs !== null && r.primaryExitedMs < 10_000,
    `the primary exits well inside an orchestrator's grace period  [${r.primaryExitedMs ?? "never"} ms]`);
  ok(r.exitCode === 0, `…with a clean exit code  [${r.exitCode}]`);
  ok(r.survivors.length === 0, `no worker outlives the primary  [${r.survivors.join(", ") || "none"}]`);
}

// ── 2. SIGTERM AFTER the stagger released — the already-covered path ─────────
// The fix must not be a special case for the cold start: once slot 1 listens and
// the whole fleet is up, a signal must still add no workers.
console.log("\n── 2. SIGTERM after the stagger released and the whole fleet is up ──");
{
  const r = await runScenario({ listen: true, watchMs: 12_000, label: "full-fleet" });

  ok(r.childrenBefore.length === 2,
    `both slots are forked once slot 1 listens  [${r.childrenBefore.length} children]`);
  const appeared = r.childrenAfterUnion.filter((p) => !r.childrenBefore.includes(p));
  ok(appeared.length === 0, `no worker appears after SIGTERM  [appeared: ${appeared.join(", ") || "none"}]`);
  ok(r.maxConcurrentAfter <= 2, `the live worker count never rises after the signal  [max ${r.maxConcurrentAfter}]`);
  ok(r.primaryExitedMs !== null && r.primaryExitedMs < 10_000,
    `the primary exits inside the grace period  [${r.primaryExitedMs ?? "never"} ms]`);
  ok(r.survivors.length === 0, `no worker outlives the primary  [${r.survivors.join(", ") || "none"}]`);
}

// ── 3. The shutdown flag exists before the cold-start triggers are armed ─────
// A behavioural gate above proves the outcome; this pins the shape that makes it
// true, so a later edit that re-arms a release trigger after shutdown is loud.
console.log("\n── 3. The cold-start release path is shutdown-aware in source ──");
{
  const src = readFileSync(join(here, "..", "server", "cluster.ts"), "utf8");
  const body = src.slice(src.indexOf("export function startCluster"));
  const declAt = body.indexOf("let primaryShuttingDown");
  const forkRemainingAt = body.indexOf("const forkRemaining");
  const coldStartExitAt = body.indexOf('cluster.once("exit"');
  ok(declAt >= 0 && forkRemainingAt >= 0 && coldStartExitAt >= 0, "the cold-start release path and the shutdown flag are both present");
  ok(declAt < forkRemainingAt,
    "`primaryShuttingDown` is declared BEFORE the cold-start release closures that read it (no temporal-dead-zone throw inside a signal path)");
  const fn = body.slice(forkRemainingAt, body.indexOf("const staggerFallback"));
  ok(/primaryShuttingDown/.test(fn), "`forkRemaining` returns when the primary is shutting down");

  // The cold start arms three release triggers; all three must come back off.
  const armed = body.slice(coldStartExitAt, body.indexOf("// Track restart attempts per SLOT"));
  ok(/clearTimeout\(staggerFallback\)/.test(armed)
    && /removeListener\("listening"/.test(armed)
    && /removeListener\("exit"/.test(armed),
    "the cold start registers a disarm that clears the 60s stagger fallback and removes BOTH one-shot listeners");

  const shutdown = body.slice(body.indexOf("const shutdownPrimary"), body.indexOf('process.on("SIGTERM"'));
  const disarmAt = shutdown.indexOf("coldStartDisarm");
  const signalAt = shutdown.indexOf("process.kill(sig)");
  ok(disarmAt >= 0 && signalAt >= 0 && disarmAt < signalAt,
    "shutdownPrimary runs that disarm BEFORE it forwards the signal to any worker (slot 1's exit is itself a release trigger)");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Cluster cold-start shutdown-race gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");
if (failed > 0) {
  console.log("❌ A cluster primary that has begun shutting down can still fork a worker.");
  console.log("Failures:\n  - " + fails.join("\n  - "));
  process.exit(1);
}
console.log("✅ Shutdown never grows the process tree — observed in /proc, not asserted in source.");
process.exit(0);

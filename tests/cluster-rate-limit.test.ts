/**
 * A configured rate limit must be the limit actually in force.
 *
 * Every limiter in the server counted into a module-level Map. In a multi-worker
 * cluster each worker holds its own copy and the kernel load-balances
 * connections across all of them, so an operator who set "100 requests/minute"
 * got up to 100 × CLUSTER_WORKERS. The shipped production default is 8. Three
 * controls were affected, and all three are the kind where the overshoot is the
 * whole failure:
 *
 *   - apiKeyService     a leaked key's throttle — a security control whose number
 *                       is displayed in the UI next to the key
 *   - tenantQuotas      per-tenant fair-share — the point is stopping ONE tenant
 *                       starving the others, which an 8× overshoot defeats
 *   - aiAnalysisSampler per-tenant AI calls/second — every admitted call is paid
 *                       or GPU-bound, so this one is money
 *
 * tenantQuotas is the interesting case: it DOCUMENTED the overshoot and accepted
 * it, on two premises that are both false. It claimed tenant traffic is
 * "sticky-routed by load balancer, so most requests for one tenant hit the same
 * worker" — the standalone install the installer produces has no load balancer,
 * and the kernel spreads connections across workers via SO_REUSEPORT. And it
 * claimed "worker count is small (4 typically)" when CLUSTER_WORKERS_MAX
 * defaults to 8. The trade was never made with correct information, which is
 * why nobody revisited it.
 *
 * The two obvious fixes are both wrong, and this file pins why the third was
 * chosen:
 *
 *   - A shared Postgres counter is exact and costs a DB round trip per request,
 *     which is the wrong trade for a limiter whose job is to be cheaper than the
 *     work it protects.
 *   - Dividing the limit by the worker count needs no coordination and breaks
 *     the dominant traffic shape: an API client on ONE keep-alive connection is
 *     pinned to ONE worker forever. Give it limit/8 and a legitimate integration
 *     is throttled to an eighth of its configured rate while seven shares sit
 *     idle. A false 429 is worse than the overshoot being fixed.
 *
 * So the fleet syncs counts, and a worker admits against the remaining headroom
 * split among the peers MEASURED to be using that key — 1 peer gets everything,
 * 8 peers get an eighth each.
 *
 * Pure: no cluster, no IPC, no DB. Runs in the unit job.
 * Usage: npx tsx tests/cluster-rate-limit.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

// Reverting removes the module entirely. Shim with the OLD semantics — a purely
// local check, which is exactly the per-worker behaviour being fixed — so a
// revert reports WHICH guarantee broke instead of dying on a missing import.
let _m: any = {};
try { _m = await import("../server/clusterRateLimiter"); } catch { _m = {}; }
const admits: (i: any) => boolean =
  _m.admits ?? ((i: any) => i.limit <= 0 || i.localCount < i.limit);
const foldReports: (r: any[], w: number) => Map<string, any> =
  _m.foldReports ?? (() => new Map());
const selectReportKeys: (c: any[], n: number) => any[] =
  _m.selectReportKeys ?? ((c: any[]) => c);
const alignWindow: (n: number, w: number) => number =
  _m.alignWindow ?? ((n: number) => n);
const ClusterRateLimiter: any = _m.ClusterRateLimiter;

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
// Reverting deletes clusterRateLimiter.ts, so reads must not throw ENOENT
// before the assertions get a chance to report what is missing.
const read = (p: string) => { try { return readFileSync(join(ROOT, p), "utf8"); } catch { return ""; } };

const WINDOW = 60_000;
const W = alignWindow(1_700_000_000_000, WINDOW);

/** Model N independent workers, each with its own limiter, sharing a fleet sync. */
function makeFleet(n: number, windowMs = WINDOW) {
  const workers = Array.from({ length: n }, (_, i) => new ClusterRateLimiter(`t${i}:${Math.random()}`, windowMs));
  return {
    workers,
    /** One request on a chosen worker. */
    hit(idx: number, key: string, limit: number, now: number) {
      return workers[idx].tryConsume(key, limit, now);
    },
    /** A sync round: collect every worker's report, fold, broadcast back. */
    sync(now: number) {
      const reports = workers.map((w, i) => ({ workerId: i, ...w.collectReport(now) }));
      const windowStart = alignWindow(now, windowMs);
      const folded = foldReports(reports.filter((r) => r.windowStart === windowStart), windowStart);
      const states = Array.from(folded.entries());
      for (const w of workers) w.applyClusterState(windowStart, states);
    },
    /** Report WITHOUT a broadcast — what happens between the primary's folds. */
    reportOnly(now: number) {
      for (const w of workers) w.collectReport(now);
    },
  };
}

console.log("\n=== the defect: N workers enforced N copies of one limit ===");
{
  // The OLD limiter, faithfully: a private count per worker, no coordination.
  const localOnly = (limit: number, workers: number, requests: number) => {
    const counts = new Array(workers).fill(0);
    let admitted = 0;
    for (let i = 0; i < requests; i++) {
      const wIdx = i % workers;                 // kernel round-robins connections
      if (counts[wIdx] < limit) { counts[wIdx]++; admitted++; }
    }
    return admitted;
  };
  ok(localOnly(100, 8, 5000) === 800,
    "a limit of 100/min admitted 800 across 8 workers — 8× the configured number");
  ok(localOnly(100, 1, 5000) === 100,
    "…and exactly 100 on one worker, so the bug was invisible in dev (which runs 1 worker)");
}

console.log("\n=== the fix: the fleet enforces ONE limit ===");
{
  if (!ClusterRateLimiter) { ok(false, "ClusterRateLimiter is exported"); }
  else {
    const LIMIT = 100, WORKERS = 8;
    const f = makeFleet(WORKERS);
    let admitted = 0;
    // Traffic spread across all workers, with a sync every 20 requests.
    for (let i = 0; i < 4000; i++) {
      if (i % 20 === 0) f.sync(W + 1);
      if (f.hit(i % WORKERS, "acme", LIMIT, W + 1)) admitted++;
    }
    ok(admitted >= LIMIT * 0.5,
      `the limit is not strangled — ${admitted} admitted against a limit of ${LIMIT}`);
    ok(admitted <= LIMIT * 1.5,
      `…and the 8× overshoot is gone — ${admitted} admitted, not ~${LIMIT * WORKERS}`);
  }
}

console.log("\n=== a client pinned to one worker keeps its FULL rate ===");
{
  // The case that rules out dividing by worker count. One keep-alive connection
  // means every request from this client lands on the same worker; if that
  // worker only got limit/8 the integration would be throttled to an eighth of
  // what its owner configured, with seven shares idle.
  if (!ClusterRateLimiter) { ok(false, "ClusterRateLimiter is exported"); }
  else {
    const LIMIT = 100;
    const f = makeFleet(8);
    let admitted = 0;
    for (let i = 0; i < 500; i++) {
      if (i % 20 === 0) f.sync(W + 1);
      if (f.hit(0, "pinned-key", LIMIT, W + 1)) admitted++;   // always worker 0
    }
    ok(admitted >= LIMIT * 0.9,
      `a single-worker client gets its whole limit (${admitted}/${LIMIT}) — NOT limit/8 = ${LIMIT / 8}`);
    ok(admitted <= LIMIT,
      "…and still no more than the limit");
  }
}

console.log("\n=== reporting must not re-arm the grant (the cadence bug) ===");
{
  // In production the worker REPORT timer and the primary BROADCAST timer are
  // different timers — in the first shipped version, 1s and 10s. The original
  // test only ever exercised them together (collect+fold+apply as one atomic
  // "sync"), which is exactly why this bug shipped: zeroing the since-sync
  // budget in collectReport() meant every 1s report re-granted the worker a
  // fresh share against cluster totals that only refreshed every 10s. Eight
  // workers x share 12 x 10 re-grants ≈ 960 admitted against a limit of 100 —
  // nearly the original per-worker bug, reintroduced BY the fix for it.
  if (!ClusterRateLimiter) { ok(false, "ClusterRateLimiter is exported"); }
  else {
    const LIMIT = 100, WORKERS = 8;
    const f = makeFleet(WORKERS);
    // Window 1: steady spread traffic with normal syncing, so the fleet has
    // MEASURED that this key runs on 8 workers.
    for (let i = 0; i < 2000; i++) {
      if (i % 20 === 0) f.sync(W + 1);
      f.hit(i % WORKERS, "acme", LIMIT, W + 1);
    }
    // Window 2: one early broadcast (the first fold after a roll is empty — no
    // live counts exist yet — so this also exercises the carry-over of last
    // window's peer counts), then ONLY reports: ten report ticks with traffic
    // spread across all workers and no snapshot in between.
    const W2 = W + WINDOW;
    let admitted = 0;
    f.sync(W2 + 1);
    for (let tick = 0; tick < 10; tick++) {
      f.reportOnly(W2 + 1 + tick);                   // the 1s report timer fires…
      for (let i = 0; i < 400; i++) {                // …and traffic keeps arriving
        if (f.hit(i % WORKERS, "acme", LIMIT, W2 + 1 + tick)) admitted++;
      }
    }
    ok(admitted <= LIMIT * 1.5,
      `ten reports with no snapshot re-grant NOTHING — ${admitted} admitted, not ~${LIMIT * 10}`);
    ok(admitted >= Math.floor(LIMIT / WORKERS) * WORKERS * 0.5,
      `…while the key is not strangled either (${admitted} admitted from last window's measured split)`);

    // And the counter-model of the OLD behaviour, so the failure is witnessed:
    // a grant re-armed on every report admits share x reports x workers.
    const share = Math.max(1, Math.floor(LIMIT / WORKERS));
    const oldAdmitted = Math.min(400 * 10, share * 10 * WORKERS);
    ok(oldAdmitted >= LIMIT * 9,
      `(witness: reset-on-report would have admitted ~${oldAdmitted} in the same scenario)`);

    // A fresh snapshot is what renews the grant — and it carries the new
    // totals, so renewal cannot overshoot: the fleet is at/over the limit now.
    f.sync(W2 + 20);
    let after = 0;
    for (let i = 0; i < 400; i++) if (f.hit(i % WORKERS, "acme", LIMIT, W2 + 20)) after++;
    // Not exactly 0: the anti-wedge floor grants each worker a share of at
    // least 1, so once the fleet is NEAR the limit the residual overshoot is
    // bounded by the peer count — 8 requests, not another 100 per worker.
    ok(after <= WORKERS,
      `…and the renewing snapshot brings the totals that end the window (${after} residual ≤ ${WORKERS} peers)`);
    ok(admitted + after <= LIMIT * 1.5,
      `…total across both phases stays near the limit (${admitted + after})`);
  }

  const crl = read("server/clusterRateLimiter.ts").replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
  const collectBody = crl.slice(crl.indexOf("collectReport("), crl.indexOf("applyClusterState("));
  ok(!/sinceSync = 0/.test(collectBody),
    "collectReport is read-only — reporting does not touch the grant");
  const applyBody = crl.slice(crl.indexOf("applyClusterState("), crl.indexOf("private evict"));
  ok(/sinceSync = 0/.test(applyBody),
    "…applyClusterState is where the grant is re-armed, so grant and totals move together");
}

console.log("\n=== the broadcast runs at sync cadence, and windows must outlast it ===");
{
  // The primary folded+broadcast on its 10s stats timer. Two consequences: a
  // limiter with a window shorter than 10s NEVER received a usable snapshot
  // (every one described an already-rolled window, correctly discarded as
  // stale) and silently fell back to per-worker counting — the exact bug being
  // fixed, wearing the fix as a disguise.
  const cl = read("server/cluster.ts");
  ok(/setInterval\(broadcastRateSync, RATE_SYNC_MS\)/.test(cl),
    "the primary folds and broadcasts on its own RATE_SYNC_MS timer");
  const statsTimerBody = cl.slice(cl.indexOf("_statsTimer = setInterval"), cl.indexOf("}, 10_000)"));
  ok(!/broadcastRateSync/.test(statsTimerBody),
    "…not piggybacked on the 10s stats timer");

  // And the one limiter that WANTED a 1s window now uses a window the sync can
  // actually serve, with the cap scaled so the sustained rate is unchanged.
  const ai = read("server/aiAnalysisSampler.ts");
  ok(/AI_RATE_WINDOW_MS = 10_000/.test(ai) && /capPerSecond \* \(AI_RATE_WINDOW_MS \/ 1000\)/.test(ai),
    "aisample uses a 10s window with the per-second cap scaled x10 (same sustained spend)");
  ok(!/new ClusterRateLimiter\("aisample", 1000\)/.test(ai),
    "…and the sync-starved 1s window is gone");
}

console.log("\n=== the admission rule, directly ===");
{
  ok(admits({ limit: 0, localCount: 999, localSinceSync: 999, cluster: null, windowStart: W, windowMs: WINDOW }) === true,
    "limit 0 means unlimited (the 'trusted internal tenant' escape hatch), not 'reject everything'");
  ok(admits({ limit: 10, localCount: 9, localSinceSync: 9, cluster: null, windowStart: W, windowMs: WINDOW }) === true,
    "with no cluster view it is the exact local check — under the limit admits");
  ok(admits({ limit: 10, localCount: 10, localSinceSync: 10, cluster: null, windowStart: W, windowMs: WINDOW }) === false,
    "…and at the limit rejects (single-process behaviour is unchanged and exact)");

  // peers = 1 → the whole headroom belongs to this worker.
  ok(admits({ limit: 100, localCount: 50, localSinceSync: 0,
              cluster: { windowStart: W, total: 50, peers: 1 }, windowStart: W, windowMs: WINDOW }) === true,
    "one peer takes the entire remaining headroom");
  // The fleet is already at the limit → reject regardless of local count.
  ok(admits({ limit: 100, localCount: 1, localSinceSync: 0,
              cluster: { windowStart: W, total: 100, peers: 8 }, windowStart: W , windowMs: WINDOW }) === false,
    "a worker that has barely used the key still rejects once the FLEET is at the limit");
  // Fair split among measured peers.
  const share = admits({ limit: 80, localCount: 0, localSinceSync: 10,
                         cluster: { windowStart: W, total: 0, peers: 8 }, windowStart: W , windowMs: WINDOW });
  ok(share === false, "with 8 measured peers a worker stops at its 1/8 share between syncs (10 ≥ 80/8)");
  ok(admits({ limit: 80, localCount: 0, localSinceSync: 9,
              cluster: { windowStart: W, total: 0, peers: 8 }, windowStart: W , windowMs: WINDOW }) === true,
    "…and admits just below it");

  // Integer division must never wedge a key at zero throughput.
  ok(admits({ limit: 3, localCount: 0, localSinceSync: 0,
              cluster: { windowStart: W, total: 0, peers: 8 }, windowStart: W , windowMs: WINDOW }) === true,
    "headroom smaller than the peer count still lets each worker through at least once");

  // A snapshot from the previous window contributes its PEER COUNT only — the
  // spend it describes reset with the window and must not throttle the new one,
  // but the measured concurrency is the best defence against a window-start
  // burst (see below). So: fresh headroom, split by last window's peers.
  ok(admits({ limit: 100, localCount: 0, localSinceSync: 0,
              cluster: { windowStart: W - WINDOW, total: 100, peers: 8 }, windowStart: W, windowMs: WINDOW }) === true,
    "a previous-window snapshot does NOT carry its totals forward — the new window starts with full headroom");
  ok(admits({ limit: 100, localCount: 12, localSinceSync: 12,
              cluster: { windowStart: W - WINDOW, total: 100, peers: 8 }, windowStart: W, windowMs: WINDOW }) === false,
    "…but its measured peer count still splits that headroom (12 ≥ 100/8) until a live snapshot lands");
  ok(admits({ limit: 100, localCount: 99, localSinceSync: 99,
              cluster: { windowStart: W - WINDOW, total: 50, peers: 1 }, windowStart: W, windowMs: WINDOW }) === true,
    "…and a key that was single-worker last window keeps its full rate through the window boundary");
  ok(admits({ limit: 100, localCount: 0, localSinceSync: 0,
              cluster: { windowStart: W - 2 * WINDOW, total: 100, peers: 8 }, windowStart: W, windowMs: WINDOW }) === true,
    "a snapshot OLDER than one window is fully discarded (its concurrency is no longer evidence)");
}

console.log("\n=== peers counts workers that USED the key, not workers that exist ===");
{
  const folded = foldReports([
    { workerId: 1, keys: [{ key: "a", count: 5 }] },
    { workerId: 2, keys: [{ key: "a", count: 7 }, { key: "b", count: 1 }] },
    { workerId: 3, keys: [{ key: "a", count: 0 }] },     // idle on 'a'
    { workerId: 4, keys: [] },
  ], W);
  ok(folded.get("a")?.total === 12, "counts sum across workers");
  ok(folded.get("a")?.peers === 2,
    "…and peers is 2, not 4 — an idle worker is not a peer, or the split would starve the busy ones");
  ok(folded.get("b")?.peers === 1, "a key used by one worker has exactly one peer");
  ok(!folded.has("c"), "a key nobody used is absent");
}

console.log("\n=== the wire is bounded, and says so ===");
{
  // A self-service tenant deployment can hold tens of thousands of keys.
  // Reporting all of them every second is an unbounded message.
  const many = Array.from({ length: 5000 }, (_, i) => ({ key: `k${i}`, count: i }));
  const sel = selectReportKeys(many, 1000);
  ok(sel.length === 1000, "the report is capped");
  ok(sel.every((k: any) => k.count >= 4000),
    "…keeping the BUSIEST keys, which are the ones near a limit");
  ok(selectReportKeys([{ key: "z", count: 0 }, { key: "y", count: 3 }], 10).length === 1,
    "keys with no usage are not reported at all");

  const src = read("server/clusterRateLimiter.ts");
  ok(/fall back to the exact\s*\*?\s*local check/.test(src),
    "documentation: the degradation past the cap (per-worker counting) is named in the source, not hidden");
}

console.log("\n=== windows are aligned so counts from different workers are comparable ===");
{
  ok(alignWindow(W + 59_999, WINDOW) === W && alignWindow(W + 60_000, WINDOW) === W + WINDOW,
    "windows are floor(now/windowMs)*windowMs — every worker rolls at the same instant");
  // The old limiters used `now + windowMs`, which starts whenever a key's first
  // request happened to land. Two workers' windows never coincided, so their
  // counts could not have been summed even if someone had tried.
  const api = read("server/apiKeyService.ts");
  const quotas = read("server/tenantQuotas.ts");
  const ai = read("server/aiAnalysisSampler.ts");
  ok(!/windowStart: nowMs, count: 0/.test(api), "apiKeyService no longer keeps a private floating window");
  ok(!/resetAt: now \+ 1000/.test(ai), "aiAnalysisSampler no longer keeps a private floating window");
  for (const [name, src] of [["apiKeyService", api], ["tenantQuotas", quotas], ["aiAnalysisSampler", ai]] as const) {
    ok(/new ClusterRateLimiter\(/.test(src), `${name} counts through the cluster limiter`);
  }
}

console.log("\n=== a throttled caller is not counted (no self-extending lockout) ===");
{
  if (!ClusterRateLimiter) { ok(false, "ClusterRateLimiter is exported"); }
  else {
    const l = new ClusterRateLimiter(`reject-test:${Math.random()}`, WINDOW);
    for (let i = 0; i < 10; i++) l.tryConsume("k", 5, W + 1);
    ok(l.countFor("k", W + 1) === 5,
      "a rejected request does not increment the counter — being throttled must not extend the throttle");
  }
}

console.log("\n=== the false rationale that kept this bug alive is gone ===");
{
  const quotas = read("server/tenantQuotas.ts");
  ok(!/sticky-routed by load balancer/.test(quotas) || /no load balancer at all/.test(quotas),
    "tenantQuotas no longer asserts a load balancer keeps a tenant on one worker");
  ok(!/Worker count is small \(4 typically\)/.test(quotas),
    "…nor that the worker count is 4 when the shipped default cap is 8");
  ok(/SO_REUSEPORT/.test(quotas) && /CLUSTER_WORKERS_MAX/.test(quotas),
    "documentation: the real mechanism and the real default are named in the source");
}

console.log("\n=== the sync is wired end to end ===");
{
  const cl = read("server/cluster.ts");
  ok(/RATE_SYNC_SNAPSHOT/.test(cl) && /msg\?\.type === "RATE_SYNC"/.test(cl),
    "cluster.ts carries worker→primary reports and primary→worker snapshots");
  ok(/broadcastRateSync\(\)/.test(cl), "…folded and broadcast on the primary's timer");
  ok(/export function startRateSync/.test(cl) && /if \(!cluster\.worker\) return null/.test(cl),
    "…started per worker, and a no-op in single-process mode");
  ok(/startRateSync\(\);/.test(read("server/index.ts")),
    "…and actually started at worker boot (an unstarted sync would silently restore the bug)");

  // Mixing windows would credit a key with usage from a window that has reset.
  ok(/r\.windowStart === windowStart/.test(cl),
    "the primary folds only reports from the newest window, never a mix");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
process.exit(0);

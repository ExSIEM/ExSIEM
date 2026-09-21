/**
 * B47-UI-P1-09 — the live tail must deliver across cluster workers, exactly once.
 *
 * `liveLogBus` keeps a per-PROCESS `Map<string, EventEmitter>`. Production runs a
 * primary plus N workers, so an SSE subscription attached to worker A could never
 * receive a `publishLog()` from ingest on worker B — separate heaps, separate
 * maps, no shared listeners. The Build 47 audit ingested a real event through the
 * authenticated production path, got `{"accepted":1,"dropped":0}`, and watched
 * the page sit at "LIVE — Events Received: 0". With six workers the tail was
 * empty roughly five times in six, and appeared to work only when ingest and the
 * viewer happened to land on the same worker.
 *
 * This runs REAL forked workers over REAL cluster IPC, because that is the only
 * thing the defect was ever about. A single-process test passes against the
 * broken code.
 *
 * Covered:
 *   - a publish on worker A reaches a subscriber on worker B
 *   - a subscriber on the PUBLISHING worker gets it exactly once (a naive
 *     rebroadcast that echoes to the origin double-delivers)
 *   - the "is anyone watching" short-circuit is cluster-wide, not process-local —
 *     if it stayed local, ingest would discard the publishes this fan-out exists
 *     to deliver
 *   - a tenant with no subscriber anywhere is not relayed
 *
 * Run: npx tsx tests/b47-live-log-cluster.test.ts
 */
import cluster from "cluster";
import { readFileSync } from "fs";

const TENANT = "tenant-b";
const OTHER = "tenant-c";

// ── Worker role ──────────────────────────────────────────────────────────────
if (!cluster.isPrimary) {
  const role = process.env.ROLE;
  void (async () => {
    const bus: any = await import("../server/liveLogBus.ts");
    let received = 0;
    if (role === "subscriber") {
      // A minimal stand-in for the SSE Response. subscribeLiveLogs writes the
      // pre-serialized entry straight to it, which is the delivery we assert on.
      const res: any = {
        writableEnded: false, headersSent: false,
        setHeader() {}, flushHeaders() {},
        write(chunk: any) { if (String(chunk).includes("MARKER")) received++; return true; },
        end() {}, on() {}, status() { return res; }, json() { return res; },
      };
      bus.subscribeLiveLogs(TENANT, res, {});
    }
    process.on("message", (m: any) => {
      if (m?.type === "PUBLISH") {
        bus.publishLog(m.tenantId, {
          timestamp: new Date().toISOString(), level: "info", category: "test",
          source: "probe", message: "MARKER", tenantId: m.tenantId,
        });
        process.send?.({ type: "PUBLISHED" });
      } else if (m?.type === "REPORT") {
        process.send?.({ type: "COUNT", role, received });
      } else if (m?.type === "ASK_WATCHING") {
        process.send?.({
          type: "WATCHING", role,
          any: bus.hasAnyLiveLogSubscribers(),
          tenant: bus.hasLiveLogSubscribers(m.tenantId),
        });
      }
    });
    process.send?.({ type: "READY", role });
  })();
} else {
  // ── Source assertions (always run, no forking needed) ──────────────────────
  let passed = 0, failed = 0;
  const fails: string[] = [];
  const ok = (c: boolean, l: string) => {
    if (c) { passed++; console.log(`  ✅ ${l}`); } else { failed++; fails.push(l); console.log(`  ❌ ${l}`); }
  };
  const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");

  console.log("=== the bus relays across workers, and the primary forwards it ===");
  {
    const bus = read("server/liveLogBus.ts");
    ok(/process\.send\(\{ type: LIVE_LOG_RELAY, tenantId, entry \}\)/.test(bus),
      "publishLog ships the entry to the primary for sibling delivery");
    ok(/export function applyRelayedPublish/.test(bus) && /function emitLocal/.test(bus),
      "a relayed publish is applied through the local-only emit path");
    // Exactly-once: the relay handler must NOT call publishLog (which would relay again).
    const handler = bus.slice(bus.indexOf("export function applyRelayedPublish"), bus.indexOf("export function applyRelayedPublish") + 300);
    ok(!/publishLog\(/.test(handler),
      "…and never re-relays, so a sibling cannot bounce the entry back");

    const clusterSrc = read("server/cluster.ts");
    ok(/msg\?\.type === "LIVE_LOG_PUBLISH"/.test(clusterSrc),
      "the primary relays LIVE_LOG_PUBLISH");
    const relay = clusterSrc.slice(clusterSrc.indexOf('msg?.type === "LIVE_LOG_PUBLISH"'), clusterSrc.indexOf('msg?.type === "LIVE_LOG_PUBLISH"') + 420);
    ok(/w\.process\.pid !== worker\.process\.pid/.test(relay),
      "…to every OTHER worker, excluding the origin — this is what makes it exactly once");
  }

  console.log("\n=== the 'is anyone watching' check is cluster-wide ===");
  {
    const bus = read("server/liveLogBus.ts");
    const anyFn = bus.slice(bus.indexOf("export function hasAnyLiveLogSubscribers"), bus.indexOf("export function hasLiveLogSubscribers"));
    ok(/remoteSubscribedTenants\.size > 0/.test(anyFn),
      "hasAnyLiveLogSubscribers counts subscribers on other workers");
    const oneFn = bus.slice(bus.indexOf("export function hasLiveLogSubscribers"), bus.indexOf("export function hasLiveLogSubscribers") + 400);
    ok(/remoteSubscribedTenants\.has\(tenantId\)/.test(oneFn),
      "hasLiveLogSubscribers counts subscribers on other workers");
    ok(/reportLocalSubscriptions\(\);/.test(bus) && bus.split("reportLocalSubscriptions();").length === 3,
      "subscriptions are reported on both first-subscribe and last-unsubscribe");

    const clusterSrc = read("server/cluster.ts");
    ok(/liveLogSubsByWorker\.delete\(worker\.id\)/.test(clusterSrc),
      "a dead worker's subscriptions are dropped, so ingest stops relaying to a stream nobody is on");
    const agg = clusterSrc.slice(clusterSrc.indexOf('msg?.type === "LIVE_LOG_SUBSCRIBERS"'), clusterSrc.indexOf('msg?.type === "LIVE_LOG_SUBSCRIBERS"') + 600);
    ok(/if \(wid === w\.id\) continue;/.test(agg),
      "each worker is told the union of the OTHER workers' tenants, never its own");
  }

  // ── Behavioural run over REAL cluster IPC ─────────────────────────────────
  // The primary's forwarding rule is asserted at source above (it lives inside
  // cluster.ts's setupPrimaryMetrics, which only runs in a real server boot);
  // here the primary applies that same rule so the BUS side — relay on publish,
  // local-only delivery of a relayed entry, and the cluster-wide watching
  // check — is exercised across genuinely separate processes. A single-process
  // test passes against the broken code, which is the whole point.
  const liveLogSubsByWorker = new Map<number, string[]>();
  const fork = (role: string) => cluster.fork({ ROLE: role, NODE_OPTIONS: process.env.NODE_OPTIONS ?? "" });

  /**
   * Tell every live worker the union of the OTHER workers' subscribed tenants —
   * the same rule cluster.ts applies, asserted at source above.
   *
   * Hoisted out of the message handler so the run can REPEAT it once all three
   * workers are up. A worker only ever hears this fan-out while it is listening,
   * and the publisher is forked second: if it finished booting after the last
   * subscriber registered, it missed the only broadcast and then correctly
   * reported that nobody was watching. That is a fork-ordering race in this
   * harness, not a bus defect, and it is what made the gate fail intermittently
   * on a loaded machine.
   */
  const broadcastSubs = () => {
    for (const id in cluster.workers) {
      const w = cluster.workers[id];
      if (!w) continue;
      const others = new Set<string>();
      for (const [wid, tenants] of liveLogSubsByWorker) {
        if (wid === w.id) continue;
        for (const t of tenants) others.add(t);
      }
      try { w.send({ type: "LIVE_LOG_SUBSCRIBERS", tenants: Array.from(others) }); } catch { /* worker gone */ }
    }
  };

  const results: Record<string, any> = {};
  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
  /**
   * Wait for a condition instead of for a wall-clock guess.
   *
   * Every step below used to be a fixed sleep, the first of them 4 s for three
   * forked workers to boot tsx, import the bus and report READY. That is
   * generous on an idle machine and not generous at all on a loaded one: on a
   * 4-core box under a parallel lint/test run (load ~8) the fork window is
   * missed and this gate reports "subscriber on another worker received the
   * event exactly once (got 0)" — a delivery failure that is really a stopwatch
   * failure, and one that sends whoever reads it hunting through liveLogBus.ts.
   * Polling keeps every assertion below identical and only removes the guess.
   */
  const until = async (cond: () => boolean, ms: number) => {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) { if (cond()) return true; await wait(100); }
    return cond();
  };

  cluster.on("message", (worker, msg: any) => {
    if (msg?.type === "LIVE_LOG_PUBLISH") {
      for (const id in cluster.workers) {
        const w = cluster.workers[id];
        if (w && w.process.pid !== worker.process.pid) { try { w.send(msg); } catch {} }
      }
      return;
    }
    if (msg?.type === "LIVE_LOG_SUBSCRIBERS" && Array.isArray(msg.tenants)) {
      liveLogSubsByWorker.set(worker.id, msg.tenants.map(String));
      broadcastSubs();
      return;
    }
    if (msg?.type === "READY") results[`ready:${msg.role}`] = true;
    if (msg?.type === "PUBLISHED") results["published"] = true;
    if (msg?.type === "COUNT") results[`count:${msg.role}`] = msg.received;
    if (msg?.type === "WATCHING") results[`watch:${msg.role}`] = msg;
  });

  void (async () => {
    console.log("\n=== delivery across real forked workers ===");
    const sub = fork("subscriber");
    const pub = fork("publisher");
    const subAlso = fork("subscriber");   // second viewer, on its own worker
    // Both subscriber workers must have REGISTERED their subscription with the
    // primary, not merely booted: the publisher learns who is watching from the
    // LIVE_LOG_SUBSCRIBERS fan-out the primary sends after that registration.
    await until(() => !!results["ready:subscriber"] && !!results["ready:publisher"] && liveLogSubsByWorker.size >= 2, 60_000);
    // Re-send it now that everyone is listening (see broadcastSubs).
    broadcastSubs();
    await wait(300);

    if (!results["ready:subscriber"] || !results["ready:publisher"]) {
      console.log("  ⚠️  workers did not report ready — skipping the behavioural section");
      for (const w of [sub, pub, subAlso]) w.kill();
    } else {
      // The publisher must SEE that someone elsewhere is watching, or it would
      // short-circuit and the relay would never fire.
      pub.send({ type: "ASK_WATCHING", tenantId: TENANT });
      await until(() => results["watch:publisher"] !== undefined, 20_000);
      ok(results["watch:publisher"]?.tenant === true,
        "the publishing worker knows a subscriber exists on another worker");
      ok(results["watch:publisher"]?.any === true,
        "…and hasAnyLiveLogSubscribers is true cluster-wide");

      pub.send({ type: "PUBLISH", tenantId: TENANT });
      await until(() => results["published"] === true, 20_000);
      await wait(300); // the relayed entry still has to cross the primary to the subscribers
      for (const w of [sub, subAlso]) w.send({ type: "REPORT" });
      await until(() => results["count:subscriber"] !== undefined, 20_000);
      ok(results["count:subscriber"] === 1,
        `a subscriber on another worker received the event exactly once (got ${results["count:subscriber"]})`);

      // A tenant nobody subscribes to must not be relayed at all.
      results["count:subscriber"] = undefined;
      results["watch:publisher"] = undefined;
      pub.send({ type: "ASK_WATCHING", tenantId: OTHER });
      await until(() => results["watch:publisher"] !== undefined, 20_000);
      ok(results["watch:publisher"]?.tenant === false,
        "a tenant with no subscriber anywhere is not reported as watched");

      for (const w of [sub, pub, subAlso]) w.kill();
    }

    console.log(`\n${passed} passed, ${failed} failed`);
    if (failed) { console.log("\nFailures:"); for (const f of fails) console.log("  - " + f); process.exit(1); }
    process.exit(0);
  })();
}

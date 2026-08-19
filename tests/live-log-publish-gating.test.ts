/**
 * The flush built a live-log entry per event and threw it away.
 *
 * The loop's comment said it ran "only if subscribers exist". That was true of
 * the EMIT and false of the WORK: `publishLog` discards a non-subscribed entry,
 * but the caller had already allocated the object literal AND called
 * `Date.toISOString()` to fill it — per log, per batch, forever.
 *
 * The steady state of a SIEM is that nobody is watching the live tail. At 500k
 * EPS that is 500k wasted date-formats per second plus the garbage they
 * generate, on the hottest path in the product.
 *
 * The measurement below is the point of this file: it counts how many entries
 * actually get BUILT with and without a subscriber. A structural assertion that
 * "a gate exists" would pass on a gate that gates nothing.
 *
 * Run:  npx tsx tests/live-log-publish-gating.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));

async function main() {
  const bus: any = await import("../server/liveLogBus.ts");

  console.log("\n=== the bus can be asked BEFORE an entry is built ===");
  ok(typeof bus.hasAnyLiveLogSubscribers === "function",
    "a global 'is anyone streaming?' check exists — one map lookup per FLUSH, so a batch with no watchers skips the whole loop");
  ok(typeof bus.hasLiveLogSubscribers === "function",
    "…and a per-tenant one, so a watched tenant still streams while an unwatched one costs nothing");

  ok(bus.hasAnyLiveLogSubscribers?.() === false,
    "with no subscribers attached, the global check is false");
  ok(bus.hasLiveLogSubscribers?.("any-tenant") === false,
    "…and so is the per-tenant check");

  console.log("\n=== the per-tenant check is a SUPERSET of the local emit condition ===");
  // The invariant that matters is one-directional: the gate must never skip a
  // publish that would have been delivered. It used to be stated as "the gate
  // applies the IDENTICAL predicate", which was right while the bus was
  // process-local — but the cluster fan-out (B47-UI-P1-09) makes the gate
  // deliberately BROADER than the local emit. A subscriber on another worker is
  // a real subscriber; requiring the two predicates to be identical would force
  // the gate back to a process-local answer and re-create the defect, where
  // ingest on worker A discards an entry a viewer on worker B was waiting for.
  // So: the local emit condition still has to be there, and the gate has to
  // return true for everything it covers PLUS the remote set.
  const src = readFileSync(join(here, "..", "server", "liveLogBus.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  const publishCond = /const emitter = tenantEmitters\.get\(tenantId\);\s*if \(emitter && emitter\.listenerCount\("log"\) > 0\)/.test(code);
  const gateLocal = /const emitter = tenantEmitters\.get\(tenantId\);\s*if \(!!emitter && emitter\.listenerCount\("log"\) > 0\) return true;/.test(code);
  const gateRemote = /return remoteSubscribedTenants\.has\(tenantId\);/.test(code);
  ok(publishCond && gateLocal,
    "hasLiveLogSubscribers still returns true for exactly what the local emit delivers — the gate can never skip a publish that would have happened here");
  ok(gateRemote,
    "…and also for a tenant watched on another worker, so ingest does not discard an entry a sibling would deliver");

  console.log("\n=== MEASURED: how many entries get built, with and without a watcher ===");
  // Reproduce the flush loop exactly, counting builds. `built` stands in for the
  // allocation + toISOString the real loop performs.
  let built = 0;
  const buildEntry = (log: any) => {
    built++;
    return {
      timestamp: (log.timestamp ?? new Date()).toISOString(),
      level: log.level, category: log.category, source: log.source,
      message: log.message, sourceIp: log.sourceIp, tenantId: log.tenantId,
    };
  };
  const BATCH = Array.from({ length: 5000 }, (_, i) => ({
    tenantId: i % 2 === 0 ? "watched" : "unwatched",
    timestamp: new Date(), level: "info", category: "general",
    source: "unit", message: `m${i}`, sourceIp: null,
  }));
  // Whether the gates exist at all. Without them the measurement cannot run —
  // and it must then FAIL loudly rather than crash (which proves only that a
  // symbol is missing) or pass vacuously (which would be worse: an absent gate
  // makes `built` stay 0 for entirely the wrong reason).
  const hasGates = typeof bus.hasAnyLiveLogSubscribers === "function"
                && typeof bus.hasLiveLogSubscribers === "function";
  const flushLoop = () => {
    if (!hasGates) { for (const log of BATCH) buildEntry(log); return; }  // unfixed behaviour: build everything
    if (!bus.hasAnyLiveLogSubscribers()) return;           // per-flush gate
    for (const log of BATCH) {
      if (log.tenantId && bus.hasLiveLogSubscribers(log.tenantId)) {  // per-tenant gate
        bus.publishLog(log.tenantId, buildEntry(log));
      }
    }
  };

  built = 0;
  flushLoop();
  ok(built === 0,
    `with NOBODY watching, ZERO entries are built for a 5000-log batch (got ${built}). The unfixed loop built all 5000 and discarded all 5000 — the steady state of a SIEM`);

  // Attach a listener for ONE tenant, the way subscribeLiveLogs does.
  const emitters: Map<string, any> = (bus as any).__emittersForTest ?? null;
  const received: any[] = [];
  const { EventEmitter } = await import("events");
  // Use the public path: publishLog only emits through tenantEmitters, so drive a
  // real subscription by reaching the emitter the module owns.
  const modAny: any = bus;
  let attached = false;
  try {
    // getEmitter is not exported; create the subscription the same way the SSE
    // route does, minus the HTTP response, by using a fake res object.
    const fakeRes: any = {
      setHeader() {}, flushHeaders() {}, write() { return true; }, end() {},
      status() { return fakeRes; }, json() { return fakeRes; }, on() {},
    };
    const un = bus.subscribeLiveLogs("watched", fakeRes, {}, undefined);
    attached = typeof un === "function";
    ok(bus.hasAnyLiveLogSubscribers?.() === true,
      "after a real subscription the global check flips to true");
    ok(bus.hasLiveLogSubscribers?.("watched") === true, "…and the watched tenant reports a subscriber");
    ok(bus.hasLiveLogSubscribers?.("unwatched") === false,
      "…while an unwatched tenant still reports none — the gate is per tenant, not global-on/global-off");

    built = 0;
    flushLoop();
    ok(built === BATCH.length / 2,
      `only the WATCHED tenant's entries are built (${built} of ${BATCH.length}) — the other half costs nothing, where previously every log in the batch was built regardless`);

    if (attached) un();
  } catch (e: any) {
    ok(false, `driving a real subscription failed: ${e?.message ?? String(e)}`);
  }

  ok(hasGates && bus.hasAnyLiveLogSubscribers?.() === false,
    "unsubscribing returns the global check to false — the emitter is deleted when its last listener leaves, so the gate does not stay stuck on");
  built = 0;
  flushLoop();
  ok(built === 0, "…and the flush goes back to building nothing");

  console.log("\n=== the flush path actually uses the gates ===");
  const wsrc = readFileSync(join(here, "..", "server", "batchLogWriter.ts"), "utf8");
  const wcode = wsrc.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  // The publish is now factored into publishBatchToLiveTail (shared by the flush
  // AND the spool-replay path — B48-UI-P1-03), but the SAME two gates guard it:
  // a per-batch global gate and a per-tenant gate.
  ok(/if \(FAST_LANE \|\| !hasAnyLiveLogSubscribers\(\)\) return;/.test(wcode),
    "the per-batch gate short-circuits the publish helper — a gate that exists but is not called is not a fix");
  ok(/if \(tenantId && hasLiveLogSubscribers\(tenantId\)\)/.test(wcode),
    "…and the per-tenant gate wraps the build");
  ok(/publishBatchToLiveTail\(batch\)/.test(wcode),
    "…and the flush actually calls the gated publish helper");
  // Assert the CORRECTION is present, not that the old phrase is absent: the
  // replacement comment quotes the wording it replaces in order to explain it,
  // so an absence check fails on the very edit that fixes the problem. (Same
  // trap that bit the tokenbf and EXPLAIN assertions earlier in this codebase.)
  ok(/true of the EMIT and false of the WORK/.test(wsrc),
    "the comment now says what was actually wrong — the old 'only if subscribers exist' was true of the emit and false of the work, which is how the waste survived review");

  console.log(`\nlive-log-publish-gating: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("Nothing is built for an audience that isn't there.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

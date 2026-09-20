/**
 * An ingest node must not acknowledge telemetry it has already lost.
 *
 * In ingest-node mode without the PG queue, /api/logs/ingest forwarded the
 * batch to the manager and answered
 *
 *     200 { accepted: result.forwarded, rejected: 0, ... }
 *
 * whatever the forwarder had actually done. The manager unreachable and the
 * batch parked in this process's memory: 200. The 50,000-event buffer full
 * with the spool off, so accepting the batch shed the oldest events for good:
 * 200. EXSIEM_MANAGER_URL unset, so nothing was held anywhere: 200 with
 * `accepted: 0`, which no shipper reads as "resend". A log shipper treats any
 * 2xx as an ack — it advances its registry and never retries — so every one of
 * those was security telemetry the sender believed delivered and the platform
 * had dropped. The loss was on a metric the sender never sees. (M-10.)
 *
 * The fix has three parts, each pinned here:
 *   1. forwardLogsToManager reports what THIS call did: forwarded / buffered /
 *      spooled / dropped / durable — proven against a live failing manager with
 *      the spool off, where the drop is real and must be counted per call;
 *   2. a pure helper maps that to the HTTP contract — loss or nothing held is a
 *      retryable 503 with Retry-After, memory-only is 202 durable:false, disk or
 *      delivered is 202/200 durable:true;
 *   3. the route uses the helper, and the unconditional 200 is gone.
 *
 * Run: npx tsx tests/ingest-forward-ack-honesty.test.ts
 */
import fs from "fs";
import os from "os";
import path from "path";
import http from "http";
import { readRouteSource } from "./_route-source";

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
process.env.EXSIEM_MODE = "ingest";
process.env.CLUSTER_KEY = "test-cluster-key";
// Spool OFF: the drop path is the one under test. (Spool-on durability is
// tests/forward-spool-durability.test.ts.)
process.env.INGEST_SPOOL_ENABLED = "false";
delete process.env.EXSIEM_CLUSTER_TLS_REQUIRE;
// Keep the node identity file out of the repo's .cluster-node directory.
process.env.EXSIEM_NODE_STATE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-ack-honesty-"));
process.env.EXSIEM_NODE_NAME = "ack-honesty-test";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── A manager that enrolls the node and then refuses every forward ──────────
// Registration succeeds so the forwarder takes the REAL failure path (postForward
// throws → catch → buffer), not the not-yet-registered shortcut.
let forwardCalls = 0;
const manager = http.createServer((req, res) => {
  // Drain the request; the fake manager answers by URL and never reads the body.
  req.resume();
  req.on("end", () => {
    if (req.url === "/api/cluster/nodes/register") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ id: "node-under-test", nodeSecret: "secret-under-test" }));
    } else if (req.url === "/api/cluster/logs/forward") {
      forwardCalls++;
      res.writeHead(503, { "content-type": "application/json" });
      res.end(JSON.stringify({ message: "manager storage unavailable" }));
    } else {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    }
  });
});
await new Promise<void>((r) => manager.listen(0, "127.0.0.1", r));
const port = (manager.address() as any).port as number;
process.env.EXSIEM_MANAGER_URL = `http://127.0.0.1:${port}`;

const fwd: any = await import("../server/ingestForwarder");
const { ingestForwardOutcome, FORWARD_RETRY_AFTER_SECONDS } = await import("../server/lib/ingestForwardResponse");

console.log("\n── 1. The HTTP contract, from the pure helper ──");
{
  const ctx = { batchId: "b-1", total: 100 };
  const lost = ingestForwardOutcome({ forwarded: 0, buffered: 90, spooled: 0, dropped: 10, durable: false, error: "Manager returned 503", held: true }, ctx);
  ok(lost.status === 503, `loss → 503 (got ${lost.status})`);
  ok(lost.retryAfterSeconds === FORWARD_RETRY_AFTER_SECONDS && FORWARD_RETRY_AFTER_SECONDS === 30, "…with Retry-After: 30 — the forwarder's own retry cadence");
  ok(lost.body.retryable === true && lost.body.retryAdvised === true, "…and an explicit retryable signal (and the route's existing retryAdvised)");
  ok(lost.body.dropped === 10 && lost.body.buffered === 90 && lost.body.accepted === 0 && lost.body.rejected === 10, "…carrying the counts: accepted 0, buffered 90, dropped 10, rejected = dropped");
  ok(lost.body.batchId === "b-1" && lost.body.total === 100 && lost.body.forwarded === true, "…and batchId/total/forwarded as before");

  const nothing = ingestForwardOutcome({ forwarded: 0, buffered: 0, spooled: 0, dropped: 0, durable: false, error: "EXSIEM_MANAGER_URL not configured", held: false }, ctx);
  ok(nothing.status === 503 && nothing.body.retryable === true, "a failure with NOTHING held (unconfigured manager) → 503 retryable — it used to be a 200 with accepted:0");

  const ram = ingestForwardOutcome({ forwarded: 0, buffered: 100, spooled: 0, dropped: 0, durable: false, error: "Manager returned 503", held: true }, ctx);
  ok(ram.status === 202 && ram.body.durable === false && ram.body.retryable === false, "held in memory only → 202 durable:false (acked, but at risk on a crash — the body says so)");
  ok(ram.retryAfterSeconds === undefined, "…and no Retry-After on an ack");

  const disk = ingestForwardOutcome({ forwarded: 0, buffered: 0, spooled: 100, dropped: 0, durable: true, error: "Manager returned 503", held: true }, ctx);
  ok(disk.status === 202 && disk.body.durable === true && disk.body.spooled === 100, "held on the durable spool → 202 durable:true");

  const sent = ingestForwardOutcome({ forwarded: 100, buffered: 0, spooled: 0, dropped: 0, durable: true }, ctx);
  ok(sent.status === 200 && sent.body.accepted === 100 && sent.body.rejected === 0 && sent.body.durable === true && sent.body.retryable === false, "forwarded → 200 with accepted = forwarded, as today, plus the counts");
}

console.log("\n── 2. The route uses the helper; the unconditional 200 is gone ──");
{
  const src = readRouteSource();
  const route = src.slice(src.indexOf('app.post("/api/logs/ingest"'));
  const handler = route.slice(0, route.indexOf("app.post(", 10));
  ok(handler.length > 1000, "the /api/logs/ingest handler is in the route corpus");
  ok(/const result = await forwardLogsToManager\(logs, tenantId as string\);\s*[\s\S]{0,900}?const outcome = ingestForwardOutcome\(result, \{ batchId, total: logs\.length \}\);/.test(handler),
    "the forward branch maps the forwarder's result through ingestForwardOutcome");
  ok(/if \(outcome\.retryAfterSeconds\) res\.set\("Retry-After", String\(outcome\.retryAfterSeconds\)\);\s*return res\.status\(outcome\.status\)\.json\(outcome\.body\);/.test(handler),
    "…and answers with the helper's status, Retry-After and body");
  ok(!/res\.json\(\{ accepted: result\.forwarded, rejected: 0, batchId, total: logs\.length, forwarded: true \}\)/.test(handler),
    "the old unconditional `res.json({ accepted: result.forwarded, rejected: 0, … })` is gone");
}

console.log("\n── 3. Live: a failing manager, the spool off, the buffer cap exceeded ──");
{
  // Enroll against the fake manager. startHeartbeatCycle registers immediately
  // (async); poll with a no-buffer probe until the forwarder is talking to the
  // manager rather than short-circuiting on "not yet registered".
  fwd.startHeartbeatCycle();
  let registered = false;
  for (let i = 0; i < 100 && !registered; i++) {
    const probe = await fwd.forwardLogsToManager([{ message: "probe" }], "tenant-probe", { bufferOnFailure: false });
    registered = typeof probe.error === "string" && /Manager returned 503/.test(probe.error);
    if (!registered) await new Promise((r) => setTimeout(r, 50));
  }
  ok(registered, "the node enrolled with the fake manager and forwards now reach it (and fail there)");
  ok(forwardCalls > 0, `the manager saw the forward attempt (${forwardCalls})`);

  const MAX_BUFFER = 50_000;
  const SENT = 60_000;
  const dropBefore = fwd.getForwardBufferDropped();
  const r1 = await fwd.forwardLogsToManager(Array.from({ length: SENT }, (_, i) => ({ message: `event-${i}` })), "tenant-a");
  ok(r1.forwarded === 0 && typeof r1.error === "string" && r1.held === true, "the forward failed and the batch was buffered (old fields intact)");
  ok(r1.dropped === SENT - MAX_BUFFER, `THIS call reports the loss it caused: dropped ${SENT - MAX_BUFFER} (got ${r1.dropped})`);
  ok(r1.buffered === MAX_BUFFER && r1.spooled === 0, `…and what it holds: buffered ${MAX_BUFFER}, spooled 0 (got buffered ${r1.buffered}, spooled ${r1.spooled})`);
  ok(r1.forwarded + r1.buffered + r1.spooled + r1.dropped === SENT, "the four counts sum to the batch");
  ok(r1.durable === false, "durable:false — the buffered part lives in RAM");
  ok(fwd.getForwardBufferDropped() - dropBefore === SENT - MAX_BUFFER, "the module counter (the exported metric) moved by the same amount");
  const o1 = ingestForwardOutcome(r1, { batchId: "b", total: SENT });
  ok(o1.status === 503 && o1.body.retryable === true && o1.body.dropped === SENT - MAX_BUFFER, "→ the shipper gets a 503, not the 200 it used to get");

  // Buffer now full: every further event costs one older event.
  const r2 = await fwd.forwardLogsToManager(Array.from({ length: 100 }, (_, i) => ({ message: `late-${i}` })), "tenant-a");
  ok(r2.dropped === 100 && r2.buffered === 0, `with the buffer full, a 100-event batch reports dropped 100 / buffered 0 (got ${r2.dropped}/${r2.buffered})`);
  ok(ingestForwardOutcome(r2, { batchId: "b", total: 100 }).status === 503, "→ 503 again");

  // A different tenant with room: held in memory, no loss → 202 durable:false.
  const r3 = await fwd.forwardLogsToManager(Array.from({ length: 10 }, (_, i) => ({ message: `b-${i}` })), "tenant-b");
  ok(r3.dropped === 0 && r3.buffered === 10 && r3.durable === false && r3.held === true, "a tenant with buffer room: buffered 10, dropped 0, durable:false");
  ok(ingestForwardOutcome(r3, { batchId: "b", total: 10 }).status === 202, "→ 202 (acked, at risk), not 503 and not 200");

  // Caller-holds contract (Beats): nothing buffered, nothing dropped, not durable.
  const r4 = await fwd.forwardLogsToManager([{ message: "beat" }], "tenant-c", { bufferOnFailure: false });
  ok(r4.held === false && r4.dropped === 0 && r4.buffered === 0 && r4.durable === false, "bufferOnFailure:false — held:false, and no phantom drop (the caller keeps the events)");

  // Unconfigured manager: nothing is held anywhere. This used to be a 200.
  const saved = process.env.EXSIEM_MANAGER_URL;
  delete process.env.EXSIEM_MANAGER_URL;
  const r5 = await fwd.forwardLogsToManager([{ message: "x" }], "tenant-d");
  process.env.EXSIEM_MANAGER_URL = saved;
  ok(r5.held === false && /not configured/.test(r5.error ?? ""), "EXSIEM_MANAGER_URL unset → held:false (nothing is buffered on that path)");
  ok(ingestForwardOutcome(r5, { batchId: "b", total: 1 }).status === 503, "→ 503 retryable, so a misconfigured node is no longer a silent sink");
}

fwd.stopIngestForwarder?.();
manager.close();

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Ingest forward ack-honesty gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ An ingest node can still acknowledge telemetry it has lost.");
  process.exit(1);
}
console.log("✅ Forward loss is reported to the shipper as a retryable 503; held batches say whether they are durable.");
process.exit(0);

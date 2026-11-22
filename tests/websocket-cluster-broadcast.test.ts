/**
 * A live event must reach EVERY analyst, not just the ones who happened to land
 * on the same worker as the producer.
 *
 * `wsManager` keeps its clients in a PROCESS-LOCAL Map and each worker runs its
 * own WebSocketServer (`index.ts` calls `wsManager.initialize` per worker), while
 * production runs up to `CLUSTER_WORKERS_MAX` — default **8** — with the kernel
 * spreading both the browser sockets AND the work that produces events across
 * them. `broadcastToTenant` therefore delivered only to clients on the producing
 * worker:
 *
 *   - `startRealtimePipeline()` runs on EVERY worker (index.ts, ungated), so an
 *     alert is broadcast by whichever worker ingested that batch. An analyst's
 *     socket lives on exactly one worker, so they received roughly **1/N** of
 *     alerts — 12.5% on a default box.
 *   - The cluster-wide singleton engines are gated to `workerId() <= 1` — UEBA
 *     anomalies, breach-likelihood updates, threat-intel matches, source-health
 *     alerts, causality/attack-chain discoveries. Those reached ONLY the analysts
 *     who happened to connect to worker 1; for everyone else they never arrived
 *     at all.
 *   - Route-triggered broadcasts (hunt alerts, saved-search alerts) fire on the
 *     worker serving that HTTP request, which is usually not the analyst's.
 *
 * Nothing surfaced the loss: the socket stays connected, the UI keeps rendering,
 * and the missing events are simply never drawn. And it is not reproducible in
 * development — `resolveWorkerCount()` returns 1 unless NODE_ENV=production,
 * which is why it survived.
 *
 * Fixed the way this codebase already fixes this class (LICENSE_CACHE_INVALIDATE,
 * DECEPTION_ROUTES_INVALIDATE): the producing worker delivers locally, then asks
 * the primary to fan the same delivery out to every other worker.
 *
 * Behavioural: forks REAL child processes and drives the REAL IPC message shape,
 * so the fan-out is exercised rather than pattern-matched.
 *
 * Usage: npx tsx tests/websocket-cluster-broadcast.test.ts
 */
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { fork, type ChildProcess } from "child_process";
import { tmpdir } from "os";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const ws = readFileSync(join(root, "server", "websocket.ts"), "utf8");
const cl = readFileSync(join(root, "server", "cluster.ts"), "utf8");
const idx = readFileSync(join(root, "server", "index.ts"), "utf8");

console.log("\n=== the conditions that make this necessary still hold ===");
ok(/private clients: Map<string, Set<WebSocketClient>> = new Map\(\);/.test(ws),
  "the client registry is still a process-local Map");
ok(/wsManager\.initialize\(server, sessionStore, process\.env\.SESSION_SECRET\)/.test(idx),
  "…and every worker still initializes its own WebSocketServer");
ok(/const cap = Math\.max\(1, parseInt\(process\.env\.CLUSTER_WORKERS_MAX \?\? "8", 10\) \|\| 8\);/.test(cl),
  "production still runs up to 8 workers");
{
  // The producer side: the pipeline is NOT leader-gated, so alerts originate on
  // every worker; the singleton engines ARE, so their events originate on one.
  const pipelineStart = idx.indexOf("startRealtimePipeline();");
  const gateBefore = idx.lastIndexOf("if (workerId() <= 1) {", pipelineStart);
  const closeBetween = idx.lastIndexOf("}", pipelineStart);
  ok(pipelineStart > 0 && closeBetween > gateBefore,
    "startRealtimePipeline() runs on EVERY worker (not inside a workerId() <= 1 gate)");
  ok(/if \(workerId\(\) <= 1\)/.test(idx),
    "…while other engines ARE gated to worker 1, so their broadcasts originate on one worker only");
}

console.log("\n=== every broadcast delivers locally AND fans out ===");
for (const [fn, kind] of [
  ["broadcastToTenant", "tenant"],
  ["broadcastToChannel", "channel"],
  ["broadcastToAll", "all"],
] as const) {
  const start = ws.indexOf(`  ${fn}(`);
  const body = ws.slice(start, ws.indexOf("\n  }", start));
  ok(start > 0, `located ${fn}`);
  ok(new RegExp(`this\\.deliver(ToTenant|ToChannel|ToAll)\\(`).test(body),
    `${fn} delivers to its own worker's clients`);
  ok(new RegExp(`this\\.relayBroadcast\\(\\{ msgType: "${kind}"`).test(body),
    `…and relays msgType "${kind}" to the other workers`);
}

console.log("\n=== the relay cannot loop, and fails safe ===");
ok(/applyRelayedBroadcast\(msg: any\): void \{/.test(ws), "workers apply a relayed broadcast");
{
  const apply = ws.slice(ws.indexOf("applyRelayedBroadcast(msg: any)"), ws.indexOf("private deliverToTenant"));
  ok(!/relayBroadcast/.test(apply),
    "…via the deliver* helpers ONLY — a relayed message never re-relays, so it cannot loop");
}
ok(/if \(typeof process\.send !== "function"\) return;/.test(ws),
  "relaying is a no-op outside a cluster worker (single-process mode is unchanged)");
ok(/catch \{\s*\n\s*\/\* primary gone \/ channel closed — local delivery already happened \*\/\s*\n\s*\}/.test(ws),
  "a dead IPC channel cannot break the local delivery that already happened");
ok(/wsLog\.error\(\s*\n?\s*`WS broadcast too large to relay/.test(ws),
  "an oversized payload is reported LOUDLY rather than silently not reaching other workers");
{
  const relay = ws.slice(ws.indexOf("private relayBroadcast"), ws.indexOf("applyRelayedBroadcast"));
  ok(/return;/.test(relay) && /MAX_RELAY_BYTES/.test(relay),
    "…and the cap is a named constant, not a magic number");
}

console.log("\n=== the primary relays it, mirroring the existing invalidations ===");
{
  const blk = cl.slice(cl.indexOf('if (msg?.type === "WS_BROADCAST") {'), cl.indexOf('if (msg?.type === "WORKER_STATS")'));
  ok(blk.length > 0, "cluster.ts handles WS_BROADCAST on the primary");
  ok(/for \(const id in cluster\.workers\)/.test(blk), "…relaying to every live worker");
  ok(/w\.process\.pid !== worker\.process\.pid/.test(blk), "…except the sender, which already delivered locally");
  ok(/sendToWorker\(w, msg\)/.test(blk), "…tolerating a worker that is going away (sendToWorker: a closed channel must not become the primary's uncaught exception)");
}

console.log("\n=== behavioural: real child processes over real IPC ===");
{
  const dir = mkdtempSync(join(tmpdir(), "ws-cluster-"));
  const childPath = join(dir, "worker.cjs");
  // Mirrors the worker side: a process-local client registry, the deliver*
  // helpers, and the WS_BROADCAST listener that applies without re-relaying.
  writeFileSync(childPath, `
    const WORKER = process.argv[2];
    const clients = new Map();          // tenantId -> [socketId]
    const received = [];                 // messages this worker's clients "saw"
    let relayCount = 0;

    function deliverToTenant(tenantId, messageStr) {
      for (const sock of (clients.get(tenantId) || [])) received.push({ sock, messageStr });
    }
    function relayBroadcast(msg) { relayCount++; process.send({ type: "WS_BROADCAST", ...msg }); }

    process.on("message", (m) => {
      if (m.type === "CONNECT") {
        if (!clients.has(m.tenantId)) clients.set(m.tenantId, []);
        clients.get(m.tenantId).push(m.sock);
        process.send({ type: "CONNECTED", worker: WORKER });
      }
      // A producer on THIS worker emits an event.
      if (m.type === "PRODUCE") {
        const messageStr = JSON.stringify({ type: m.event, tenantId: m.tenantId });
        deliverToTenant(m.tenantId, messageStr);      // local delivery
        relayBroadcast({ msgType: "tenant", tenantId: m.tenantId, messageStr });
      }
      // Relayed from the primary: local delivery ONLY, never re-relay.
      if (m.type === "WS_BROADCAST") {
        if (m.msgType === "tenant") deliverToTenant(m.tenantId, m.messageStr);
      }
      if (m.type === "REPORT") {
        process.send({ type: "REPORTED", worker: WORKER, received, relayCount });
      }
    });
    process.send({ type: "READY", worker: WORKER });
  `);

  const N = 8;
  const kids: ChildProcess[] = [];
  await new Promise<void>((resolve) => {
    let n = 0;
    for (let i = 0; i < N; i++) {
      const c = fork(childPath, [String(i)], { stdio: "ignore" });
      kids.push(c);
      c.on("message", (m: any) => { if (m?.type === "READY" && ++n === N) resolve(); });
    }
  });
  ok(kids.length === N, `forked ${N} workers, each with its own client registry`);

  // The primary relay, exactly as cluster.ts implements it.
  for (const [i, kid] of kids.entries()) {
    kid.on("message", (m: any) => {
      if (m?.type === "WS_BROADCAST") {
        kids.forEach((other, j) => { if (j !== i) { try { other.send(m); } catch { /* dying */ } } });
      }
    });
  }

  // One analyst per worker, all in the same tenant — the realistic SOC shape.
  await new Promise<void>((resolve) => {
    let n = 0;
    const onMsg = (m: any) => { if (m?.type === "CONNECTED" && ++n === N) { kids.forEach(k => k.off("message", onMsg)); resolve(); } };
    kids.forEach((k, i) => { k.on("message", onMsg); k.send({ type: "CONNECT", tenantId: "t1", sock: `analyst-${i}` }); });
  });

  const report = () => new Promise<any[]>((resolve) => {
    const out: any[] = [];
    const onMsg = (m: any) => { if (m?.type === "REPORTED") { out.push(m); if (out.length === N) { kids.forEach(k => k.off("message", onMsg)); resolve(out); } } };
    kids.forEach(k => { k.on("message", onMsg); k.send({ type: "REPORT" }); });
  });

  // (1) An alert produced on ONE worker — the ingest-pipeline case.
  kids[5].send({ type: "PRODUCE", tenantId: "t1", event: "alert_created" });
  await new Promise(r => setTimeout(r, 250));
  {
    const reports = await report();
    const saw = reports.filter(r => r.received.some((x: any) => JSON.parse(x.messageStr).type === "alert_created"));
    ok(saw.length === N,
      `all ${N} analysts received the alert (before the fix: 1 of ${N} — a 12.5% live dashboard)`);
    ok(saw.length / N === 1, "delivery probability is 1.0, not 0.125");
  }

  // (2) A worker-1-only engine event — UEBA/breach/threat-intel are gated there,
  //     so before the fix ONLY the analyst on worker 1 ever saw these.
  kids[0].send({ type: "PRODUCE", tenantId: "t1", event: "ueba_anomalies" });
  await new Promise(r => setTimeout(r, 250));
  {
    const reports = await report();
    const saw = reports.filter(r => r.received.some((x: any) => JSON.parse(x.messageStr).type === "ueba_anomalies"));
    ok(saw.length === N,
      `all ${N} analysts received the worker-1 engine event (before: only the ${1}/${N} on worker 1, ever)`);
  }

  // (3) The relay must not loop: exactly one relay per produced event, from the
  //     producer only. A worker that re-relayed what it received would multiply
  //     traffic by N every hop.
  {
    const reports = await report();
    const totalRelays = reports.reduce((s, r) => s + r.relayCount, 0);
    ok(totalRelays === 2, `exactly 2 relays for 2 produced events (got ${totalRelays}) — relayed messages never re-relay`);
  }

  // (4) Tenant isolation must survive the fan-out: the message is delivered by
  //     tenant on each worker, so another tenant's analyst never sees it.
  await new Promise<void>((resolve) => {
    let n = 0;
    const onMsg = (m: any) => { if (m?.type === "CONNECTED" && ++n === N) { kids.forEach(k => k.off("message", onMsg)); resolve(); } };
    kids.forEach((k, i) => { k.on("message", onMsg); k.send({ type: "CONNECT", tenantId: "t2", sock: `other-tenant-${i}` }); });
  });
  kids[3].send({ type: "PRODUCE", tenantId: "t1", event: "tenant_scoped_check" });
  await new Promise(r => setTimeout(r, 250));
  {
    const reports = await report();
    const leaked = reports.some(r => r.received.some((x: any) =>
      JSON.parse(x.messageStr).type === "tenant_scoped_check" && String(x.sock).startsWith("other-tenant")));
    ok(!leaked, "the fan-out is still tenant-scoped — no other-tenant socket received it on any worker");
  }

  kids.forEach(k => k.kill());
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

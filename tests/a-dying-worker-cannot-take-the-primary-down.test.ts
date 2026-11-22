/** ExSIEM — release regression test. */
/**
 * A message sent to a worker that has just died must not kill the cluster primary.
 *
 * WHAT HAPPENED. The primary broadcasts to its workers on timers (rate-limit
 * snapshots every second, stats, cache invalidations). Each was written as
 * a try/catch around `worker.send(msg)`. But send() on a
 * worker whose IPC channel has just closed does not throw: without a callback
 * Node emits an 'error' event on the worker a tick later, and an 'error' event
 * nobody listens for is an uncaught exception — in the PRIMARY. When a timer
 * fired between a worker being SIGKILLed and its 'exit' arriving, the primary
 * died ("Application Error Channel closed … at broadcastRateSync") and with it
 * the only process that respawns workers. One killed worker, whole node down.
 * tests/a-node-heals-itself-live.test.ts caught it about one run in six.
 *
 * WHAT IS PINNED, with a real cluster primary and a real killed worker:
 *   1. the old form really does raise ERR_IPC_CHANNEL_CLOSED as an uncaught
 *      exception (so the rest is measured against something real);
 *   2. sendToWorker in the same race raises nothing, 200 kills in a row;
 *   3. a worker 'error' event raised by anything else is absorbed too;
 *   4. cluster.ts sends to workers only through sendToWorker and gives every
 *      forked worker an error listener.
 *
 * Run: npx tsx tests/a-dying-worker-cannot-take-the-primary-down.test.ts   (no database)
 */
import cluster from "node:cluster";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { sendToWorker, absorbWorkerErrors } from "../server/clusterSend";

if (cluster.isWorker) {
  // The worker: stay alive and do nothing until it is killed.
  setInterval(() => {}, 60_000);
} else {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..");
  let passed = 0, failed = 0;
  const ok = (cond: unknown, msg: string) => { if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); } };
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
  const uncaught: any[] = [];
  process.on("uncaughtException", (e) => { uncaught.push(e); });

  /** Fork a worker, wait until it is online, SIGKILL it, and send to it at once and for a while after. */
  async function killAndSend(send: (w: import("node:cluster").Worker) => void, listen: boolean): Promise<void> {
    const w = cluster.fork();
    if (listen) absorbWorkerErrors(w);
    await new Promise<void>((r) => w.once("online", () => r()));
    const gone = new Promise<void>((r) => w.once("exit", () => r()));
    process.kill(w.process.pid!, "SIGKILL");
    // The window that matters: the process is dead, 'exit' has not been delivered.
    for (let i = 0; i < 40; i++) { send(w); await new Promise((r) => setImmediate(r)); }
    await gone;
    for (let i = 0; i < 5; i++) { send(w); await sleep(2); }
    await sleep(20);
  }

  console.log("\n=== 1. the defect: try/catch around send() does not catch a closed channel ===");
  for (let i = 0; i < 30 && uncaught.length === 0; i++) {
    await killAndSend((w) => { try { w.send({ type: "RATE_SYNC_SNAPSHOT" }); } catch { /* worker dying */ } }, false);
  }
  ok(uncaught.length > 0 && uncaught.some((e) => e?.code === "ERR_IPC_CHANNEL_CLOSED"),
    `the old form raises ERR_IPC_CHANNEL_CLOSED as an UNCAUGHT exception in the primary  [${uncaught.length} raised, first: ${uncaught[0]?.code ?? "none"}]`);

  console.log("\n=== 2. sendToWorker in the same race raises nothing ===");
  uncaught.length = 0;
  let handed = 0, skipped = 0;
  for (let i = 0; i < 200; i++) {
    await killAndSend((w) => { if (sendToWorker(w, { type: "RATE_SYNC_SNAPSHOT", n: i })) handed++; else skipped++; }, false);
  }
  ok(uncaught.length === 0, `200 workers killed, each sent to during and after its death: no uncaught exception  [${uncaught.length} raised${uncaught[0] ? `: ${uncaught[0]?.code ?? uncaught[0]?.message}` : ""}]`);
  ok(skipped > 0, `a worker already known to be gone is not sent to at all  [${skipped} skipped, ${handed} handed to a channel]`);
  ok(sendToWorker(undefined, {}) === false && sendToWorker(null, {}) === false, "no worker in the slot is simply false");

  console.log("\n=== 3. a worker 'error' event from anywhere is absorbed once it has a listener ===");
  uncaught.length = 0;
  const seen: string[] = [];
  {
    const w = cluster.fork();
    absorbWorkerErrors(w, (e) => seen.push((e as any).code ?? e.message));
    await new Promise<void>((r) => w.once("online", () => r()));
    w.emit("error", Object.assign(new Error("Channel closed"), { code: "ERR_IPC_CHANNEL_CLOSED" }));
    const gone = new Promise<void>((r) => w.once("exit", () => r()));
    process.kill(w.process.pid!, "SIGKILL"); await gone; await sleep(20);
  }
  ok(uncaught.length === 0 && seen.includes("ERR_IPC_CHANNEL_CLOSED"), "the error reaches the listener and is not an uncaught exception");

  console.log("\n=== 4. the primary only sends through it ===");
  const src = readFileSync(join(root, "server", "cluster.ts"), "utf8").split("\n").filter((l) => !/^\s*(\/\/|\*)/.test(l)).join("\n");
  const raw = src.match(/(?<!sendToWorker)(?:\bworkers\[[^\]]+\]\??|\bw|\bworker)\.send\(/g) ?? [];
  ok(raw.length === 0, `server/cluster.ts has no direct worker.send() left  [${raw.length} found]`);
  ok((src.match(/sendToWorker\(/g) ?? []).length >= 9, "…its broadcasts go through sendToWorker");
  ok(/cluster\.on\("fork", \(worker\) => \{\s*absorbWorkerErrors\(worker/.test(src), "…and every forked worker is given an error listener");

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

/** ExSIEM — release regression test. */
/**
 * OPS-05 / OPS-15 / OPS-24 — the enterprise event queue never reports work it
 * did not do.
 *
 * OPS-05: retryDeadLetter spliced each event out of the dead-letter queue and
 *   then called enqueue, ignoring its refusal on a full lane — the event was in
 *   neither place while `retried` counted it.
 * OPS-15: a processing batch freed its lane slots while it was awaited; ingress
 *   refilled them and a failed batch's retries pushed the lane past its cap.
 * OPS-24: nothing in the shipped server registers a processor or starts the
 *   lanes, yet POST /api/enterprise/queue/enqueue answered "queued".
 *
 * Exercises the real EventQueueService.
 *
 * Run: npx tsx tests/ops-event-queue-admission.test.ts
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { EventQueueService } from "../server/eventQueueService";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

function fresh(): any {
  const q: any = new (EventQueueService as any)();
  if (q.metricsInterval) clearInterval(q.metricsInterval);
  return q;
}
const ev = (marker: string) => ({ tenantId: "t1", type: "log" as const, priority: "high" as const, payload: { marker }, maxRetries: 3 });

console.log("\n── OPS-24: an inactive queue refuses instead of reporting queued ──");
{
  const q = fresh();
  const r = q.enqueue(ev("x"));
  ok(r.success === false && r.refused === "inactive", `enqueue with no running processor → refused 'inactive' (got ${JSON.stringify(r)})`);
  const b = q.enqueueBatch([ev("a"), ev("b")]);
  ok(b.success === 0 && b.inactive === 2, "enqueueBatch reports the refusals as inactive");
  const st = q.getStats();
  ok(st.active === false && st.durability === "memory-only", "stats say the queue is inactive and memory-only");
  // Ground truth: the shipped server never starts it. If a future change does,
  // this gate should be revisited rather than silently passing.
  const starters: string[] = [];
  const walk = (d: string) => {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) { if (n !== "node_modules") walk(p); continue; }
      if (!/\.(ts|tsx|cjs|mjs|js)$/.test(n) || p.endsWith("eventQueueService.ts")) continue;
      if (/eventQueue\.(startProcessing|registerProcessor)\(/.test(readFileSync(p, "utf8"))) starters.push(p);
    }
  };
  walk(join(process.cwd(), "server"));
  ok(starters.length === 0, `no shipped server module starts the experimental queue (found: ${starters.join(", ") || "none"})`);
  const routes = readFileSync(join(process.cwd(), "server", "enterpriseRoutes.ts"), "utf8");
  ok(/result\.inactive > 0 && result\.success === 0[\s\S]{0,80}status\(503\)/.test(routes), "the enqueue route answers 503 when the queue is inactive");
}

console.log("\n── OPS-05: a dead-letter retry leaves the DLQ only when admitted ──");
{
  const q = fresh();
  q.registerProcessor("log", async () => ({ success: true }));
  q.processingActive = true; // lanes "running" without timers, for determinism
  q.config.maxQueueSize.high = 1;
  ok(q.enqueue(ev("existing")).success === true, "the one slot is taken");
  q.deadLetterQueue.push({ id: "dead-1", tenantId: "t1", type: "log", priority: "high", payload: { marker: "retry" }, retryCount: 3, maxRetries: 3, timestamp: 0 });
  const r = q.retryDeadLetter(["dead-1"], "t1");
  ok(r.retried === 0 && r.refused === 1, `full lane → retried 0, refused 1 (got ${JSON.stringify(r)})`);
  ok(q.deadLetterQueue.length === 1 && q.deadLetterQueue[0].id === "dead-1", "the refused event is still in the dead-letter queue");
  ok(q.queues.get("high").length === 1, "the lane was not overfilled or evicted");
  q.queues.get("high").length = 0;
  const r2 = q.retryDeadLetter(undefined, "t1");
  ok(r2.retried === 1 && q.deadLetterQueue.length === 0 && q.queues.get("high")[0]?.id === "dead-1",
    "with room, retry-all admits it and it keeps its id");
}

console.log("\n── OPS-15: retries during ingress refill stay within the lane cap ──");
{
  const q = fresh();
  let release!: () => void;
  q.registerProcessor("log", () => new Promise((res) => { release = () => res({ success: false }); }));
  q.processingActive = true;
  q.config.maxQueueSize.high = 1;
  q.enqueue(ev("active"));
  const p = q.processQueue("high");
  await new Promise((r) => setImmediate(r));
  const during = q.enqueue(ev("new"));
  ok(during.success === false, `while the batch is in flight its slot is still reserved → ingress refused (got ${JSON.stringify(during)})`);
  release();
  await p;
  const len = q.queues.get("high").length;
  ok(len <= 1, `after the failed batch re-queues its retry the lane holds ${len} (cap 1)`);
  ok(q.getStats().inFlight.high === 0, "in-flight accounting returns to zero");
}

console.log(`\nOPS event queue admission: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

/**
 * INGEST / USAGE-ACCOUNTING regression (Lane A).
 *
 * Locks the exactly-once usage-charge property of the durable ingest queue:
 * a SOURCE RESEND (same row ids re-submitted after a client-side timeout /
 * partial-failure retry) must NOT re-charge the lifetime enqueue counter that
 * capacityMonitor derives enqueueRate from, and must NOT create duplicate
 * physical rows.
 *
 * enqueueToIngestQueue does a bulk `INSERT ... ON CONFLICT (id) DO NOTHING`,
 * so a resend inserts 0 rows. The counter MUST reflect rows the DB actually
 * ADMITTED (insertRes.rowCount), never the submitted batch size (rows.length).
 * If someone "simplifies" the count to rows.length, a retry storm doubles the
 * reported intake — spuriously flipping the `enqueueRate > drainRate`
 * backing-up/critical clauses and poking scale-out for load that isn't real.
 *
 * The sibling ingest-queue.test.ts asserts the SQL text (ON CONFLICT present);
 * this suite proves the runtime accounting against live Postgres — the SQL
 * text can stay correct while the JS counter regresses independently.
 *
 * Live-PG. Requires DATABASE_URL (+ a high-entropy SESSION_SECRET for the auth
 * module pulled in transitively). Skips cleanly if no DB is reachable.
 */

import { randomUUID } from "crypto";

process.env.INGEST_QUEUE_MODE = "pg";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  if (!process.env.DATABASE_URL) {
    console.log("SKIP: DATABASE_URL not set (live-PG test)");
    process.exit(0);
  }

  const q = await import("../server/ingestQueue.ts");
  const { copyPool } = await import("../server/db.ts");

  try {
    await q.ensureIngestQueueTable();
  } catch (e: any) {
    console.log(`SKIP: could not init ingest_queue (${e?.message ?? e})`);
    process.exit(0);
  }

  // Isolate from any concurrent drain/insert: work in a clean table. TRUNCATE
  // discards every undrained event on an INGEST_QUEUE_MODE=pg deployment, so
  // this must never run against a database that is not disposable.
  const { requireDisposableDatabase } = await import("./_destructive-guard");
  requireDisposableDatabase("ingest-queue-resend-charge", "ingest_queue");
  await copyPool.query("TRUNCATE ingest_queue");

  const mkRow = (id: string, i: number) => ({
    id, tenantId: "t-resend-charge", source: "regress", level: "info",
    message: `evt-${i}`, category: "test", timestamp: new Date(),
  });

  const ids = Array.from({ length: 5 }, () => randomUUID());
  const batch = ids.map(mkRow);

  console.log("\n=== ingest-queue: exactly-once usage charge on resend ===");

  // 1) First submission: all 5 are new → admitted 5.
  const base = q.getIngestQueueStats().enqueuedTotal;
  const r1 = await q.enqueueToIngestQueue(batch);
  const total1 = q.getIngestQueueStats().enqueuedTotal;
  const depth1 = await q.getIngestQueueDepth();
  ok(r1.enqueued === 5, `first submit reports enqueued=5 (got ${r1.enqueued})`);
  ok(total1 - base === 5, `usage counter charged +5 for 5 new rows (delta ${total1 - base})`);
  ok(depth1 === 5, `5 physical rows in the queue (got ${depth1})`);

  // 2) RESEND the identical batch (client retry after a lost response). ON
  //    CONFLICT (id) admits 0 → the usage counter must NOT move, and no
  //    duplicate rows may appear. THIS is the anti-double-charge invariant.
  const r2 = await q.enqueueToIngestQueue(batch);
  const total2 = q.getIngestQueueStats().enqueuedTotal;
  const depth2 = await q.getIngestQueueDepth();
  ok(r2.enqueued === 0, `resend of the same 5 ids reports enqueued=0 (got ${r2.enqueued})`);
  ok(total2 - total1 === 0, `resend does NOT re-charge the usage counter (delta ${total2 - total1})`);
  ok(depth2 === 5, `resend created no duplicate rows — still 5 (got ${depth2})`);

  // 3) Mixed batch: 2 already-present ids + 3 brand-new → admit exactly the 3 new.
  const newIds = Array.from({ length: 3 }, () => randomUUID());
  const mixed = [batch[0], batch[1], ...newIds.map(mkRow)];
  const r3 = await q.enqueueToIngestQueue(mixed);
  const total3 = q.getIngestQueueStats().enqueuedTotal;
  const depth3 = await q.getIngestQueueDepth();
  ok(r3.enqueued === 3, `mixed batch admits only the 3 new ids (got ${r3.enqueued})`);
  ok(total3 - total2 === 3, `usage counter charged +3 for the 3 new rows (delta ${total3 - total2})`);
  ok(depth3 === 8, `queue now holds 5 + 3 = 8 physical rows (got ${depth3})`);

  await copyPool.query("TRUNCATE ingest_queue");
  await copyPool.end();

  console.log(`\n=== ingest-queue-resend-charge: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ Source resends charge ingest usage exactly once (ON CONFLICT admitted-only).");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

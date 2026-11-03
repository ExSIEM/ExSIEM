/**
 * batchLogWriter: two real ingest-hot-path defects.
 *
 * ── 1. NESTED NUL bytes silently delete the event (server/batchLogWriter.ts,
 *       normalize()) ────────────────────────────────────────────────────────
 * normalize() stripped U+0000 from TOP-LEVEL string fields only:
 *
 *     for (const k in entry) {
 *       const v = (entry as any)[k];
 *       if (typeof v === "string" && v.includes("\u0000")) ...
 *     }
 *
 * but `rawPayload` / `normalizedPayload` are jsonb and `iocs` is text[]. A NUL
 * ANYWHERE inside those containers is rejected by PostgreSQL just as hard as a
 * top-level one:
 *   - jsonb  → ERROR: unsupported Unicode escape sequence   (JSON.stringify
 *              turns a raw NUL into the \u0000 escape, which jsonb refuses)
 *   - text[] → ERROR: invalid byte sequence for encoding "UTF8": 0x00
 *
 * storage.createSecurityLogBatch then loses the fast COPY path, loses the unnest
 * path, and the bisect isolator DEAD-LETTERS the offending row — it is never
 * persisted, no error reaches the caller, and batchLogWriter still adds the whole
 * batch to `totalWritten`. So a crafted %00 inside a parsed field the parser
 * stashes under rawPayload (username / filename / URL / UA) silently deletes THAT
 * event from the SIEM (anti-forensics) while the ingest counters claim success.
 *
 * Fix: BatchLogWriter.stripNul() — a depth-bounded recursive strip applied to any
 * object/array field in normalize(), covering nested values, nested arrays and
 * jsonb object KEYS.
 *
 * ── 2. queueDepths under-reports the backlog after a failed flush
 *       (server/batchLogWriter.ts, flush() outer catch) ───────────────────────
 * flush() zeroes stats.queueDepths[priority] when it swaps the lane buffer out.
 * On a DB error the catch puts the batch BACK into the lane but never refreshed
 * the stat, so getStats() reported an empty lane while it held up to maxSize
 * un-persisted events. During a real outage the lane is FULL, so enqueue() takes
 * its early spill/drop return and never refreshes the stat either — the
 * observability dashboard and the /api ingest SSE feed show queueDepth 0 for the
 * whole outage, hiding the at-risk backlog exactly when it matters.
 *
 * Fix: re-publish stats.queueDepths[priority] = lane.buffer.length after the
 * requeue.
 *
 * Revert either fix and this test fails.
 *
 * Run:
 *   DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem \
 *   SESSION_SECRET=$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))") \
 *   npx tsx tests/batch-writer-nested-nul-and-requeue-depth.test.ts
 */
import { randomBytes, randomUUID } from "crypto";

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || randomBytes(48).toString("hex");
// Keep the writer on its plain in-memory path: no durable spool, no fast lane.
delete process.env.INGEST_SPOOL_ENABLED;
delete process.env.SYSLOG_FAST_LANE;
// …and PG as the store of record. This test reads raw_payload back FROM
// PostgreSQL to prove nested-NUL stripping reached the jsonb column. With a
// ClickHouse tier attached the dual-write path deliberately NULLs raw_payload
// in PG once the raw line is safely in ClickHouse (server/batchLogWriter.ts —
// CH becomes the store of record), so the raw_payload assertions below would
// read null and fail spuriously for a reason that is correct behaviour, not a
// regression. Pin the writer to PG-only so the test proves what it claims
// regardless of an ambient CLICKHOUSE_URL in the environment.
delete process.env.CLICKHOUSE_URL;
// Pin the process to UTC before the server modules load, as server/index.ts
// does (server/bootTimezone.ts). The writer stores timestamps on the UTC
// clock; on a host with a local TZ the pg driver read the `timestamp` column
// back in that zone and the Date-survives check below saw a 4 h shift that
// production — always pinned — never has.
await import("../server/bootTimezone");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✅ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

const NUL = String.fromCharCode(0);

async function main() {
  const { batchLogWriter } = await import("../server/batchLogWriter");
  const { storage } = await import("../server/storage");
  const { pool } = await import("../server/db");

  const originalWrite = (storage as any).createSecurityLogBatch.bind(storage);
  const tag = "nul-nested-test-" + randomUUID();
  const ids: string[] = [];

  try {
    // ── 1. nested NUL must not delete the event ────────────────────────────
    console.log("\n── nested NUL bytes must not silently delete the event ──");

    const stamp = new Date("2024-03-04T05:06:07.000Z");
    const cases: Array<{ msg: string; extra: Record<string, any> }> = [
      { msg: "clean-1",            extra: { rawPayload: { raw: "plain line" } } },
      { msg: "nul-rawpayload",     extra: { rawPayload: { raw: "admin" + NUL + "hidden" } } },
      { msg: "nul-nested-deep",    extra: { rawPayload: { a: { b: [{ c: "x" + NUL + "y" }] } } } },
      { msg: "nul-jsonb-key",      extra: { rawPayload: { ["k" + NUL + "ey"]: "v" } } },
      { msg: "nul-normalized",     extra: { normalizedPayload: { u: "u" + NUL + "v" } } },
      { msg: "nul-iocs-array",     extra: { iocs: ["1.2.3.4", "evil" + NUL + ".com"] } },
      { msg: "nul-top-level",      extra: { user: "root" + NUL + "x", rawPayload: { raw: "ok" } } },
      { msg: "clean-2",            extra: { rawPayload: { raw: "plain line" } } },
    ];

    for (const c of cases) {
      const id = randomUUID();
      ids.push(id);
      const accepted = batchLogWriter.enqueue({
        id, source: tag, level: "info", category: "general",
        message: c.msg, timestamp: new Date(stamp), ...c.extra,
      } as any);
      if (!accepted) ok(false, `enqueue accepted ${c.msg}`);
    }

    const writtenBefore = batchLogWriter.getStats().totalWritten;
    await batchLogWriter.flushAll();
    const writtenDelta = batchLogWriter.getStats().totalWritten - writtenBefore;

    const res = await pool.query(
      `SELECT id, message, "user", raw_payload, normalized_payload, iocs, timestamp
         FROM security_logs WHERE id = ANY($1::text[])`,
      [ids],
    );
    const byMsg = new Map<string, any>(res.rows.map((r: any) => [r.message, r]));

    ok(res.rowCount === cases.length,
      `all ${cases.length} enqueued events persisted (got ${res.rowCount}) — no row dead-lettered`);
    for (const c of cases) {
      ok(byMsg.has(c.msg), `"${c.msg}" reached security_logs`);
    }

    // The counter must not claim more than actually landed.
    ok(writtenDelta === (res.rowCount ?? 0),
      `totalWritten delta (${writtenDelta}) equals rows actually persisted (${res.rowCount})`);

    // NUL removed, surrounding data preserved (not blanked, not truncated).
    const rp = byMsg.get("nul-rawpayload")?.raw_payload;
    ok(rp && rp.raw === "adminhidden", "nested rawPayload value keeps its text with the NUL removed");
    const deep = byMsg.get("nul-nested-deep")?.raw_payload;
    ok(deep?.a?.b?.[0]?.c === "xy", "NUL stripped from a value nested under object→array→object");
    const keyed = byMsg.get("nul-jsonb-key")?.raw_payload;
    ok(keyed && Object.keys(keyed)[0] === "key" && keyed.key === "v", "NUL stripped from a jsonb object KEY");
    const norm = byMsg.get("nul-normalized")?.normalized_payload;
    ok(norm && norm.u === "uv", "NUL stripped from normalizedPayload");
    const iocs = byMsg.get("nul-iocs-array")?.iocs;
    ok(Array.isArray(iocs) && iocs.length === 2 && iocs[0] === "1.2.3.4" && iocs[1] === "evil.com",
      "NUL stripped from a text[] iocs element, array intact");
    ok(byMsg.get("nul-top-level")?.user === "rootx", "top-level string strip still works (no regression)");

    // The deep walk must not damage clean payloads or non-plain objects (Date).
    ok(byMsg.get("clean-1")?.raw_payload?.raw === "plain line", "a clean nested payload is untouched");
    const ts = byMsg.get("clean-1")?.timestamp;
    ok(ts instanceof Date && ts.getTime() === stamp.getTime(),
      "the Date-valued timestamp field survives the container walk intact");

    // ── 2. queueDepths after a failed-flush requeue ────────────────────────
    console.log("\n── queueDepths must reflect a requeued batch after a flush failure ──");

    const N = 25;
    (storage as any).createSecurityLogBatch = async () => { throw new Error("ECONNREFUSED (simulated DB outage)"); };
    for (let i = 0; i < N; i++) {
      batchLogWriter.enqueue({
        id: randomUUID(), source: tag, level: "error", category: "general",
        message: "outage-" + i, timestamp: new Date(),
      } as any);
    }
    ok(batchLogWriter.getStats().queueDepths.critical === N, `depth is ${N} after enqueue`);

    await batchLogWriter.flushAll();
    const depthAfterFail = batchLogWriter.getStats().queueDepths.critical;

    // Ground truth: how many events the lane really still holds — observed by the
    // next (successful) flush.
    let observed = -1;
    (storage as any).createSecurityLogBatch = async (logs: any[]) => { observed = logs.length; return []; };
    await batchLogWriter.flushAll();

    ok(observed === N, `the lane really still held ${N} events after the failed flush (got ${observed})`);
    ok(depthAfterFail === observed,
      `reported queueDepth after the failed flush (${depthAfterFail}) matches the real backlog (${observed})`);
    ok(depthAfterFail !== 0, "reported queueDepth is NOT 0 while the backlog is un-persisted");
    ok(batchLogWriter.getStats().queueDepths.critical === 0, "depth returns to 0 once the lane drains successfully");
  } finally {
    (storage as any).createSecurityLogBatch = originalWrite;
    try {
      const { pool } = await import("../server/db");
      if (ids.length) await pool.query(`DELETE FROM security_logs WHERE id = ANY($1::text[])`, [ids]);
      await pool.query(`DELETE FROM security_logs WHERE source = $1`, [tag]);
      await pool.end();
    } catch { /* best effort cleanup */ }
  }
}

main()
  .then(() => {
    if (fails.length) console.log("\nFailures:\n  - " + fails.join("\n  - "));
    console.log(`\n${passed} passed, ${failed} failed`);
    process.exit(failed > 0 ? 1 : 0);
  })
  .catch((err) => {
    console.error("test crashed:", err);
    console.log(`\n${passed} passed, ${failed + 1} failed`);
    process.exit(1);
  });

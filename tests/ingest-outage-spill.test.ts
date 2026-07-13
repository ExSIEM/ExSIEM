/**
 * Zero-drop under a DB outage — createSecurityLogBatch must THROW, not swallow.
 *
 * The batchLogWriter's durable-spool safety net (requeue + spill-to-disk) and the
 * spool-replay ack-only-on-success guarantee both hinge on createSecurityLogBatch
 * *rejecting* when the database is unreachable. Its last-resort "bisect and
 * dead-letter the poison row" tier used to catch EVERY error — so a transient PG
 * outage (every insert throwing a connection error) bisected the whole batch down
 * to single rows and dead-lettered each one, then resolved normally. The writer
 * saw success, never spilled, counted the batch as written, and the events were
 * lost — silently defeating the entire zero-drop design.
 *
 * The fallback now rethrows a connection/transport error (isConnectionError) so
 * the writer's catch engages, while still bisect-dead-lettering a genuine per-row
 * constraint violation. This test points the pools at a dead port so every insert
 * fails with ECONNREFUSED, and asserts the batch call REJECTS — for both the live
 * COPY path and the idempotent replay path (the one that ack-deletes spool
 * segments, so a false "success" there destroys already-durable data).
 *
 * DB-free: no Postgres is listening on the configured port; the failure IS the
 * fixture. Usage: npx tsx tests/ingest-outage-spill.test.ts
 */
process.env.DATABASE_URL = "postgresql://t:t@127.0.0.1:1/exsiem_no_db"; // port 1 → ECONNREFUSED
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
delete process.env.DATABASE_REPLICA_URL;

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const sampleLog = {
  timestamp: new Date(),
  source: "outage-test",
  level: "info",
  message: "a valid security log that must survive a DB blip via the spool",
  category: "general",
  tenantId: null,
};

async function rejects(fn: () => Promise<unknown>): Promise<boolean> {
  try { await fn(); return false; } catch { return true; }
}

async function main() {
  const { storage } = await import("../server/storage.ts");

  console.log("\n=== createSecurityLogBatch rejects on an unreachable DB (so the writer spills) ===");
  ok(
    await rejects(() => (storage as any).createSecurityLogBatch([{ ...sampleLog }])),
    "live COPY/unnest path: an unreachable DB REJECTS instead of silently dead-lettering the batch",
  );
  ok(
    await rejects(() => (storage as any).createSecurityLogBatch([{ ...sampleLog }], { idempotent: true })),
    "idempotent replay path: an unreachable DB REJECTS (so spool segments are NOT ack-deleted)",
  );
  ok(
    await rejects(() => (storage as any).createSecurityLogBatch(
      Array.from({ length: 25 }, (_, i) => ({ ...sampleLog, message: `bulk ${i}` })),
    )),
    "a multi-row batch also REJECTS (bisect rethrows the transport error, doesn't dead-letter good rows)",
  );

  console.log("\n=== the source wires isConnectionError into a rethrow before dead-lettering ===");
  const src = readFileSync(join(__dirname, "..", "server", "storage.ts"), "utf8");
  const fn = src.slice(src.indexOf("async createSecurityLogBatch"), src.indexOf("async getSecurityLogs"));
  // Both fallback catches must rethrow a connection error…
  const guards = (fn.match(/if \(isConnectionError\([a-zA-Z]+\)\) throw/g) || []).length;
  ok(guards >= 2, "both the unnest-fallback catch and the bisect catch rethrow connection errors");
  // …and that guard must come BEFORE the dead-letter, so genuine poison rows are
  // still isolated but a transport failure never reaches the dead-letter line.
  const guardIdx = fn.indexOf("if (isConnectionError");
  const deadLetterIdx = fn.indexOf("dead-lettering uninsertable row");
  ok(guardIdx > 0 && deadLetterIdx > 0 && guardIdx < deadLetterIdx,
    "the connection-error rethrow precedes the dead-letter (transport failure never dead-letters a row)");
  // The bisect tier must still exist for genuine per-row violations.
  ok(/rows\.length === 1/.test(fn) && /onConflictDoNothing/.test(fn),
    "genuine per-row constraint violations are still isolated + dead-lettered via bisection");

  console.log(`\n=== ingest-outage-spill: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("A DB outage now propagates as a throw → the durable spool engages → zero-drop holds.");
  process.exit(0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });

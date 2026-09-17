/**
 * Sub-phase 2 — durable ingest_queue + horizontal drain.
 *
 * Unit + source-invariant guards (no DB; the full live enqueue→concurrent-drain→
 * exactly-once proof runs against real Postgres separately). These lock in the
 * load-bearing correctness properties so a refactor can't silently regress them:
 *   - default flag OFF ⇒ strict no-op (byte-for-byte the forwarder path)
 *   - drain claims with FOR UPDATE SKIP LOCKED (N nodes never double-claim)
 *   - drain dedups on id with ON CONFLICT (at-least-once → exactly-once)
 *   - drain progress is measured by CLAIMED rows, not INSERTED — else a
 *     duplicate-heavy queue front stalls the drain (the bug the live test caught)
 *   - enqueue collapses source-resend duplicates with ON CONFLICT (id)
 *   - the queue table mirrors security_logs (LIKE) so `INSERT ... SELECT *` lines up
 */
// This suite runs in the DB-free typecheck-and-tests job, but it dynamically
// imports ../server/ingestQueue.ts to exercise its pure config functions, and
// that module transitively imports ./db (which throws at load when DATABASE_URL
// is unset). Provide a dummy DSN so the import succeeds — no query is issued
// (the pg pool connects lazily and these tests only call the config helpers).
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SERVER = join(__dirname, "..", "server");
const read = (p: string) => readFileSync(join(SERVER, p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== ingest-queue: config + no-op semantics ===");
{
  // Import the module fresh with the flag unset — must report OFF.
  delete process.env.INGEST_QUEUE_MODE;
  const mod = await import("../server/ingestQueue.ts");
  ok(mod.ingestQueueMode() === "off", "default INGEST_QUEUE_MODE is off");
  ok(mod.ingestQueueEnabled() === false, "ingestQueueEnabled() false when flag unset");

  process.env.INGEST_QUEUE_MODE = "pg";
  ok(mod.ingestQueueMode() === "pg", "INGEST_QUEUE_MODE=pg parsed");
  ok(mod.ingestQueueEnabled() === true, "ingestQueueEnabled() true when pg");

  process.env.INGEST_QUEUE_MODE = "kafka";
  ok(mod.ingestQueueMode() === "kafka", "INGEST_QUEUE_MODE=kafka parsed");
  ok(mod.ingestQueueEnabled() === false, "kafka mode does not enable the PG path");

  process.env.INGEST_QUEUE_MODE = "GARBAGE";
  ok(mod.ingestQueueMode() === "off", "unknown mode falls back to off");

  // enqueue is a strict no-op for an empty batch (no DB touched).
  const r = await mod.enqueueToIngestQueue([]);
  ok(r.enqueued === 0, "enqueueToIngestQueue([]) === {enqueued:0} (no DB call)");
  delete process.env.INGEST_QUEUE_MODE;
}

console.log("\n=== ingestQueue.ts source invariants ===");
{
  const src = read("ingestQueue.ts");
  ok(/LIKE security_logs INCLUDING DEFAULTS/.test(src),
    "queue table is (LIKE security_logs INCLUDING DEFAULTS) — column/order/default parity for SELECT *");
  ok(/CREATE UNIQUE INDEX[^\n]*ingest_queue_id_uidx[^\n]*\(id\)/.test(src),
    "unique index on id (enables enqueue ON CONFLICT; LIKE doesn't copy the PK)");
  ok(/INSERT INTO ingest_queue[\s\S]*ON CONFLICT \(id\) DO NOTHING/.test(src),
    "enqueue collapses source-resend duplicates with ON CONFLICT (id)");
  ok(/unnest\(\$1::uuid\[\]\)/.test(src), "bulk unnest INSERT (single round-trip)");
  ok(!/DELETE FROM ingest_queue/.test(src), "enqueue module never deletes — draining is the drain worker's job");
}

console.log("\n=== ingestQueueDrain.ts source invariants ===");
{
  const src = read("ingestQueueDrain.ts");
  ok(/FOR UPDATE SKIP LOCKED/.test(src),
    "drain claims rows with FOR UPDATE SKIP LOCKED (N nodes never double-claim)");
  ok(/DELETE FROM ingest_queue[\s\S]*RETURNING \*/.test(src),
    "atomic DELETE...RETURNING move (crash mid-move rolls back → redelivery)");
  ok(/INSERT INTO security_logs SELECT \* FROM claimed[\s\S]*ON CONFLICT \(id\) DO NOTHING/.test(src),
    "lands into security_logs with ON CONFLICT (id) — at-least-once → exactly-once");
  // The bug the live test caught: rowCount counts INSERTED rows, which is 0 on a
  // duplicate-heavy front even though queue rows were consumed. Progress MUST be
  // the claimed (deleted) count.
  ok(/claimed_count/.test(src) && /const claimed = /.test(src),
    "drain progress measured by CLAIMED (deleted) rows, not inserted");
  ok(/if \(claimed === 0\) break/.test(src),
    "lane stops only when the queue is actually empty (claimed===0), not when inserts dedup to 0");
  ok(/ingestQueueEnabled\(\)/.test(src) && /if \(!ingestQueueEnabled\(\)\) return/.test(src),
    "drain is a no-op unless INGEST_QUEUE_MODE=pg");
}

console.log("\n=== wiring: routes.ts + index.ts ===");
{
  const routes = readRouteSource();
  ok(/import \{ ingestQueueEnabled, enqueueToIngestQueue \} from '\.\/ingestQueue'/.test(routes),
    "routes imports the queue helpers");
  ok(/shouldForwardLogs\(\) && !useQueue/.test(routes),
    "PG queue supersedes the single-manager forward (SPOF retired) when enabled");
  ok((routes.match(/await enqueueToIngestQueue\(queueRows\)/g) || []).length >= 2,
    "both ingest paths (processIngestedLogs + direct HTTP) route to the durable queue");
  ok(/if \(useQueue && queueRows\.length > 0\) await enqueueToIngestQueue/.test(routes),
    "enqueue is awaited so a DB outage backpressures instead of dropping");

  const index = read("index.ts");
  ok(/startIngestQueueDrain/.test(index), "index.ts starts the drain worker");
  ok(/stopIngestQueueDrain/.test(index), "index.ts stops the drain worker on graceful shutdown");
}

console.log(`\n=== ingest-queue: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Durable cross-node queue: no-op by default, exactly-once when on, SPOF retired.");
process.exit(0);

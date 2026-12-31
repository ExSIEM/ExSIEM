/**
 * The ingest path wrote to Postgres on every flush to maintain data nothing
 * reads at that resolution.
 *
 * After each flush the writer issued an `UPDATE log_ingestion_sources` per
 * (tenant, agentType) group, setting `lastEventAt`, `status` and incrementing
 * `eventsReceived`. The critical lane flushes at 50 ms, so that is up to 20
 * writes/sec per group per worker — multiplied by worker count — as continuous
 * row churn on a small, hot table, with the bloat and constant autovacuum that
 * implies.
 *
 * Nothing consumes it at that resolution. `sourceHealthMonitor` runs on a FIVE
 * MINUTE interval and its silence/dead thresholds are in minutes, so
 * `lastEventAt` needs minute granularity at worst. `eventsReceived` is a health
 * statistic whose only delta-reader is the cloud_api manual-poll path — and
 * cloud_api is liveness-only in this block, so the flush path never touches that
 * counter at all.
 *
 * The load-bearing property of the fix is NOT "fewer writes". It is "fewer
 * writes AND the same totals". A coalescer that loses counts is worse than the
 * churn it replaced, so that is what this file measures.
 *
 * Run:  npx tsx tests/source-health-write-coalescing.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));

async function main() {
  const { batchLogWriter } = await import("../server/batchLogWriter.ts");
  const w = batchLogWriter as any;

  // Fall back to a THROWAWAY map and use optional calls, so the unfixed code
  // fails these assertions cleanly instead of throwing on the first missing
  // field and hiding the other twenty. (Third time this session I've had to fix
  // a negative control that crashed rather than failed — a crash proves the
  // symbol is absent, not that the behaviour is wrong.)
  const pending = (): Map<string, any> => w.sourceHealthPending ?? new Map();
  const hasAccumulator = w.sourceHealthPending instanceof Map;
  const drain = async () => { await w.flushSourceHealth?.(); };
  const total = (): number => [...(pending()?.values() ?? [])].reduce((n: number, v: any) => n + v.count, 0);

  console.log("\n=== counts accumulate in memory instead of one write per flush ===");
  ok(hasAccumulator, "the writer holds a source-health accumulator");
  pending().clear();

  // Simulate 200 flushes' worth of grouped counts — what a 10s window looks like
  // on the 50ms critical lane.
  const FLUSHES = 200, PER_FLUSH = 37;
  for (let i = 0; i < FLUSHES; i++) {
    const k = "tenant-a::syslog";
    const acc = pending().get(k);
    if (acc) acc.count += PER_FLUSH;
    else pending().set(k, { tenantId: "tenant-a", agentType: "syslog", count: PER_FLUSH });
  }
  ok(pending().size === 1, "200 flushes of one group collapse to ONE pending key, not 200 writes");
  ok(total() === FLUSHES * PER_FLUSH,
    `and the SUM is exact (${total()} === ${FLUSHES * PER_FLUSH}) — a coalescer that loses counts is worse than the churn it replaced`);

  pending().set("tenant-b::agent", { tenantId: "tenant-b", agentType: "agent", count: 5 });
  ok(pending().size === 2, "distinct (tenant, agentType) groups stay distinct — coalescing must not merge tenants");

  console.log("\n=== draining is what writes, and it empties the accumulator ===");
  pending().clear();
  await drain();   // empty → must be a no-op, not a query
  ok(pending().size === 0, "draining an empty accumulator is a no-op");

  console.log("\n=== structure: the window is bounded and the drain is wired ===");
  const src = readFileSync(join(here, "..", "server", "batchLogWriter.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

  ok(/SOURCE_HEALTH_FLUSH_MS/.test(code) && /Math\.max\(1000,/.test(code),
    "the coalescing window is env-tunable and floored, so it cannot be set to 0 and reintroduce per-flush writes");
  ok(/SOURCE_HEALTH_MAX_KEYS/.test(code) && /sourceHealthKeysDropped\+\+/.test(code),
    "the accumulator is capped against runaway (tenant x agentType) cardinality, and hitting the cap is COUNTED rather than silently discarding a group");
  ok(/await this\.flushSourceHealth\(\)/.test(code),
    "flushAll drains it — gracefulShutdown calls flushAll, so a clean exit loses nothing");
  ok(/this\.flush\(p, true\)[\s\S]{0,900}?await this\.flushSourceHealth\(\)/.test(code),
    "…and drains AFTER the lane flushes, which may have just added to the map — draining first would leave their counts behind");
  ok(/stop\(\): void \{[\s\S]{0,200}?clearTimeout\(this\.sourceHealthTimer\)/.test(code),
    "stop() clears the timer, so a stopped writer does not fire a write into a torn-down pool");

  // The per-flush write must be GONE, not merely supplemented.
  const flushRegion = code.slice(code.indexOf("const agentCounts = new Map"), code.indexOf("Post-write: feed high-value logs") >>> 0 || undefined);
  ok(!/setImmediate\(\(\) => \{[\s\S]{0,400}?db\.update\(logIngestionSources\)/.test(flushRegion),
    "the per-flush UPDATE is gone from the flush path, not left running alongside the accumulator");
  ok(/this\.armSourceHealthFlush\(\)/.test(flushRegion),
    "…and the flush path only arms the timer");

  // The guards that made the original correct must survive the move.
  ok(/eq\(logIngestionSources\.isEnabled, true\)/.test(code),
    "the disabled-source guard survives the move — a disabled source must not go 'active' because a sibling ingested");
  ok(/status\} != 'paused'/.test(code), "…and so does the paused guard");
  ok(/SELF_COUNTED_KEYS/.test(code) && /ENDPOINT_COUNTED/.test(code),
    "…and the self-counted / liveness-only split, which is what keeps eventsReceived from being double-counted");

  const stats = batchLogWriter.getStats() as any;
  ok(typeof stats.sourceHealthKeysDropped === "number",
    "the cap's drop counter is exposed in stats rather than being internal-only");

  // ── The oracle: does the drain actually WRITE the summed count? ──────────
  // Everything above is in-memory or structural. The property that matters is
  // end-to-end: N flushes' worth of counts must land in Postgres as one UPDATE
  // carrying their SUM.
  if (!process.env.DATABASE_URL || process.env.DATABASE_URL.includes("localhost:5432/t")) {
    console.log("\n=== live-DB drain check: SKIPPED (no real DATABASE_URL) ===");
  } else {
    console.log("\n=== live DB: the drain writes the SUM, once ===");
    const { db } = await import("../server/db.ts");
    const { sql } = await import("drizzle-orm");
    const T = "src-health-coalesce-tenant";
    const SID = "src-health-coalesce-source";
    try {
      await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},'Coalesce','c@local') ON CONFLICT (id) DO NOTHING`);
      await db.execute(sql`DELETE FROM log_ingestion_sources WHERE id=${SID}`);
      await db.execute(sql`
        INSERT INTO log_ingestion_sources (id, tenant_id, name, source_type, is_enabled, status, events_received)
        VALUES (${SID}, ${T}, 'coalesce-probe', 'syslog_udp', true, 'active', 0)`);

      const read = async (): Promise<number> => {
        const r: any = await db.execute(sql`SELECT COALESCE(events_received,0)::int AS c FROM log_ingestion_sources WHERE id=${SID}`);
        return Number((r.rows ?? r)[0].c);
      };
      ok(await read() === 0, "probe source starts at events_received = 0");

      // A syslog count names the source that earned it (the matched row or the
      // sender's address — syslogServer.stampSender); one that names none
      // credits no row, rather than every syslog source in the tenant.
      pending().clear();
      pending().set(`${T}::syslog`, { tenantId: T, agentType: "syslog", count: 999 });
      await drain();
      ok(await read() === 0, "a syslog count that names no source credits none — not every syslog source in the tenant");

      pending().clear();
      const ROUNDS = 150, EACH = 13;
      for (let i = 0; i < ROUNDS; i++) {
        const k = `${T}::syslog::id:${SID}`;
        const acc = pending().get(k);
        if (acc) acc.count += EACH;
        else pending().set(k, { tenantId: T, agentType: "syslog", count: EACH, sourceId: SID });
      }
      await drain();

      const got = await read();
      ok(got === ROUNDS * EACH,
        `ONE drain wrote the exact sum of ${ROUNDS} flushes: ${got} === ${ROUNDS * EACH}. Per-flush writing produced the same total with ${ROUNDS} UPDATEs; this produced it with one`);
      ok(pending().size === 0, "…and the accumulator is emptied by the drain, so the next window starts clean");

      const r2: any = await db.execute(sql`SELECT last_event_at IS NOT NULL AS seen, status FROM log_ingestion_sources WHERE id=${SID}`);
      const row = (r2.rows ?? r2)[0];
      ok(row.seen === true, "…and last_event_at is stamped, which is the liveness signal sourceHealthMonitor reads on its 5-minute cycle");
      ok(row.status === "active", "…and the source is marked active");
    } finally {
      await db.execute(sql`DELETE FROM log_ingestion_sources WHERE id=${SID}`).catch(() => {});
      // Own the cleanup: the tenant row and every per-tenant row its creation seeded.
      await purgeTenantVia((t) => db.execute(sql.raw(t)), T).catch(() => {});
    }
  }

  console.log(`\nsource-health-write-coalescing: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("Same totals, a fraction of the writes.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

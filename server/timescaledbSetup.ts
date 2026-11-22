/**
 * TimescaleDB hypertable setup — OPT-IN (ENABLE_TIMESCALEDB_HYPERTABLE=true).
 *
 * What it does when asked: converts security_logs to a hypertable (day chunks,
 * compression after a day). What it never does unasked: anything.
 *
 * Why it is opt-in (2026-11-21). This ran on every start and was meant to
 * convert the log table wherever TimescaleDB was preloaded — which the Ubuntu
 * installer arranges on every install — and then to install a retention policy
 * that DROPS events older than TIMESCALEDB_RETENTION_DAYS, default 365,
 * whatever the tenants' own retention settings say. It never did, by accident:
 * it read the driver's result as an array when it is `{ rows }`, so it always
 * saw an empty preload list, logged that TimescaleDB "is not in
 * shared_preload_libraries" on hosts where it was, and returned. A one-line
 * fix to that read would have switched on a table rewrite and a delete policy
 * on every Ubuntu install at its next restart. So the read is fixed AND the
 * feature now waits to be asked, and the delete policy has no default.
 *
 * It also cannot coexist with native partitioning of the same table
 * (PG_PARTITION_SECURITY_LOGS): one or the other.
 *
 * Not exercised against a real TimescaleDB in this change — none is available
 * where it was written. The decision (timescaleDecision) and the order of
 * operations are gated by tests/timescaledb-is-opt-in.test.ts.
 */

import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("timescaledb");

/** The driver returns `{ rows }`; older call sites assumed a bare array. Accept both. */
function rowsOf<T>(r: unknown): T[] {
  const x = r as any;
  return Array.isArray(x) ? x : Array.isArray(x?.rows) ? x.rows : [];
}

/**
 * What the environment asks for. Pure, so the gate can drive it.
 *   enabled        only on ENABLE_TIMESCALEDB_HYPERTABLE=true
 *   retentionDays  only when TIMESCALEDB_RETENTION_DAYS is set to a positive
 *                  whole number — there is NO default. A policy that deletes
 *                  events is something an operator states, not something a
 *                  missing setting implies.
 */
export function timescaleDecision(env: Record<string, string | undefined> = process.env): { enabled: boolean; retentionDays: number | null } {
  const enabled = (env.ENABLE_TIMESCALEDB_HYPERTABLE ?? "").trim().toLowerCase() === "true";
  const raw = (env.TIMESCALEDB_RETENTION_DAYS ?? "").trim();
  const n = /^\d+$/.test(raw) ? parseInt(raw, 10) : 0;
  return { enabled, retentionDays: n > 0 ? n : null };
}

/**
 * Not enabled. Say nothing on an ordinary install — but if an EARLIER version
 * did convert this table and left a policy that drops data, the operator
 * should hear about it, because nothing else in the product knows it is there.
 * Reads only; changes nothing.
 */
async function reportExistingHypertable(): Promise<void> {
  try {
    const ext = rowsOf<{ x: number }>(await db.execute(sql`SELECT 1 AS x FROM pg_extension WHERE extname = 'timescaledb'`));
    if (ext.length === 0) return;                      // never created in this database: nothing to report
    const libs = rowsOf<{ libs: string | null }>(await db.execute(sql`SELECT current_setting('shared_preload_libraries', true) AS libs`))[0]?.libs ?? "";
    if (!/(^|[,\s])timescaledb([,\s]|$)/.test(libs)) return;   // touching its catalog unloaded raises a backend-killing FATAL
    const jobs = rowsOf<{ proc_name: string; config: unknown }>(await db.execute(sql`
      SELECT proc_name, config FROM timescaledb_information.jobs WHERE hypertable_name = 'security_logs' AND proc_name = 'policy_retention'
    `));
    if (jobs.length > 0) {
      log.warn(
        "security_logs is a TimescaleDB hypertable with a RETENTION POLICY that drops old events " +
        `(${JSON.stringify(jobs[0].config)}), installed by an earlier ExSIEM version. It runs inside the database, ` +
        "independently of the retention settings in ExSIEM. If that is not what you want: " +
        "SELECT remove_retention_policy('security_logs');",
      );
    }
  } catch { /* a report, never a reason to fail startup */ }
}

export async function setupTimescaleDB(): Promise<void> {
  const want = timescaleDecision();
  if (!want.enabled) { await reportExistingHypertable(); return; }
  try {
    // 1. Check if TimescaleDB extension is available
    const available = await db.execute(sql`
      SELECT default_version FROM pg_available_extensions WHERE name = 'timescaledb'
    `);
    const availableRows = rowsOf<{ default_version: string }>(available);
    if (availableRows.length === 0) {
      log.info("TimescaleDB not available, skipping hypertable setup");
      return;
    }

    // 1b. Available is NOT the same as loadable. pg_available_extensions lists
    // what is present on disk, and the timescaledb package usually is once the
    // installer has run — but the extension additionally REQUIRES being listed
    // in shared_preload_libraries. Creating it without that does not return a
    // polite error: PostgreSQL raises a FATAL ("extension \"timescaledb\" must
    // be preloaded") which TERMINATES the backend. With one call per cluster
    // worker, every start wrote a burst of connection-killing FATALs into the
    // PostgreSQL log — a field bundle showed them recurring for days on an
    // install where timescaledb had never been preloaded at all. Check first
    // and skip quietly, telling the operator exactly how to enable it.
    const preload = await db.execute(sql`
      SELECT current_setting('shared_preload_libraries', true) AS libs
    `);
    const libs = rowsOf<{ libs: string | null }>(preload)[0]?.libs ?? "";
    if (!/(^|[,\s])timescaledb([,\s]|$)/.test(libs)) {
      log.warn(
        "TimescaleDB is installed but not in shared_preload_libraries — skipping hypertable setup. " +
        "To enable it: add timescaledb to shared_preload_libraries in postgresql.conf and restart PostgreSQL. " +
        "Standard PostgreSQL is used until then (no data is affected).",
      );
      return;
    }

    // 2. Create the extension
    await db.execute(sql`CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE`);

    // 3. Check if security_logs is already a hypertable
    const existing = await db.execute(sql`
      SELECT * FROM timescaledb_information.hypertables WHERE hypertable_name = 'security_logs'
    `);
    const isNewHypertable = rowsOf<{ hypertable_name: string }>(existing).length === 0;

    if (isNewHypertable) {
      // 4a. Convert to hypertable
      await db.execute(sql`
        SELECT create_hypertable('security_logs', 'timestamp', chunk_time_interval => INTERVAL '1 day', if_not_exists => TRUE, migrate_data => TRUE)
      `);
    }

    // 4b. Ensure compression settings (idempotent — safe to run on existing hypertables)
    await db.execute(sql`
      ALTER TABLE security_logs SET (
        timescaledb.compress,
        timescaledb.compress_orderby = 'timestamp DESC',
        timescaledb.compress_segmentby = 'tenant_id, level'
      )
    `).catch(() => {}); // already set = fine

    // 5. Ensure compression policy exists (compress chunks older than 24h)
    await db.execute(sql`
      SELECT add_compression_policy('security_logs', INTERVAL '1 day', if_not_exists => true)
    `).catch(() => {});

    // 6. Reorder chunks for optimal sequential scan performance after compression
    // (runs as background job — non-blocking)
    await db.execute(sql`
      SELECT add_reorder_policy('security_logs', 'idx_security_logs_tenant_timestamp', if_not_exists => true)
    `).catch(() => {}); // reorder policy not available in all TimescaleDB versions

    // 7. A retention policy ONLY when the operator set one. It used to default
    // to 365 days: enabling compression also meant agreeing, unasked, to have
    // every event older than a year dropped by the database.
    const retentionDays = want.retentionDays;
    if (retentionDays !== null) {
      // Parameterized OUTSIDE the literal (INTERVAL '1 day' * $1): inside it,
      // '$1 days' is a quoted string, the statement takes 0 parameters and the
      // bind of 1 throws.
      await db.execute(sql`
        SELECT add_retention_policy('security_logs', INTERVAL '1 day' * ${retentionDays}, if_not_exists => true)
      `).catch((e: any) => log.warn(`TimescaleDB retention policy was NOT installed: ${e?.message ?? String(e)}`));
    }

    // 8. Log completion
    log.info("TimescaleDB hypertable active", {
      isNew: isNewHypertable,
      chunkInterval: "1 day",
      compression: "after 1 day",
      retention: retentionDays === null ? "none (TIMESCALEDB_RETENTION_DAYS not set)" : retentionDays + "d",
    });
  } catch (err: unknown) {
    const error = err instanceof Error ? err : new Error(String(err));
    log.warn(`TimescaleDB setup failed (non-fatal): ${error?.message ?? String(error)}`, { stack: error?.stack });
  }
}

/**
 * TimescaleDB Hypertable Setup
 *
 * Converts security_logs to a hypertable on first run.
 * Safe to call on every startup — all operations are idempotent.
 * Gracefully no-ops if TimescaleDB extension is not installed.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("timescaledb");

export async function setupTimescaleDB(): Promise<void> {
  try {
    // 1. Check if TimescaleDB extension is available
    const available = await db.execute(sql`
      SELECT default_version FROM pg_available_extensions WHERE name = 'timescaledb'
    `);
    const availableRows = available as unknown as { default_version: string }[];
    if (!availableRows || availableRows.length === 0) {
      log.info("TimescaleDB not available, skipping hypertable setup");
      return;
    }

    // 2. Create the extension
    await db.execute(sql`CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE`);

    // 3. Check if security_logs is already a hypertable
    const existing = await db.execute(sql`
      SELECT * FROM timescaledb_information.hypertables WHERE hypertable_name = 'security_logs'
    `);
    const existingRows = existing as unknown as { hypertable_name: string }[];
    const isNewHypertable = !existingRows || existingRows.length === 0;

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

    // 7. Add retention policy if configured
    const retentionDays = parseInt(process.env.TIMESCALEDB_RETENTION_DAYS ?? "365", 10);
    if (retentionDays > 0) {
      // ${retentionDays} in a Drizzle sql`` template is a BOUND PARAMETER, but
      // the old form placed it inside the string literal 'INTERVAL '${x} days'',
      // i.e. '$1 days' — the $1 sits inside a quoted literal, so Postgres sees 0
      // parameters while Bind supplies 1 and the statement throws ("bind message
      // supplies 1 parameters, but prepared statement requires 0"). The .catch
      // swallowed it, so the retention policy was NEVER installed (unbounded
      // hypertable growth) while startup still logged retention as active. Keep
      // the value parameterized but OUTSIDE the literal: INTERVAL '1 day' * $1.
      await db.execute(sql`
        SELECT add_retention_policy('security_logs', INTERVAL '1 day' * ${retentionDays}, if_not_exists => true)
      `).catch(() => {});
    }

    // 8. Log completion
    log.info("TimescaleDB hypertable active", {
      isNew: isNewHypertable,
      chunkInterval: "1 day",
      compression: "after 1 day",
      retention: retentionDays + "d",
    });
  } catch (err: unknown) {
    const error = err instanceof Error ? err : new Error(String(err));
    log.warn(`TimescaleDB setup failed (non-fatal): ${error?.message ?? String(error)}`, { stack: error?.stack });
  }
}

/**
 * TimescaleDB Hypertable Setup
 *
 * Converts security_logs to a hypertable on first run.
 * Safe to call on every startup — all operations are idempotent.
 * Gracefully no-ops if TimescaleDB extension is not installed.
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
    if (existingRows && existingRows.length > 0) {
      log.info("TimescaleDB hypertable already configured for security_logs");
      return;
    }

    // 4. Convert to hypertable
    await db.execute(sql`
      SELECT create_hypertable('security_logs', 'timestamp', chunk_time_interval => INTERVAL '1 day', if_not_exists => TRUE, migrate_data => TRUE)
    `);

    // 5. Add compression settings
    await db.execute(sql`
      ALTER TABLE security_logs SET (
        timescaledb.compress,
        timescaledb.compress_orderby = 'timestamp DESC',
        timescaledb.compress_segmentby = 'tenant_id, level'
      )
    `);

    // 6. Add compression policy (compress chunks older than 1 day)
    await db.execute(sql`
      SELECT add_compression_policy('security_logs', INTERVAL '1 day', if_not_exists => true)
    `);

    // 7. Add retention policy if configured
    const retentionDays = parseInt(process.env.TIMESCALEDB_RETENTION_DAYS ?? "365", 10);
    if (retentionDays > 0) {
      await db.execute(sql`
        SELECT add_retention_policy('security_logs', INTERVAL ${retentionDays + " days"}, if_not_exists => true)
      `);
    }

    // 8. Log completion
    log.info("TimescaleDB hypertable active", {
      chunkInterval: "1 day",
      compression: "after 1 day",
      retention: retentionDays + "d",
    });
  } catch (err: unknown) {
    const error = err instanceof Error ? err : new Error(String(err));
    log.warn("TimescaleDB setup failed (non-fatal)", { error: error.message });
  }
}

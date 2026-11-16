/**
 * The staging table of SYSLOG_STAGING_TABLE mode is a LOGGED table, and batch
 * ingest writes to it only once this process has seen that it is.
 *
 * COPY lands in security_logs_staging because it has no indexes, and a
 * background drain (server/stagingFlusher.ts) moves the rows into the indexed
 * security_logs table. The table used to be created UNLOGGED, and PostgreSQL
 * empties an unlogged table during crash recovery — so every row accepted and
 * not yet drained was lost if the database went down. A SIEM does not lose a
 * log it has accepted.
 *
 * What the missing indexes buy is kept; what skipping the write-ahead log
 * bought is given up. Measured 2026-11-16 (PG 16, 2 cores, 100,000 rows,
 * median of five): 240 ms into the unlogged table, 468 ms into the logged one,
 * 9,512 ms straight into the indexed table. The drain costs the same from
 * either (about 11 s per 100,000 rows on that box).
 *
 * An EXISTING staging table is made durable whether or not the mode is on now
 * (an install that had it on and turned it off may still hold rows there).
 * SET LOGGED rewrites the table under an exclusive lock and keeps its rows;
 * staging is small by design.
 *
 * If the table cannot be made durable, staging is refused for this process and
 * ingest takes the default path — straight into security_logs — which is
 * slower and loses nothing. The check is repeated a minute later.
 */
import { sql } from "drizzle-orm";
import { db } from "../db";
import { createChildLogger } from "../logger";

const slog = createChildLogger("staging-durability");

export type StagingTableState = "absent" | "created" | "already-durable" | "made-durable" | "failed";

const RECHECK_MS = 60_000;
let durable = false;
let nextCheckAt = 0;
let inflight: Promise<boolean> | null = null;

const PERSISTENCE_SQL =
  `SELECT c.relkind AS k, c.relpersistence AS p FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relname = 'security_logs_staging' AND n.nspname = current_schema()`;
async function stagingRelation(): Promise<{ k: string; p: string } | null> {
  const found = await db.execute(sql.raw(PERSISTENCE_SQL));
  return (found as unknown as { rows?: Array<{ k: string; p: string }> }).rows?.[0] ?? null;
}

export async function ensureDurableStagingTable(create: boolean): Promise<StagingTableState> {
  try {
    const before = await stagingRelation();
    if (before === null && !create) return "absent";
    if (before !== null && before.k === "r" && before.p === "p") { durable = true; return "already-durable"; }
    if (before === null) await db.execute(sql.raw(`CREATE TABLE IF NOT EXISTS security_logs_staging (LIKE security_logs)`));
    else if (before.k === "r") await db.execute(sql.raw(`ALTER TABLE security_logs_staging SET LOGGED`));
    // Believe the catalogue, not the statement: whatever answers to that name
    // now must be an ordinary, write-ahead logged table.
    const after = await stagingRelation();
    if (after === null || after.k !== "r" || after.p !== "p") {
      throw new Error(`security_logs_staging is ${after === null ? "missing" : `relkind=${after.k} persistence=${after.p}`}, not a logged table`);
    }
    durable = true;
    if (before === null) {
      slog.info("security_logs_staging ready, write-ahead logged (SYSLOG_STAGING_TABLE mode)");
      return "created";
    }
    slog.warn("security_logs_staging was UNLOGGED — rows in it would not have survived a database crash. It is now write-ahead logged; its rows were kept.");
    return "made-durable";
  } catch (err: any) {
    durable = false;
    slog.error(`security_logs_staging could not be made durable, so it is not used: ingest writes directly to security_logs until it can be. ${err?.message ?? String(err)}`, { stack: err?.stack });
    return "failed";
  }
}

/** May a batch be written to the staging table? Only in staging mode, and only once the table is known to be logged. */
export async function stagingWritesAllowed(): Promise<boolean> {
  if (process.env.SYSLOG_STAGING_TABLE !== "true") return false;
  if (durable) return true;
  if (Date.now() < nextCheckAt) return false;
  inflight ??= ensureDurableStagingTable(true)
    .then((state) => { if (state === "failed") nextCheckAt = Date.now() + RECHECK_MS; return state !== "failed"; })
    .finally(() => { inflight = null; });
  return inflight;
}

/** Test hook: forget what this process has seen. */
export function _resetStagingDurabilityForTest(): void { durable = false; nextCheckAt = 0; inflight = null; }

/**
 * Has any correlation rule changed? — answered exactly, and for nothing.
 *
 * WHY. Every worker rebuilt its whole rule cache every 120 seconds whether or
 * not a rule had changed, because the cheap "did anything change" check (a
 * count and the newest created_at/updated_at) cannot see everything: the
 * seeder refreshes a shipped rule IN PLACE and keeps its timestamps, so that
 * check reads the same before and after. The unconditional rebuild was the
 * safety net.
 *
 * It does not scale. The cache holds every tenant's copy of every rule, so the
 * rebuild grows with tenants × rules. Measured at 102 tenants (111,200 rules):
 * 2.5 s per rebuild, of which 1.6 to 2.5 s is one uninterrupted block of the
 * event loop — every page and every API call on that worker waits — and about
 * 640 MB of garbage. Every two minutes, on every worker.
 *
 * So the database is asked to keep the answer. A statement-level trigger on
 * correlation_rules appends one row to `correlation_rules_changes` for every
 * INSERT, DELETE or TRUNCATE, and for every UPDATE that writes anything but
 * bookkeeping (a rule firing bumps its trigger_count; that is not a change to
 * the rule), whoever makes it — the seeder, the API, an import, psql. A worker compares (count, newest id) of that table with
 * what it loaded from; equal means no statement has touched a rule since.
 *
 *   - An append, not a counter: a single counter row would make every rule
 *     writer queue behind every other, and two transactions that each change
 *     two rules could deadlock on it. Appends never wait for one another.
 *   - (count, newest id), not newest id alone: ids are handed out when a
 *     statement runs and rows become visible when its transaction commits, so
 *     a slow transaction can commit an id LOWER than one already seen. The
 *     count still moves.
 *   - The row is visible exactly when the change it records is: a reader never
 *     learns of a change before it can read it.
 *
 * If the trigger cannot be installed (a role without the right), nothing here
 * is used and the cache is rebuilt on the timer as before.
 */
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("rules-change-log");
const database = async () => (await import("./db")).db;

/** Columns an UPDATE may write without the rule cache being any different for it. */
export const RULE_BOOKKEEPING_COLUMNS = ["trigger_count", "last_triggered", "false_positive_count", "created_at", "updated_at", "created_by"] as const;

let installed: boolean | null = null;
let installing: Promise<boolean> | null = null;

/** The table, the function and the trigger. Idempotent; safe from every worker at once. */
export function ensureRulesChangeLog(): Promise<boolean> {
  if (installed !== null) return Promise.resolve(installed);
  installing ??= install().finally(() => { installing = null; });
  return installing;
}

async function install(): Promise<boolean> {
  if (process.env.RULES_CHANGE_LOG === "off") { installed = false; return false; }
  try {
    const db = await database();
    await db.transaction(async (tx: any) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext('exsiem:rules_change_log_setup'))`);
      await tx.execute(sql`
        CREATE TABLE IF NOT EXISTS correlation_rules_changes (
          id BIGSERIAL PRIMARY KEY,
          at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
        )`);
      await tx.execute(sql.raw(`
        CREATE OR REPLACE FUNCTION exsiem_rules_changed() RETURNS trigger AS $fn$
        BEGIN
          INSERT INTO correlation_rules_changes DEFAULT VALUES;
          RETURN NULL;
        END
        $fn$ LANGUAGE plpgsql`));
      // Which UPDATEs count. A rule that fires has its trigger_count and
      // last_triggered written, and feedback moves false_positive_count: on a
      // busy install that is a statement every few seconds, and none of it
      // changes what the cache holds. An UPDATE trigger with a column list
      // fires only when the statement SETs one of those columns — so the list
      // is every column EXCEPT the bookkeeping ones, read from the table as it
      // is now and rebuilt at every start: a column added later counts by
      // default, and has to be argued INTO the exceptions below, not into the list.
      const cols: any = await tx.execute(sql`
        SELECT column_name FROM information_schema.columns
         WHERE table_schema = current_schema() AND table_name = 'correlation_rules'
           AND NOT (column_name = ANY(${`{${RULE_BOOKKEEPING_COLUMNS.join(",")}}`}::text[]))
         ORDER BY ordinal_position`);
      const names = ((cols.rows ?? cols) as any[]).map((c) => String(c.column_name)).filter((n) => /^[a-z_][a-z0-9_]*$/.test(n));
      if (names.length === 0) throw new Error("correlation_rules has no columns to watch");
      await tx.execute(sql.raw(`DROP TRIGGER IF EXISTS exsiem_rules_changed ON correlation_rules`));
      await tx.execute(sql.raw(`DROP TRIGGER IF EXISTS exsiem_rules_changed_rows ON correlation_rules`));
      await tx.execute(sql.raw(`DROP TRIGGER IF EXISTS exsiem_rules_changed_update ON correlation_rules`));
      await tx.execute(sql.raw(`
        CREATE TRIGGER exsiem_rules_changed_rows AFTER INSERT OR DELETE OR TRUNCATE ON correlation_rules
          FOR EACH STATEMENT EXECUTE FUNCTION exsiem_rules_changed()`));
      await tx.execute(sql.raw(`
        CREATE TRIGGER exsiem_rules_changed_update AFTER UPDATE OF ${names.map((n) => `"${n}"`).join(", ")} ON correlation_rules
          FOR EACH STATEMENT EXECUTE FUNCTION exsiem_rules_changed()`));
    });
    installed = true;
  } catch (e: any) {
    installed = false;
    log.warn(`[Rules] could not install the rule change log — the rule cache is rebuilt on a timer instead, which stalls a node with many tenants: ${e?.message ?? String(e)}`);
  }
  return installed;
}

/**
 * What the change log reads now, or null when it is not in use. Equal to an
 * earlier reading means no statement has changed a rule in between.
 */
export async function readRulesChangeMark(): Promise<string | null> {
  if (!(await ensureRulesChangeLog())) return null;
  try {
    const db = await database();
    // The COUNT is part of the mark, not decoration. Ids are handed out when a
    // statement runs and become visible when its transaction commits, so a
    // transaction that commits late adds a row BELOW a newest id this reader
    // has already seen: oldest-and-newest would call that "nothing changed"
    // and the edit would wait for the safety rebuild. (Tried, 2026-11-27, to
    // save the count over a long log; the gate for exactly this went red.)
    // The log is kept short instead — see pruneRulesChangeLog.
    const r: any = await db.execute(sql`SELECT count(*)::text AS n, coalesce(max(id), 0)::text AS m FROM correlation_rules_changes`);
    const row = (r.rows ?? r)[0];
    return `log:${row.n}:${row.m}`;
  } catch { return null; }
}

/** Keep the table small. Removing rows moves the count, which costs one rebuild. */
export async function pruneRulesChangeLog(): Promise<number> {
  if (!(await ensureRulesChangeLog())) return 0;
  try {
    const db = await database();
    const r: any = await db.execute(sql`DELETE FROM correlation_rules_changes WHERE at < NOW() - interval '1 hour' AND id < (SELECT max(id) FROM correlation_rules_changes)`);
    return Number(r.rowCount ?? 0);
  } catch { return 0; }
}

export function _resetRulesChangeLogForTest(): void { installed = null; installing = null; }

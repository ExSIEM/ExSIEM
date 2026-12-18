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
 * So the database is asked to keep the answer. Statement-level triggers on
 * correlation_rules append to `correlation_rules_changes` one row per TENANT
 * whose rules a statement really changed — an INSERT, a DELETE that removed
 * something, an UPDATE that left a rule different (a rule firing bumps its
 * trigger_count; a seeder rewriting a rule to what it already was changes
 * nothing; neither is recorded) — whoever makes it: the seeder, the API, an
 * import, psql. A worker compares (count, newest id) of that table with what
 * it loaded from; equal means no rule has changed since, and when it differs
 * the new rows say whose rules to reload.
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
      // Named `changed_for`, not `tenant_id`: this is the engine's bookkeeping, trimmed
      // within the hour, and a column called tenant_id would make every tool that
      // sweeps a tenant's data by that name treat these rows as the tenant's.
      // WHOSE rules changed. NULL means "cannot say — all of them" (TRUNCATE, or
      // a row written before this column existed).
      await tx.execute(sql`ALTER TABLE correlation_rules_changes ADD COLUMN IF NOT EXISTS changed_for text`);
      // What counts as a change. Every column EXCEPT the bookkeeping ones, read
      // from the table as it is now and rebuilt at every start: a column added
      // later counts by default, and has to be argued INTO the exceptions, not
      // into the list. Compared as text, so json and array columns compare too.
      const cols: any = await tx.execute(sql`
        SELECT column_name FROM information_schema.columns
         WHERE table_schema = current_schema() AND table_name = 'correlation_rules'
           AND NOT (column_name = ANY(${`{${RULE_BOOKKEEPING_COLUMNS.join(",")}}`}::text[]))
         ORDER BY ordinal_position`);
      const names = ((cols.rows ?? cols) as any[]).map((c) => String(c.column_name)).filter((n) => /^[a-z_][a-z0-9_]*$/.test(n));
      if (names.length === 0) throw new Error("correlation_rules has no columns to watch");
      const differs = names.map((n) => `o."${n}"::text IS DISTINCT FROM n."${n}"::text`).join(" OR ");
      // One entry per TENANT whose rules a statement really changed — read from
      // the statement's own before and after rows.
      //
      //   - An UPDATE that sets a rule to what it already was is not a change.
      //     The shipped-content seeders rewrite their rules at every start, and
      //     each of those statements used to count: every start rebuilt the
      //     whole cache a second time (seen at 502 tenants, 2026-11-28). Nor is
      //     an UPDATE that only moves a counter, or a DELETE that removes nothing.
      //   - The tenant is recorded so a worker reloads that tenant's rules and
      //     no one else's (realtimePipeline.refreshCorrelationRules).
      await tx.execute(sql.raw(`
        CREATE OR REPLACE FUNCTION exsiem_rules_changed_ins() RETURNS trigger AS $fn$
        BEGIN
          INSERT INTO correlation_rules_changes (changed_for) SELECT DISTINCT coalesce(n.tenant_id, '') FROM n;
          RETURN NULL;
        END
        $fn$ LANGUAGE plpgsql`));
      await tx.execute(sql.raw(`
        CREATE OR REPLACE FUNCTION exsiem_rules_changed_del() RETURNS trigger AS $fn$
        BEGIN
          INSERT INTO correlation_rules_changes (changed_for) SELECT DISTINCT coalesce(o.tenant_id, '') FROM o;
          RETURN NULL;
        END
        $fn$ LANGUAGE plpgsql`));
      await tx.execute(sql.raw(`
        CREATE OR REPLACE FUNCTION exsiem_rules_changed_upd() RETURNS trigger AS $fn$
        BEGIN
          INSERT INTO correlation_rules_changes (changed_for)
          SELECT DISTINCT t FROM (
            SELECT coalesce(n.tenant_id, '') AS t FROM n JOIN o ON o.id = n.id WHERE ${differs}
            UNION ALL
            SELECT coalesce(o.tenant_id, '') FROM n JOIN o ON o.id = n.id WHERE o.tenant_id IS DISTINCT FROM n.tenant_id
            UNION ALL
            SELECT coalesce(n.tenant_id, '') FROM n WHERE NOT EXISTS (SELECT 1 FROM o WHERE o.id = n.id)
          ) x;
          RETURN NULL;
        END
        $fn$ LANGUAGE plpgsql`));
      await tx.execute(sql.raw(`
        CREATE OR REPLACE FUNCTION exsiem_rules_changed() RETURNS trigger AS $fn$
        BEGIN
          INSERT INTO correlation_rules_changes (changed_for) VALUES (NULL);
          RETURN NULL;
        END
        $fn$ LANGUAGE plpgsql`));
      for (const t of ["exsiem_rules_changed", "exsiem_rules_changed_rows", "exsiem_rules_changed_update", "exsiem_rules_changed_ins", "exsiem_rules_changed_del", "exsiem_rules_changed_upd", "exsiem_rules_changed_trunc"]) {
        await tx.execute(sql.raw(`DROP TRIGGER IF EXISTS ${t} ON correlation_rules`));
      }
      await tx.execute(sql.raw(`
        CREATE TRIGGER exsiem_rules_changed_ins AFTER INSERT ON correlation_rules
          REFERENCING NEW TABLE AS n FOR EACH STATEMENT EXECUTE FUNCTION exsiem_rules_changed_ins()`));
      await tx.execute(sql.raw(`
        CREATE TRIGGER exsiem_rules_changed_del AFTER DELETE ON correlation_rules
          REFERENCING OLD TABLE AS o FOR EACH STATEMENT EXECUTE FUNCTION exsiem_rules_changed_del()`));
      await tx.execute(sql.raw(`
        CREATE TRIGGER exsiem_rules_changed_upd AFTER UPDATE ON correlation_rules
          REFERENCING OLD TABLE AS o NEW TABLE AS n FOR EACH STATEMENT EXECUTE FUNCTION exsiem_rules_changed_upd()`));
      await tx.execute(sql.raw(`
        CREATE TRIGGER exsiem_rules_changed_trunc AFTER TRUNCATE ON correlation_rules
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

/**
 * Whose rules changed after entry `afterId`: the tenants, or null for "all of
 * them" — a TRUNCATE, an entry with no tenant, or a count that does not add up
 * (an entry committed late below `afterId`, or the log was trimmed), in which
 * case only a full reload is known to be right.
 */
export async function readChangedTenantsSince(afterId: string, countAtThen: string): Promise<{ tenants: string[] | null; mark: string } | null> {
  if (!(await ensureRulesChangeLog())) return null;
  try {
    const db = await database();
    const r: any = await db.execute(sql`
      SELECT (SELECT count(*) FROM correlation_rules_changes)::text AS n,
             (SELECT coalesce(max(id), 0) FROM correlation_rules_changes)::text AS m,
             (SELECT count(*) FROM correlation_rules_changes WHERE id > ${afterId}::bigint)::text AS fresh,
             (SELECT count(*) FROM correlation_rules_changes WHERE id > ${afterId}::bigint AND changed_for IS NULL)::text AS unknown,
             (SELECT coalesce(json_agg(DISTINCT changed_for), '[]'::json) FROM correlation_rules_changes WHERE id > ${afterId}::bigint AND changed_for IS NOT NULL) AS tenants`);
    const row = (r.rows ?? r)[0];
    const mark = `log:${row.n}:${row.m}`;
    const addsUp = BigInt(countAtThen) + BigInt(row.fresh) === BigInt(row.n);
    const tenants = typeof row.tenants === "string" ? JSON.parse(row.tenants) : row.tenants;
    if (!addsUp || row.unknown !== "0" || !Array.isArray(tenants)) return { tenants: null, mark };
    return { tenants: tenants.map(String), mark };
  } catch { return null; }
}

/** The four triggers that write the log. */
export const RULES_CHANGE_TRIGGERS = ["exsiem_rules_changed_ins", "exsiem_rules_changed_del", "exsiem_rules_changed_upd", "exsiem_rules_changed_trunc"] as const;

/**
 * Are all four triggers on correlation_rules, and enabled? The log is only
 * exact while they are: with one dropped or disabled (a restore from a dump
 * taken without them, `ALTER TABLE … DISABLE TRIGGER ALL` left behind by a
 * migration tool), rule changes stop reaching the log and the cache would go
 * on serving old rules. True / false, or null when it cannot be told.
 */
export async function rulesChangeTriggersIntact(): Promise<boolean | null> {
  try {
    const db = await database();
    const r: any = await db.execute(sql`
      SELECT count(*)::int AS n FROM pg_trigger
       WHERE tgrelid = 'correlation_rules'::regclass AND NOT tgisinternal AND tgenabled <> 'D'
         AND tgname IN ('exsiem_rules_changed_ins', 'exsiem_rules_changed_del', 'exsiem_rules_changed_upd', 'exsiem_rules_changed_trunc')`);
    return Number((r.rows ?? r)[0]?.n ?? 0) === RULES_CHANGE_TRIGGERS.length;
  } catch { return null; }
}

/** Put the triggers back (they are created idempotently) after one was found missing. */
export async function reinstallRulesChangeLog(): Promise<boolean> {
  installed = null; installing = null;
  return ensureRulesChangeLog();
}

/**
 * The half-hourly check of a rule cache built from this log.
 *
 * The log is exact only while its four triggers are on the table. That used to
 * be covered by re-reading EVERY tenant's rules every half hour regardless — "a
 * belt for a trigger someone dropped" — which at 502 tenants was 554,000 rows
 * and about 12 s of background work, on every worker, forty-eight times a day,
 * to guard against something that can be looked at directly. This looks:
 *
 *   "good"      the triggers are there; the cache stands (after re-reading any
 *               tenant whose rules changed in the meantime)
 *   "repaired"  one was missing or disabled; all four are put back, and the
 *               caller must read everything once
 *   "unknown"   it could not be told; the caller reads everything
 *
 * It also trims the log. Trimming lowers the count in the mark, which a later
 * poll would read as "something changed", so the mark is advanced here by
 * exactly the number of rows trimmed — and only if the log then reads as
 * exactly that. If it reads as anything else, a rule changed in between, and
 * the ordinary changed-tenants read sorts it out.
 */
export async function safetyCheckRulesLog(c: {
  current: () => string;
  adopt: (fingerprint: string) => void;
  read: () => Promise<string>;
  refreshChanged: () => Promise<void>;
  warn: (message: string) => void;
}): Promise<"good" | "repaired" | "unknown"> {
  const intact = await rulesChangeTriggersIntact();
  if (intact === false) {
    c.warn("[Rules] a trigger that records rule changes is missing or disabled on correlation_rules — rule edits may not have been picked up. Putting the triggers back and reading every tenant's rules.");
    await reinstallRulesChangeLog().catch(() => false);
    return "repaired";
  }
  if (intact !== true) return "unknown";
  const now = await c.read();
  if (now === "") return "unknown";
  if (now !== c.current()) await c.refreshChanged();
  const before = /^log:(\d+):(\d+)\|plan:([0-9a-f]{32})$/.exec(c.current());
  if (!before) return "unknown";
  const trimmed = await pruneRulesChangeLog().catch(() => 0);
  if (trimmed > 0) {
    const expected = `log:${BigInt(before[1]) - BigInt(trimmed)}:${before[2]}|plan:${before[3]}`;
    const after = await c.read();
    if (after === expected) c.adopt(after);
    else await c.refreshChanged();
  }
  return "good";
}

/** Keep the table small. Removing rows moves the count; safetyCheckRulesLog accounts for exactly that many. */
export async function pruneRulesChangeLog(): Promise<number> {
  if (!(await ensureRulesChangeLog())) return 0;
  try {
    const db = await database();
    const r: any = await db.execute(sql`DELETE FROM correlation_rules_changes WHERE at < NOW() - interval '1 hour' AND id < (SELECT max(id) FROM correlation_rules_changes)`);
    return Number(r.rowCount ?? 0);
  } catch { return 0; }
}

export function _resetRulesChangeLogForTest(): void { installed = null; installing = null; }

/**
 * drizzle-kit reads a composite key's columns back in the KEY's own order — on
 * every PostgreSQL version, whatever order the table's columns are in.
 *
 * drizzle-kit push learns which columns a composite primary key covers with a
 * catalogue query that has NO ORDER BY (three information_schema views joined),
 * and takes the rows in whatever order they arrive as the key's column order.
 * That order is not a property of the key: it is whatever the query plan
 * happens to produce. Observed 2026-11-17 for a key that is (archive, id) on a
 * table whose columns are (id, archive):
 *
 *     PostgreSQL 16.15                               →  id, archive
 *     PostgreSQL 18.6, database with the full schema →  archive, id
 *     PostgreSQL 18.6, near-empty database           →  either, depending on
 *                                                        the exact statement
 *
 * shared/schema.ts can only say one order, so wherever the plan gave the other
 * one, every push read every composite key as CHANGED: DROP CONSTRAINT, then ADD
 * CONSTRAINT. For most keys that quietly rebuilt the primary-key index on every
 * upgrade. For osv_mirror_advisories it could not — a foreign key depends on
 * the index — so the push stopped at the error. That was the 2.1405.0 upgrade
 * failure (on 16, key declared (archive, id)); the key was then declared in
 * table order to suit 16, and main went red on three jobs because GitHub's
 * runners are on 18.
 *
 * The fix is to give the query the ORDER BY it lacks, and the right one: each
 * column's position IN THE KEY (information_schema.key_column_usage), then its
 * position in the table for the constraints that have no key position. The
 * read-back is then the key as it really is, on every server, and
 * shared/schema.ts declares a composite key the way the database has it.
 *
 * SECOND STATEMENT, SAME MECHANISM. drizzle-kit lists every sequence in the
 * schema and treats each one no managed column uses as a standalone sequence
 * shared/schema.ts forgot — so it issues DROP SEQUENCE. A table created at boot
 * with a SERIAL column (they are excluded from the push by drizzle.config.ts's
 * tablesFilter) still has its sequence listed, the DROP is refused ("cannot
 * drop sequence breach_likelihood_scores_id_seq because other objects depend
 * on it"), and drizzle-kit prints that, skips every later statement and exits
 * 0. That was swallowed on every install that had booted, until 2.1405.0 made
 * db:migrate see swallowed errors — at which point it became a failed upgrade.
 * A sequence OWNED BY a table column is that table's business, never a
 * standalone one, so those are left out of the list.
 *
 * patchDrizzleReadback wraps pg's Client.prototype.query for the drizzle-kit
 * process — drizzle.config.ts calls it, so it covers `npx drizzle-kit push`
 * however it is started — and rewrites those two statements.
 *
 * Each is recognised by its text. If a drizzle-kit upgrade rewrites one,
 * tests/composite-keys-survive-a-repeat-push.test.ts fails rather than this
 * quietly matching nothing.
 */
"use strict";

/** The one drizzle-kit statement that lists a table's constraint columns. */
const KEY_READBACK_RE = /FROM information_schema\.table_constraints tc\s+JOIN information_schema\.constraint_column_usage AS ccu USING \(constraint_schema, constraint_name\)\s+JOIN information_schema\.columns AS c ON[\s\S]*?WHERE tc\.table_name = '[^']*' and constraint_schema = '[^']*';?\s*$/;

const KEY_ORDER_BY = `
      ORDER BY tc.constraint_name,
               (SELECT k.ordinal_position FROM information_schema.key_column_usage k
                 WHERE k.constraint_schema = tc.constraint_schema AND k.constraint_name = tc.constraint_name
                   AND k.table_name = tc.table_name AND k.column_name = c.column_name),
               c.ordinal_position;`;

/** The statement with each constraint's columns in key order; anything else unchanged. */
function orderKeyReadback(sqlText) {
  if (typeof sqlText !== "string" || !KEY_READBACK_RE.test(sqlText) || /\bORDER BY\b/i.test(sqlText)) return sqlText;
  return sqlText.replace(/;?\s*$/, KEY_ORDER_BY);
}

/** drizzle-kit's list of every sequence in the schemas it manages. */
const SEQUENCE_LIST_RE = /^\s*select schemaname, sequencename, start_value, min_value, max_value, increment_by, cycle, cache_size from pg_sequences as seq(?: WHERE ([\s\S]*?))?;?\s*$/;
const NOT_COLUMN_OWNED = `NOT EXISTS (
        SELECT 1 FROM pg_depend d
          JOIN pg_class s ON s.oid = d.objid AND s.relkind = 'S'
          JOIN pg_namespace n ON n.oid = s.relnamespace
         WHERE d.classid = 'pg_class'::regclass AND d.deptype = 'a' AND d.refobjsubid > 0
           AND s.relname = seq.sequencename AND n.nspname = seq.schemaname)`;

/** The sequence list without the sequences a table column owns (SERIAL); anything else unchanged. */
function standaloneSequencesOnly(sqlText) {
  if (typeof sqlText !== "string") return sqlText;
  const m = SEQUENCE_LIST_RE.exec(sqlText);
  if (!m || /pg_depend/.test(sqlText)) return sqlText;
  const head = "select schemaname, sequencename, start_value, min_value, max_value, increment_by, cycle, cache_size from pg_sequences as seq";
  return m[1] ? `${head} WHERE (${m[1]}) AND ${NOT_COLUMN_OWNED};` : `${head} WHERE ${NOT_COLUMN_OWNED};`;
}

/** Both rewrites; a statement that is neither comes back as it went in. */
function fixReadback(sqlText) {
  const ordered = orderKeyReadback(sqlText);
  return ordered !== sqlText ? ordered : standaloneSequencesOnly(sqlText);
}

const PATCHED = Symbol.for("exsiem.drizzleKitReadback");

/** Wrap pg's Client.prototype.query once. Returns a live counter of the statements it has rewritten. */
function patchDrizzleReadback(pg) {
  const Client = pg && (pg.Client || (pg.default && pg.default.Client));
  if (!Client || !Client.prototype || typeof Client.prototype.query !== "function") {
    throw new Error("drizzle-kit-readback: pg.Client.prototype.query not found — cannot correct drizzle-kit's read-back of the live schema");
  }
  if (Client.prototype[PATCHED]) return Client.prototype[PATCHED];
  const stats = { rewritten: 0 };
  const original = Client.prototype.query;
  Client.prototype.query = function drizzleKitReadbackQuery(first, ...rest) {
    if (typeof first === "string") {
      const fixed = fixReadback(first);
      if (fixed !== first) { stats.rewritten++; first = fixed; }
    } else if (first && typeof first === "object" && typeof first.text === "string") {
      const fixed = fixReadback(first.text);
      if (fixed !== first.text) { stats.rewritten++; first = Object.assign(Object.create(Object.getPrototypeOf(first)), first, { text: fixed }); }
    }
    return original.call(this, first, ...rest);
  };
  Client.prototype[PATCHED] = stats;
  return stats;
}

module.exports = { KEY_READBACK_RE, SEQUENCE_LIST_RE, orderKeyReadback, standaloneSequencesOnly, fixReadback, patchDrizzleReadback };

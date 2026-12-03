/**
 * What "evidence of a still-open offense" means — the ONE definition every path
 * that removes rows from security_logs applies.
 *
 * log_offense_mapping.log_id cascades on log delete, so any path that deletes a
 * security_logs row which an open offense points at silently empties that
 * offense's evidence (getLogsByOffense returns nothing). The retention engine
 * kept those rows; the warm→cold tiering export (which hard-deletes the PG rows
 * at warmRetentionDays, 7 by default) did not. Both now read this module.
 */
import { sql, type SQL } from "drizzle-orm";

/** Offense statuses that still count as open. (`escalated` is not in today's enum; kept so an old row is never treated as closed.) */
export const OPEN_OFFENSE_STATUSES = ["open", "investigating", "escalated"] as const;

/** `('open', 'investigating', 'escalated')` — for `o.status IN …`. */
export const OPEN_OFFENSE_STATUS_LIST: SQL = sql.raw(`(${OPEN_OFFENSE_STATUSES.map((s) => `'${s}'`).join(", ")})`);

/** `EXISTS (…)`: the log row whose id is `logId` is mapped to an offense that is still open. */
export function isOpenOffenseEvidence(logId: SQL): SQL {
  return sql`EXISTS (
    SELECT 1 FROM log_offense_mapping m
    JOIN offenses o ON o.id = m.offense_id
    WHERE m.log_id = ${logId} AND o.status IN ${OPEN_OFFENSE_STATUS_LIST}
  )`;
}

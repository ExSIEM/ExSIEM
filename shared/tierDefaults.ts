/**
 * The out-of-the-box storage tier windows, in one place.
 *
 *   HOT    the first 7 days    PostgreSQL, the verbatim line kept
 *   WARM   the next 30 days    PostgreSQL
 *   COLD   after that          compressed objects; PostgreSQL no longer holds the row
 *
 * Four things used to state these independently and had to be kept equal by
 * hand: the tiering engine's fallback, the retention engine's clamp, the
 * policy table's column defaults, and the policy seeded at install. They read
 * this file now.
 *
 * The policy column `warm_retention_days` is an AGE — a log older than this
 * leaves PostgreSQL — not the length of the warm period, so it is the two
 * windows added together.
 *
 * Until 2026-12-16 the defaults were 24 hours hot and cold at 7 days. A week
 * in PostgreSQL meant every search further back than that went to the
 * archive, and the daily move to cold deleted a day's rows from the log table
 * every day.
 */
export const DEFAULT_HOT_DAYS = 7;
export const DEFAULT_WARM_PERIOD_DAYS = 30;

export const DEFAULT_HOT_RETENTION_HOURS = DEFAULT_HOT_DAYS * 24;                        // 168
export const DEFAULT_WARM_RETENTION_DAYS = DEFAULT_HOT_DAYS + DEFAULT_WARM_PERIOD_DAYS;   // 37

/** What an install seeded before the change holds, so an untouched one can be recognised. */
export const LEGACY_HOT_RETENTION_HOURS = 24;
export const LEGACY_WARM_RETENTION_DAYS = 7;

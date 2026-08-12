/**
 * Pin the process timezone to UTC. Imported FIRST by server/index.ts, before
 * any module that reads a clock, so nothing captures a local-time view.
 *
 * WHY THIS IS NOT COSMETIC
 *
 * security_logs.timestamp is `timestamp without time zone`, and two different
 * write paths reach it:
 *
 *   · bulk syslog ingest, via `unnest($n::timestamptz[])` — a timestamptz cast,
 *     so the value lands converted through the DB SESSION timezone;
 *   · everything else, via ordinary JS Date parameters — which node-postgres
 *     serializes using the NODE PROCESS timezone.
 *
 * When those two disagree, the same column holds two different conventions and
 * nothing in the stack notices. Measured with the real driver: a Date whose UTC
 * instant is 02:24Z stores as `22:24` from a process on America/New_York, and
 * as `02:24` from one on UTC — same instant, four hours apart in the column.
 *
 * The visible damage is worst on reads that carry an UPPER time bound. ExQL
 * gives every `last Nh` query `end = new Date()` to exclude future-dated
 * records; if rows were written in UTC and that bound is serialized in local
 * time, the bound sits four hours BEHIND every row and the query matches
 * nothing. "Query Explorer returns no results for anything" is what that looks
 * like from the UI, with no error to go on.
 *
 * Pinning the process to UTC makes storage, parameters and the DB session (see
 * UTC_POOL_OPTION in db.ts) agree on one clock. It is also simply correct for a
 * SIEM: correlating hosts across zones requires a single reference, and the UI
 * formats for the viewer from ISO strings anyway.
 *
 * Deliberately NOT honouring an operator-set TZ: a local TZ does not merely
 * change presentation here, it silently corrupts range queries. Anyone who
 * needs local-time output should format at the edge, not skew the store.
 *
 * #StumpIndustriesLLC;)
 */

const _requestedTz = process.env.TZ;

process.env.TZ = "UTC";

/** What the operator asked for before we overrode it — "" when unset. */
export const REQUESTED_TZ = _requestedTz ?? "";

/** True when an explicit non-UTC TZ was overridden (worth one startup line). */
export const TZ_WAS_OVERRIDDEN =
  Boolean(_requestedTz) && _requestedTz !== "UTC" && _requestedTz !== "Etc/UTC";

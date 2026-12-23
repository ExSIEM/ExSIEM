// ── Offense evidence accounting (FIND-02 + FIND-04) ──────────────────────────
//
// Two forensic-integrity guarantees for the log→offense evidence trail:
//
//   FIND-02 — offense.log_count must equal the number of UNIQUE source logs mapped
//   to the offense, not a running "+1 per stitched alert" counter. One source log
//   that produces several alerts (e.g. two correlation alerts + a SOAR alert, all
//   stitched to one offense) must count ONCE. This is enforced by inserting into
//   log_offense_mapping with ON CONFLICT DO NOTHING against the unique index on
//   (log_id, offense_id) and incrementing log_count only by the rows that actually
//   insert (RETURNING).
//
//   FIND-04 — single-event rules are evaluated from batchLogWriter.onPreWrite, i.e.
//   BEFORE the source log is committed to security_logs. Inserting the mapping then
//   FK-violates log_offense_mapping_log_id_security_logs_id_fk and rolls back the
//   whole offense-creation transaction. So mappings are only inserted for logs that
//   are ALREADY persisted; a log that is not yet committed is queued and reconciled
//   after the next batch flush (drainPendingOffenseMappings), when its row exists.
//
// The mapping work is deliberately OUTSIDE the offense-creation transaction: the
// offense + alert link commit atomically, and evidence mapping is a durable,
// retryable follow-up — so an FK race can never abort offense creation.

import { db } from "./db";
import { sql, inArray } from "drizzle-orm";
import { logOffenseMapping, securityLogs } from "@shared/schema";
import { createChildLogger } from "./logger";

const log = createChildLogger("offense-evidence");

type Relevance = "primary" | "supporting" | "related" | "context";

interface PendingMapping {
  logId: string;
  offenseId: string;
  relevance: Relevance;
  confidence: number;
  attempts: number;
}

// Bounded FK-race reconciliation queue. Bounded so a pathological backlog (e.g. a
// stuck writer) cannot grow without limit; a genuinely-missing log is discarded
// after MAX_ATTEMPTS rather than retried forever.
const pending: PendingMapping[] = [];
const MAX_PENDING = 100_000;
const MAX_ATTEMPTS = 20;

async function existingLogIds(ids: string[]): Promise<Set<string>> {
  if (ids.length === 0) return new Set();
  const rows = await db.select({ id: securityLogs.id }).from(securityLogs).where(inArray(securityLogs.id, ids));
  return new Set((rows as Array<{ id: string | null }>).map((r) => r.id).filter((v): v is string => !!v));
}

// Insert mappings for the given (already-persisted) logs; returns the count of rows
// that ACTUALLY inserted (ON CONFLICT DO NOTHING → duplicates return 0), which is the
// number of newly-mapped unique source logs.
async function insertMappings(logIds: string[], offenseId: string, relevance: Relevance, confidence: number): Promise<string[]> {
  if (logIds.length === 0) return [];
  const ins = await db
    .insert(logOffenseMapping)
    .values(logIds.map((logId) => ({ logId, offenseId, relevance, confidence })))
    .onConflictDoNothing()
    .returning({ logId: logOffenseMapping.logId });
  return (ins as Array<{ logId: string | null }>).map((r) => r.logId).filter((v): v is string => !!v);
}

// WHEN IT HAPPENED, NOT WHEN WE HEARD. An offense is opened by an alert, and its
// first_seen was the alert's creation time — the moment the events ARRIVED. For
// live traffic the two are seconds apart. For anything that arrives late (a
// source that was offline, a collector draining its spool, a backfill of last
// quarter) the offense said the attack began today while its own evidence was
// weeks old, and everything that reads the offense's span to find its logs —
// the investigation evidence query, the pivot into Log Search — looked at today
// and found nothing. So each newly mapped log pulls first_seen back to its own
// event time when that is earlier. LEAST ignores a NULL, so a log already
// tiered out of the hot table leaves first_seen alone.
async function bumpLogCount(offenseId: string, mapped: string[]): Promise<void> {
  if (mapped.length === 0) return;
  const ids = sql.join(mapped.map((id) => sql`${id}`), sql`, `);
  await db.execute(sql`
    UPDATE offenses
       SET log_count = COALESCE(log_count, 0) + ${mapped.length},
           last_updated = NOW(),
           first_seen = LEAST(first_seen, (SELECT MIN(timestamp) FROM security_logs WHERE id IN (${ids})))
     WHERE id = ${offenseId}`);
}

/**
 * Map source logs to an offense and increment its log_count by the number of NEWLY
 * mapped unique logs. Logs not yet persisted (pre-write FK race) are queued for
 * reconciliation on the next flush instead of failing the caller. Returns the number
 * of mappings inserted synchronously.
 */
export async function recordOffenseLogMappings(
  logIds: (string | null | undefined)[],
  offenseId: string,
  relevance: Relevance = "primary",
  confidence = 80,
): Promise<number> {
  const distinct = [...new Set(logIds.filter((v): v is string => !!v))];
  if (distinct.length === 0 || !offenseId) return 0;

  const existing = await existingLogIds(distinct);
  const ready: string[] = [];
  for (const id of distinct) {
    if (existing.has(id)) ready.push(id);
    else if (pending.length < MAX_PENDING) pending.push({ logId: id, offenseId, relevance, confidence, attempts: 0 });
  }

  const inserted = await insertMappings(ready, offenseId, relevance, confidence);
  await bumpLogCount(offenseId, inserted);
  return inserted.length;
}

/**
 * Drain the FK-race reconciliation queue: for every queued mapping whose source log
 * has since been persisted, insert it (ON CONFLICT DO NOTHING) and bump the offense's
 * log_count by the rows that land. Called after each batch flush, when the just-written
 * logs exist. A log still missing after MAX_ATTEMPTS is dropped (likely retention-aged
 * or never persisted) so the queue cannot leak.
 */
export async function drainPendingOffenseMappings(): Promise<void> {
  if (pending.length === 0) return;
  const batch = pending.splice(0, pending.length);

  let existing: Set<string>;
  try {
    existing = await existingLogIds([...new Set(batch.map((m) => m.logId))]);
  } catch (e: any) {
    // Transient DB error — requeue (bounded) and retry next flush.
    for (const m of batch) if (pending.length < MAX_PENDING) pending.push(m);
    log.debug(`offense-mapping reconcile deferred (existence probe failed): ${e?.message ?? String(e)}`);
    return;
  }

  const perOffense = new Map<string, string[]>();
  for (const m of batch) {
    if (!existing.has(m.logId)) {
      m.attempts++;
      if (m.attempts < MAX_ATTEMPTS && pending.length < MAX_PENDING) pending.push(m);
      else log.debug(`dropping unresolved log→offense mapping after ${m.attempts} attempts (log=${m.logId} offense=${m.offenseId})`);
      continue;
    }
    try {
      const done = await insertMappings([m.logId], m.offenseId, m.relevance, m.confidence);
      if (done.length > 0) perOffense.set(m.offenseId, [...(perOffense.get(m.offenseId) ?? []), ...done]);
    } catch (e: any) {
      // Offense may have been deleted (mappings cascade away) or a transient error —
      // bounded requeue; if the offense is gone the existence of the log keeps this
      // cheap and it drops after MAX_ATTEMPTS.
      m.attempts++;
      if (m.attempts < MAX_ATTEMPTS && pending.length < MAX_PENDING) pending.push(m);
    }
  }

  for (const [offenseId, mapped] of perOffense) {
    try {
      await bumpLogCount(offenseId, mapped);
    } catch {
      /* offense gone — its mappings cascade-deleted, nothing to count */
    }
  }
}

export function pendingOffenseMappingCount(): number {
  return pending.length;
}

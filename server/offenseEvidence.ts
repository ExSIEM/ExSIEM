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
async function insertMappings(logIds: string[], offenseId: string, relevance: Relevance, confidence: number): Promise<number> {
  if (logIds.length === 0) return 0;
  const ins = await db
    .insert(logOffenseMapping)
    .values(logIds.map((logId) => ({ logId, offenseId, relevance, confidence })))
    .onConflictDoNothing()
    .returning({ logId: logOffenseMapping.logId });
  return ins.length;
}

async function bumpLogCount(offenseId: string, n: number): Promise<void> {
  if (n <= 0) return;
  await db.execute(sql`UPDATE offenses SET log_count = COALESCE(log_count, 0) + ${n}, last_updated = NOW() WHERE id = ${offenseId}`);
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
  return inserted;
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

  const perOffense = new Map<string, number>();
  for (const m of batch) {
    if (!existing.has(m.logId)) {
      m.attempts++;
      if (m.attempts < MAX_ATTEMPTS && pending.length < MAX_PENDING) pending.push(m);
      else log.debug(`dropping unresolved log→offense mapping after ${m.attempts} attempts (log=${m.logId} offense=${m.offenseId})`);
      continue;
    }
    try {
      const n = await insertMappings([m.logId], m.offenseId, m.relevance, m.confidence);
      if (n > 0) perOffense.set(m.offenseId, (perOffense.get(m.offenseId) ?? 0) + n);
    } catch (e: any) {
      // Offense may have been deleted (mappings cascade away) or a transient error —
      // bounded requeue; if the offense is gone the existence of the log keeps this
      // cheap and it drops after MAX_ATTEMPTS.
      m.attempts++;
      if (m.attempts < MAX_ATTEMPTS && pending.length < MAX_PENDING) pending.push(m);
    }
  }

  for (const [offenseId, n] of perOffense) {
    try {
      await bumpLogCount(offenseId, n);
    } catch {
      /* offense gone — its mappings cascade-deleted, nothing to count */
    }
  }
}

export function pendingOffenseMappingCount(): number {
  return pending.length;
}

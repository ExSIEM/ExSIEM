/**
 * Case triage scoring — the database half.
 *
 * server/caseTriageScore.ts decides what a case is worth and stays pure so it
 * can be gated without infrastructure. This module is the only thing that
 * reads the facts out of Postgres and writes the answer back, which keeps the
 * scoring rules in ONE place: every caller here goes through `scoreCase`, so a
 * case scored on create, on edit and by the sweeper cannot disagree with
 * itself.
 *
 * WHY THE SCORE IS STORED. It is the queue's ORDER BY. Computing it on read
 * would mean pulling every case in the tenant to sort one page of a hundred —
 * on an estate with thirty thousand cases that is the whole table per page
 * view. Stored, the queue is an index walk.
 *
 * WHICH MEANS IT GOES STALE, and that is handled rather than ignored: half the
 * score is time-dependent (SLA runway, staleness, age), so the SLA sweeper
 * rescores a bounded page of the oldest-scored cases every tick alongside the
 * breach latch it already runs. A case also rescores immediately on the writes
 * that can change it, so the number an analyst sees right after an edit is
 * never the pre-edit one.
 *
 * ONE STATEMENT PER BATCH. The write is a single UPDATE … FROM (VALUES …), not
 * a statement per case: a per-row loop over a 200-case sweep is 200 round trips
 * a minute, forever, for a number nobody asked to change.
 *
 * #StumpIndustriesLLC;)
 */
import { sql } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";
import { scoreCase, type CaseTriageInput, type CaseTriageResult } from "./caseTriageScore";

const triageLog = createChildLogger("case-triage");

/** How many cases one sweeper tick rescores. A larger backlog drains over later ticks. */
export const RESCORE_BATCH = 250;

/**
 * The columns scoring reads. Selected by name rather than `SELECT *` so a
 * column added to `cases` later cannot silently change what feeds the score.
 */
const SCORE_SOURCE_SQL = sql`
  SELECT c.id,
         c.severity, c.status, c.priority, c.priority_pinned,
         c.assigned_to, c.sla_deadline, c.created_at, c.updated_at,
         c.evidence_count,
         o.risk_score AS offense_risk_score,
         o.ioc_count  AS offense_ioc_count,
         o.log_count  AS offense_log_count,
         (SELECT MAX(a.created_at) FROM case_activities a WHERE a.case_id = c.id) AS last_activity_at
    FROM cases c
    LEFT JOIN offenses o ON o.id = c.offense_id
`;

interface ScoreSourceRow {
  id: string;
  severity: string | null;
  status: string | null;
  priority: string | null;
  priority_pinned: boolean | null;
  assigned_to: string | null;
  sla_deadline: Date | string | null;
  created_at: Date | string | null;
  updated_at: Date | string | null;
  evidence_count: number | null;
  offense_risk_score: number | null;
  offense_ioc_count: number | null;
  offense_log_count: number | null;
  last_activity_at: Date | string | null;
}

const asDate = (v: Date | string | null | undefined): Date | null => {
  if (!v) return null;
  const d = v instanceof Date ? v : new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
};

/** Map one database row onto the pure scorer's input. */
function toInput(row: ScoreSourceRow, now: Date): CaseTriageInput {
  return {
    severity: (row.severity ?? "medium") as CaseTriageInput["severity"],
    status: (row.status ?? "open") as CaseTriageInput["status"],
    priority: (row.priority ?? "medium") as CaseTriageInput["priority"],
    priorityPinned: row.priority_pinned === true,
    assignedTo: row.assigned_to,
    slaDeadline: asDate(row.sla_deadline),
    // A row with no created_at cannot happen (DEFAULT NOW()), but scoring must
    // not throw on one: `now` makes it a zero-age case rather than an Invalid
    // Date that poisons every arithmetic factor into NaN.
    createdAt: asDate(row.created_at) ?? now,
    lastActivityAt: asDate(row.last_activity_at),
    offense: row.offense_risk_score === null && row.offense_ioc_count === null && row.offense_log_count === null
      ? null
      : { riskScore: row.offense_risk_score, iocCount: row.offense_ioc_count, logCount: row.offense_log_count },
    attachedEvidence: row.evidence_count,
    now,
  };
}

/** Score the rows a query returned, without writing anything. */
function scoreRows(rows: ScoreSourceRow[], now: Date): Array<{ id: string } & CaseTriageResult> {
  return rows.map((row) => ({ id: row.id, ...scoreCase(toInput(row, now)) }));
}

/**
 * Write scores back in one statement. Returns the number of rows updated.
 *
 * `triage_scored_at` is set to the `now` the scores were computed against, not
 * to the moment of the write — the sweeper picks its next batch by that column,
 * and stamping it with a later clock would make a batch look fresher than the
 * facts it was scored from.
 */
async function persist(scored: Array<{ id: string } & CaseTriageResult>, now: Date): Promise<number> {
  if (scored.length === 0) return 0;
  const values = sql.join(
    scored.map((s) => sql`(${s.id}::varchar, ${s.score}::int, ${JSON.stringify(s.factors)}::jsonb)`),
    sql`, `,
  );
  const res = await db.execute(sql`
    UPDATE cases AS c
       SET triage_score = v.score,
           triage_factors = v.factors,
           triage_scored_at = ${now}
      FROM (VALUES ${values}) AS v(id, score, factors)
     WHERE c.id = v.id
       AND (c.triage_score IS DISTINCT FROM v.score OR c.triage_factors IS DISTINCT FROM v.factors
            OR c.triage_scored_at IS NULL)
  `);
  return res.rowCount ?? 0;
}

/**
 * Rescore specific cases now. Used by the write paths — create, edit, assign,
 * status change — so the score an analyst sees after an action reflects it.
 *
 * Deliberately best-effort: a scoring failure must never fail the write that
 * triggered it. A case whose score is briefly stale is a case in the wrong
 * place in a queue; a case whose PATCH 500s is lost work.
 */
export async function rescoreCases(ids: string[], now: Date = new Date()): Promise<number> {
  const unique = [...new Set(ids.filter(Boolean))];
  if (unique.length === 0) return 0;
  try {
    const res = await db.execute(sql`${SCORE_SOURCE_SQL} WHERE c.id IN (${sql.join(unique.map((id) => sql`${id}`), sql`, `)})`);
    return await persist(scoreRows((res.rows ?? []) as unknown as ScoreSourceRow[], now), now);
  } catch (err: any) {
    triageLog.warn(`rescore of ${unique.length} case(s) failed: ${err?.message ?? String(err)}`);
    return 0;
  }
}

/**
 * Rescore the batch whose scores are most out of date, oldest first, including
 * every case never scored at all. Called once a minute by the SLA sweeper.
 *
 * Scoped to cases that are still work: a resolved case's score cannot change
 * on the clock (it carries no urgency by construction), so sweeping them would
 * spend the batch budget re-deriving a number that is already right — and on
 * an estate whose closed cases outnumber the open ones by fifty to one, the
 * open queue would only be reached once the whole archive had been walked.
 */
export async function rescoreStaleBatch(now: Date = new Date(), limit = RESCORE_BATCH): Promise<number> {
  try {
    const res = await db.execute(sql`
      ${SCORE_SOURCE_SQL}
       WHERE c.status NOT IN ('resolved', 'closed')
       ORDER BY c.triage_scored_at ASC NULLS FIRST
       LIMIT ${limit}
    `);
    return await persist(scoreRows((res.rows ?? []) as unknown as ScoreSourceRow[], now), now);
  } catch (err: any) {
    triageLog.warn(`stale-batch rescore failed: ${err?.message ?? String(err)}`);
    return 0;
  }
}

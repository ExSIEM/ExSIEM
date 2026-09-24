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
import { scoreCase, bandForScore, bandRank, type CaseTriageInput, type CaseTriageResult, type CasePriority } from "./caseTriageScore";
import { wsManager } from "./websocket";
import { sendNotificationToAllIntegrations } from "./integrationService";

const triageLog = createChildLogger("case-triage");

/** How many cases one sweeper tick rescores. A larger backlog drains over later ticks. */
export const RESCORE_BATCH = 250;

/**
 * The columns scoring reads. Selected by name rather than `SELECT *` so a
 * column added to `cases` later cannot silently change what feeds the score.
 */
const SCORE_SOURCE_SQL = sql`
  SELECT c.id, c.tenant_id, c.title,
         c.severity, c.status, c.priority, c.priority_pinned,
         c.assigned_to, c.sla_deadline, c.created_at, c.updated_at,
         c.evidence_count,
         -- The PREVIOUS score is the escalation latch. Comparing the new band
         -- against the band already stored means a climb is detected exactly
         -- once, with no extra column to keep in step: the thing that says
         -- "we have already escalated this" is the score itself.
         c.triage_score AS prev_score, c.triage_scored_at AS prev_scored_at,
         o.risk_score AS offense_risk_score,
         o.ioc_count  AS offense_ioc_count,
         o.log_count  AS offense_log_count,
         (SELECT MAX(a.created_at) FROM case_activities a WHERE a.case_id = c.id) AS last_activity_at
    FROM cases c
    LEFT JOIN offenses o ON o.id = c.offense_id
`;

interface ScoreSourceRow {
  id: string;
  tenant_id: string | null;
  title: string | null;
  prev_score: number | null;
  prev_scored_at: Date | string | null;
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
 * Rescore specific cases now, so the score an analyst sees after an action
 * reflects it.
 *
 * EVERY route that writes something SCORE_SOURCE_SQL reads calls this, not
 * just the obvious ones. This list said "create, edit, assign, status change"
 * and stopped, and four routes had grown up outside it: attaching or removing
 * evidence (evidence_count, ≤9 pts), adding any timeline row
 * (last_activity_at, ≤6), and linking an offense (risk score + IOC count,
 * ≤21 — measured live at +20 on one case, most of a priority band). The queue
 * orders by the stored column, so each of those left it sorting on a number
 * that was no longer true until the sweeper came round.
 *
 * tests/case-triage-freshness.test.ts derives that rule from SCORE_SOURCE_SQL
 * rather than listing routes, because a list is what went stale here.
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
    // Deliberately does NOT escalate. These are the paths a person just wrote
    // through — raising a case's severity and then being told the platform
    // escalated it is the system narrating the analyst's own click, and that is
    // how a notification channel gets muted. Escalation belongs to the sweeper,
    // where a climb means nobody touched it and it got worse anyway.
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
    const src = (res.rows ?? []) as unknown as ScoreSourceRow[];
    const scored = scoreRows(src, now);
    // Escalate AFTER the new scores are stored, so the case an analyst opens
    // from the notification already reads the number the message quoted.
    const written = await persist(scored, now);
    await applyEscalations(detectEscalations(src, scored));
    return written;
  } catch (err: any) {
    triageLog.warn(`stale-batch rescore failed: ${err?.message ?? String(err)}`);
    return 0;
  }
}

// ── Automated escalation ────────────────────────────────────────────────────
//
// The score on its own is a better-sorted list, and a better-sorted list still
// asks the analyst to come and look. Escalation is the platform doing the
// looking: when a case CLIMBS A BAND on its own — because its SLA ran down,
// because nobody picked it up, because its offense got worse — it is marked,
// recorded and announced without anyone configuring anything.
//
// It is on out of the box, with no setting to find, because a feature an
// operator has to discover and enable is a feature most estates never get. The
// two things that make that safe rather than noisy:
//
//   LATCHED ON THE CROSSING. A case escalates when its band goes UP, once per
//   crossing. The latch is the previously stored score, so there is no extra
//   column to drift out of step. A case that cools off silently drops its band
//   and can escalate again later if it climbs again — a de-escalation is not
//   news and never notifies.
//
//   IT NEVER OVERRULES A PERSON. The automatic priority raise skips any case
//   whose priority an analyst has set by hand, exactly as the score itself is
//   held to that analyst's band. Automation that overwrites a human decision
//   gets switched off by the humans, and then the estate has neither.
//
// `escalation` is the timeline type the schema declared and nothing ever wrote,
// the same way `sla_breach` sat unwritten until its sweeper existed.

/** Escalate on a climb into these bands. A case reaching `medium` is not news. */
const ESCALATE_INTO: ReadonlySet<CasePriority> = new Set<CasePriority>(["high", "critical"]);
const MAX_TITLES_PER_DIGEST = 5;

interface Escalation {
  id: string;
  tenantId: string;
  title: string;
  from: CasePriority;
  to: CasePriority;
  score: number;
  /** The factors that carried it over, loudest first — the "why" in the record. */
  reasons: string[];
  /** False when an analyst had pinned the priority, so nothing was overwritten. */
  raisedPriority: boolean;
}

/** Which of the rows just scored crossed UP into a band worth announcing. */
function detectEscalations(
  rows: ScoreSourceRow[],
  scored: Array<{ id: string } & CaseTriageResult>,
): Escalation[] {
  const byId = new Map(rows.map((r) => [r.id, r]));
  const out: Escalation[] = [];
  for (const s of scored) {
    const row = byId.get(s.id);
    if (!row?.tenant_id) continue;
    // A closed case cannot escalate — it carries no urgency by construction,
    // and telling somebody that finished work got worse is pure noise.
    if (row.status === "resolved" || row.status === "closed") continue;
    // Never scored before: treat the arrival itself as the crossing, from the
    // bottom. A case that lands at 80 on creation is exactly what to announce.
    const prev = row.prev_scored_at === null || row.prev_scored_at === undefined ? 0 : (row.prev_score ?? 0);
    if (bandRank(s.score) <= bandRank(prev)) continue;
    const to = bandForScore(s.score);
    if (!ESCALATE_INTO.has(to)) continue;
    out.push({
      id: s.id,
      tenantId: row.tenant_id,
      title: row.title ?? "(untitled case)",
      from: bandForScore(prev),
      to,
      score: s.score,
      reasons: [...s.factors].sort((a, b) => b.points - a.points).slice(0, 3)
        .map((f) => `${f.label} (+${f.points}) — ${f.detail}`),
      raisedPriority: row.priority_pinned !== true,
    });
  }
  return out;
}

/**
 * Mark, record and announce a set of escalations. Every step is independently
 * best-effort: a Slack outage must not cost the timeline entry, and a timeline
 * failure must not cost the priority that puts the case in the right place.
 */
async function applyEscalations(escalations: Escalation[]): Promise<void> {
  if (escalations.length === 0) return;

  // 1. The mark. Unpinned cases take their new band as their priority, so the
  //    queue's badge and the escalation agree without an analyst doing anything.
  const raise = escalations.filter((e) => e.raisedPriority);
  if (raise.length > 0) {
    try {
      const values = sql.join(raise.map((e) => sql`(${e.id}::varchar, ${e.to}::text)`), sql`, `);
      await db.execute(sql`
        UPDATE cases AS c SET priority = v.band, updated_at = NOW()
          FROM (VALUES ${values}) AS v(id, band)
         WHERE c.id = v.id AND c.priority_pinned = false
      `);
    } catch (err: any) {
      triageLog.warn(`escalation priority raise failed: ${err?.message ?? String(err)}`);
    }
  }

  // 2. The record. performed_by is NULL because this is automation — the same
  //    reason the SLA sweeper and the playbook recorder write NULL.
  try {
    const rowsSql = sql.join(escalations.map((e) => sql`(
      gen_random_uuid(), ${e.id}::varchar, ${e.tenantId}::varchar, 'escalation',
      ${`Escalated ${e.from} → ${e.to} (triage score ${e.score}): ${e.reasons.join("; ")}`}::text,
      ${e.from}::text, ${e.to}::text, NULL, NOW())`), sql`, `);
    await db.execute(sql`
      INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, old_value, new_value, performed_by, created_at)
      VALUES ${rowsSql}
    `);
    await db.execute(sql`
      UPDATE cases SET activity_count = COALESCE(activity_count, 0) + 1
       WHERE id IN (${sql.join(escalations.map((e) => sql`${e.id}`), sql`, `)})
    `);
  } catch (err: any) {
    triageLog.warn(`escalation timeline write failed: ${err?.message ?? String(err)}`);
  }

  // 3. The announcement. Live event per case so an open queue reorders itself,
  //    ONE digest per tenant per sweep so a mass escalation is one message
  //    rather than a hundred — the lesson the SLA sweeper already learned.
  const byTenant = new Map<string, Escalation[]>();
  for (const e of escalations) {
    try {
      wsManager.notifyCaseEscalated(e.tenantId, {
        id: e.id, title: e.title, triageScore: e.score, from: e.from, to: e.to, reasons: e.reasons,
      });
    } catch { /* live updates are best-effort */ }
    const list = byTenant.get(e.tenantId) ?? [];
    list.push(e);
    byTenant.set(e.tenantId, list);
  }

  for (const [tenantId, list] of Array.from(byTenant.entries())) {
    const critical = list.filter((e) => e.to === "critical").length;
    const titles = list
      .sort((a, b) => b.score - a.score)
      .slice(0, MAX_TITLES_PER_DIGEST)
      .map((e) => `• ${e.title} — ${e.score}/100 (${e.from} → ${e.to})\n    ${e.reasons[0] ?? ""}`);
    const more = list.length > MAX_TITLES_PER_DIGEST ? `\n…and ${list.length - MAX_TITLES_PER_DIGEST} more` : "";
    sendNotificationToAllIntegrations(tenantId, {
      title: `${list.length} case${list.length === 1 ? "" : "s"} escalated${critical ? ` (${critical} critical)` : ""}`,
      message: `${titles.join("\n")}${more}\n\nThe case queue is ordered by triage score — these are at the top.`,
      severity: critical > 0 ? "critical" : "high",
      source: "case-triage",
      timestamp: new Date().toISOString(),
      metadata: { caseIds: list.map((e) => e.id) },
      link: "/cases",
    }).catch((err: any) =>
      triageLog.warn(`escalation notification for tenant ${tenantId} failed: ${err?.message ?? String(err)}`));
  }

  triageLog.info(`escalated ${escalations.length} case(s) across ${byTenant.size} tenant(s)`);
}

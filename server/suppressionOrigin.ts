/**
 * When a pattern is silenced from an investigation, the investigation says so.
 *
 * TuneDialog creates the rule through POST /api/siem/suppression-rules, and
 * until now nothing was written back to the object it was tuned FROM. The rule
 * carried the origin in prose — "Proposed from case 4f21c8a3" — which is a
 * sentence, not a record: you cannot ask a case what was silenced while working
 * it, and the case timeline, which is the investigation's memory, showed
 * nothing at all. Six weeks later the alert that stopped arriving looks like an
 * environment that went quiet.
 *
 * So the write path that creates the rule also records it on the object:
 *
 *   · a case gets a `suppression_created` activity — a type the analyst-facing
 *     POST /api/cases/:id/activities REFUSES, exactly as it refuses
 *     playbook_run, ai_summary and info_request, so an entry of that kind on a
 *     timeline always corresponds to a rule that really exists;
 *   · an offense gets an `action_taken` note, which is what that surface has.
 *
 * AND IT RESCORES. case_activities.created_at feeds last_activity_at in
 * server/caseTriage.ts's SCORE_SOURCE_SQL, so writing a timeline row without
 * rescoring leaves the queue ordering on a number that is no longer true —
 * tests/case-triage-freshness.test.ts derives that rule from the SQL rather
 * than from a list of routes, and would fail this file if it skipped the call.
 *
 * BEST-EFFORT, DELIBERATELY. The rule is the thing the operator asked for; a
 * failure to annotate must never fail its creation or hand back a 500 for work
 * that was done. Same contract as rescoreCases.
 *
 * #StumpIndustriesLLC;)
 */
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { db } from "./db";
import { rescoreCases } from "./caseTriage";
import { createChildLogger } from "./logger";

const log = createChildLogger("suppression-origin");

export interface SuppressionOriginRule {
  id?: string;
  name?: string;
  conditions?: Array<{ field?: string; operator?: string; value?: string }>;
}

/** `field operator "value"` — the same shape the dialog shows before you commit. */
function describe(rule: SuppressionOriginRule): string {
  const conds = (rule.conditions ?? [])
    .map((c) => `${c.field ?? "?"} ${c.operator ?? "?"} "${c.value ?? ""}"`)
    .join(" AND ");
  return conds || "no conditions recorded";
}

/**
 * Record a newly created suppression rule on the case or offense it was tuned
 * from. Ids that are absent, malformed, or belong to another tenant are ignored
 * — this is an annotation, not an authorization boundary, and the caller has
 * already been through isAuthenticated + requireContentDev + tenant isolation.
 */
export async function recordSuppressionOrigin(opts: {
  tenantId: string;
  userId: string | null;
  rule: SuppressionOriginRule;
  caseId?: unknown;
  offenseId?: unknown;
}): Promise<void> {
  const { tenantId, rule } = opts;
  const caseId = typeof opts.caseId === "string" && opts.caseId.trim() ? opts.caseId.trim() : null;
  const offenseId = typeof opts.offenseId === "string" && opts.offenseId.trim() ? opts.offenseId.trim() : null;
  if (!tenantId || (!caseId && !offenseId)) return;

  try {
    // performed_by/author_id are FKs to users. The route's fallback for a
    // missing session is the string "system", which is not a user id — the
    // timeline convention for "automation did this" is NULL, and offense_notes
    // cannot take NULL, so an unresolvable author skips the note rather than
    // throwing inside the rule's own request.
    let author: string | null = null;
    if (opts.userId && opts.userId !== "system") {
      const u = await db.execute(sql`SELECT id FROM users WHERE id = ${opts.userId} AND tenant_id = ${tenantId} LIMIT 1`);
      author = u.rows.length > 0 ? opts.userId : null;
    }
    const summary = `Suppression rule "${rule.name ?? "unnamed"}" created from this ${caseId ? "case" : "offense"}: ${describe(rule)}. New matching events stop alerting; nothing already open is affected.`;

    if (caseId) {
      const own = await db.execute(sql`SELECT id FROM cases WHERE id = ${caseId} AND tenant_id = ${tenantId} LIMIT 1`);
      if (own.rows.length === 0) return;
      await db.execute(sql`
        INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, new_value, performed_by, created_at)
        VALUES (${randomUUID()}, ${caseId}, ${tenantId}, 'suppression_created', ${summary}, ${rule.id ?? null}, ${author}, NOW())`);
      await db.execute(sql`UPDATE cases SET activity_count = COALESCE(activity_count, 0) + 1, updated_at = NOW() WHERE id = ${caseId}`);
      // last_activity_at just moved, and the queue sorts on the stored score.
      await rescoreCases([caseId]);
      return;
    }

    if (offenseId) {
      const own = await db.execute(sql`SELECT id FROM offenses WHERE id = ${offenseId} AND tenant_id = ${tenantId} LIMIT 1`);
      if (own.rows.length === 0) return;
      if (!author) return;   // author_id is NOT NULL on offense_notes
      await db.execute(sql`
        INSERT INTO offense_notes (id, offense_id, title, content, note_type, priority, author_id, tenant_id, created_at)
        VALUES (${randomUUID()}, ${offenseId}, 'Suppression rule created', ${summary}, 'action_taken', 'medium', ${author}, ${tenantId}, NOW())`);
    }
  } catch (err: any) {
    log.warn(`Could not record the suppression origin: ${err?.message ?? String(err)}`);
  }
}

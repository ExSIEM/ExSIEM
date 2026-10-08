/**
 * The correlation-rules list, with each rule's efficacy joined in, rankable
 * and filterable server-side.
 *
 * WHAT WAS WRONG. GET /api/siem/correlation-rules ordered by created_at and
 * searched name + description only, so "T1110" found nothing; the page fetched
 * /efficacy separately with the server's default limit of 100, so on an
 * install with more rules than that most rows showed no verdicts at all; and
 * nothing could sort by fired / last fired / precision or filter by severity,
 * enabled state or technique.
 *
 * WHY SERVER-SIDE. The list is paginated on the server (100 rows a page over
 * thousands of shipped rules), so a client-side merge would need every
 * efficacy row on every visit AND still could not order the page it was
 * handed. One query joins the per-rule verdict aggregate onto the rules table
 * and sorts there; the aggregate is the same expression
 * server/alertFeedback.ts ranks the Noisiest card with, so the two cannot
 * disagree about what a false positive is.
 */
import { db } from "./db";
import { sql, type SQL } from "drizzle-orm";
import { escapeLike } from "./storage";
import { alertVerdictSql } from "./alertFeedback";

export const RULE_SORTS = ["fired", "lastFired", "precision", "falsePositives", "name", "created"] as const;
export type RuleSort = typeof RULE_SORTS[number];

export interface RuleListOptions {
  limit: number;
  offset: number;
  search?: string;
  sort?: RuleSort;
  order?: "asc" | "desc";
  severity?: string;
  enabled?: boolean;
  /** A technique id: matches the id itself and its sub-techniques. */
  mitre?: string;
}

/** The verdict columns every list row carries, from the alerts the rule produced. */
export interface RuleEfficacyColumns {
  fired: number;
  openAlerts: number;
  last7d: number;
  lastFired: string | null;
  falsePositives: number;
  truePositives: number;
  untriaged: number;
  precision: number | null;
}

/** Statuses an alert still needs a person for; everything else is settled. */
export const OPEN_ALERT_STATUSES = ["new", "acknowledged", "investigating", "escalated"] as const;

/** The natural direction of each sort when the caller gives none. */
const DEFAULT_ORDER: Record<RuleSort, "asc" | "desc"> = {
  fired: "desc", lastFired: "desc", precision: "asc", falsePositives: "desc", name: "asc", created: "desc",
};

export function parseRuleSort(raw: unknown): RuleSort {
  return (RULE_SORTS as readonly string[]).includes(String(raw)) ? (raw as RuleSort) : "created";
}

function orderClause(sort: RuleSort, order: "asc" | "desc"): SQL {
  const dir = order === "asc" ? sql`ASC` : sql`DESC`;
  switch (sort) {
    case "fired":          return sql`COALESCE(eff.fired, 0) ${dir}, r.created_at DESC`;
    case "lastFired":      return sql`eff.last_fired ${dir} NULLS LAST, r.created_at DESC`;
    case "precision":      return sql`eff.precision ${dir} NULLS LAST, COALESCE(eff.fired, 0) DESC, r.created_at DESC`;
    case "falsePositives": return sql`COALESCE(eff.false_positives, 0) ${dir}, eff.precision ASC NULLS LAST, r.created_at DESC`;
    case "name":           return sql`lower(r.name) ${dir}, r.created_at DESC`;
    case "created":
    default:               return sql`r.created_at ${dir}`;
  }
}

export async function listCorrelationRules(tenantId: string, opts: RuleListOptions): Promise<{ rows: any[]; total: number }> {
  const where: SQL[] = [sql`r.tenant_id = ${tenantId}`];
  const search = (opts.search ?? "").trim();
  if (search) {
    const like = `%${escapeLike(search)}%`;
    where.push(sql`(r.name ILIKE ${like} OR r.description ILIKE ${like}
      OR EXISTS (SELECT 1 FROM unnest(COALESCE(r.mitre_technique_ids, ARRAY[]::text[])) AS t WHERE t ILIKE ${like}))`);
  }
  if (opts.severity && opts.severity !== "all") where.push(sql`r.output_severity = ${opts.severity}`);
  if (opts.enabled !== undefined) where.push(sql`r.is_enabled = ${opts.enabled}`);
  const mitre = (opts.mitre ?? "").trim().toUpperCase();
  if (mitre) {
    where.push(sql`EXISTS (SELECT 1 FROM unnest(COALESCE(r.mitre_technique_ids, ARRAY[]::text[])) AS t
      WHERE upper(t) = ${mitre} OR upper(t) LIKE ${mitre + ".%"})`);
  }
  const whereSql = sql.join(where, sql` AND `);
  const sort = opts.sort ?? "created";
  const order = opts.order ?? DEFAULT_ORDER[sort];
  const { isFp, isTp } = alertVerdictSql();
  const openStatuses = sql.join(OPEN_ALERT_STATUSES.map((s) => sql`${s}`), sql`, `);

  // One aggregate per rule of this tenant, joined onto the page. A rule that
  // never fired joins NULL and reads as zeros.
  const eff = sql`
    SELECT a.correlation_rule_id AS rule_id,
           COUNT(a.id)::int AS fired,
           COUNT(a.id) FILTER (WHERE a.status IN (${openStatuses}))::int AS open_alerts,
           COUNT(a.id) FILTER (WHERE a.created_at >= NOW() - INTERVAL '7 days')::int AS last_7d,
           MAX(a.created_at) AS last_fired,
           COUNT(a.id) FILTER (WHERE ${isFp})::int AS false_positives,
           COUNT(a.id) FILTER (WHERE NOT ${isFp} AND ${isTp})::int AS true_positives,
           CASE WHEN COUNT(a.id) FILTER (WHERE ${isFp} OR ${isTp}) > 0
                THEN (COUNT(a.id) FILTER (WHERE NOT ${isFp} AND ${isTp}))::float
                     / (COUNT(a.id) FILTER (WHERE ${isFp} OR ${isTp}))::float
           END AS precision
      FROM alerts a
      LEFT JOIN offenses o ON o.id = a.offense_id AND o.tenant_id = a.tenant_id
     WHERE a.tenant_id = ${tenantId} AND a.correlation_rule_id IS NOT NULL
     GROUP BY a.correlation_rule_id`;

  const [pageRes, countRes]: any[] = await Promise.all([
    db.execute(sql`
      WITH eff AS (${eff})
      SELECT r.*, COALESCE(eff.fired, 0) AS eff_fired, COALESCE(eff.open_alerts, 0) AS eff_open,
             COALESCE(eff.last_7d, 0) AS eff_last_7d, eff.last_fired AS eff_last_fired,
             COALESCE(eff.false_positives, 0) AS eff_fp, COALESCE(eff.true_positives, 0) AS eff_tp,
             eff.precision AS eff_precision
        FROM correlation_rules r
        LEFT JOIN eff ON eff.rule_id = r.id
       WHERE ${whereSql}
       ORDER BY ${orderClause(sort, order)}
       LIMIT ${opts.limit} OFFSET ${opts.offset}`),
    db.execute(sql`SELECT count(*)::int AS total FROM correlation_rules r WHERE ${whereSql}`),
  ]);
  const total = Number((countRes.rows ?? countRes)[0]?.total ?? 0);
  const rows = ((pageRes.rows ?? pageRes) as any[]).map(presentRuleRow);
  return { rows, total };
}

/** snake_case row + eff_* columns → the drizzle-shaped rule with its efficacy columns beside it. */
function presentRuleRow(x: any): any {
  const fired = Number(x.eff_fired ?? 0), fp = Number(x.eff_fp ?? 0), tp = Number(x.eff_tp ?? 0);
  const efficacy: RuleEfficacyColumns = {
    fired,
    openAlerts: Number(x.eff_open ?? 0),
    last7d: Number(x.eff_last_7d ?? 0),
    lastFired: x.eff_last_fired ? new Date(x.eff_last_fired).toISOString() : null,
    falsePositives: fp, truePositives: tp,
    untriaged: Math.max(0, fired - fp - tp),
    precision: x.eff_precision === null || x.eff_precision === undefined ? null : parseFloat(Number(x.eff_precision).toFixed(4)),
  };
  return {
    id: x.id, tenantId: x.tenant_id, name: x.name, description: x.description,
    isEnabled: !!x.is_enabled, ruleType: x.rule_type, conditions: x.conditions, ruleLogic: x.rule_logic,
    timeWindowMinutes: x.time_window_minutes, outputSeverity: x.output_severity, outputCategory: x.output_category,
    alertTitle: x.alert_title, mitreTactics: x.mitre_tactics, mitreTechniqueIds: x.mitre_technique_ids,
    triggerCount: x.trigger_count, lastTriggered: x.last_triggered, falsePositiveCount: x.false_positive_count,
    createdBy: x.created_by, createdAt: x.created_at, updatedAt: x.updated_at,
    ...efficacy,
  };
}

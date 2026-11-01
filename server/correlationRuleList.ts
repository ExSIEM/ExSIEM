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
 *
 * INHERITED RULES (tenant hierarchy, phase 2). A tenant's page also lists the
 * enabled rules it inherits from above — the parent's own rows, read-only,
 * marked with the owner's NAME — but only when the links on the way down make
 * them visible (server/inheritedContent.ts). They are the same rows the engine
 * evaluates for this tenant; nothing is copied. Their efficacy is this
 * tenant's own alerts from them. And for a rule THIS tenant propagates, the
 * efficacy aggregates the alerts it raised in every child it reaches, beside
 * the owner's own — so a parent reads what its rule does across the estate.
 */
import { db } from "./db";
import { sql, type SQL } from "drizzle-orm";
import { escapeLike } from "./storage";
import { alertVerdictSql } from "./alertFeedback";
import { RULE_CONTENT, optOutCountsFor, optOutsOf, propagationFactsFor, tenantNames } from "./inheritedContent";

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
  /** "own" | "inherited" | undefined (both). */
  origin?: "own" | "inherited";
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

/** What the page says about the workspace's place in the hierarchy. */
export interface RuleListScope {
  /** Tenants this workspace's propagated rules reach (0: the switches have nothing to reach). */
  descendants: number;
  /** Enabled inherited rules this workspace is subject to (listed only when visible). */
  inherited: number;
  /** Whether inherited rules are shown to this workspace. */
  inheritedVisible: boolean;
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

const textArray = (ids: readonly string[]): SQL => sql`ARRAY[${sql.join(ids.map((id) => sql`${id}`), sql`, `)}]::text[]`;

export async function listCorrelationRules(tenantId: string, opts: RuleListOptions): Promise<{ rows: any[]; total: number; scope: RuleListScope }> {
  const { scope, targets } = await propagationFactsFor(tenantId);
  const visibleOwners = scope.visibleOwners;
  // The rows of this workspace: its own, plus the inherited ones it may see.
  const own = sql`r.tenant_id = ${tenantId}`;
  const inherited = visibleOwners.length
    ? sql`(r.tenant_id = ANY(${textArray(visibleOwners)}) AND r.applies_to_children AND r.is_enabled)`
    : null;
  const origin = opts.origin === "inherited" ? (inherited ?? sql`FALSE`)
    : opts.origin === "own" || !inherited ? own
    : sql`(${own} OR ${inherited})`;
  const where: SQL[] = [origin];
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

  // The alerts a row's efficacy is read from: this tenant's own, and — for a
  // rule this tenant propagates — the ones it raised in the children it
  // reaches. An inherited row (owned above) therefore reads this tenant's own
  // alerts from it, never the owner's or a sibling's.
  const alertScope = targets.length
    ? sql`(a.tenant_id = ${tenantId} OR (a.tenant_id = ANY(${textArray(targets)})
          AND a.correlation_rule_id IN (SELECT id FROM correlation_rules WHERE tenant_id = ${tenantId} AND applies_to_children)))`
    : sql`a.tenant_id = ${tenantId}`;

  // One aggregate per rule in scope, joined onto the page. A rule that never
  // fired joins NULL and reads as zeros.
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
     WHERE ${alertScope} AND a.correlation_rule_id IS NOT NULL
     GROUP BY a.correlation_rule_id`;

  const [pageRes, countRes, inheritedCountRes]: any[] = await Promise.all([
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
    // What this tenant is subject to from above, visible or not — the honest count.
    scope.owners.length
      ? db.execute(sql`SELECT count(*)::int AS n FROM correlation_rules r
                        WHERE r.tenant_id = ANY(${textArray(scope.owners)}) AND r.applies_to_children AND r.is_enabled`)
      : Promise.resolve({ rows: [{ n: 0 }] }),
  ]);
  const total = Number((countRes.rows ?? countRes)[0]?.total ?? 0);
  const raw = (pageRes.rows ?? pageRes) as any[];
  // The page's inherited rows carry the owner's NAME and this tenant's opt-out;
  // the page's own propagated rows carry how many children opted out.
  const ownerIds = new Set<string>();
  const propagatedIds: string[] = [];
  for (const x of raw) {
    if (x.tenant_id !== tenantId) ownerIds.add(x.tenant_id);
    else if (x.applies_to_children) propagatedIds.push(x.id);
  }
  const [names, optOuts, optOutCounts] = await Promise.all([
    tenantNames(ownerIds),
    ownerIds.size ? optOutsOf(tenantId, RULE_CONTENT) : Promise.resolve(new Map()),
    optOutCountsFor(propagatedIds),
  ]);
  const rows = raw.map((x) => presentRuleRow(x, tenantId, names, optOuts, optOutCounts, targets.length));
  return {
    rows, total,
    scope: {
      descendants: targets.length,
      inherited: Number((inheritedCountRes.rows ?? inheritedCountRes)[0]?.n ?? 0),
      inheritedVisible: visibleOwners.length > 0,
    },
  };
}

/** snake_case row + eff_* columns → the drizzle-shaped rule with its efficacy columns beside it. */
function presentRuleRow(
  x: any, viewer: string, names: Map<string, string>, optOuts: Map<string, { optedOutAt: string | null; optedOutBy: string | null; reason: string | null }>,
  optOutCounts: Map<string, number>, descendants: number,
): any {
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
  const inherited = x.tenant_id !== viewer;
  const optOut = inherited && x.child_may_disable ? optOuts.get(x.id) ?? null : null;
  return {
    // An inherited row is presented under the VIEWER's tenant: the owner's id
    // and the author's user id are the parent's data and never leave.
    id: x.id, tenantId: viewer, name: x.name, description: x.description,
    isEnabled: !!x.is_enabled, ruleType: x.rule_type, conditions: x.conditions, ruleLogic: x.rule_logic,
    timeWindowMinutes: x.time_window_minutes, outputSeverity: x.output_severity, outputCategory: x.output_category,
    alertTitle: x.alert_title, mitreTactics: x.mitre_tactics, mitreTechniqueIds: x.mitre_technique_ids,
    triggerCount: x.trigger_count, lastTriggered: x.last_triggered, falsePositiveCount: x.false_positive_count,
    createdBy: inherited ? null : x.created_by, createdAt: x.created_at, updatedAt: x.updated_at,
    appliesToChildren: !!x.applies_to_children, childMayDisable: !!x.child_may_disable,
    inherited,
    inheritedFrom: inherited ? (names.get(x.tenant_id) ?? "parent tenant") : null,
    readOnly: inherited,
    optedOut: optOut !== null,
    optedOutAt: optOut?.optedOutAt ?? null,
    optedOutBy: optOut?.optedOutBy ?? null,
    optOutReason: optOut?.reason ?? null,
    // The owner's view of a rule it propagates.
    inheritedBy: !inherited && x.applies_to_children ? descendants : 0,
    optOutCount: !inherited && x.applies_to_children ? (optOutCounts.get(x.id) ?? 0) : 0,
    ...efficacy,
  };
}

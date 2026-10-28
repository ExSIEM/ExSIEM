/**
 * Inherited content — the tenant hierarchy's phase 2 (policy propagation).
 *
 * THE MODEL. A parent marks a detection rule as applying to its children
 * (correlation_rules.applies_to_children). The rule stays ONE row owned by the
 * parent: the engine evaluates it for every event of every tenant below the
 * owner whose link path has policy propagation on at every link, and the alert
 * lands in the child's tenant with the rule's id and name — so the parent
 * edits once and every child follows at the next refresh, and nothing is ever
 * copied. A child may switch an inherited rule off only when the owner allows
 * it for that rule (child_may_disable), and that opt-out is a row of its own
 * (tenant_content_opt_outs) that the parent can see.
 *
 * WHAT A CHILD SEES. Nothing, by default: an inherited rule is evaluated for
 * the child's events but appears in none of its lists. When every link on the
 * path from the owner down has parentVisibleToChild on, the rule is listed in
 * the child read-only, marked as inherited from the OWNER'S NAME — and that
 * name is the only thing about the parent a child's response ever carries:
 * the owner's tenant id and the author's user id are stripped (the row is
 * presented under the child's own tenant id), and a write to it is a 403 that
 * says where to change it. With visibility off, the rule is a 404 everywhere
 * in the child, exactly as if it did not exist — except that an alert it
 * raised still says which rule fired, by name, with no link to open it.
 *
 * Everything here reads the hierarchy through server/tenantHierarchy.ts's
 * snapshot and fails closed: an unreadable hierarchy means nothing is
 * inherited and nothing propagates, which is the behaviour of an install that
 * never set a parent.
 */
import { and, eq, inArray, sql } from "drizzle-orm";
import { db } from "./db";
import { correlationRules, customParsers, savedSearches, soarPlaybooks, tenantContentOptOuts, tenants } from "@shared/schema";
import {
  PROPAGATED_CONTENT_KINDS, propagationSources, propagationTargets,
  type HierarchyIndex, type PropagatedContentKind, type PropagationSource, type PropagationTypeCounts,
} from "@shared/tenantHierarchy";
import { getHierarchy } from "./tenantHierarchy";
import { createChildLogger } from "./logger";

const log = createChildLogger("inherited-content");

/**
 * The content types the opt-out table knows — detection rules (phase 2), then
 * the four phase 2b types, each on the same model: a scope flag on the row,
 * run-time evaluation for the tenants below, visibility under the link's
 * switch, an opt-out row here. The engines and routes of each type live with
 * that type (realtimePipeline, suppressionEngine, savedSearches, soarEngine,
 * customParserEngine); this module holds what they share.
 */
export const CONTENT_TYPES = ["correlation_rule", "suppression_rule", "saved_search", "soar_playbook", "custom_parser"] as const;
export type ContentType = (typeof CONTENT_TYPES)[number];
export const RULE_CONTENT: ContentType = "correlation_rule";
export const SUPPRESSION_CONTENT: ContentType = "suppression_rule";
export const SAVED_SEARCH_CONTENT: ContentType = "saved_search";
export const PLAYBOOK_CONTENT: ContentType = "soar_playbook";
export const PARSER_CONTENT: ContentType = "custom_parser";

/** What each content type is called in a refusal, an audit row and a page. */
export const CONTENT_LABEL: Record<ContentType, { noun: string; code: string; kind: PropagatedContentKind }> = {
  correlation_rule: { noun: "rule", code: "rule", kind: "rules" },
  suppression_rule: { noun: "suppression rule", code: "suppression_rule", kind: "suppressions" },
  saved_search: { noun: "saved search", code: "saved_search", kind: "savedSearches" },
  soar_playbook: { noun: "playbook", code: "playbook", kind: "playbooks" },
  custom_parser: { noun: "parser", code: "parser", kind: "parsers" },
};

// ── What reaches a tenant ─────────────────────────────────────────────────────

export interface InheritanceScope {
  /** The tenants above this one whose content reaches it, nearest first. */
  sources: PropagationSource[];
  /** Their ids. */
  owners: string[];
  /** The owners whose content this tenant may SEE (every link on the path has parentVisibleToChild on). */
  visibleOwners: string[];
}

const NO_SCOPE: InheritanceScope = { sources: [], owners: [], visibleOwners: [] };

/** Fail closed: an unreadable hierarchy is "nothing inherited". */
export async function inheritanceScopeFor(tenantId: string | null | undefined): Promise<InheritanceScope> {
  if (!tenantId) return NO_SCOPE;
  let index: HierarchyIndex;
  try { index = await getHierarchy(); } catch { return NO_SCOPE; }
  return scopeFrom(index, tenantId);
}

export function scopeFrom(index: HierarchyIndex, tenantId: string): InheritanceScope {
  const sources = propagationSources(index, tenantId);
  if (sources.length === 0) return NO_SCOPE;
  return {
    sources,
    owners: sources.map((s) => s.tenantId),
    visibleOwners: sources.filter((s) => s.visible).map((s) => s.tenantId),
  };
}

/**
 * Both directions at once, from one snapshot read: what reaches this tenant
 * from above, and which tenants its own propagated content reaches below.
 */
export async function propagationFactsFor(tenantId: string | null | undefined): Promise<{ scope: InheritanceScope; targets: string[] }> {
  if (!tenantId) return { scope: NO_SCOPE, targets: [] };
  let index: HierarchyIndex;
  try { index = await getHierarchy(); } catch { return { scope: NO_SCOPE, targets: [] }; }
  return { scope: scopeFrom(index, tenantId), targets: index.children.has(tenantId) ? propagationTargets(index, tenantId) : [] };
}

/** How many tenants opted out of each of these items — the owner's list column. */
export async function optOutCountsFor(contentIds: Iterable<string>, contentType: ContentType = RULE_CONTENT): Promise<Map<string, number>> {
  const ids = [...new Set([...contentIds].filter(Boolean))];
  const out = new Map<string, number>();
  if (ids.length === 0) return out;
  const rows = await db.select({ contentId: tenantContentOptOuts.contentId, n: sql<number>`count(*)::int` })
    .from(tenantContentOptOuts)
    .where(and(eq(tenantContentOptOuts.contentType, contentType), inArray(tenantContentOptOuts.contentId, ids)))
    .groupBy(tenantContentOptOuts.contentId);
  for (const r of rows as Array<{ contentId: string; n: number }>) out.set(r.contentId, Number(r.n));
  return out;
}

/** `a, b, c` as bound parameters, for a raw `IN (…)` over tenant ids (a bound JS array is a tuple to drizzle, not a text[]). */
export const sqlInList = (values: readonly string[]) => sql.join(values.map((v) => sql`${v}`), sql`, `);

/** Names for tenant ids, one query. */
export async function tenantNames(ids: Iterable<string>): Promise<Map<string, string>> {
  const want = [...new Set([...ids].filter(Boolean))];
  const out = new Map<string, string>();
  if (want.length === 0) return out;
  const rows = await db.select({ id: tenants.id, name: tenants.name }).from(tenants).where(inArray(tenants.id, want));
  for (const r of rows as Array<{ id: string; name: string }>) out.set(r.id, r.name);
  return out;
}

// ── Opt-outs ─────────────────────────────────────────────────────────────────

export interface OptOut {
  contentId: string;
  optedOutBy: string | null;
  optedOutAt: string | null;
  reason: string | null;
}

/** This tenant's opt-outs of one content type, by content id. */
export async function optOutsOf(tenantId: string, contentType: ContentType): Promise<Map<string, OptOut>> {
  const rows = await db.select().from(tenantContentOptOuts)
    .where(and(eq(tenantContentOptOuts.tenantId, tenantId), eq(tenantContentOptOuts.contentType, contentType)));
  const out = new Map<string, OptOut>();
  for (const r of rows as any[]) {
    out.set(r.contentId, {
      contentId: r.contentId, optedOutBy: r.optedOutBy ?? null,
      optedOutAt: r.optedOutAt ? new Date(r.optedOutAt).toISOString() : null, reason: r.reason ?? null,
    });
  }
  return out;
}

/** Who opted out of one piece of content — the owner's view. */
export async function optOutsOfContent(contentType: ContentType, contentId: string): Promise<Array<OptOut & { tenantId: string }>> {
  const rows = await db.select().from(tenantContentOptOuts)
    .where(and(eq(tenantContentOptOuts.contentType, contentType), eq(tenantContentOptOuts.contentId, contentId)));
  return (rows as any[]).map((r) => ({
    tenantId: r.tenantId, contentId: r.contentId, optedOutBy: r.optedOutBy ?? null,
    optedOutAt: r.optedOutAt ? new Date(r.optedOutAt).toISOString() : null, reason: r.reason ?? null,
  }));
}

export async function recordOptOut(tenantId: string, contentType: ContentType, contentId: string, by: string | null, reason: string | null): Promise<void> {
  await db.insert(tenantContentOptOuts)
    .values({ tenantId, contentType, contentId, optedOutBy: by, reason, optedOutAt: new Date() } as any)
    .onConflictDoUpdate({
      target: [tenantContentOptOuts.tenantId, tenantContentOptOuts.contentType, tenantContentOptOuts.contentId],
      set: { optedOutBy: by, reason, optedOutAt: new Date() } as any,
    });
  notifyOptOutChanged(contentType, tenantId);
}

/** Returns whether a row was removed. */
export async function clearOptOut(tenantId: string, contentType: ContentType, contentId: string): Promise<boolean> {
  const rows = await db.delete(tenantContentOptOuts)
    .where(and(eq(tenantContentOptOuts.tenantId, tenantId), eq(tenantContentOptOuts.contentType, contentType), eq(tenantContentOptOuts.contentId, contentId)))
    .returning({ id: tenantContentOptOuts.contentId });
  if (rows.length > 0) notifyOptOutChanged(contentType, tenantId);
  return rows.length > 0;
}

// An engine that caches what a tenant is subject to (the suppression cache,
// the compiled parser buckets) drops that cache on THIS worker the moment an
// opt-out is written here; other workers pick the change up at their next
// refresh, as they do for the rule engine. The hierarchy's own invalidation
// (server/tenantHierarchy.ts onHierarchyInvalidated) is the other trigger.
const optOutListeners = new Set<(contentType: ContentType, tenantId: string) => void>();
export function onOptOutChanged(fn: (contentType: ContentType, tenantId: string) => void): () => void {
  optOutListeners.add(fn);
  return () => { optOutListeners.delete(fn); };
}
function notifyOptOutChanged(contentType: ContentType, tenantId: string): void {
  for (const fn of optOutListeners) {
    try { fn(contentType, tenantId); } catch (err: any) { log.warn(`opt-out listener failed: ${err?.message ?? String(err)}`); }
  }
}

/** Drop every tenant's opt-out of one piece of content (its delete route calls this). */
export async function clearOptOutsOfContent(contentType: ContentType, contentId: string): Promise<void> {
  await db.delete(tenantContentOptOuts)
    .where(and(eq(tenantContentOptOuts.contentType, contentType), eq(tenantContentOptOuts.contentId, contentId)));
}

// ── Inherited content of any type, as a child reads it ───────────────────────
//
// The four phase 2b types share this shape; the rule functions below it are
// the phase 2 originals, kept as they are because their gate pins them.

/** The columns every propagatable row carries. */
export interface PropagatableRow { id: string; tenantId: string | null; appliesToChildren?: boolean | null; childMayDisable?: boolean | null }

export interface InheritedRow<T extends PropagatableRow = PropagatableRow> {
  row: T;
  ownerTenantId: string;
  /** Whether the viewer may see it (lists, GET /:id). It is in force either way. */
  visible: boolean;
  /** The viewer's opt-out, when the owner allows one and the viewer recorded it. */
  optOut: OptOut | null;
}

/**
 * The propagated rows of `contentType` that reach `viewer` from above, loaded
 * by `load(owners)` (which must select rows with applies_to_children on and,
 * where the type has one, its enabled flag on). `subjectTo` keeps only the
 * rows in force for the viewer (an honoured opt-out drops one); `visibleOnly`
 * keeps only the rows the viewer may see.
 */
export async function inheritedRowsFor<T extends PropagatableRow>(
  viewer: string,
  contentType: ContentType,
  load: (owners: string[]) => Promise<T[]>,
  opts: { visibleOnly?: boolean; subjectTo?: boolean; scope?: InheritanceScope } = {},
): Promise<InheritedRow<T>[]> {
  const scope = opts.scope ?? await inheritanceScopeFor(viewer);
  const owners = opts.visibleOnly ? scope.visibleOwners : scope.owners;
  if (owners.length === 0) return [];
  const visible = new Set(scope.visibleOwners);
  const [rows, optOuts] = await Promise.all([load(owners), optOutsOf(viewer, contentType)]);
  const out: InheritedRow<T>[] = [];
  for (const row of rows) {
    if (!row.tenantId || !owners.includes(row.tenantId)) continue;   // the loader's job, checked again: never another tenant's row
    const optOut = row.childMayDisable ? (optOuts.get(row.id) ?? null) : null;
    if (opts.subjectTo && optOut) continue;
    out.push({ row, ownerTenantId: row.tenantId, visible: visible.has(row.tenantId), optOut });
  }
  return out;
}

/**
 * ONE inherited row by id, for the viewer — null when it does not reach this
 * tenant or the viewer may not see it. Behind GET /:id and the run/test
 * routes in a child, and behind the 403-or-404 answer for a child's write.
 */
export async function inheritedRowFor<T extends PropagatableRow>(
  viewer: string,
  contentType: ContentType,
  loadOne: (visibleOwners: string[]) => Promise<T | null | undefined>,
): Promise<{ item: InheritedRow<T>; ownerName: string | null } | null> {
  const scope = await inheritanceScopeFor(viewer);
  if (scope.visibleOwners.length === 0) return null;
  const row = await loadOne(scope.visibleOwners);
  if (!row || !row.tenantId || !scope.visibleOwners.includes(row.tenantId) || row.appliesToChildren !== true) return null;
  const [optOuts, names] = await Promise.all([optOutsOf(viewer, contentType), tenantNames([row.tenantId])]);
  const optOut = row.childMayDisable ? (optOuts.get(row.id) ?? null) : null;
  return { item: { row, ownerTenantId: row.tenantId, visible: true, optOut }, ownerName: names.get(row.tenantId) ?? null };
}

/** The fields an inherited row carries in a child's response, beside the row's own. */
export interface InheritedMarks {
  inherited: true;
  inheritedFrom: string;
  readOnly: true;
  optedOut: boolean;
  optedOutAt: string | null;
  optedOutBy: string | null;
  optOutReason: string | null;
}

/**
 * The shape an inherited row takes in a CHILD's response: presented under
 * the viewer's tenant id, with the owner's NAME beside it, and with every
 * field in `strip` (the owner's author columns) set to null. The owner's
 * tenant id never leaves.
 */
export function presentInherited<T extends PropagatableRow>(r: InheritedRow<T>, viewer: string, ownerName: string | null, strip: readonly string[] = ["createdBy"]): T & InheritedMarks {
  const out: any = { ...r.row, tenantId: viewer };
  for (const k of strip) if (k in out) out[k] = null;
  return {
    ...out,
    inherited: true,
    inheritedFrom: ownerName ?? "parent tenant",
    readOnly: true,
    optedOut: r.optOut !== null,
    optedOutAt: r.optOut?.optedOutAt ?? null,
    optedOutBy: r.optOut?.optedOutBy ?? null,
    optOutReason: r.optOut?.reason ?? null,
  };
}

/**
 * The 403 a child gets for a write to an inherited item it may see: it says
 * where to change it and whether the tenant may opt out instead. (A hidden
 * inherited item is the 404 it always was; the caller answers that.)
 */
export function answerInheritedReadOnly(res: any, contentType: ContentType, hit: { item: InheritedRow; ownerName: string | null }): void {
  const label = CONTENT_LABEL[contentType];
  res.status(403).json({
    error: `inherited_${label.code}_read_only`,
    message: `This ${label.noun} is inherited from ${hit.ownerName ?? "the parent tenant"} and can only be changed there.`
      + (hit.item.row.childMayDisable ? " Your tenant may opt out of it (POST …/opt-out)." : ""),
    inheritedFrom: hit.ownerName,
    childMayDisable: hit.item.row.childMayDisable === true,
  });
}

// ── The propagated rows of each type, for the counts ─────────────────────────

type PropagatedRef = { id: string; tenantId: string; childMayDisable: boolean };

/**
 * The ENABLED, propagated rows each owner holds, by content type. The
 * suppression table is the engine's own (raw SQL, created on first use), so a
 * database that has never run the engine answers "none" rather than failing
 * the overview.
 */
export const PROPAGATED_LOADERS: Record<ContentType, (owners: string[]) => Promise<PropagatedRef[]>> = {
  correlation_rule: async (owners) => (await db.select({ id: correlationRules.id, tenantId: correlationRules.tenantId, childMayDisable: correlationRules.childMayDisable })
    .from(correlationRules)
    .where(and(inArray(correlationRules.tenantId, owners), eq(correlationRules.appliesToChildren, true), eq(correlationRules.isEnabled, true)))) as PropagatedRef[],
  suppression_rule: async (owners) => {
    try {
      const r: any = await db.execute(sql`SELECT id, tenant_id AS "tenantId", child_may_disable AS "childMayDisable" FROM suppression_rules
        WHERE tenant_id IN (${sqlInList(owners)}) AND applies_to_children = true AND is_active = true AND (expires_at IS NULL OR expires_at > NOW())`);
      return ((r.rows ?? r) as any[]).map((x) => ({ id: String(x.id), tenantId: String(x.tenantId), childMayDisable: x.childMayDisable === true }));
    } catch { return []; }
  },
  saved_search: async (owners) => (await db.select({ id: savedSearches.id, tenantId: savedSearches.tenantId, childMayDisable: savedSearches.childMayDisable })
    .from(savedSearches)
    .where(and(inArray(savedSearches.tenantId, owners), eq(savedSearches.appliesToChildren, true), eq(savedSearches.isEnabled, true)))) as PropagatedRef[],
  soar_playbook: async (owners) => (await db.select({ id: soarPlaybooks.id, tenantId: soarPlaybooks.tenantId, childMayDisable: soarPlaybooks.childMayDisable })
    .from(soarPlaybooks)
    .where(and(inArray(soarPlaybooks.tenantId, owners), eq(soarPlaybooks.appliesToChildren, true), eq(soarPlaybooks.isEnabled, true)))) as PropagatedRef[],
  custom_parser: async (owners) => (await db.select({ id: customParsers.id, tenantId: customParsers.tenantId, childMayDisable: customParsers.childMayDisable })
    .from(customParsers)
    .where(and(inArray(customParsers.tenantId, owners), eq(customParsers.appliesToChildren, true), eq(customParsers.isEnabled, true)))) as PropagatedRef[],
};

// ── Inherited rules, as a child reads them ───────────────────────────────────

/** A correlation_rules row that reaches `viewer` from above. */
export interface InheritedRuleRow {
  row: any;
  ownerTenantId: string;
  /** Whether the viewer may see it (lists, GET /:id). It is evaluated either way. */
  visible: boolean;
  /** The viewer's opt-out, when the owner allows one and the viewer recorded it. */
  optOut: OptOut | null;
}

/**
 * The ENABLED, propagated rules that reach a tenant. `subjectTo` keeps only
 * the ones the engine evaluates for it (an honoured opt-out drops the rule);
 * `visibleOnly` keeps only the ones the tenant may see.
 */
export async function inheritedRulesFor(
  viewer: string,
  opts: { visibleOnly?: boolean; subjectTo?: boolean; scope?: InheritanceScope } = {},
): Promise<InheritedRuleRow[]> {
  const scope = opts.scope ?? await inheritanceScopeFor(viewer);
  const owners = opts.visibleOnly ? scope.visibleOwners : scope.owners;
  if (owners.length === 0) return [];
  const visible = new Set(scope.visibleOwners);
  const [rows, optOuts] = await Promise.all([
    db.select().from(correlationRules)
      .where(and(inArray(correlationRules.tenantId, owners), eq(correlationRules.appliesToChildren, true), eq(correlationRules.isEnabled, true))),
    optOutsOf(viewer, RULE_CONTENT),
  ]);
  const out: InheritedRuleRow[] = [];
  for (const row of rows as any[]) {
    // An opt-out is honoured only while the owner allows one for this rule.
    const optOut = row.childMayDisable ? (optOuts.get(row.id) ?? null) : null;
    if (opts.subjectTo && optOut) continue;
    out.push({ row, ownerTenantId: row.tenantId, visible: visible.has(row.tenantId), optOut });
  }
  return out;
}

/**
 * The shape an inherited rule takes in a CHILD's response. The owner's tenant
 * id and the author's user id are the parent's data and never leave; the row
 * is presented under the viewer's tenant with the owner's NAME beside it.
 */
export function presentInheritedRule(r: InheritedRuleRow, viewer: string, ownerName: string | null): any {
  const { tenantId: _owner, createdBy: _author, ...rest } = r.row;
  return {
    ...rest,
    tenantId: viewer,
    createdBy: null,
    inherited: true,
    inheritedFrom: ownerName ?? "parent tenant",
    readOnly: true,
    optedOut: r.optOut !== null,
    optedOutAt: r.optOut?.optedOutAt ?? null,
    optedOutBy: r.optOut?.optedOutBy ?? null,
    optOutReason: r.optOut?.reason ?? null,
  };
}

/**
 * ONE inherited rule by id, for the viewer — null when the rule does not reach
 * this tenant or the viewer may not see it. The read behind GET /:id, test and
 * backtest in a child, and behind the 403-or-404 answer for a child's write.
 */
export async function inheritedRuleFor(viewer: string, ruleId: string): Promise<{ rule: InheritedRuleRow; ownerName: string | null } | null> {
  const scope = await inheritanceScopeFor(viewer);
  if (scope.visibleOwners.length === 0) return null;
  const [row] = await db.select().from(correlationRules)
    .where(and(eq(correlationRules.id, ruleId), inArray(correlationRules.tenantId, scope.visibleOwners), eq(correlationRules.appliesToChildren, true)))
    .limit(1);
  if (!row) return null;
  const optOuts = await optOutsOf(viewer, RULE_CONTENT);
  const names = await tenantNames([row.tenantId]);
  const optOut = (row as any).childMayDisable ? (optOuts.get(row.id) ?? null) : null;
  return { rule: { row, ownerTenantId: row.tenantId, visible: true, optOut }, ownerName: names.get(row.tenantId) ?? null };
}

/**
 * The answer for a write to a rule the tenant does not own. An inherited rule
 * the tenant may see is a 403 that says where to change it; anything else —
 * including an inherited rule it may NOT see — is the 404 it always was.
 */
export async function answerRuleNotOwned(req: any, res: any, ruleId: string, payload: Record<string, unknown> = { error: "Rule not found" }): Promise<void> {
  const tenantId: string | null = req?.tenantId ?? req?.user?.tenantId ?? null;
  const hit = tenantId ? await inheritedRuleFor(tenantId, ruleId).catch(() => null) : null;
  if (hit) {
    res.status(403).json({
      error: "inherited_rule_read_only",
      message: `This rule is inherited from ${hit.ownerName ?? "the parent tenant"} and can only be changed there.`
        + (hit.rule.row.childMayDisable ? " Your tenant may opt out of it (POST …/opt-out)." : ""),
      inheritedFrom: hit.ownerName,
      childMayDisable: hit.rule.row.childMayDisable === true,
    });
    return;
  }
  res.status(404).json(payload);
}

/** The rule ids a tenant is SUBJECT to from above (enabled, propagated, not opted out). */
export async function inheritedRuleIdsFor(viewer: string): Promise<Set<string>> {
  return new Set((await inheritedRulesFor(viewer, { subjectTo: true })).map((r) => r.row.id));
}

// ── The engine's plan ────────────────────────────────────────────────────────

export interface PropagationPlan {
  /** The tenants content owned by `owner` reaches. */
  targetsOf(owner: string): readonly string[];
  /** rule id → the tenants that opted out of it (honoured only where the owner allows). */
  optOuts: ReadonlyMap<string, ReadonlySet<string>>;
}

const NO_TARGETS: readonly string[] = Object.freeze([]);

/**
 * What the engine needs on a refresh, in two reads: the hierarchy snapshot
 * (usually already in memory) and every rule opt-out. Null when the hierarchy
 * cannot be read — the engine then propagates nothing (fail closed), and says
 * so once.
 */
export async function loadPropagationPlan(contentType: ContentType = RULE_CONTENT): Promise<PropagationPlan | null> {
  let index: HierarchyIndex;
  try { index = await getHierarchy(); } catch (err: any) {
    log.warn(`tenant hierarchy unreadable — no ${CONTENT_LABEL[contentType].noun} propagates to a child tenant this refresh: ${err?.message ?? String(err)}`);
    return null;
  }
  const optOuts = new Map<string, Set<string>>();
  if (index.links.size > 0) {
    const rows = await db.select({ tenantId: tenantContentOptOuts.tenantId, contentId: tenantContentOptOuts.contentId })
      .from(tenantContentOptOuts).where(eq(tenantContentOptOuts.contentType, contentType));
    for (const r of rows as Array<{ tenantId: string; contentId: string }>) {
      const set = optOuts.get(r.contentId);
      if (set) set.add(r.tenantId); else optOuts.set(r.contentId, new Set([r.tenantId]));
    }
  }
  const cache = new Map<string, readonly string[]>();
  return {
    targetsOf(owner: string) {
      if (!index.children.has(owner)) return NO_TARGETS;
      let t = cache.get(owner);
      if (!t) { t = Object.freeze(propagationTargets(index, owner)); cache.set(owner, t); }
      return t;
    },
    optOuts,
  };
}

/**
 * The tenants one rule applies to BESIDES its owner, as a Set the matcher can
 * test per event, or undefined when there are none. Computed once per refresh,
 * never per event.
 */
export function childTenantsOf(
  rule: { id: string; tenantId: string; appliesToChildren?: boolean | null; childMayDisable?: boolean | null },
  plan: PropagationPlan | null,
): ReadonlySet<string> | undefined {
  if (!plan || !rule.appliesToChildren || !rule.tenantId) return undefined;
  const targets = plan.targetsOf(rule.tenantId);
  if (targets.length === 0) return undefined;
  const out = rule.childMayDisable ? plan.optOuts.get(rule.id) : undefined;
  const set = new Set<string>();
  for (const t of targets) if (!out || !out.has(t)) set.add(t);
  return set.size > 0 ? set : undefined;
}

// ── The overview's counts ────────────────────────────────────────────────────

export interface PropagationCounts {
  rulesPropagated: number; rulesInherited: number; rulesOptedOut: number;
  types: Record<PropagatedContentKind, PropagationTypeCounts>;
}

const KIND_OF: Record<ContentType, PropagatedContentKind> = {
  correlation_rule: "rules", suppression_rule: "suppressions", saved_search: "savedSearches", soar_playbook: "playbooks", custom_parser: "parsers",
};

export function emptyPropagationCounts(): PropagationCounts {
  const types = Object.fromEntries(PROPAGATED_CONTENT_KINDS.map((k) => [k, { propagated: 0, inherited: 0, optedOut: 0 }])) as Record<PropagatedContentKind, PropagationTypeCounts>;
  return { rulesPropagated: 0, rulesInherited: 0, rulesOptedOut: 0, types };
}

/**
 * Per tenant and per content type: how many enabled items it propagates, how
 * many it inherits, and how many of those it has opted out of. Bounded reads
 * for the whole view, whatever its size: one per type for the propagated
 * rows, one for every opt-out of the tenants in view.
 */
export async function propagationCountsFor(index: HierarchyIndex, tenantIds: readonly string[]): Promise<Map<string, PropagationCounts>> {
  const out = new Map<string, PropagationCounts>();
  if (tenantIds.length === 0) return out;
  const sourcesOf = new Map<string, string[]>();
  const ownersWanted = new Set<string>();
  for (const id of tenantIds) {
    const srcs = propagationSources(index, id).map((s) => s.tenantId);
    sourcesOf.set(id, srcs);
    for (const s of srcs) ownersWanted.add(s);
    if ((index.children.get(id) ?? []).length > 0) ownersWanted.add(id);
  }
  const owners = [...ownersWanted];
  const byType = new Map<ContentType, Map<string, PropagatedRef[]>>();
  for (const t of CONTENT_TYPES) {
    const byOwner = new Map<string, PropagatedRef[]>();
    const rows = owners.length === 0 ? [] : await PROPAGATED_LOADERS[t](owners);
    for (const r of rows) {
      const entry = { id: r.id, tenantId: r.tenantId, childMayDisable: r.childMayDisable === true };
      const list = byOwner.get(r.tenantId);
      if (list) list.push(entry); else byOwner.set(r.tenantId, [entry]);
    }
    byType.set(t, byOwner);
  }
  const any = [...byType.values()].some((m) => m.size > 0);
  const optRows: any[] = !any ? [] : await db.select({ tenantId: tenantContentOptOuts.tenantId, contentType: tenantContentOptOuts.contentType, contentId: tenantContentOptOuts.contentId })
    .from(tenantContentOptOuts).where(inArray(tenantContentOptOuts.tenantId, [...tenantIds]));
  const optedByTenant = new Map<string, Set<string>>();   // tenant → "type:id"
  for (const r of optRows) {
    const key = `${r.contentType}:${r.contentId}`;
    const set = optedByTenant.get(r.tenantId);
    if (set) set.add(key); else optedByTenant.set(r.tenantId, new Set([key]));
  }
  for (const id of tenantIds) {
    const counts = emptyPropagationCounts();
    const mine = optedByTenant.get(id);
    for (const t of CONTENT_TYPES) {
      const byOwner = byType.get(t)!;
      let inherited = 0, optedOut = 0;
      for (const owner of sourcesOf.get(id) ?? []) {
        for (const item of byOwner.get(owner) ?? []) {
          inherited++;
          if (item.childMayDisable && mine?.has(`${t}:${item.id}`)) optedOut++;
        }
      }
      counts.types[KIND_OF[t]] = { propagated: (byOwner.get(id) ?? []).length, inherited, optedOut };
    }
    counts.rulesPropagated = counts.types.rules.propagated;
    counts.rulesInherited = counts.types.rules.inherited;
    counts.rulesOptedOut = counts.types.rules.optedOut;
    out.set(id, counts);
  }
  return out;
}

/**
 * One tenant's place in the hierarchy as a page needs it: how many tenants
 * its propagated content reaches, whether what it inherits is visible to it,
 * and the per-type counts. GET /api/tenant-hierarchy/propagation answers
 * with it; the lists that are objects carry it as `scope`.
 */
export interface PropagationScope {
  tenantId: string;
  descendants: number;
  /** Whether every link on the path from at least one source allows this tenant to see what it inherits. */
  inheritedVisible: boolean;
  types: Record<PropagatedContentKind, PropagationTypeCounts>;
}

export async function propagationScopeFor(tenantId: string): Promise<PropagationScope> {
  const empty: PropagationScope = { tenantId, descendants: 0, inheritedVisible: false, types: emptyPropagationCounts().types };
  let index: HierarchyIndex;
  try { index = await getHierarchy(); } catch { return empty; }
  const scope = scopeFrom(index, tenantId);
  const counts = (await propagationCountsFor(index, [tenantId])).get(tenantId) ?? emptyPropagationCounts();
  return {
    tenantId,
    descendants: index.children.has(tenantId) ? propagationTargets(index, tenantId).length : 0,
    inheritedVisible: scope.visibleOwners.length > 0,
    types: counts.types,
  };
}

/** The SQL predicate "rules this tenant is subject to from above" — for counts and coverage, by id. */
export function inheritedIdsPredicate(ids: ReadonlySet<string>): ReturnType<typeof sql> | null {
  if (ids.size === 0) return null;
  return sql`${correlationRules.id} IN (${sql.join([...ids].map((id) => sql`${id}`), sql`, `)})`;
}

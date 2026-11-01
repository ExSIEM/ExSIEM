/**
 * Alert Suppression Rules
 * Prevents known-false-positive patterns from generating alerts.
 * Similar to Splunk's saved searches with suppression or QRadar's tuning.
 *
 * Storage: uses a dedicated suppression_rules table created inline with raw SQL,
 * so no migration is needed. Rules are cached in memory and reloaded every 60s.
 *
 * #StumpIndustriesLLC;)
 */

import { regexTest } from "./lib/regexPrefilter";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { randomUUID } from "crypto";
import { isSafeRegex } from "./customParserEngine";
import { SUPPRESSION_CONTENT, clearOptOutsOfContent, inheritanceScopeFor, onOptOutChanged, optOutsOf, sqlInList } from "./inheritedContent";
import { onHierarchyInvalidated } from "./tenantHierarchy";

const log = createChildLogger("suppression-engine");

// ── Types ─────────────────────────────────────────────────────────────────────

// Operators the suppression matcher understands. The string ops are case-
// insensitive (values are pre-lowercased at load). Kept in camelCase to stay
// backward-compatible with already-stored rules ("startsWith"). Any operator not
// in this set fails closed (never matches → never suppresses) in matchCondition.
export type SuppressionOperator =
  | "equals" | "notEquals"
  | "contains" | "notContains"
  | "startsWith" | "endsWith"
  | "regex"
  | "in" | "notIn"
  | "exists" | "notExists"
  | "gt" | "lt" | "gte" | "lte";

/**
 * The ONLY fields a suppression rule can match on, and the canonical alert shape
 * the matcher is handed.
 *
 * This set exists because `notExists` is the one operator that returns TRUE for a
 * field that is not there — every other operator fails toward alerting. A rule
 * whose field is outside this set is therefore not merely inert: the field is
 * *always* absent, so `{field: "severity", operator: "notExists"}` matches every
 * alert and silences the tenant's alerting completely, with a single condition and
 * no error anywhere. "severity" is a real alert attribute, just not one the
 * matcher is given, and the rule-builder's field control accepts free text — so
 * this is a plausible thing for an operator to type, not only a typo.
 *
 * Keep in step with SUPPRESSION_FIELDS in client/src/lib/ruleBuilderOptions.ts.
 */
export const SUPPRESSION_ALERT_FIELDS = [
  "message", "sourceIp", "destinationIp", "category", "source", "level",
  "user", "port", "protocol", "action", "threatScore",
] as const;

const SUPPRESSION_FIELD_SET: ReadonlySet<string> = new Set(SUPPRESSION_ALERT_FIELDS);

/** True when a suppression rule may match on this field name. */
export function isSuppressionField(field: string): boolean {
  return SUPPRESSION_FIELD_SET.has(field);
}

/**
 * Project a trigger log onto the canonical alert shape. Both call sites
 * (realtimePipeline's createAlertFromRule and detectionCoverage's test harness)
 * build from this, so the harness cannot drift from what production matches —
 * they previously hand-duplicated the same eleven-key literal, kept in step only
 * by a comment.
 */
export function buildSuppressionAlert(src: Record<string, any> | null | undefined): Record<string, any> {
  const out: Record<string, any> = {};
  for (const f of SUPPRESSION_ALERT_FIELDS) out[f] = (src as any)?.[f] ?? undefined;
  return out;
}

export interface SuppressionCondition {
  field: string;    // e.g. "sourceIp", "message", "category"
  operator: SuppressionOperator;
  value: string;
  // Pre-compiled at rule load. `_lowerValue` skips a redundant per-alert
  // toLowerCase() inside the contains/startsWith hot path (the rule value
  // doesn't change between alerts). `_regex` removes per-alert RegExp
  // construction — a malformed regex now fails-loud at load time instead
  // of silently no-matching for every subsequent alert.
  _lowerValue?: string;
  _regex?: RegExp | null;
}

export interface SuppressionRule {
  id: string;
  name: string;
  description: string;
  /** The OWNER's tenant — for an inherited rule, the parent that wrote it (never shown to a child; see inheritedSuppressionRules.ts). */
  tenantId: string;
  conditions: SuppressionCondition[];
  suppressDurationMinutes: number; // 0 = permanent
  reason: string;
  createdBy: string;
  hitCount: number;
  lastHitAt?: Date;
  expiresAt?: Date;   // undefined = no expiry
  isActive: boolean;
  createdAt: Date;
  // Policy propagation (tenant hierarchy, phase 2b): in force for every tenant
  // below the owner whose link path has propagation on at every link, from this
  // one row; a child may opt out only where childMayDisable is set.
  appliesToChildren: boolean;
  childMayDisable: boolean;
  /** Set on the entries of a CHILD's effective set that come from an ancestor. */
  inherited?: boolean;
}

// ── In-memory cache ───────────────────────────────────────────────────────────

interface CacheEntry {
  rules: SuppressionRule[];
  loadedAt: number;
}

const ruleCache = new Map<string, CacheEntry>();
const CACHE_TTL_MS = 60_000; // 60 seconds

// ── DB table bootstrap ────────────────────────────────────────────────────────

const SETTINGS_TABLE_ENSURE = `
  CREATE TABLE IF NOT EXISTS suppression_rules (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    conditions  JSONB NOT NULL DEFAULT '[]',
    suppress_duration_minutes INTEGER NOT NULL DEFAULT 0,
    reason      TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL DEFAULT 'system',
    hit_count   INTEGER NOT NULL DEFAULT 0,
    last_hit_at TIMESTAMPTZ,
    expires_at  TIMESTAMPTZ,
    is_active   BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE INDEX IF NOT EXISTS idx_suppression_rules_tenant ON suppression_rules(tenant_id);
  ALTER TABLE suppression_rules ADD COLUMN IF NOT EXISTS applies_to_children BOOLEAN NOT NULL DEFAULT false;
  ALTER TABLE suppression_rules ADD COLUMN IF NOT EXISTS child_may_disable BOOLEAN NOT NULL DEFAULT false;
`;

let tableEnsured = false;

async function ensureTable(): Promise<void> {
  if (tableEnsured) return;
  try {
    await db.execute(sql.raw(SETTINGS_TABLE_ENSURE));
    tableEnsured = true;
  } catch (err: any) {
    log.warn(`Could not ensure suppression_rules table: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

// ── Core matching logic ───────────────────────────────────────────────────────

// Pre-compile a condition's lookup values once at rule load. Called by
// getSuppressionRules; idempotent and tolerant of malformed regex (sets
// _regex to null so the matcher knows to skip rather than re-throwing
// every alert).
function compileCondition(cond: SuppressionCondition): SuppressionCondition {
  if (
    cond.operator === "contains" || cond.operator === "notContains" ||
    cond.operator === "startsWith" || cond.operator === "endsWith"
  ) {
    // String(), not .toLowerCase() directly: `conditions` is jsonb, so a rule
    // authored with a numeric or boolean value (perfectly valid JSON) reaches
    // here as a number/boolean and `.toLowerCase` is not a function. That threw
    // inside getSuppressionRules' map, which catches and returns [] — silently
    // disabling EVERY suppression rule for the tenant because one rule used a
    // non-string value.
    cond._lowerValue = String(cond.value ?? "").toLowerCase();
  } else if (cond.operator === "regex") {
    // Reject ReDoS-prone patterns before compiling — this regex runs against
    // every alert's fields on the ingest path, so catastrophic backtracking
    // (e.g. "(a+)+$") would stall suppression for the whole tenant.
    if (!cond.value || String(cond.value).trim() === "") {
      // An empty/whitespace pattern compiles to /(?:)/ which matches EVERY alert —
      // the same blind-all over-suppression footgun as an empty `contains`. Disable
      // it (null = never matches) so a degenerate rule can't silence alerting.
      cond._regex = null;
    } else if (!isSafeRegex(cond.value)) {
      log.warn(`Suppression rule regex "${cond.value}" rejected (unsafe/ReDoS-prone) — rule disabled`);
      cond._regex = null;
    } else {
      try { cond._regex = new RegExp(cond.value, "i"); }
      catch (err: any) {
        log.warn(`Suppression rule has malformed regex "${cond.value}" — rule disabled: ${err?.message ?? String(err)}`);
        cond._regex = null;
      }
    }
  }
  return cond;
}

function matchCondition(
  alert: Record<string, any>,
  cond: SuppressionCondition
): boolean {
  const raw = alert[cond.field];
  // Presence ops are evaluated BEFORE the null-guard: "notExists" must be able to
  // return true when the field is absent. "" counts as absent (a blank field is
  // effectively unset for alert-shaping purposes).
  if (cond.operator === "exists")    return raw !== undefined && raw !== null && raw !== "";
  if (cond.operator === "notExists") {
    // Fail CLOSED on a field the alert shape cannot carry. `notExists` is the only
    // operator that returns true for an absent field, so on an unknown field it is
    // unconditionally true and a one-condition rule blanket-suppresses the tenant.
    // A field that IS part of the shape and happens to be empty is the legitimate
    // case and still matches. This is the same "fail toward alerting" rule the
    // empty-needle and unsafe-regex guards below follow.
    if (!isSuppressionField(cond.field)) return false;
    return raw === undefined || raw === null || raw === "";
  }
  if (raw === undefined || raw === null) return false;
  const val = String(raw);
  // Lazily compute + cache the lowercased needle if a caller bypassed
  // compileCondition, so the ingest hot path never re-lowercases per alert.
  const needle = () => cond._lowerValue ?? (cond._lowerValue = String(cond.value ?? "").toLowerCase());
  // Split a comma list once for in/notIn (whitespace-trimmed, lowercased, empties dropped).
  const list = () => String(cond.value ?? "").split(",").map(v => v.trim().toLowerCase()).filter(Boolean);
  switch (cond.operator) {
    // Compare STRING to STRING. `val` is String(raw), but cond.value comes from
    // jsonb and may be a number or boolean — comparing across types made
    // `equals` never fire and, far worse, made `notEquals` fire on the very
    // value it was meant to exempt: a rule "suppress unless threatScore equals
    // 5" evaluated `"5" !== 5` → true and suppressed the threatScore-5 alerts
    // too, i.e. blanket over-suppression that silently drops real detections
    // with no trace. Measured before the fix: notEquals 5 vs threatScore=5 →
    // suppressed; equals 5 vs threatScore=5 → not suppressed. Both inverted.
    // A null/undefined condition value is degenerate → never match, matching
    // the "fail toward alerting" rule the string operators below follow.
    case "equals":     return cond.value == null ? false : val === String(cond.value);
    case "notEquals":  return cond.value == null ? false : val !== String(cond.value);
    // Every string op treats a degenerate EMPTY value as "never match": an empty
    // needle makes includes("")/startsWith("")/endsWith("") true for EVERY alert
    // — a blind-all over-suppression footgun that would silence the tenant's
    // alerting. The negated ops fail the same way (empty → never match, so they
    // can't blanket-suppress either). This is the "fail toward alerting" rule.
    case "contains":    { const n = needle(); return n === "" ? false : val.toLowerCase().includes(n); }
    case "notContains": { const n = needle(); return n === "" ? false : !val.toLowerCase().includes(n); }
    case "startsWith":  { const n = needle(); return n === "" ? false : val.toLowerCase().startsWith(n); }
    case "endsWith":    { const n = needle(); return n === "" ? false : val.toLowerCase().endsWith(n); }
    case "regex": {
      if (cond._regex === undefined) compileCondition(cond); // compile + cache once
      // Prefilter + 4 KB slice like realtimePipeline: a gate-permitted degree-2
      // shape (.*a.*b) on a 16 KB message was 11 s of main-thread time.
      return cond._regex ? regexTest(cond._regex, val.slice(0, 4096)) : false;    // null = unsafe/malformed → never matches
    }
    case "in":    { const l = list(); return l.length ? l.includes(val.toLowerCase()) : false; }
    case "notIn": { const l = list(); return l.length ? !l.includes(val.toLowerCase()) : false; } // empty list → never match
    // Numeric comparisons: an absent/non-numeric side is NaN → no match (never
    // suppress on an uncomparable value), matching the correlation engine.
    case "gt":  { const a = Number(raw), b = Number(cond.value); return !isNaN(a) && !isNaN(b) && a > b; }
    case "lt":  { const a = Number(raw), b = Number(cond.value); return !isNaN(a) && !isNaN(b) && a < b; }
    case "gte": { const a = Number(raw), b = Number(cond.value); return !isNaN(a) && !isNaN(b) && a >= b; }
    case "lte": { const a = Number(raw), b = Number(cond.value); return !isNaN(a) && !isNaN(b) && a <= b; }
    default: return false;
  }
}

/**
 * Check if an alert should be suppressed.
 * Returns the first matching active rule, or { suppressed: false }.
 */
export function shouldSuppress(
  alert: { sourceIp?: string; message?: string; category?: string; [key: string]: any },
  suppressionRules: SuppressionRule[]
): { suppressed: boolean; rule?: SuppressionRule } {
  const now = new Date();
  for (const rule of suppressionRules) {
    if (!rule.isActive) continue;
    if (rule.expiresAt && rule.expiresAt < now) continue;
    // A rule with zero conditions would make .every() return true and suppress
    // EVERY alert for the tenant — skip it rather than blind their alerting.
    if (!rule.conditions?.length) continue;
    // AND logic — every condition must match
    const allMatch = rule.conditions.every(cond => matchCondition(alert, cond));
    if (allMatch) return { suppressed: true, rule };
  }
  return { suppressed: false };
}

// ── DB CRUD ───────────────────────────────────────────────────────────────────

const SELECT_COLUMNS = sql`id, tenant_id, name, description, conditions, suppress_duration_minutes,
             reason, created_by, hit_count, last_hit_at, expires_at, is_active, created_at,
             applies_to_children, child_may_disable`;

/** One stored row → the compiled rule the matcher runs. */
export function rowToSuppressionRule(r: any): SuppressionRule {
  return {
    id: r.id,
    tenantId: r.tenant_id,
    name: r.name,
    description: r.description ?? "",
    conditions: (Array.isArray(r.conditions) ? r.conditions : JSON.parse(r.conditions ?? "[]"))
      .map((c: SuppressionCondition) => compileCondition(c)),
    suppressDurationMinutes: r.suppress_duration_minutes ?? 0,
    reason: r.reason ?? "",
    createdBy: r.created_by ?? "system",
    hitCount: r.hit_count ?? 0,
    lastHitAt: r.last_hit_at ? new Date(r.last_hit_at) : undefined,
    expiresAt: r.expires_at ? new Date(r.expires_at) : undefined,
    isActive: r.is_active ?? true,
    createdAt: new Date(r.created_at),
    appliesToChildren: r.applies_to_children === true,
    childMayDisable: r.child_may_disable === true,
  };
}

/**
 * The ACTIVE, propagated rules of the tenants above `tenantId` that reach it
 * through links with propagation on, minus the ones it opted out of where the
 * owner allows that. Each carries the OWNER's tenant id and `inherited: true`;
 * the hit counter lands on the owner's row. Fails closed: an unreadable
 * hierarchy or table is "nothing inherited".
 */
export async function inheritedSuppressionRulesFor(tenantId: string): Promise<SuppressionRule[]> {
  const scope = await inheritanceScopeFor(tenantId);
  if (scope.owners.length === 0) return [];
  const [result, optOuts] = await Promise.all([
    db.execute(sql`
      SELECT ${SELECT_COLUMNS}
        FROM suppression_rules
       WHERE tenant_id IN (${sqlInList(scope.owners)}) AND applies_to_children = true AND is_active = true
       ORDER BY created_at DESC
    `),
    optOutsOf(tenantId, SUPPRESSION_CONTENT),
  ]);
  const rows: any[] = (result as any).rows ?? (result as any) ?? [];
  const out: SuppressionRule[] = [];
  for (const r of rows) {
    const rule = rowToSuppressionRule(r);
    // An opt-out is honoured only while the owner allows one for this rule.
    if (rule.childMayDisable && optOuts.has(rule.id)) continue;
    rule.inherited = true;
    out.push(rule);
  }
  return out;
}

/**
 * The EFFECTIVE suppression set of a tenant: its own rules, then the ones it
 * inherits from above (phase 2b). This is what the pipeline and the rule test
 * harness consult; the list route presents it (server/inheritedSuppressionRules.ts).
 */
export async function getSuppressionRules(tenantId: string): Promise<SuppressionRule[]> {
  await ensureTable();

  const cached = ruleCache.get(tenantId);
  if (cached && Date.now() - cached.loadedAt < CACHE_TTL_MS) {
    return cached.rules;
  }

  try {
    const result = await db.execute(sql`
      SELECT ${SELECT_COLUMNS}
        FROM suppression_rules
       WHERE tenant_id = ${tenantId}
       ORDER BY created_at DESC
    `);

    const rows: any[] = (result as any).rows ?? (result as any) ?? [];
    const own: SuppressionRule[] = rows.map(rowToSuppressionRule);
    let inherited: SuppressionRule[] = [];
    try { inherited = await inheritedSuppressionRulesFor(tenantId); }
    catch (err: any) { log.warn(`Inherited suppression rules unavailable for tenant ${tenantId} this refresh: ${err?.message ?? String(err)}`); }
    const rules = own.concat(inherited);

    ruleCache.set(tenantId, { rules, loadedAt: Date.now() });
    return rules;
  } catch (err: any) {
    log.warn(`Failed to load suppression rules for tenant ${tenantId}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return [];
  }
}

/**
 * Drop every tenant's cached set on this worker. A rule write anywhere in the
 * estate can change a child's effective set (the owner's cache alone would
 * leave the children on the old set for up to CACHE_TTL_MS), and so can a
 * hierarchy change or an opt-out — both are wired below. Other workers pick
 * the change up when their 60 s entry expires.
 */
export function invalidateSuppressionCache(): void {
  ruleCache.clear();
}
onHierarchyInvalidated(invalidateSuppressionCache);
onOptOutChanged((contentType) => { if (contentType === SUPPRESSION_CONTENT) invalidateSuppressionCache(); });

export async function createSuppressionRule(
  rule: Omit<SuppressionRule, "id" | "hitCount" | "lastHitAt" | "createdAt">
): Promise<SuppressionRule> {
  await ensureTable();

  const id = randomUUID();
  // Honor an explicitly-provided rule expiry; only fall back to the
  // duration-derived value when the caller didn't set one. The caller's
  // expiresAt used to be dropped entirely — a temporary suppression created with
  // only `expiresAt` (no suppressDurationMinutes) got expires_at=NULL and became
  // PERMANENT, silently suppressing real alerts forever past its intended lapse.
  const derivedExpiry = rule.suppressDurationMinutes > 0
    ? new Date(Date.now() + rule.suppressDurationMinutes * 60_000)
    : null;
  let expiresAt = derivedExpiry;
  if (rule.expiresAt) {
    const d = new Date(rule.expiresAt as any);
    if (!isNaN(d.getTime())) expiresAt = d;
  }

  await db.execute(sql`
    INSERT INTO suppression_rules
      (id, tenant_id, name, description, conditions, suppress_duration_minutes,
       reason, created_by, hit_count, expires_at, is_active, applies_to_children, child_may_disable)
    VALUES
      (${id}, ${rule.tenantId}, ${rule.name}, ${rule.description ?? ""},
       ${JSON.stringify(rule.conditions)}::jsonb,
       ${rule.suppressDurationMinutes ?? 0},
       ${rule.reason}, ${rule.createdBy}, 0,
       ${expiresAt ? expiresAt.toISOString() : null},
       ${rule.isActive ?? true},
       ${rule.appliesToChildren === true}, ${rule.appliesToChildren === true && rule.childMayDisable === true})
  `);

  // Invalidate cache — every tenant's: a propagated rule is in the children's sets too.
  invalidateSuppressionCache();

  const created: SuppressionRule = {
    ...rule,
    id,
    hitCount: 0,
    expiresAt: expiresAt ?? undefined,
    createdAt: new Date(),
    appliesToChildren: rule.appliesToChildren === true,
    childMayDisable: rule.appliesToChildren === true && rule.childMayDisable === true,
  };
  log.info("Suppression rule created", { id, tenantId: rule.tenantId, name: rule.name });
  return created;
}

/** Returns whether a row of THIS tenant was removed (its children's opt-outs go with it). */
export async function deleteSuppressionRule(id: string, tenantId: string): Promise<boolean> {
  await ensureTable();
  const result = await db.execute(sql`
    DELETE FROM suppression_rules WHERE id = ${id} AND tenant_id = ${tenantId} RETURNING id
  `);
  const rows: any[] = (result as any).rows ?? (result as any) ?? [];
  invalidateSuppressionCache();
  if (rows.length === 0) return false;
  await clearOptOutsOfContent(SUPPRESSION_CONTENT, id).catch((err: any) => log.warn(`opt-outs of deleted suppression rule ${id} not cleared: ${err?.message ?? String(err)}`));
  log.info("Suppression rule deleted", { id, tenantId });
  return true;
}

export interface SuppressionRulePatch {
  /** A new expiry, or null for "never expires"; undefined leaves it alone. */
  expiresAt?: Date | null;
  isActive?: boolean;
  name?: string;
  description?: string;
  reason?: string;
  /** Policy propagation (phase 2b): the two switches an owner sets. */
  appliesToChildren?: boolean;
  childMayDisable?: boolean;
}

/**
 * Change a rule's expiry, active flag or text without recreating it. A rule
 * could only be created and deleted before, so an expiry could not be extended
 * or shortened, and "stop this for now" meant destroying the rule and its hit
 * history. Returns the updated rule, or null when no such rule exists for the
 * tenant. Invalidates the tenant's cache: expiresAt and isActive both take
 * part in matching.
 */
export async function updateSuppressionRule(id: string, tenantId: string, patch: SuppressionRulePatch): Promise<SuppressionRule | null> {
  await ensureTable();
  const sets: ReturnType<typeof sql>[] = [];
  if (patch.expiresAt !== undefined) sets.push(sql`expires_at = ${patch.expiresAt ? patch.expiresAt.toISOString() : null}`);
  if (patch.isActive !== undefined) sets.push(sql`is_active = ${patch.isActive}`);
  if (patch.name !== undefined) sets.push(sql`name = ${patch.name}`);
  if (patch.description !== undefined) sets.push(sql`description = ${patch.description}`);
  if (patch.reason !== undefined) sets.push(sql`reason = ${patch.reason}`);
  if (patch.appliesToChildren !== undefined) sets.push(sql`applies_to_children = ${patch.appliesToChildren}`);
  if (patch.childMayDisable !== undefined) sets.push(sql`child_may_disable = ${patch.childMayDisable}`);
  // Only the tenant's OWN row: an inherited rule in its effective set is the owner's to change.
  if (sets.length === 0) return (await getSuppressionRules(tenantId)).find((r) => r.id === id && !r.inherited) ?? null;
  const result = await db.execute(sql`
    UPDATE suppression_rules SET ${sql.join(sets, sql`, `)}
     WHERE id = ${id} AND tenant_id = ${tenantId}
    RETURNING id`);
  const rows: any[] = (result as any).rows ?? (result as any) ?? [];
  invalidateSuppressionCache();
  if (rows.length === 0) return null;
  log.info("Suppression rule updated", { id, tenantId, changes: Object.keys(patch) });
  return (await getSuppressionRules(tenantId)).find((r) => r.id === id && !r.inherited) ?? null;
}

/**
 * Count a RULE-level suppression hit (POST /correlation-rules/:id/suppress
 * stores suppressedUntil in rule_logic). The pipeline used to log the skip and
 * count nothing, unlike recordSuppressionHit above, so a snoozed rule's cost —
 * how many alerts it swallowed — was unknowable. Kept in rule_logic beside the
 * suppression itself (suppressedHits, lastSuppressedAt). Fire-and-forget.
 */
export function recordRuleSuppressionHit(ruleId: string, tenantId: string): void {
  db.execute(sql`
    UPDATE correlation_rules
       SET rule_logic = COALESCE(rule_logic, '{}'::jsonb)
                     || jsonb_build_object(
                          'suppressedHits', COALESCE((rule_logic->>'suppressedHits')::int, 0) + 1,
                          'lastSuppressedAt', to_char(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
     WHERE id = ${ruleId} AND tenant_id = ${tenantId}
  `).catch((err: unknown) => log.warn(`Failed to record rule-level suppression hit: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack }));
}

/** Increment hit counter — fire-and-forget */
export function recordSuppressionHit(id: string, tenantId: string): void {
  db.execute(sql`
    UPDATE suppression_rules
       SET hit_count = hit_count + 1, last_hit_at = NOW()
     WHERE id = ${id} AND tenant_id = ${tenantId}
  `).catch((err: unknown) => log.warn(`Failed to record suppression hit: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack }));
  // Deliberately do NOT invalidate ruleCache here. This fires for every suppressed
  // alert (realtimePipeline dispatch), but it only bumps hit_count / last_hit_at —
  // neither participates in matching (conditions/expiresAt/isActive do). Invalidating
  // forced getSuppressionRules to re-query all rules from the DB on the very next alert,
  // so during a suppression storm — exactly when the 60s cache matters most — the cache
  // was blown away per-alert on the ingest hot path. The rule set only changes via
  // create/update/delete, which already invalidate; hit_count staleness in a cached
  // read is bounded by CACHE_TTL_MS and the DB remains the source of truth.
}

/**
 * Suggest a suppression rule based on FP history for an alert.
 * Looks at the alert's category and suggests conditions based on FP patterns.
 */
export async function suggestSuppressionRule(
  alertId: string,
  tenantId: string
): Promise<Partial<SuppressionRule>> {
  try {
    await ensureTable();

    // The runtime alert-suppression check (realtimePipeline shouldSuppress) matches
    // against the TRIGGER LOG's fields — it builds alertData.category from
    // triggerLog.category, NOT the alert row. A correlation alert's own category column
    // is the synthetic 'other' (createAlertFromRule hard-codes it), so a suggestion
    // keyed on alerts.category could NEVER match at runtime — the suggested rule was
    // dead. Derive the category from the alert's representative SOURCE LOG (the same
    // taxonomy the runtime sees) so the proposed rule actually suppresses.
    const result = await db.execute(sql`
      SELECT a.category AS alert_category, sl.category AS log_category
        FROM alerts a
        LEFT JOIN security_logs sl ON sl.id = a.source_log_ids[1] AND sl.tenant_id = a.tenant_id
       WHERE a.id = ${alertId} AND a.tenant_id = ${tenantId}
       LIMIT 1
    `);
    const rows: any[] = (result as any).rows ?? (result as any) ?? [];
    const alert = rows[0];
    if (!alert) return {};

    // Prefer the trigger log's category; fall back to the alert's own only when it is a
    // real (non-'other') category and there is no source log to read.
    const suppressCategory: string | null =
      alert.log_category || (alert.alert_category && alert.alert_category !== "other" ? alert.alert_category : null);
    if (!suppressCategory) return {};

    // Count FPs by the SAME log-category taxonomy (so the number matches what the rule
    // will actually suppress), not by the alert row's synthetic category.
    const fpResult = await db.execute(sql`
      SELECT COUNT(*)::int as cnt
        FROM alerts a
        JOIN security_logs sl ON sl.id = a.source_log_ids[1] AND sl.tenant_id = a.tenant_id
       WHERE a.tenant_id = ${tenantId}
         AND sl.category = ${suppressCategory}
         AND a.status = 'false_positive'
    `);
    const fpRows: any[] = (fpResult as any).rows ?? (fpResult as any) ?? [];
    const fpCount = Number(fpRows[0]?.cnt ?? 0);

    // Same shape the page-level suggester uses (buildCategorySuggestion), so both paths
    // and the UI stay in lockstep.
    return buildCategorySuggestion(suppressCategory, fpCount);
  } catch (err: any) {
    log.warn(`Failed to suggest suppression rule for alert ${alertId}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return {};
  }
}

/**
 * Suggest suppression rules across the tenant's WHOLE false-positive history —
 * the page-level "Suggest Rules" action (no specific alert). Groups FP-marked
 * alerts by the recurring category and proposes one rule per category that has
 * repeated (>= MIN_FP) — the signal that a category is noisy enough to suppress.
 * Ordered by FP count so the noisiest categories surface first. Each suggestion
 * carries the same shape as the single-alert path so the UI can apply it as-is.
 */
/** Build a category-scoped suppression suggestion (pure; the shape the UI applies). */
export function buildCategorySuggestion(category: string, fpCount: number): Partial<SuppressionRule> {
  return {
    name: `Suppress ${category} (auto-suggested)`,
    description: `Auto-suggested based on FP history. ${fpCount} previous FP(s) in this category.`,
    conditions: [{ field: "category", operator: "equals", value: category } as SuppressionCondition],
    suppressDurationMinutes: 1440, // 24h default
    reason: `False positive pattern detected in category: ${category}`,
  };
}

export async function suggestSuppressionRulesFromHistory(
  tenantId: string,
  limit = 10,
): Promise<Array<Partial<SuppressionRule>>> {
  const MIN_FP = 2; // a single FP isn't a pattern worth a standing rule
  try {
    await ensureTable();
    // Group FP alerts by their trigger LOG's category (via source_log_ids[1] → the
    // representative source log), NOT alerts.category. The runtime suppression check
    // compares against the log category, and correlation alerts all store the synthetic
    // 'other' — so grouping by alerts.category proposed a single dead `category='other'`
    // rule. Grouping by the source log's category proposes rules that actually match.
    const result = await db.execute(sql`
      SELECT sl.category AS category, COUNT(*)::int AS fp_count
        FROM alerts a
        JOIN security_logs sl ON sl.id = a.source_log_ids[1] AND sl.tenant_id = a.tenant_id
       WHERE a.tenant_id = ${tenantId}
         AND a.status = 'false_positive'
         AND sl.category IS NOT NULL AND sl.category <> ''
       GROUP BY sl.category
      HAVING COUNT(*) >= ${MIN_FP}
       ORDER BY fp_count DESC
       LIMIT ${limit}
    `);
    const rows: any[] = (result as any).rows ?? (result as any) ?? [];
    return rows.map((r) => buildCategorySuggestion(r.category, Number(r.fp_count)));
  } catch (err: any) {
    log.warn(`Failed to suggest suppression rules from FP history: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return [];
  }
}

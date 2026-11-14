/**
 * One evaluator for "would this rule match these events?" — the engine's own.
 *
 * WHY THIS EXISTS. Three places answered that question and each had its own
 * matcher: the production engine (realtimePipeline.compileRule), the backtest
 * (server/ruleBacktest.ts, which handled equals/contains/regex/startsWith and
 * returned TRUE for every other operator, so a `not_contains` exclusion never
 * excluded and `gt`, `exists`, `in_referenceset` passed every row) and the
 * in-page rule tester (client/src/components/RuleTesterDialog.tsx, a copy of
 * the operator switch that lower-cased every parsed key, so a camelCase field
 * from the picker never matched, and fell back to the whole message when the
 * field was absent). The engine spells the operator `starts_with`; the backtest
 * matched `startsWith`, so that one passed everything too. A detection author
 * could therefore see MATCH in the tester, "would have fired 40 times" in the
 * backtest, and nothing in production — or the reverse.
 *
 * This module compiles a rule body the way refreshCorrelationRules does and
 * evaluates it with the closure the engine runs, over rows hydrated the way the
 * threshold recount hydrates them. The backtest, the dry-run tester route and
 * the gate that proves the three agree all import from here. It adds no
 * operator of its own: an operator this module does not know is one the engine
 * does not know, and both fail closed.
 *
 * The threshold window is simulated the way fireIfThresholdMet counts it: a
 * window anchored to the event's own time, one group per groupBy value (failing
 * closed when the group cannot be resolved), COUNT(DISTINCT uniqueField) when a
 * distinct field is set, and one fire per (rule, group) per window — the
 * per-group cooldown in event time, exactly as isGroupOnCooldown measures it.
 */
import { parseLogLine } from "./logParsers";
import { normalizeParsedLine } from "./logNormalizer";
import type { BatchLogEntry } from "./batchLogWriter";
import {
  type CompiledRule, compileRule, buildLowerCache, safeRegex, normalizeGroupByField,
  resolveGroupKey, resolveEntryField, hydrateThresholdRow, refreshReferenceSets,
} from "./realtimePipeline";

/** The subset of a correlation_rules row (or an unsaved editor body) the engine compiles. */
export interface RuleBody {
  id?: string | null;
  name?: string | null;
  tenantId: string;
  conditions?: unknown;
  ruleLogic?: unknown;
  timeWindowMinutes?: number | null;
  outputSeverity?: string | null;
  outputCategory?: string | null;
  mitreTechniqueIds?: unknown;
}

/** The engine's own hydration of a security_logs row (snake_case, from db.execute). */
export const hydrateLogRow = hydrateThresholdRow;

/**
 * The condition list the engine reads: top-level `conditions` when it is a
 * non-empty array, else `ruleLogic.conditions`. Same precedence the create and
 * PATCH routes persist with.
 */
export function conditionsOf(body: RuleBody): unknown[] {
  const top = body.conditions;
  if (Array.isArray(top) && top.length > 0) return top;
  const nested = (body.ruleLogic as any)?.conditions;
  return Array.isArray(nested) ? nested : [];
}

/**
 * Build the CompiledRule refreshCorrelationRules builds — same field defaults,
 * same regex gate (safeRegex: shape + execution budget), same group/distinct
 * normalisation, same closure. Throws on a rule with no conditions, as the
 * engine skips one: a zero-condition rule must never read as matching.
 */
export function compileRuleBody(body: RuleBody): CompiledRule {
  const conditions = conditionsOf(body);
  if (conditions.length === 0) {
    throw new Error("conditions must be a non-empty array");
  }
  const ruleLogic = (body.ruleLogic && typeof body.ruleLogic === "object" ? body.ruleLogic : {}) as any;
  const windowMinutes = Number(body.timeWindowMinutes ?? ruleLogic.timeWindow) || 5;
  const compiled: CompiledRule = {
    id: String(body.id ?? "unsaved"),
    name: String(body.name ?? "unsaved rule"),
    tenantId: body.tenantId || "",
    severity: body.outputSeverity || "medium",
    conditions: conditions.map((c: any) => ({
      field: c?.field || "message",
      operator: c?.operator || "contains",
      value: typeof c?.value === "string" ? c.value : (c?.value == null ? "" : String(c.value)),
      regex: (c?.operator === "regex" || c?.operator === "not_regex") ? safeRegex(String(c?.value ?? "")) : undefined,
    })),
    timeWindowMs: windowMinutes * 60 * 1000,
    threshold: Number(ruleLogic.threshold) || 1,
    groupByField: normalizeGroupByField(ruleLogic.groupBy),
    uniqueField: normalizeGroupByField(ruleLogic.uniqueField),
    outputCategory: body.outputCategory ?? null,
    mitreTechniqueIds: Array.isArray(body.mitreTechniqueIds) ? (body.mitreTechniqueIds as string[]) : null,
    enabled: true,
  };
  compiled.match = compileRule(compiled);
  return compiled;
}

/** True when any condition consults the reference-set cache, which must then be loaded first. */
export function usesReferenceSets(body: RuleBody): boolean {
  return conditionsOf(body).some((c: any) => /referenceset/.test(String(c?.operator ?? "")));
}

/**
 * Load the engine's reference-set cache before an evaluation that consults it.
 * The engine refreshes that cache on its own interval; a dry run or backtest
 * reads the membership as it is NOW, so an edit made a moment ago is reflected
 * here before the engine's next refresh picks it up.
 */
export async function loadReferenceSetsIfUsed(body: RuleBody): Promise<void> {
  if (usesReferenceSets(body)) await refreshReferenceSets();
}

/** The engine's verdict for one entry: strict tenant match, then the compiled closure. */
export function matches(rule: CompiledRule, entry: BatchLogEntry): boolean {
  if ((rule.tenantId || "") !== (entry.tenantId || "")) return false;
  return rule.match!(entry, buildLowerCache(entry));
}

export interface ConditionVerdict { field: string; operator: string; value: string; pass: boolean }

/**
 * Per-condition verdicts for one entry, each condition compiled on its own
 * through the same path, so the tester can show WHICH condition refused a line
 * without re-implementing any operator.
 */
export function compileConditionChecks(body: RuleBody): Array<(entry: BatchLogEntry) => ConditionVerdict> {
  const base = { ...body, conditions: undefined, ruleLogic: { ...((body.ruleLogic as any) ?? {}), conditions: undefined } };
  return conditionsOf(body).map((c: any) => {
    const one = compileRuleBody({ ...base, conditions: [c] });
    const cond = one.conditions[0];
    return (entry: BatchLogEntry) => ({ field: cond.field, operator: cond.operator, value: cond.value, pass: matches(one, entry) });
  });
}

export interface SimulatedFiring {
  /** Event time of the trigger that met the threshold. */
  at: string;
  groupValue: string;
  /** Events (or distinct values) counted in the window at that moment. */
  count: number;
  /** Ids of the in-window evidence rows, when the rows carry ids. */
  evidenceIds: string[];
}

const tsOf = (e: BatchLogEntry): number => new Date((e as any).timestamp ?? 0).getTime() || 0;

/**
 * Replay matched entries (ASCENDING by event time) through the engine's
 * threshold gate. Mirrors fireIfThresholdMet:
 *   - the count window is [t - timeWindowMs, t], anchored to the event's own time;
 *   - a grouped rule counts only the trigger's group, and fails closed when the
 *     group value cannot be resolved (never a tenant-wide count);
 *   - uniqueField counts DISTINCT resolved values, otherwise events;
 *   - one fire per (rule, group) per window: a second trigger inside the window
 *     of the last fire for that group is on cooldown (isGroupOnCooldown is
 *     event-time; the non-grouped rule's last_triggered gate is the same shape).
 * The alert-level fingerprint dedup that follows a fire is not simulated.
 */
export function simulateFirings(rule: CompiledRule, matchedAscending: BatchLogEntry[]): SimulatedFiring[] {
  const windowMs = rule.timeWindowMs || 5 * 60 * 1000;
  const threshold = rule.threshold || 1;
  interface Bucket { entries: BatchLogEntry[]; head: number; distinct: Map<string, number> }
  const buckets = new Map<string, Bucket>();
  const lastFired = new Map<string, number>();
  const firings: SimulatedFiring[] = [];

  for (const entry of matchedAscending) {
    const t = tsOf(entry);
    const groupValue = rule.groupByField ? resolveGroupKey(entry, rule.groupByField) : "";
    if (rule.groupByField && !groupValue) continue;

    let b = buckets.get(groupValue);
    if (!b) { b = { entries: [], head: 0, distinct: new Map() }; buckets.set(groupValue, b); }
    b.entries.push(entry);
    const distinctKey = rule.uniqueField ? resolveEntryField(entry, rule.uniqueField) : "";
    if (rule.uniqueField && distinctKey) b.distinct.set(distinctKey, (b.distinct.get(distinctKey) ?? 0) + 1);
    // Drop what has fallen out of this trigger's window.
    const floor = t - windowMs;
    while (b.head < b.entries.length && tsOf(b.entries[b.head]) < floor) {
      const old = b.entries[b.head++];
      if (rule.uniqueField) {
        const k = resolveEntryField(old, rule.uniqueField);
        if (k) { const n = (b.distinct.get(k) ?? 1) - 1; if (n <= 0) b.distinct.delete(k); else b.distinct.set(k, n); }
      }
    }
    if (b.head > 4096 && b.head * 2 > b.entries.length) { b.entries = b.entries.slice(b.head); b.head = 0; }

    const last = lastFired.get(groupValue);
    if (last !== undefined && Math.abs(t - last) < windowMs) continue;

    // The engine skips the count gate at threshold ≤ 1 (fireIfThresholdMet):
    // one matching event fires, uniqueField or not. Requiring a resolvable
    // distinct value here reported 0 firings for a rule live had fired (2026-10-13).
    const count = threshold <= 1 ? 1 : (rule.uniqueField ? b.distinct.size : b.entries.length - b.head);
    if (count < threshold) continue;
    lastFired.set(groupValue, t);
    firings.push({
      at: new Date(t).toISOString(),
      groupValue,
      count,
      evidenceIds: b.entries.slice(b.head).map((e) => String((e as any).id ?? "")).filter(Boolean).slice(0, 200),
    });
  }
  return firings;
}

/**
 * What a pasted raw line becomes before the engine sees it: the production
 * parser's columns and the normalizer's ECS tree, exactly as the syslog worker
 * and the ingest gate assemble a stored row. A camelCase field a rule names
 * (`eventId`) resolves through the same tiers it resolves through in production.
 */
export function entryFromRawLine(line: string, tenantId: string, now = new Date()): BatchLogEntry & { parserUsed?: string } {
  let p: any;
  try { p = parseLogLine(line, tenantId); } catch { p = null; }
  let normalizedPayload: Record<string, unknown> | undefined;
  if (p) {
    try { normalizedPayload = normalizeParsedLine(p, undefined, line) as Record<string, unknown> | undefined; } catch { normalizedPayload = undefined; }
  }
  return {
    id: undefined,
    timestamp: now,
    tenantId,
    // Shaped like the row ingest stores, so the tester answers what the engine
    // will: `source` is who sent it (the syslog header's host when the line has
    // one), and the product the parser read it as rides in rawPayload — where a
    // positive `source` condition also looks (sourceIdentities).
    source: p?.hostname || p?.source || "manual-test",
    level: p?.level || "info",
    category: p?.category || "general",
    message: p?.message || line,
    sourceIp: p?.sourceIp ?? null,
    destinationIp: p?.destinationIp ?? null,
    port: p?.port ?? null,
    protocol: p?.protocol ?? null,
    action: p?.action ?? null,
    user: p?.user ?? null,
    threatScore: null,
    normalizedPayload,
    rawPayload: { raw: line, ...(p?.parserUsed ? { parserUsed: p.parserUsed } : {}), ...(p?.source ? { parsedSource: p.source } : {}) },
    parserUsed: p?.parserUsed,
  } as any;
}

/** A bounded dotted view of the normalized tree, for showing what the parser resolved. */
export function flattenPayload(np: unknown, limit = 80): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (v: unknown, prefix: string, depth: number): void => {
    if (Object.keys(out).length >= limit || depth > 6) return;
    if (v === null || v === undefined) return;
    if (typeof v !== "object" || v instanceof Date) { out[prefix] = String(v); return; }
    if (Array.isArray(v)) { out[prefix] = v.map((x) => (typeof x === "object" ? JSON.stringify(x) : String(x))).join(", "); return; }
    for (const [k, child] of Object.entries(v as Record<string, unknown>)) walk(child, prefix ? `${prefix}.${k}` : k, depth + 1);
  };
  walk(np, "", 0);
  return out;
}

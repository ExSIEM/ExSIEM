/**
 * How a PATCH's `ruleLogic` meets the stored one.
 *
 * WHAT WAS WRONG. correlation_rules.rule_logic is the engine's JSON column, and
 * it carries more than the editor shows: the Sigma importer writes sigmaId,
 * sigmaStatus, sigmaAuthor, falsepositives, tags and provenance beside the
 * conditions (server/sigmaImporter.ts), and POST /correlation-rules/:id/suppress
 * writes suppressedUntil and suppressReason. The PATCH route validated the
 * nested object with a plain z.object — which STRIPS keys it does not declare —
 * and stored the validated object in place of the stored one. The editor sends
 * ruleLogic on every save, so one edit of an imported rule dropped it off the
 * Sigma page (that page filters on ruleLogic.sigmaId), made the next import of
 * the same pack re-create it as a duplicate, and silently lifted a suppression.
 *
 * WHAT THIS DOES. The nested schema is now .passthrough() (known keys
 * validated, the rest kept), and on PATCH the keys the client sent are MERGED
 * into the stored ruleLogic here: a key not sent survives, a key sent as null
 * is cleared, a key sent with a value is replaced. The PATCH variant of the
 * nested schema is partialForPatch (shared/zodPatch.ts), so zod's own defaults (conditions: [],
 * timeWindow: 300, customExpression: "") are not invented for keys the client
 * left out — a partial nested PATCH no longer wipes the conditions or resets
 * the window to five hours.
 */
export type RuleLogic = Record<string, unknown>;

function asObject(v: unknown): RuleLogic {
  return v && typeof v === "object" && !Array.isArray(v) ? { ...(v as RuleLogic) } : {};
}

/**
 * The stored ruleLogic with the PATCH's keys applied. `incoming` undefined
 * means the client sent no ruleLogic at all: the stored object is the base
 * (so a top-level grouping or threshold edit merges into it unchanged).
 */
export function mergeRuleLogicPatch(stored: unknown, incoming: unknown): RuleLogic {
  const out = asObject(stored);
  if (incoming === undefined || incoming === null || typeof incoming !== "object") return out;
  for (const [key, value] of Object.entries(incoming as RuleLogic)) {
    if (value === undefined) continue;
    if (value === null) delete out[key];
    else out[key] = value;
  }
  return out;
}

/**
 * Fold a rule's authoring `groupBy` / `uniqueField` into the ruleLogic the engine reads.
 *
 * Both are validated at the TOP LEVEL of a correlation-rule payload — the create
 * and update handlers pass them to unsupportedRuleFieldUses() to refuse a use the
 * engine cannot evaluate — but `correlation_rules` has no column for either. They
 * rode through `...rest` into db.insert()/update(), where Drizzle silently ignores
 * a key with no column, so they were validated and then discarded.
 *
 * The engine reads them from ruleLogic (realtimePipeline: `ruleLogic.groupBy`,
 * `ruleLogic.uniqueField`), so that is where they must land. Without this a rule
 * authored "5 failed logins PER USER in 10 minutes" stores, lists as enabled and
 * counts globally — firing on five different users' single failures. A rule that
 * does not do what it says, with a 201 to report success, is V87-001's harm.
 *
 * An explicit top-level value wins over one already inside ruleLogic; absent
 * fields are not invented, so a payload carrying neither is unchanged.
 */
export function mergeGroupingIntoRuleLogic(
  ruleLogic: any,
  groupBy: unknown,
  uniqueField: unknown,
): any {
  if (groupBy === undefined && uniqueField === undefined) return ruleLogic;
  const out: any = { ...(ruleLogic && typeof ruleLogic === "object" ? ruleLogic : {}) };
  // A string sets, `null` clears, `undefined` leaves the stored value alone.
  if (groupBy !== undefined) { if (groupBy === null) delete out.groupBy; else out.groupBy = groupBy; }
  if (uniqueField !== undefined) { if (uniqueField === null) delete out.uniqueField; else out.uniqueField = uniqueField; }
  return out;
}

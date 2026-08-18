/**
 * Server-side edge-log-pipeline rule validation + agent distribution assembly.
 *
 * This is the authoritative validator the admin API runs on every pipeline rule
 * operators submit, and the assembler that turns the tenant's enabled
 * log_pipeline_rules rows (ordered by priority) into the compact block endpoint
 * agents pull from GET /api/agents/log-pipeline.
 *
 * Relationship to agent/exsiem-logpipe.js: the rule GRAMMAR below is a
 * transcription of the agent's validatePipelineRule, and compilableRegex() runs
 * the agent's OWN regex guard verbatim on top of the server's (different,
 * generally stronger) isSafeRegex. The two validators are therefore NOT
 * identical, and deliberately so — this one is the INTERSECTION:
 *
 *   - It never accepts a regex the agent's guard refuses. That direction is the
 *     dangerous one: a rule the server ships and the agent throws away runs
 *     NOWHERE while the console shows it enabled, which for a `redact` rule
 *     means unmasked PII with no signal anywhere.
 *   - It DOES refuse some patterns the agent would have accepted (isSafeRegex
 *     models overlap/degree the agent's three heuristics miss, and caps a source
 *     at 500 chars against the agent's 4096). That direction fails closed: such
 *     a rule is never stored and never shipped, so nothing claims it is running.
 *
 * The same intersection governs distribution: assembleLogPipelineBlock also
 * mirrors the agent's rule cap (AGENT_MAX_RULES), because a rule past that cap
 * is dropped by the agent just as silently as an invalid one.
 *
 * The agent could not be imported directly here: it is a zero-dependency CJS
 * file whose on-disk location is probed at runtime (see the agentDir resolution
 * in routes.ts), so it is not safe to `require` from the bundled server. Each
 * side has its own test (tests/log-pipeline-api.test.ts here,
 * tests/agent-logpipe.test.ts for the agent). If you change the rule grammar,
 * the agent's regex guard, or its rule cap, change BOTH.
 *
 * #StumpIndustriesLLC;)
 */

import type { LogPipelineRule } from "@shared/schema";
import { isSafeRegex } from "./customParserEngine";
import { createChildLogger } from "./logger";

const log = createChildLogger("log-pipeline");

// Must match agent/exsiem-logpipe.js.
const MAX_MATCH_PATTERN_LEN = 4096;
const MAX_REDACT_PATTERNS = 32;
const MAX_ENRICH_KEYS = 64;
const MAX_REPLACEMENT_LEN = 64;

// agent/exsiem-logpipe.js DEFAULT_MAX_RULES. createLogPipeline() in
// exsiem-agent.js takes the default (it passes only `log`), so every agent in
// the fleet compiles at most this many rules and `break`s — the rest are never
// even looked at. The server bounds its own half of that list for the same
// reason it validates: a rule an agent will not load must not be presented as
// one the fleet is running.
export const AGENT_MAX_RULES = 256;

export const ACTION_TYPES = new Set(["drop", "sample", "redact", "enrich"]);

// Built-in redaction pattern-set names selectable in a redact action's
// `patterns` list (each also accepts a custom JS RegExp source).
export const BUILTIN_REDACTION_NAMES = [
  "email", "ipv4", "credit-card", "jwt", "aws-key", "secret",
];
const BUILTIN_REDACTION_SET = new Set(BUILTIN_REDACTION_NAMES);

export interface ValidationResult { ok: boolean; reason?: string; }

function isPlainObject(v: any): v is Record<string, any> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

// Appended to a reason produced by the agent's guard so an operator reading a
// 400 (or the admin table) can tell WHICH validator refused the pattern: the
// agent's heuristics are shape-based and fire on things that are not literally
// nested — `\d{4} +\d{4}` trips "nested quantifier" because a `{n}` quantifier
// is followed by whitespace and a `+`. Without this the reason reads as a bug.
const AGENT_GUARD_SUFFIX =
  " [refused by the agent's own regex guard — no agent would compile this rule, so the server does not ship it]";

// VERBATIM transcription of compilableRegex()'s three ReDoS heuristics in
// agent/exsiem-logpipe.js (the regex literals and the reason strings are copied
// character for character; only this comment and the suffix are added). It is
// duplicated rather than imported because the agent is a zero-dependency CJS
// file resolved at runtime — see the module header.
//
// Its purpose here is NOT extra ReDoS protection (isSafeRegex below is the
// broader guard). It is agent PARITY: the agent applies these to every rule it
// receives and silently skips the ones that trip them, so anything the server
// accepts without running them can be stored, shipped, shown as enabled — and
// running on precisely zero hosts.
function agentRegexGuard(src: string): string | null {
  if (/(\([^)]*[+*][^)]*\)|\{\d+,?\d*\})\s*[+*{]/.test(src) || /[+*]\s*[+*]/.test(src)
      || /\([^)]*\|[^)]*\)\s*[+*{]/.test(src)) {   // alternation-group quantifier, e.g. (a|a)+
    return "regex risks catastrophic backtracking (nested quantifier)";
  }
  if (/(\\[dwsSDW])[+*]\1[+*]/.test(src) || /\.[*+]\.[*+]/.test(src)
      || /(\[[^\]]*\])[+*]\1[+*]/.test(src)) {   // identical adjacent class, e.g. [a-z]+[a-z]+
    return "regex risks catastrophic backtracking (adjacent overlapping quantifiers)";
  }
  if ((src.match(/(\.\s*[*+]|\\[SDW]\s*[*+]|\[\^[^\]]*\]\s*[*+])/g) || []).length >= 3) {
    return "regex risks catastrophic backtracking (polynomial greedy degree)";
  }
  return null;
}

function compilableRegex(src: any): string | null {
  if (typeof src !== "string" || src.length === 0) return "regex must be a non-empty string";
  if (src.length > MAX_MATCH_PATTERN_LEN) return "regex too long";
  // Run the agent's guard in the agent's own position (before compilation) so
  // that whenever the agent would refuse a pattern the server reports the
  // agent's exact wording for it, not a different objection to the same string.
  const agentErr = agentRegexGuard(src);
  if (agentErr) return agentErr + AGENT_GUARD_SUFFIX;
  try { new RegExp(src); } catch (e: any) { return `invalid regex — ${e.message}`; }
  // ReDoS guard. A pipeline rule's messageRegex / field.regex / redact patterns are
  // pushed to agents and run synchronously (.test + global String.replace) against
  // every event's message on the agent's single event loop with no per-match
  // timeout — a catastrophic-backtracking pattern (nested `(a+)+`, adjacent
  // overlap `\d+\d+`, or polynomial `.*a.*a.*b`) from an operator with pipeline
  // write access freezes the whole tenant's fleet on one crafted log line. The
  // server is the authoritative validator that gates what gets STORED and
  // distributed, so it must reject these here (the agent has its own guard,
  // applied above, but it is shape-based and misses overlap/degree cases this
  // one catches). Uses the same shape/degree/overlap guard the custom-parser
  // hot path enforces. Reaching this line means the agent WOULD have run the
  // pattern; refusing it is the server being stricter, which fails closed.
  if (!isSafeRegex(src)) return "regex risks catastrophic backtracking (ReDoS) — simplify nested/adjacent/greedy quantifiers";
  return null;
}

// ── Pipeline-rule validation ──────────────────────────────────────────────────
export function validatePipelineRule(rule: any): ValidationResult {
  if (!isPlainObject(rule)) return { ok: false, reason: "rule must be an object" };
  if (typeof rule.id !== "string" || !rule.id.trim()) return { ok: false, reason: "rule.id (string) is required" };
  if (rule.id.length > 200) return { ok: false, reason: "rule.id too long" };
  if (rule.enabled !== undefined && typeof rule.enabled !== "boolean") return { ok: false, reason: "rule.enabled must be a boolean" };

  if (rule.match !== undefined) {
    const m = rule.match;
    if (!isPlainObject(m)) return { ok: false, reason: "rule.match must be an object" };
    for (const k of ["source", "category", "level"]) {
      if (m[k] !== undefined && typeof m[k] !== "string") return { ok: false, reason: `match.${k} must be a string` };
    }
    if (m.messageRegex !== undefined) {
      const err = compilableRegex(m.messageRegex);
      if (err) return { ok: false, reason: `match.messageRegex: ${err}` };
    }
    if (m.field !== undefined) {
      if (!isPlainObject(m.field)) return { ok: false, reason: "match.field must be an object" };
      if (typeof m.field.name !== "string" || !m.field.name) return { ok: false, reason: "match.field.name (string) is required" };
      const err = compilableRegex(m.field.regex);
      if (err) return { ok: false, reason: `match.field.regex: ${err}` };
    }
  }

  const action = rule.action;
  if (!isPlainObject(action)) return { ok: false, reason: "rule.action must be an object" };
  if (typeof action.type !== "string" || !ACTION_TYPES.has(action.type)) {
    return { ok: false, reason: `action.type must be one of: ${[...ACTION_TYPES].join(", ")}` };
  }
  if (action.type === "sample") {
    const r = action.rate;
    if (typeof r !== "number" || !Number.isFinite(r) || r < 0 || r > 1) {
      return { ok: false, reason: "sample action requires rate in [0,1]" };
    }
  }
  if (action.type === "redact") {
    if (!Array.isArray(action.patterns) || action.patterns.length === 0) {
      return { ok: false, reason: "redact action requires a non-empty patterns array" };
    }
    if (action.patterns.length > MAX_REDACT_PATTERNS) return { ok: false, reason: `too many redact patterns (max ${MAX_REDACT_PATTERNS})` };
    for (const p of action.patterns) {
      if (typeof p !== "string" || !p) return { ok: false, reason: "each redact pattern must be a non-empty string" };
      if (BUILTIN_REDACTION_SET.has(p)) continue;
      const err = compilableRegex(p);
      if (err) return { ok: false, reason: `redact pattern '${p}': ${err}` };
    }
    if (action.replacement !== undefined) {
      if (typeof action.replacement !== "string") return { ok: false, reason: "redact replacement must be a string" };
      if (action.replacement.length > MAX_REPLACEMENT_LEN) return { ok: false, reason: "redact replacement too long" };
    }
  }
  if (action.type === "enrich") {
    const hasTags = action.tags !== undefined;
    const hasFields = action.fields !== undefined;
    if (!hasTags && !hasFields) return { ok: false, reason: "enrich action requires tags and/or fields" };
    for (const [k, v] of [["tags", action.tags], ["fields", action.fields]] as const) {
      if (v === undefined) continue;
      if (!isPlainObject(v)) return { ok: false, reason: `enrich.${k} must be an object` };
      if (Object.keys(v).length > MAX_ENRICH_KEYS) return { ok: false, reason: `enrich.${k} has too many keys (max ${MAX_ENRICH_KEYS})` };
      for (const val of Object.values(v)) {
        const t = typeof val;
        if (t !== "string" && t !== "number" && t !== "boolean") {
          return { ok: false, reason: `enrich.${k} values must be string|number|boolean` };
        }
      }
    }
    if (action.overwrite !== undefined && typeof action.overwrite !== "boolean") {
      return { ok: false, reason: "enrich.overwrite must be a boolean" };
    }
  }
  return { ok: true };
}

// ── Assemble the agent-facing block from a tenant's enabled rules ─────────────
// Rows come in ascending priority (the storage layer / caller orders them). The
// row's id/enabled fold into the rule so the agent sees a self-consistent,
// stably-ordered list.
export interface LogPipelineBlock {
  rules: any[];
  // Enabled rows that will NOT be running on any agent, with the reason.
  // Emitted on EVERY call (never throttled, unlike the log line) so a caller
  // that renders the block can tell an operator which of their rules are
  // missing from the fleet and why. Consumed by annotateRejectedRules() below
  // (which drives the admin table) and echoed on GET /api/agents/log-pipeline.
  rejected: RejectedPipelineRule[];
}

// An ENABLED row that no agent will run. Two ways that happens, both of which
// used to be SILENT — no log, no telemetry, nothing in the block:
//
//   "invalid"  — the stored definition fails validatePipelineRule. Such rows
//                appear without anyone touching them: compilableRegex()'s ReDoS
//                guard and the agent-parity guard were both added AFTER rules
//                were already sitting in log_pipeline_rules (until then the
//                server checked only that the pattern COMPILED), so tightening
//                the validator is what strands them. Not shipping them is
//                correct and unchanged — an invalid rule is one the agent
//                cannot run safely, so this fails closed.
//   "over-cap" — the definition is fine, but the row sits past AGENT_MAX_RULES
//                among this tenant's valid enabled rules. Every agent stops
//                compiling at that cap, so these are dead on arrival too. The
//                server withholds them rather than shipping rules it knows the
//                fleet discards, which also keeps the shipped list identical to
//                the compiled list.
//
// When the row that disappears is a `redact` rule, the admin UI kept showing it
// enabled while every agent in the tenant shipped the un-redacted field: a PII
// leak whose only evidence was the absence of a rule id in an agent's config
// pull.
export interface RejectedPipelineRule {
  id: string;           // the ROW id — what the admin list shows and what a fix must target
  name?: string;
  tenantId?: string;
  actionType?: string;  // drop/sample/redact/enrich — makes a lost redaction greppable
  priority?: number;
  // Why the fleet is not running it. For "invalid" this is validatePipelineRule's
  // own reason verbatim (which for an agent-guard refusal carries
  // AGENT_GUARD_SUFFIX naming the agent as the objector); for "over-cap" it is
  // this module's cap explanation. Never empty.
  reason: string;
  kind: "invalid" | "over-cap";
}

// Every agent in the fleet re-pulls this block on its config interval, so an
// unconditional line per rejected rule is one line per agent per poll — enough
// to bury the very warning it is raising. Announce a given alarm once per window
// and re-announce after it, so an operator who arrives later still sees it;
// `rejected` in the block carries the un-throttled truth.
const REJECT_LOG_WINDOW_MS = 5 * 60_000;
const REJECT_LOG_MAX_KEYS = 500;
const _rejectLoggedAt = new Map<string, number>();

// Suppression accounting for when the throttle is at capacity. Kept out of
// _rejectLoggedAt so reporting a suppression cannot itself need a slot.
let _suppressedCount = 0;
let _suppressedReportedAt = 0;

function noteSuppressed(): void {
  _suppressedCount++;
  const now = Date.now();
  if (now - _suppressedReportedAt < REJECT_LOG_WINDOW_MS) return;
  _suppressedReportedAt = now;
  const n = _suppressedCount;
  _suppressedCount = 0;
  log.error(
    `log-pipeline: ${n} further "enabled rule is running on no agent" alarm(s) suppressed — more distinct alarms than the ${REJECT_LOG_MAX_KEYS}-key throttle holds. GET /api/log-pipeline-rules per tenant lists every one of them, un-throttled.`,
    { suppressed: n, cap: REJECT_LOG_MAX_KEYS },
  );
}

// Returns true when this key has not been announced inside the window, and
// records it.
//
// Under pressure this degrades to LESS logging, never to more. The obvious
// bound — evict the oldest key to make room — is what turns a throttle into a
// pass-through: the evicted alarm has no record, so it re-announces on the very
// next pull, evicting the next one, and every agent poll replays the whole set.
// Measured on this tree with that eviction in place: 200 tenants x 5 invalid
// rules over 5 pulls emitted 4500 lines where 1000 is the entire truth. So an
// expired key (its window elapsed, so re-announcing it is legitimate anyway) is
// reclaimed first, and only if that frees nothing is the alarm suppressed and
// counted. The per-tenant `rejected` list and the admin table stay complete
// regardless — this bounds the LOG, not the report.
function claimLogSlot(key: string): boolean {
  const now = Date.now();
  const last = _rejectLoggedAt.get(key);
  if (last !== undefined) {
    if (now - last < REJECT_LOG_WINDOW_MS) return false;
    _rejectLoggedAt.set(key, now);
    return true;
  }
  if (_rejectLoggedAt.size >= REJECT_LOG_MAX_KEYS) {
    for (const [k, t] of _rejectLoggedAt) {
      if (now - t >= REJECT_LOG_WINDOW_MS) _rejectLoggedAt.delete(k);
    }
    if (_rejectLoggedAt.size >= REJECT_LOG_MAX_KEYS) { noteSuppressed(); return false; }
  }
  _rejectLoggedAt.set(key, now);
  return true;
}

// Spelled out because a redaction rule that reaches no agent is a data-loss
// event, not a config nit: the events keep flowing, just without the redaction.
function consequenceOf(actionTypes: Array<string | undefined>): string {
  return actionTypes.some((t) => t === "redact")
    ? " — this tenant's agents ship those events UNREDACTED until it is fixed"
    : " — agents in this tenant are running without it";
}

// One line per INVALID rule: each carries its own reason and each is separately
// fixable, so per-rule is the useful granularity. Total volume is bounded by
// claimLogSlot, not by how many rules a tenant has managed to break.
function reportInvalidRule(r: RejectedPipelineRule): void {
  if (!claimLogSlot(`${r.tenantId ?? ""}\u0000${r.id}\u0000${r.reason}`)) return;
  log.error(
    `log-pipeline rule ${r.id}${r.name ? ` ("${r.name}")` : ""} is ENABLED but its stored definition is invalid, so it was NOT shipped to agents: ${r.reason}${consequenceOf([r.actionType])}`,
    {
      ruleId: r.id, ruleName: r.name, tenantId: r.tenantId,
      actionType: r.actionType, priority: r.priority, reason: r.reason,
      kind: r.kind, shipped: false,
    },
  );
}

// ONE aggregate line per tenant for cap overflow, NOT one per rule. Overflow is
// a volume condition, so its size is not bounded by anything an operator got
// wrong: a tenant with 768 valid rules overflows by 512, which on its own fills
// the whole REJECT_LOG_MAX_KEYS budget and starves every other tenant's alarm.
// One cause ("too many rules") has one fix, and the per-rule detail is still in
// `rejected` and in the admin table. Measured on this tree: one tenant with 768
// valid rules, 20 back-to-back pulls — 10240 log lines per-rule, 1 aggregated.
// Keyed by the overflow COUNT so a changed overflow re-announces immediately
// instead of hiding behind an already-claimed window.
function reportOverCapRules(entries: RejectedPipelineRule[]): void {
  if (entries.length === 0) return;
  const tenantId = entries[0].tenantId;
  if (!claimLogSlot(`over-cap\u0000${tenantId ?? ""}\u0000${entries.length}`)) return;
  const sample = entries.slice(0, 5).map((e) => e.id);
  const redacts = entries.filter((e) => e.actionType === "redact").length;
  log.error(
    `log-pipeline: ${entries.length} ENABLED and valid rule(s) sit past the agent rule cap of ${AGENT_MAX_RULES}, so no agent loads them`
    + `${redacts > 0 ? ` (${redacts} of them redact rules)` : ""}`
    + ` — first withheld: ${sample.join(", ")}${entries.length > sample.length ? ", …" : ""}`
    + `${consequenceOf(entries.map((e) => e.actionType))}`,
    {
      tenantId, kind: "over-cap", overCapCount: entries.length,
      redactCount: redacts, cap: AGENT_MAX_RULES, sampleRuleIds: sample, shipped: false,
    },
  );
}

// The shipped/withheld split, with NO side effects. Both public entry points run
// this; only the agent-facing one logs (see assembleLogPipelineBlock).
function classifyPipelineRows(rows: LogPipelineRule[]): LogPipelineBlock {
  const rules: any[] = [];
  const rejected: RejectedPipelineRule[] = [];
  // Rank among the tenant's VALID enabled rows — the position the agent would
  // give this rule while filling its compiled set. Counted separately from
  // rules.length because that stops growing once the cap is reached, which would
  // report every over-cap rule as the same rank.
  let validRank = 0;
  for (const r of rows) {
    // Mirrors the agent: `enabled` defaults to true, only an explicit false
    // skips. (The column is boolean NOT NULL, so in practice this is exactly the
    // boolean.) A row skipped here is off by the operator's own choice and is
    // never reported as missing from the fleet.
    if (r.enabled === false) continue;
    const def: any = r.definition;
    const check = validatePipelineRule(def);
    if (check.ok) {
      validRank++;
      if (validRank <= AGENT_MAX_RULES) {
        // The row's id wins so the agent's dedupe + stats key match the admin view.
        rules.push({ ...def, id: r.id, enabled: true });
        continue;
      }
    }
    // Identity comes off the ROW, not the definition: a definition that fails
    // validation may have no usable id/action of its own, and the row id is
    // what the admin UI lists anyway. Fields the row does not carry stay
    // absent rather than being filled with a placeholder.
    const reason = check.ok
      ? `beyond the agent rule cap: an agent compiles at most ${AGENT_MAX_RULES} pipeline rules and stops there, and this row ranks ${validRank} among this tenant's valid enabled rules (ascending priority), so no agent loads it`
      : (typeof check.reason === "string" && check.reason.trim()
        ? check.reason
        : "rule failed validation (no reason reported)");
    const entry: RejectedPipelineRule = {
      id: r.id,
      ...(typeof r.name === "string" && r.name ? { name: r.name } : {}),
      ...(typeof r.tenantId === "string" && r.tenantId ? { tenantId: r.tenantId } : {}),
      ...(isPlainObject(def) && isPlainObject(def.action) && typeof def.action.type === "string"
        ? { actionType: def.action.type } : {}),
      ...(typeof r.priority === "number" ? { priority: r.priority } : {}),
      reason,
      kind: check.ok ? "over-cap" : "invalid",
    };
    rejected.push(entry);
  }
  return { rules, rejected };
}

// Agent-facing assembly: the block GET /api/agents/log-pipeline returns, plus
// the throttled operator alarm for everything withheld. Only this entry point
// logs, so a human opening the admin list cannot consume the dedupe window that
// the real config pull needs (see annotateRejectedRules).
export function assembleLogPipelineBlock(rows: LogPipelineRule[]): LogPipelineBlock {
  const block = classifyPipelineRows(rows);
  const overCap: RejectedPipelineRule[] = [];
  for (const entry of block.rejected) {
    if (entry.kind === "over-cap") overCap.push(entry);
    else reportInvalidRule(entry);
  }
  reportOverCapRules(overCap);
  return block;
}

// The operator-facing half of the same classification, for the admin list route.
//
// The admin table reads stored rows, so an enabled row that reaches no agent
// renders exactly like one every agent in the tenant is running: switch on, no
// difference anywhere in the UI. That is how a `redact` rule stays dead for as
// long as nobody re-saves it while the console reports it as protecting the
// tenant's events — the classification already knew, it just never reached
// anything an operator looks at.
//
// Additive by construction: the same rows, same order, same fields, with
// `rejectedReason` (the reason) and `rejectedKind` ("invalid" | "over-cap")
// added to exactly the rows the fleet will not be running. Rows that are
// shipped, and rows never considered, come back untouched — and with no
// rejections at all the caller's own array is returned by reference.
//
// The flag is withheld from a row with `enabled === false` and from nothing
// else, which is the same gate classifyPipelineRows uses and the same default
// the agent documents (`enabled` absent means true). A row switched off is not
// running by the operator's own choice, so it is not reported as missing.
// Enabling a stored-invalid row still surfaces the problem: the toggle's PATCH
// sends only `enabled`, so it is not re-validated, but the list refetches on
// success and the row comes back flagged.
//
// READ-ONLY. Unlike assembleLogPipelineBlock this emits no log line: an
// authenticated user opening the admin page must not be able to consume the
// (tenant, row, reason) dedupe window that the agent config pull's own alarm
// depends on, which would silence the production warning for that window.
export function annotateRejectedRules<T extends LogPipelineRule>(
  rows: T[],
): Array<T & { rejectedReason?: string; rejectedKind?: "invalid" | "over-cap" }> {
  const { rejected } = classifyPipelineRows(rows);
  if (rejected.length === 0) return rows;
  const byId = new Map(rejected.map((r) => [r.id, r]));
  return rows.map((r) => {
    const hit = byId.get(r.id);
    // Presence, not truthiness: a reason is guaranteed non-empty above, but a
    // flag that silently disappears if that ever changes is the exact failure
    // this function exists to prevent.
    return hit !== undefined ? { ...r, rejectedReason: hit.reason, rejectedKind: hit.kind } : r;
  });
}

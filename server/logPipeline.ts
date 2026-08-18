/**
 * Server-side edge-log-pipeline rule validation + agent distribution assembly.
 *
 * This is the authoritative validator the admin API runs on every pipeline rule
 * operators submit, and the assembler that turns the tenant's enabled
 * log_pipeline_rules rows (ordered by priority) into the compact block endpoint
 * agents pull from GET /api/agents/log-pipeline.
 *
 * It is a faithful TypeScript mirror of the validator shipped in
 * agent/exsiem-logpipe.js (validatePipelineRule + the match/action grammar). The
 * agent could not be imported directly here: it is a zero-dependency CJS file
 * whose on-disk location is probed at runtime (see the agentDir resolution in
 * routes.ts), so it is not safe to `require` from the bundled server. The two
 * implementations are kept in lockstep and each has its own test
 * (tests/log-pipeline-api.test.ts here, tests/agent-logpipe.test.ts for the
 * agent). If you change the rule grammar, change BOTH.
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

function compilableRegex(src: any): string | null {
  if (typeof src !== "string" || src.length === 0) return "regex must be a non-empty string";
  if (src.length > MAX_MATCH_PATTERN_LEN) return "regex too long";
  try { new RegExp(src); } catch (e: any) { return `invalid regex — ${e.message}`; }
  // ReDoS guard. A pipeline rule's messageRegex / field.regex / redact patterns are
  // pushed to agents and run synchronously (.test + global String.replace) against
  // every event's message on the agent's single event loop with no per-match
  // timeout — a catastrophic-backtracking pattern (nested `(a+)+`, adjacent
  // overlap `\d+\d+`, or polynomial `.*a.*a.*b`) from an operator with pipeline
  // write access freezes the whole tenant's fleet on one crafted log line. The
  // server is the authoritative validator that gates what gets STORED and
  // distributed, so it must reject these here (the agent has its own guard, but
  // the server previously validated only compilability — a strictly weaker check
  // that let a ReDoS rule persist and ship). Uses the same shape/degree/overlap
  // guard the custom-parser hot path enforces.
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
  // Enabled rows the assembler refused to ship, with the validator's exact
  // reason. Emitted on EVERY call (never throttled, unlike the log line) so a
  // caller that renders the block can tell an operator which of their rules are
  // missing from the fleet and why. Consumed by annotateRejectedRules() below
  // (which drives the admin table) and echoed on GET /api/agents/log-pipeline.
  rejected: RejectedPipelineRule[];
}

// An ENABLED row whose stored definition fails validation is still NOT shipped
// — that is correct and unchanged (an invalid rule is one the agent cannot run
// safely, so this fails closed). What was wrong is that the omission was
// SILENT: no log, no telemetry, nothing in the block.
//
// Stored rules go invalid without anyone touching them. compilableRegex()'s
// ReDoS guard above was added AFTER rules were already sitting in
// log_pipeline_rules (until then the server checked only that the pattern
// COMPILED), and the tenant-config bulk import types the whole array as
// z.array(z.any()) (shared/schema.ts) — so both paths leave behind enabled rows
// that today's POST/PATCH would reject. When the row that disappears is a
// `redact` rule, the admin UI keeps showing it enabled while every agent in the
// tenant ships the un-redacted field: a PII leak whose only evidence was the
// absence of a rule id in an agent's config pull.
export interface RejectedPipelineRule {
  id: string;           // the ROW id — what the admin list shows and what a fix must target
  name?: string;
  tenantId?: string;
  actionType?: string;  // drop/sample/redact/enrich — makes a lost redaction greppable
  priority?: number;
  reason: string;       // validatePipelineRule's own reason, verbatim
}

// Every agent in the fleet re-pulls this block on its config interval, so an
// unconditional line per rejected rule is one line per agent per poll — enough
// to bury the very warning it is raising. Announce a given (tenant, row, reason)
// once per window and re-announce after it, so an operator who arrives later
// still sees it; `rejected` in the block carries the un-throttled truth.
const REJECT_LOG_WINDOW_MS = 5 * 60_000;
const REJECT_LOG_MAX_KEYS = 500;
const _rejectLoggedAt = new Map<string, number>();

function reportRejectedRule(r: RejectedPipelineRule): void {
  const key = `${r.tenantId ?? ""}\u0000${r.id}\u0000${r.reason}`;
  const now = Date.now();
  const last = _rejectLoggedAt.get(key);
  if (last !== undefined && now - last < REJECT_LOG_WINDOW_MS) return;
  // Bounded: a tenant churning rule ids must not grow this map without limit.
  // Map preserves insertion order, so the first key is the oldest.
  if (last === undefined && _rejectLoggedAt.size >= REJECT_LOG_MAX_KEYS) {
    const oldest = _rejectLoggedAt.keys().next();
    if (!oldest.done) _rejectLoggedAt.delete(oldest.value);
  }
  _rejectLoggedAt.set(key, now);
  // Spelled out because a redaction rule that fails validation is a data-loss
  // event, not a config nit: the events keep flowing, just without the redaction.
  const consequence = r.actionType === "redact"
    ? " — this tenant's agents ship these events UNREDACTED until it is fixed"
    : " — agents in this tenant are running without it";
  log.error(
    `log-pipeline rule ${r.id}${r.name ? ` ("${r.name}")` : ""} is ENABLED but its stored definition is invalid, so it was NOT shipped to agents: ${r.reason}${consequence}`,
    {
      ruleId: r.id, ruleName: r.name, tenantId: r.tenantId,
      actionType: r.actionType, priority: r.priority, reason: r.reason, shipped: false,
    },
  );
}

export function assembleLogPipelineBlock(rows: LogPipelineRule[]): LogPipelineBlock {
  const rules: any[] = [];
  const rejected: RejectedPipelineRule[] = [];
  for (const r of rows) {
    if (r.enabled === false) continue;
    const def: any = r.definition;
    const check = validatePipelineRule(def);
    if (!check.ok) {
      // Identity comes off the ROW, not the definition: a definition that fails
      // validation may have no usable id/action of its own, and the row id is
      // what the admin UI lists anyway. Fields the row does not carry stay
      // absent rather than being filled with a placeholder.
      const entry: RejectedPipelineRule = {
        id: r.id,
        ...(typeof r.name === "string" && r.name ? { name: r.name } : {}),
        ...(typeof r.tenantId === "string" && r.tenantId ? { tenantId: r.tenantId } : {}),
        ...(isPlainObject(def) && isPlainObject(def.action) && typeof def.action.type === "string"
          ? { actionType: def.action.type } : {}),
        ...(typeof r.priority === "number" ? { priority: r.priority } : {}),
        reason: check.reason ?? "rule failed validation (no reason reported)",
      };
      rejected.push(entry);
      reportRejectedRule(entry);
      continue;
    }
    // The row's id wins so the agent's dedupe + stats key match the admin view.
    rules.push({ ...def, id: r.id, enabled: true });
  }
  return { rules, rejected };
}

// The operator-facing half of the same assembly, for the admin list route.
//
// The admin table reads stored rows, so an enabled row the assembler threw away
// renders exactly like one every agent in the tenant is running: switch on, no
// difference anywhere in the UI. That is how a `redact` rule stays dead for as
// long as nobody re-saves it while the console reports it as protecting the
// tenant's events — the block's `rejected` list already knew, it just never
// reached anything an operator looks at.
//
// Additive by construction: the same rows, same order, same fields, with
// `rejectedReason` (the validator's verbatim reason) added to exactly the rows
// assembleLogPipelineBlock refused to ship. Rows it ships, and rows it never
// considered, come back untouched.
//
// Only ENABLED rows can carry the flag, because only they are being withheld
// from the fleet — a disabled row is not running by the operator's own choice.
// Enabling a stored-invalid row still surfaces the problem: the toggle's PATCH
// sends only `enabled`, so it is not re-validated, but the list refetches on
// success and the row comes back flagged.
export function annotateRejectedRules<T extends LogPipelineRule>(
  rows: T[],
): Array<T & { rejectedReason?: string }> {
  const { rejected } = assembleLogPipelineBlock(rows);
  if (rejected.length === 0) return rows;
  const reasonById = new Map(rejected.map((r) => [r.id, r.reason]));
  return rows.map((r) => {
    const reason = reasonById.get(r.id);
    return reason ? { ...r, rejectedReason: reason } : r;
  });
}

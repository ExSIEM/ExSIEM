/**
 * ExSIEM edge log pipeline — filter / sample / redact / enrich BEFORE ship.
 *
 * The agent tails and collects a lot of events; a single noisy host can flood
 * the SIEM with low-value log lines (cost + bandwidth + storage). This module
 * runs an ordered, server-distributable rule pipeline AT THE EDGE — inside the
 * agent's enqueue() path — so noise is dropped, high-volume sources sampled,
 * secrets/PII redacted, and useful tags enriched IN before an event ever hits
 * the queue/spool and gets shipped.
 *
 * Zero dependencies (Node core only) so it ships next to exsiem-agent.js with
 * nothing to install. The engine is PURE + fully injectable through
 * createLogPipeline() (clock + log), exactly like exsiem-threatscan.js /
 * exsiem-predetect.js, so it is unit-testable without an agent or a network.
 *
 * ── Design guarantees ─────────────────────────────────────────────────────────
 *   - FAIL-OPEN. A bad/throwing rule NEVER loses data: on any per-rule error the
 *     event passes through unchanged by that rule (logged once); on any engine
 *     error the whole event passes through. The pipeline can only ever make you
 *     ship LESS or CLEANER — never lose an event to a crash.
 *   - AGENT-OWN EVENTS BYPASS. The agent's own operational/health signals
 *     (agent-queue, agent-selfprotect/tamper, agent-upgrade, agent-logpipe,
 *     live-query, active-response, and anything in the agent-health category)
 *     are NEVER filtered — operators must always see what the fleet is doing.
 *     The pipeline only applies to collected/tailed log + security telemetry.
 *   - DETERMINISTIC SAMPLING. sample uses a stable string hash of message+source,
 *     not Math.random, so the SAME event key always makes the SAME keep/drop
 *     decision (reproducible across hosts + restarts) while still keeping ~rate
 *     of a high-cardinality stream.
 *   - BOUNDED. A hard rule cap + a per-event wall-clock budget guard against a
 *     pathological rule set stalling the ship path.
 *
 * ── Rule model (documented JSON) ──────────────────────────────────────────────
 *   An ORDERED list. Each rule:
 *     {
 *       "id":      "drop-debug",           // required, unique-ish string
 *       "enabled": true,                    // optional, default true
 *       "match": {                          // optional; {} (or absent) = match all
 *         "source":       "nginx",          // exact event.source
 *         "category":     "web",            // exact event.category
 *         "level":        "debug",          // exact event.level
 *         "messageRegex": "healthcheck",    // JS RegExp source, tested on message
 *         "field": { "name": "path", "regex": "^/ping$" }  // metadata[name] regex
 *       },
 *       "action": { ... }                   // required, see below
 *     }
 *
 *   Actions (exactly one per rule):
 *     { "type": "drop" }
 *         Discard the event entirely (noise reduction). TERMINAL / short-circuits.
 *     { "type": "sample", "rate": 0.1 }
 *         Keep only ~rate (0..1) of matching events, chosen deterministically by
 *         a hash of message+source. A sampled-OUT event short-circuits (dropped);
 *         a kept event falls through to the next rule. rate<=0 drops all, rate>=1
 *         keeps all.
 *     { "type": "redact", "patterns": ["email","aws-key"], "replacement": "***" }
 *         Mask matches in the message AND in every string-valued metadata field.
 *         `patterns` entries are either a built-in set name (see BUILTIN below)
 *         or a custom JS RegExp source. Non-string metadata is untouched.
 *         Mutates and CONTINUES to the next rule.
 *     { "type": "enrich", "tags": {"env":"prod"}, "fields": {"dc":"us-east"} }
 *         Add static tags (into metadata.tags) and fields (into metadata). Existing
 *         metadata keys are NOT clobbered unless "overwrite": true. Mutates and
 *         CONTINUES.
 *
 *   Rules apply in order. The first drop (or sampled-out) short-circuits the rest
 *   for that event; redact/enrich mutate and continue.
 *
 * ── Built-in redaction pattern sets (selectable by name) ──────────────────────
 *   email, ipv4, credit-card, jwt, aws-key, secret  (secret = password=…/token=…
 *   style key=value assignments — the KEY is preserved, only the VALUE is masked).
 *
 * ── Honest limits ─────────────────────────────────────────────────────────────
 *   - Applies ONLY to events the agent ships. It is edge reduction, not a server
 *     retention/parsing policy.
 *   - Deterministic sampling is APPROXIMATE: ~rate over many distinct keys, and
 *     identical (message+source) events share one decision by design.
 *   - Redaction is REGEX-based, not semantic: it masks what the patterns match,
 *     no more, no less. Tune patterns to your data; a novel secret format slips
 *     through until a pattern covers it.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_MAX_RULES = 256;          // compiled pipeline rules kept
const MAX_MATCH_PATTERN_LEN = 4096;     // per messageRegex / field regex source
const MAX_REDACT_PATTERNS = 32;         // patterns per redact rule
const MAX_ENRICH_KEYS = 64;             // tag/field keys per enrich rule
const DEFAULT_PER_EVENT_TIME_MS = 25;   // per-event wall-clock budget across rules
const DEFAULT_REPLACEMENT = "***";
const MAX_REPLACEMENT_LEN = 64;

const ACTION_TYPES = new Set(["drop", "sample", "redact", "enrich"]);

// Agent-own operational / health event sources that ALWAYS bypass the pipeline.
// These are the agent telling you about itself; filtering them would blind the
// operator to the very thing that reduces or shapes their data.
const AGENT_OWN_SOURCES = new Set([
  "agent-queue",       // spool/queue meta events
  "agent-selfprotect", // self-protection / anti-tamper
  "agent-tamper",      // (alias — tamper alarms)
  "agent-health",      // generic health
  "agent-upgrade",     // signed self-upgrade lifecycle
  "agent-logpipe",     // this module's own stats health event
  "live-query",        // on-demand analyst query results
  "active-response",   // server-commanded action outcomes
]);

/**
 * True when an event is one of the agent's OWN operational/health signals and
 * must bypass the pipeline unconditionally. Matches by source OR by the
 * agent-health category (which agent-queue meta events carry). Exported so the
 * agent + tests share one definition.
 */
function isAgentOwnEvent(event) {
  if (!event || typeof event !== "object") return false;
  if (event.source && AGENT_OWN_SOURCES.has(event.source)) return true;
  if (event.category === "agent-health") return true;
  return false;
}

// ── Built-in redaction pattern sets ───────────────────────────────────────────
// Each builtin is { src, flags, keyed? }. `keyed` sets preserve a leading
// key=/key: prefix and mask only the value (so `password=hunter2` becomes
// `password=***`, not `***`). Non-keyed sets replace the whole match.
const BUILTIN_REDACTIONS = {
  email: { src: "[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}", flags: "g" },
  ipv4: { src: "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b", flags: "g" },
  "credit-card": { src: "\\b\\d(?:[ -]?\\d){12,18}\\b", flags: "g" },
  jwt: { src: "\\beyJ[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+", flags: "g" },
  "aws-key": { src: "\\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}\\b", flags: "g" },
  // Keyed secret redaction. Group 2 (the separator) absorbs optional quotes on
  // either side so JSON forms like `"password": "x"` are caught, not just
  // `password=x`. Group 3 (the value, masked) optionally begins with an auth
  // SCHEME word (`Bearer <jwt>`, `Basic <b64>`, …) so the credential AFTER the
  // scheme is masked too — otherwise `Authorization: Bearer eyJ...` would mask
  // only "Bearer" and leak the token in cleartext.
  secret: {
    src: "(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|authorization)(\"?\\s*[=:]\\s*\"?)((?:(?:bearer|basic|digest|negotiate|ntlm|token)\\s+)?[^\\s\"'&,;]+)",
    flags: "gi",
    keyed: true,
  },
};
const BUILTIN_REDACTION_NAMES = Object.keys(BUILTIN_REDACTIONS);

// ── Deterministic sampling ────────────────────────────────────────────────────
// FNV-1a 32-bit string hash — fast, dependency-free, well-distributed. Used to
// derive a stable 0..9999 bucket per event key so sampling is reproducible.
function fnv1a(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i) & 0xff;
    // h *= 16777619, done with imul to stay in 32-bit.
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

/**
 * Deterministic keep decision for a sample rule. Same (message+source) → same
 * result. rate<=0 → always drop; rate>=1 → always keep. Exported for tests.
 */
function sampleKeep(event, rate) {
  const r = Number(rate);
  if (!(r > 0)) return false;      // NaN / <=0 → drop all
  if (r >= 1) return true;         // >=1 → keep all
  const key = String((event && event.message) || "") + "\x00" + String((event && event.source) || "");
  const bucket = fnv1a(key) % 10000;
  return bucket < Math.floor(r * 10000);
}

// ── Rule validation (exported for tests + server reuse) ───────────────────────
function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function compilableRegex(src) {
  if (typeof src !== "string" || src.length === 0) return "regex must be a non-empty string";
  if (src.length > MAX_MATCH_PATTERN_LEN) return "regex too long";
  // Reject catastrophic-backtracking patterns. Server-pushed messageRegex /
  // field.regex / redact patterns run synchronously in enqueue() (.test and
  // global String.replace) on every event's message on the agent's single event
  // loop with no timeout — a nested-quantifier pattern from a malicious/MITM
  // server freezes the agent on a long message. Mirrors exsiem-threatscan.js /
  // exsiem-credguard.js / exsiem-predetect.js.
  if (/(\([^)]*[+*][^)]*\)|\{\d+,?\d*\})\s*[+*{]/.test(src) || /[+*]\s*[+*]/.test(src)
      || /\([^)]*\|[^)]*\)\s*[+*{]/.test(src)) {   // alternation-group quantifier, e.g. (a|a)+
    return "regex risks catastrophic backtracking (nested quantifier)";
  }
  // Adjacent OVERLAPPING unbounded quantifiers with no separating literal
  // (\d+\d+, \w+\w+, \S+\S+, .*.*, \d+\w+, [^x]+[^y]+) — polynomial backtracking
  // the checks above miss because an atom sits between the two quantifiers.
  // Evaluated on a copy with group syntax REMOVED: `\d+(?:\d+)x` backtracks
  // exactly like `\d+\d+x`, and the group-aware server guard (customParserEngine
  // isSafeRegex) was bypassed by that spelling until it learned the same — this
  // copy had the same hole (measured 1 020 ms on a 2 KB message). Kept in
  // lockstep with the server guard.
  const flat = src.replace(/\((?:\?[:=!<]?)?/g, "").replace(/\)/g, "");
  const WIDE = String.raw`(?:\\[dwsSDW]|\.|\[[^\]]*\])`;
  const same = new RegExp(String.raw`(\\[dwsSDW]|\[[^\]]*\])[+*]\1[+*]`);
  const dotdot = /\.[*+]\.[*+]/;
  // Two wide atoms whose sets cannot be disjoint: any negated class / \S / \D / \W /
  // `.` against any other wide atom, and \d or \w against \d, \w or a positive class.
  const broadPair = new RegExp(String.raw`(?:\[\^[^\]]*\]|\\[SDW]|\.)[+*]${WIDE}[+*]|${WIDE}[+*](?:\[\^[^\]]*\]|\\[SDW]|\.)[+*]`);
  const wordDigit = /\\[dw][+*](?:\\[dw]|\[[^\]^][^\]]*\])[+*]|\[[^\]^][^\]]*\][+*]\\[dw][+*]/;
  if (same.test(flat) || dotdot.test(flat) || broadPair.test(flat) || wordDigit.test(flat)) {
    return "regex risks catastrophic backtracking (adjacent overlapping quantifiers)";
  }
  // Polynomial degree >=3: three or more broad greedy runs (.* .+ \S* \S+ [^..]*)
  // give O(n^k) that no message-length cap tames (e.g. .*a.*a.*b).
  if ((src.match(/(\.\s*[*+]|\\[SDW]\s*[*+]|\[\^[^\]]*\]\s*[*+])/g) || []).length >= 3) {
    return "regex risks catastrophic backtracking (polynomial greedy degree)";
  }
  try { new RegExp(src); return null; } catch (e) { return `invalid regex — ${e.message}`; }
}

/**
 * Validate a single pipeline rule against the documented schema. Pure, never
 * throws. Returns { ok, reason? }. The server calls this on admin input and the
 * agent calls it at load time — a bad rule is rejected, not crashed on.
 */
function validatePipelineRule(rule) {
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
      if (BUILTIN_REDACTIONS[p]) continue;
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
    for (const [k, v] of [["tags", action.tags], ["fields", action.fields]]) {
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

// ── Rule compilation ──────────────────────────────────────────────────────────
// Assumes validatePipelineRule already passed. Compiles regexes ONCE. Match
// regexes are non-global (used with .test); redaction regexes are global (used
// with String.replace, whose lastIndex resets each call, so reuse is safe).
function compileRedactionPattern(name, replacement) {
  const builtin = BUILTIN_REDACTIONS[name];
  if (builtin) {
    const re = new RegExp(builtin.src, builtin.flags);
    if (builtin.keyed) {
      return { re, fn: (m, key, sep) => `${key}${sep}${replacement}` };
    }
    return { re, fn: () => replacement };
  }
  // Custom source — ensure it is global so replace() masks every occurrence.
  const re = new RegExp(name, "g");
  return { re, fn: () => replacement };
}

function compilePipelineRule(rule) {
  const m = isPlainObject(rule.match) ? rule.match : {};
  const match = {
    source: typeof m.source === "string" ? m.source : undefined,
    category: typeof m.category === "string" ? m.category : undefined,
    level: typeof m.level === "string" ? m.level : undefined,
    messageRe: m.messageRegex !== undefined ? new RegExp(m.messageRegex) : null,
    fieldName: (m.field && typeof m.field.name === "string") ? m.field.name : undefined,
    fieldRe: (m.field && m.field.regex !== undefined) ? new RegExp(m.field.regex) : null,
  };

  const a = rule.action;
  const action = { type: a.type };
  if (a.type === "sample") {
    action.rate = Number(a.rate);
  } else if (a.type === "redact") {
    const replacement = typeof a.replacement === "string" ? a.replacement : DEFAULT_REPLACEMENT;
    action.replacement = replacement;
    action.patterns = a.patterns.map((p) => compileRedactionPattern(p, replacement));
  } else if (a.type === "enrich") {
    action.tags = isPlainObject(a.tags) ? a.tags : null;
    action.fields = isPlainObject(a.fields) ? a.fields : null;
    action.overwrite = a.overwrite === true;
  }

  return { id: rule.id, match, action };
}

// ── Match evaluation ──────────────────────────────────────────────────────────
function ruleMatches(compiled, event) {
  const m = compiled.match;
  if (m.source !== undefined && event.source !== m.source) return false;
  if (m.category !== undefined && event.category !== m.category) return false;
  if (m.level !== undefined && event.level !== m.level) return false;
  if (m.messageRe && !m.messageRe.test(String(event.message == null ? "" : event.message))) return false;
  if (m.fieldName !== undefined) {
    const md = event.metadata;
    const val = md && typeof md === "object" ? md[m.fieldName] : undefined;
    if (val === undefined || val === null) return false;
    if (m.fieldRe && !m.fieldRe.test(String(val))) return false;
  }
  return true;
}

// ── Action application (mutating) ─────────────────────────────────────────────
function redactString(str, patterns) {
  let out = str;
  for (const p of patterns) out = out.replace(p.re, p.fn);
  return out;
}

// Returns true if anything was actually masked (for stats).
function applyRedact(event, action) {
  let changed = false;
  if (typeof event.message === "string" && event.message.length) {
    const next = redactString(event.message, action.patterns);
    if (next !== event.message) { event.message = next; changed = true; }
  }
  const md = event.metadata;
  if (md && typeof md === "object" && !Array.isArray(md)) {
    for (const k of Object.keys(md)) {
      const v = md[k];
      if (typeof v === "string" && v.length) {
        const next = redactString(v, action.patterns);
        if (next !== v) { md[k] = next; changed = true; }
      }
    }
  }
  return changed;
}

function applyEnrich(event, action) {
  if (!event.metadata || typeof event.metadata !== "object" || Array.isArray(event.metadata)) {
    event.metadata = {};
  }
  const md = event.metadata;
  if (action.tags) {
    if (!md.tags || typeof md.tags !== "object" || Array.isArray(md.tags)) md.tags = {};
    for (const [k, v] of Object.entries(action.tags)) {
      if (action.overwrite || md.tags[k] === undefined) md.tags[k] = v;
    }
  }
  if (action.fields) {
    for (const [k, v] of Object.entries(action.fields)) {
      if (action.overwrite || md[k] === undefined) md[k] = v;
    }
  }
}

// ── Factory ───────────────────────────────────────────────────────────────────
/**
 * createLogPipeline(deps) — deps: { now?, log?, maxRules?, perEventTimeMs? }.
 *   now() -> ms   (default Date.now; injectable for the per-event time guard)
 *   log(msg)      (default noop; the agent passes a console.warn)
 */
function createLogPipeline(deps = {}) {
  const now = typeof deps.now === "function" ? deps.now : () => Date.now();
  const log = typeof deps.log === "function" ? deps.log : () => {};
  const maxRules = deps.maxRules || DEFAULT_MAX_RULES;
  const perEventTimeMs = deps.perEventTimeMs || DEFAULT_PER_EVENT_TIME_MS;

  let compiledRules = [];
  const loggedOnce = new Set();
  function logOnce(key, msg) {
    if (loggedOnce.has(key)) return;
    loggedOnce.add(key);
    log(msg);
  }

  const stats = { evaluated: 0, passed: 0, dropped: 0, sampledOut: 0, redacted: 0, enriched: 0, errors: 0, bypassed: 0 };

  /**
   * Load (recompile) the ordered rule list. Replaces the active set wholesale.
   * Never throws — an invalid rule is skipped with a warning. Returns a summary
   * for the banner/logs.
   */
  function load(cfg = {}) {
    const warnings = [];
    const rules = Array.isArray(cfg.logPipelineRules) ? cfg.logPipelineRules : [];
    const next = [];
    const seen = new Set();
    for (const r of rules) {
      if (next.length >= maxRules) { warnings.push(`rule set truncated at cap ${maxRules}`); break; }
      if (r && r.enabled === false) continue; // disabled rules are simply not loaded
      const v = validatePipelineRule(r);
      if (!v.ok) { warnings.push(`skipped rule '${r && r.id}': ${v.reason}`); continue; }
      if (seen.has(r.id)) { warnings.push(`duplicate rule id '${r.id}'`); continue; }
      seen.add(r.id);
      try { next.push(compilePipelineRule(r)); }
      catch (e) { warnings.push(`failed to compile rule '${r.id}': ${e.message}`); }
    }
    compiledRules = next;
    loggedOnce.clear();
    return { ruleCount: compiledRules.length, warnings };
  }

  function isActive() {
    return compiledRules.length > 0;
  }

  function ruleCount() {
    return compiledRules.length;
  }

  /**
   * Run one event through the pipeline. Returns the (possibly-mutated) event, or
   * null to DROP it. FAIL-OPEN: a per-rule error skips that rule and leaves the
   * event unchanged by it; an engine-level error returns the event unchanged.
   * The event is mutated in place (redact/enrich); callers pass the object they
   * intend to enqueue.
   *
   * NOTE: agent-own operational events are NOT filtered here — the caller checks
   * isAgentOwnEvent() and bypasses. This method assumes a filterable event, but
   * defends anyway so a direct/test call can't drop a health signal.
   */
  function applyPipeline(event) {
    stats.evaluated++;
    try {
      // Bypass + passthrough are inside the try so even a pathological event
      // (e.g. a throwing property getter) can never escape the fail-open guard.
      if (isAgentOwnEvent(event)) { stats.bypassed++; return event; }
      if (compiledRules.length === 0) { stats.passed++; return event; }
      const start = now();
      for (const rule of compiledRules) {
        if (now() - start > perEventTimeMs) {
          logOnce("per-event-budget", "Log pipeline hit per-event time budget; remaining rules skipped for this event");
          break;
        }
        try {
          if (!ruleMatches(rule, event)) continue;
          const a = rule.action;
          if (a.type === "drop") { stats.dropped++; return null; }
          if (a.type === "sample") {
            if (!sampleKeep(event, a.rate)) { stats.sampledOut++; return null; }
            continue; // kept — fall through
          }
          if (a.type === "redact") { if (applyRedact(event, a)) stats.redacted++; continue; }
          if (a.type === "enrich") { applyEnrich(event, a); stats.enriched++; continue; }
        } catch (e) {
          // Fail-open per rule: skip the offending rule, leave the event as-is.
          stats.errors++;
          logOnce(`rule-error:${rule.id}`, `Log pipeline rule '${rule.id}' errored (skipped, event passes through): ${e && e.message ? e.message : String(e)}`);
        }
      }
      stats.passed++;
      return event;
    } catch (e) {
      // Fail-open engine-wide: never lose an event to a pipeline bug.
      stats.errors++;
      logOnce("engine-error", `Log pipeline engine error (event passed through unchanged): ${e && e.message ? e.message : String(e)}`);
      return event;
    }
  }

  function getStats() {
    return { ...stats, ruleCount: compiledRules.length };
  }

  function resetStats() {
    for (const k of Object.keys(stats)) stats[k] = 0;
  }

  return { load, applyPipeline, isActive, ruleCount, getStats, resetStats };
}

module.exports = {
  createLogPipeline,
  // Pure helpers exported for unit tests + server-side reuse (kept in lockstep
  // with server/logPipeline.ts — change BOTH if the rule grammar changes).
  validatePipelineRule,
  // The agent's ReDoS guard for an operator/server-supplied pattern: null when
  // the pattern may be compiled, otherwise the reason it may not. Also used by
  // exsiem-multiline.js for multilineStartPattern.
  compilableRegex,
  isAgentOwnEvent,
  sampleKeep,
  fnv1a,
  BUILTIN_REDACTIONS,
  BUILTIN_REDACTION_NAMES,
  AGENT_OWN_SOURCES,
  ACTION_TYPES,
};

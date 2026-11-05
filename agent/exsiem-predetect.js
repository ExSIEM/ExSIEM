/**
 * ExSIEM agent-side pre-detection engine.
 *
 * A compiled, local detection-rule engine that lets an endpoint agent flag
 * high-confidence threats ON THE ENDPOINT — even when the SIEM manager is
 * unreachable. Verdicts ride the durable disk spool, so a detection made while
 * offline is buffered and delivered the moment connectivity returns. (In the
 * common alternative design the agent is a log shipper and every rule runs on
 * the manager, so nothing is detected while the manager is down.)
 *
 * It evaluates a compact JSON rule format against two event streams the agent
 * already produces:
 *
 *   1. NEW PROCESSES — {pid, cmd, user} from the existing listProcesses(); the
 *      engine sees a process once, the first cycle its PID appears.
 *   2. LOG LINES — the raw lines the agent already tails (auth log, syslog,
 *      custom tails). The engine is fed the line; it never re-ingests its own
 *      alert output (see the source==='pre-detection' guard) so there is no
 *      feedback loop.
 *
 * Zero dependencies (Node core only) so it ships next to exsiem-agent.js with
 * nothing to install. All impurity (clock, log) is injectable via
 * createPreDetect() so the engine is fully unit-testable, exactly like
 * exsiem-threatscan.js / exsiem-actions.js.
 *
 * ── Rule schema (documented, validated both sides — see server/predetect.ts) ──
 *   {
 *     "id":       "brute_force_ssh",           // required, unique-ish string
 *     "name":     "SSH brute force",           // required, human name
 *     "severity": "high",                      // critical|high|medium|low
 *     "target":   "log",                       // "process" | "log"
 *     "match": {                               // exactly one of any|all
 *       "any": [                               //   any: OR of conditions
 *         { "field": "line", "contains": "Failed password", "nocase": true }
 *       ]
 *     },
 *     "threshold": { "count": 5, "windowSecs": 60 },  // optional (see below)
 *     "mitre":     "T1110",                    // optional ATT&CK technique id
 *     "enabled":   true
 *   }
 *
 * Condition fields by target:  process → cmd|user,  log → line|source.
 * Each condition has EXACTLY ONE matcher: `regex` (JS RegExp), `contains`
 * (substring) or `equals` (exact), with an optional `nocase`.
 *
 * Matching modes:
 *   - Simple single-shot: a match on the conditions fires an event immediately.
 *   - Thresholded: when `threshold` is present the rule counts matches in a
 *     bounded in-memory sliding window and fires ONCE when the Nth match lands
 *     inside `windowSecs` (e.g. 5 failed logins in 60s → one brute-force event),
 *     then resets — so it fires at the threshold, not before, and re-arms for
 *     the next burst. The window is bounded and holds only timestamps.
 *
 * ── Honest limits (this is NOT a full SIEM correlation language) ──────────────
 *   - Conditions are regex / substring / exact only. No cross-event joins, no
 *     field arithmetic, no reference to prior events beyond the per-rule count.
 *   - Sliding windows live in memory: an agent restart resets every counter, so
 *     an in-progress brute force that straddles a restart may not fire.
 *   - Matched content is only ever SEARCHED, never executed or shelled out.
 *   - Bounded by design: max rule count, per-condition pattern length, a
 *     per-event wall-clock budget across rules, and a capped window per rule.
 *   - The 11 built-in process rules (DEFAULT_PROCESS_RULES) are always compiled
 *     in first so out-of-the-box behavior is preserved with no server rules;
 *     server + inline rules ADD to them.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_MAX_RULES = 512;            // compiled rules kept
const MAX_CONDITIONS_PER_RULE = 32;
const MAX_PATTERN_LEN = 8192;             // per condition pattern

// True when a regex risks catastrophic backtracking. Agent regexes are .test()'d
// synchronously with no preemption, so a `(a+)+$` from a malicious/MITM server
// would freeze the whole event loop on the first long input. Reject nested/adjacent
// quantifiers + quantified alternation groups. Shared by the single-rule and
// sequence-step validators.
function isCatastrophicRegex(pattern) {
  const p = String(pattern);
  return /(\([^)]*[+*][^)]*\)|\{\d+,?\d*\})\s*[+*{]/.test(p)
      || /[+*]\s*[+*]/.test(p)
      || /\([^)]*\|[^)]*\)\s*[+*{]/.test(p)
      // Polynomial degree >= 3 (.*a.*a.*b) and .*.* — no parens, no adjacent
      // quantifiers, so the checks above passed them; threatscan/logpipe reject them.
      || (p.match(/(\.\s*[*+]|\\[SDW]\s*[*+]|\[\^[^\]]*\]\s*[*+])/g) || []).length >= 3
      || /\.[*+]\.[*+]/.test(p)
      // The same atom quantified twice in a row (\w+\w+!, \d+\d+x, [a-z]+[a-z]+!):
      // no nesting and no adjacent quantifier characters, so every check above
      // passed it, yet `\w+\w+!` held the event loop for 14 s on one 3,000-
      // character command line. exsiem-logpipe.js has refused this shape for
      // pipeline rules all along; predetect conditions run on the same loop.
      || /(\\[dwsSDW])[+*]\1[+*]/.test(p)
      || /(\[[^\]]*\])[+*]\1[+*]/.test(p);
}
const DEFAULT_PER_EVAL_MS = 50;           // wall-clock budget per evaluated event
const DEFAULT_MAX_WINDOW_ENTRIES = 4096;  // sliding-window timestamps kept per rule
const MAX_MATCHED_LEN = 240;              // truncation of the matched string in metadata
const MAX_WINDOW_SECS = 86400;            // 24h ceiling on a threshold window
const MAX_THRESHOLD_COUNT = 100000;

const VALID_TARGETS = new Set(["process", "log", "connection", "container"]);

// ── Inline prevention (Tier 1) — DETECT-ONLY BY DEFAULT, HARD-GATED ──────────
// A detection rule MAY request a response beyond logging. The agent only ever
// escalates past "detect" when the operator has explicitly armed enforcement
// (preventionMode === "enforce") AND the rule opts in with a response. This is a
// deliberately conservative decision layer: the resolved `enforcement` rides on
// the detection event so a downstream actioner (exsiem-actions.js) can act, but
// the DEFAULT — and the default for any unknown/absent response or mode — is
// always "detect" (log only, never touch the endpoint).
const PREVENTION_ACTIONS = new Set(["detect", "block", "quarantine", "kill"]);
const VALID_PREVENTION_MODES = new Set(["detect", "enforce"]);

/**
 * Resolve what the agent should actually DO for a matched rule. Pure; never
 * throws. Returns one of PREVENTION_ACTIONS. Guarantees:
 *   - mode !== "enforce"           → "detect" (gate closed: never enforce)
 *   - unknown/absent ruleResponse  → "detect" (fail safe)
 *   - armed + valid rule response  → that response
 */
function resolveEnforcement(ruleResponse, mode) {
  const m = String(mode || "detect").toLowerCase();
  if (m !== "enforce") return "detect";                       // hard gate closed
  const req = String(ruleResponse || "detect").toLowerCase();
  if (!PREVENTION_ACTIONS.has(req)) return "detect";          // unknown → fail safe
  return req;
}
const FIELDS_BY_TARGET = {
  // cmd/user are the classic fields the periodic process monitor supplies; the
  // process-EXEC telemetry stream (exsiem-proctree.js) additionally supplies
  // lineage fields ppid/parentName plus exe/cwd, so admins can write rules like
  // parentName=='winword.exe' AND cmd contains 'powershell'. All optional — a
  // rule on cmd/user still matches the plain periodic stream.
  process: new Set(["cmd", "user", "ppid", "parentName", "exe", "cwd"]),
  log: new Set(["line", "source"]),
  // Network connections enumerated by exsiem-netmon.js. remotePort/localPort/pid
  // arrive as numbers; the matchers stringify, so `equals: "4444"` matches
  // remotePort 4444 and `regex` works on the stringified value.
  connection: new Set(["remoteIp", "remotePort", "localPort", "proto", "direction", "process", "pid", "state"]),
  // Containers enumerated by exsiem-container.js. privileged/hostNetwork/hostPid/
  // rootUser/mountsSock arrive as booleans; the matchers stringify, so
  // `equals: "true"` matches privileged===true. `image` is a regex/substring
  // target (e.g. an untrusted-registry match). capabilities is the space-joined
  // added-capability list.
  container: new Set(["image", "imageId", "name", "containerId", "command", "ports", "privileged", "hostNetwork", "hostPid", "rootUser", "mountsSock", "capabilities", "state", "runtime"]),
};

// Map a rule `severity` onto the agent log-pipeline levels.
const SEVERITY_TO_LEVEL = {
  critical: "error", high: "error",
  medium: "warn",
  low: "info",
};
const VALID_SEVERITIES = new Set(Object.keys(SEVERITY_TO_LEVEL));

function severityToLevel(sev) {
  return SEVERITY_TO_LEVEL[String(sev || "").toLowerCase()] || "error";
}

function truncate(v, n) {
  const s = v == null ? "" : String(v);
  return s.length > n ? s.slice(0, n) : s;
}

// ── Built-in process rules ────────────────────────────────────────────────────
// The 11 hardcoded SUSPICIOUS_PATTERNS the agent shipped before this engine,
// re-expressed as detection rules so the default out-of-the-box behavior is
// preserved even with no server-managed or inline rules. Loaded FIRST; server +
// inline rules add to (never replace) these.
const DEFAULT_PROCESS_RULES = [
  { id: "builtin-ps-encoded", name: "PowerShell encoded command", severity: "high", target: "process", mitre: "T1059.001",
    match: { any: [{ field: "cmd", regex: "powershell.*-enc(odedcommand)?\\s+[a-zA-Z0-9+/]{50,}", nocase: true }] } },
  { id: "builtin-ps-hidden", name: "PowerShell hidden window", severity: "high", target: "process", mitre: "T1059.001",
    match: { any: [{ field: "cmd", regex: "powershell.*-w\\s+hidden", nocase: true }] } },
  { id: "builtin-ps-downloadstring", name: "PowerShell download & execute", severity: "high", target: "process", mitre: "T1059.001",
    match: { any: [{ field: "cmd", regex: "powershell.*downloadstring", nocase: true }] } },
  { id: "builtin-curl-pipe-sh", name: "curl piped to shell", severity: "high", target: "process", mitre: "T1059.004",
    match: { any: [{ field: "cmd", regex: "curl.*\\|\\s*sh", nocase: true }] } },
  { id: "builtin-wget-pipe-sh", name: "wget piped to shell", severity: "high", target: "process", mitre: "T1059.004",
    match: { any: [{ field: "cmd", regex: "wget.*-O\\s*-.*\\|\\s*sh", nocase: true }] } },
  { id: "builtin-reverse-shell", name: "Reverse shell via /dev/tcp", severity: "critical", target: "process", mitre: "T1059.004",
    match: { any: [{ field: "cmd", regex: "bash\\s+-i\\s+>&\\s*/dev/tcp", nocase: true }] } },
  { id: "builtin-nc-exec", name: "Netcat -e shell", severity: "critical", target: "process", mitre: "T1059.004",
    match: { any: [{ field: "cmd", regex: "nc\\s+-e\\s+/bin", nocase: true }] } },
  { id: "builtin-python-socket", name: "Python inline socket exec", severity: "high", target: "process", mitre: "T1059.006",
    match: { any: [{ field: "cmd", regex: "python[^\\n]{0,128}-c[^\\n]{0,128}import[^\\n]{0,128}socket", nocase: true }] } },
  { id: "builtin-tmp-exec", name: "Execution from /tmp", severity: "medium", target: "process", mitre: "T1059.004",
    match: { any: [{ field: "cmd", regex: "/tmp/[a-zA-Z0-9]{8,}\\s" }] } },
  { id: "builtin-mshta-http", name: "mshta remote execution", severity: "high", target: "process", mitre: "T1218.005",
    match: { any: [{ field: "cmd", regex: "mshta\\s+http", nocase: true }] } },
  { id: "builtin-regsvr32-squiblydoo", name: "regsvr32 Squiblydoo", severity: "high", target: "process", mitre: "T1218.010",
    match: { any: [{ field: "cmd", regex: "regsvr32[^\\n]{0,128}/s[^\\n]{0,128}/u[^\\n]{0,128}http", nocase: true }] } },
];

// ── Rule validation (exported for tests + server reuse) ───────────────────────
/**
 * Validate a JSON detection rule against the documented schema. Returns
 * { ok, reason? }. Pure and never throws — the server calls this on admin input
 * and the agent calls it at load time; a bad rule is rejected, not crashed on.
 */
function validateDetectionRule(rule) {
  if (!rule || typeof rule !== "object" || Array.isArray(rule)) return { ok: false, reason: "rule must be an object" };
  if (typeof rule.id !== "string" || !rule.id.trim()) return { ok: false, reason: "rule.id (string) is required" };
  if (rule.id.length > 200) return { ok: false, reason: "rule.id too long" };
  if (typeof rule.name !== "string" || !rule.name.trim()) return { ok: false, reason: "rule.name (string) is required" };
  if (rule.name.length > 200) return { ok: false, reason: "rule.name too long" };
  if (rule.severity !== undefined && !VALID_SEVERITIES.has(String(rule.severity).toLowerCase())) {
    return { ok: false, reason: `invalid severity '${rule.severity}'` };
  }
  const target = String(rule.target || "").toLowerCase();
  if (!VALID_TARGETS.has(target)) return { ok: false, reason: `target must be one of ${[...VALID_TARGETS].join(", ")}` };
  if (rule.mitre !== undefined && rule.mitre !== null && rule.mitre !== "") {
    if (typeof rule.mitre !== "string" || !/^T\d{4}(\.\d{3})?$/.test(rule.mitre)) {
      return { ok: false, reason: `mitre must be a technique id like 'T1059' or 'T1059.001'` };
    }
  }
  // Optional inline-prevention response. Absent ⇒ detect (log only). Requesting
  // block/quarantine/kill only takes effect when the agent is armed with
  // preventionMode="enforce"; otherwise it's recorded but not acted on.
  if (rule.response !== undefined && rule.response !== null && rule.response !== "") {
    if (typeof rule.response !== "string" || !PREVENTION_ACTIONS.has(String(rule.response).toLowerCase())) {
      return { ok: false, reason: `response must be one of ${[...PREVENTION_ACTIONS].join("|")}` };
    }
  }

  if (!rule.match || typeof rule.match !== "object" || Array.isArray(rule.match)) {
    return { ok: false, reason: "rule.match (object with any|all) is required" };
  }
  const modes = ["any", "all"].filter((k) => rule.match[k] !== undefined);
  if (modes.length !== 1) return { ok: false, reason: "rule.match must have exactly one of 'any' or 'all'" };
  const conds = rule.match[modes[0]];
  if (!Array.isArray(conds) || conds.length === 0) return { ok: false, reason: `rule.match.${modes[0]} must be a non-empty array` };
  if (conds.length > MAX_CONDITIONS_PER_RULE) return { ok: false, reason: `too many conditions (max ${MAX_CONDITIONS_PER_RULE})` };

  const allowedFields = FIELDS_BY_TARGET[target];
  for (const c of conds) {
    if (!c || typeof c !== "object" || Array.isArray(c)) return { ok: false, reason: "each condition must be an object" };
    if (typeof c.field !== "string" || !allowedFields.has(c.field)) {
      return { ok: false, reason: `condition field must be one of ${[...allowedFields].join("|")} for target ${target}` };
    }
    const matchers = ["regex", "contains", "equals"].filter((k) => c[k] !== undefined);
    if (matchers.length !== 1) return { ok: false, reason: `condition on '${c.field}' must have exactly one of regex|contains|equals` };
    const kind = matchers[0];
    if (typeof c[kind] !== "string" || c[kind].length === 0) return { ok: false, reason: `condition ${kind} must be a non-empty string` };
    if (c[kind].length > MAX_PATTERN_LEN) return { ok: false, reason: `condition ${kind} pattern too long` };
    if (kind === "regex") {
      // Reject catastrophic-backtracking patterns. A server-pushed regex is
      // re.test()'d synchronously against process cmdlines / log lines /
      // connections on the agent's single event loop with no execution timeout
      // (JS has no regex preemption, and predetect's perEvalMs check only runs
      // BETWEEN rules, not within one .test()). Without this a malicious/MITM
      // server pushes `(a+)+$` and freezes the whole agent — monitoring,
      // heartbeats, spool delivery, active-response — on the first long match.
      // Mirrors the guard already in exsiem-threatscan.js / exsiem-credguard.js.
      if (isCatastrophicRegex(c.regex)) {   // e.g. (a+)+$, (a|a)+ — nested/alternation quantifier
        return { ok: false, reason: `condition regex risks catastrophic backtracking (nested quantifier)` };
      }
      try { new RegExp(c.regex, c.nocase ? "i" : ""); }
      catch (e) { return { ok: false, reason: `invalid regex — ${e.message}` }; }
    }
  }

  if (rule.threshold !== undefined && rule.threshold !== null) {
    const t = rule.threshold;
    if (typeof t !== "object" || Array.isArray(t)) return { ok: false, reason: "threshold must be an object" };
    if (!Number.isInteger(t.count) || t.count < 1 || t.count > MAX_THRESHOLD_COUNT) {
      return { ok: false, reason: `threshold.count must be an integer 1..${MAX_THRESHOLD_COUNT}` };
    }
    if (!Number.isInteger(t.windowSecs) || t.windowSecs < 1 || t.windowSecs > MAX_WINDOW_SECS) {
      return { ok: false, reason: `threshold.windowSecs must be an integer 1..${MAX_WINDOW_SECS}` };
    }
  }
  return { ok: true };
}

// ── Rule compilation ──────────────────────────────────────────────────────────
// Assumes validateDetectionRule already passed. Compiles each condition's
// matcher once, so evaluation is only string ops. Called once per rule-set load.
function compileDetectionRule(rule) {
  const target = String(rule.target).toLowerCase();
  const mode = rule.match.any !== undefined ? "any" : "all";
  const rawConds = rule.match[mode];
  const conditions = rawConds.map((c) => {
    const field = c.field;
    if (c.regex !== undefined) {
      const re = new RegExp(c.regex, c.nocase ? "i" : "");
      return { field, test: (v) => (v ? re.test(v) : false) };
    }
    if (c.contains !== undefined) {
      const nocase = !!c.nocase;
      const needle = nocase ? c.contains.toLowerCase() : c.contains;
      return { field, test: (v) => (v ? (nocase ? v.toLowerCase() : v).indexOf(needle) !== -1 : false) };
    }
    // equals
    const nocase = !!c.nocase;
    const target2 = nocase ? c.equals.toLowerCase() : c.equals;
    return { field, test: (v) => (v == null ? false : (nocase ? String(v).toLowerCase() : String(v)) === target2) };
  });
  let threshold = null;
  if (rule.threshold && Number.isInteger(rule.threshold.count)) {
    threshold = { count: rule.threshold.count, windowMs: rule.threshold.windowSecs * 1000 };
  }
  return {
    id: rule.id,
    name: rule.name,
    severity: rule.severity ? String(rule.severity).toLowerCase() : "high",
    target,
    mitre: rule.mitre || null,
    mode,
    conditions,
    threshold,
    window: [],       // sliding-window timestamps (thresholded rules only)
    builtin: rule.builtin === true,
    response: rule.response ? String(rule.response).toLowerCase() : "detect",
  };
}

// ── On-device sequence correlation (Tier 5) ──────────────────────────────────
// A "durable, joined" multi-step detector that fires when an ORDERED sequence of
// sub-matches occurs within a window, tied together by a shared entity key (pid /
// user / remoteIp …). e.g. "a process ran an encoded PowerShell (step 0), then the
// SAME pid opened a connection to :4444 (step 1) within 60s". State is kept in the
// engine (survives across evals) and is bounded per rule. Additive: a rule with a
// `sequence` field is a sequence rule; everything else is the existing single-event
// path, untouched.
const MAX_SEQUENCE_STEPS = 6;
const DEFAULT_SEQ_MAX_KEYS = 5000;

// Build condition testers for a step's `match` ({ any|all: [{field, regex|contains
// |equals, nocase?}] }). Returns { mode, conditions:[{field, test}] } or throws.
function compileMatchConditions(match, target) {
  const allowedFields = FIELDS_BY_TARGET[target];
  const mode = match.any !== undefined ? "any" : "all";
  const raw = match[mode];
  const conditions = raw.map((c) => {
    if (!allowedFields.has(c.field)) throw new Error(`field '${c.field}' invalid for target ${target}`);
    if (c.regex !== undefined) {
      const re = new RegExp(c.regex, c.nocase ? "i" : "");
      return { field: c.field, test: (v) => (v ? re.test(v) : false) };
    }
    if (c.contains !== undefined) {
      const needle = c.nocase ? c.contains.toLowerCase() : c.contains;
      return { field: c.field, test: (v) => (v ? (c.nocase ? v.toLowerCase() : v).indexOf(needle) !== -1 : false) };
    }
    const eq = c.nocase ? String(c.equals).toLowerCase() : String(c.equals);
    return { field: c.field, test: (v) => (v == null ? false : (c.nocase ? String(v).toLowerCase() : String(v)) === eq) };
  });
  return { mode, conditions };
}

// Validate a sequence rule. Returns { ok, reason }. Pure; never throws.
function validateSequenceRule(rule) {
  if (typeof rule.id !== "string" || !rule.id.trim()) return { ok: false, reason: "rule.id (string) is required" };
  if (typeof rule.name !== "string" || !rule.name.trim()) return { ok: false, reason: "rule.name (string) is required" };
  if (rule.severity !== undefined && !VALID_SEVERITIES.has(String(rule.severity).toLowerCase())) {
    return { ok: false, reason: `invalid severity '${rule.severity}'` };
  }
  if (rule.response !== undefined && rule.response !== null && rule.response !== ""
      && !PREVENTION_ACTIONS.has(String(rule.response).toLowerCase())) {
    return { ok: false, reason: `response must be one of ${[...PREVENTION_ACTIONS].join("|")}` };
  }
  const seq = rule.sequence;
  if (!seq || typeof seq !== "object") return { ok: false, reason: "rule.sequence must be an object" };
  if (typeof seq.join !== "string" || !seq.join.trim()) return { ok: false, reason: "sequence.join (a field name) is required" };
  const within = Number(seq.withinSecs);
  if (!Number.isFinite(within) || within <= 0 || within > MAX_WINDOW_SECS) {
    return { ok: false, reason: `sequence.withinSecs must be 1..${MAX_WINDOW_SECS}` };
  }
  if (!Array.isArray(seq.steps) || seq.steps.length < 2) return { ok: false, reason: "sequence.steps needs at least 2 steps" };
  if (seq.steps.length > MAX_SEQUENCE_STEPS) return { ok: false, reason: `too many steps (max ${MAX_SEQUENCE_STEPS})` };
  for (const st of seq.steps) {
    const t = String(st && st.target || "").toLowerCase();
    if (!VALID_TARGETS.has(t)) return { ok: false, reason: `step.target must be one of ${[...VALID_TARGETS].join(", ")}` };
    if (!st.match || typeof st.match !== "object") return { ok: false, reason: "each step needs a match object" };
    const modes = ["any", "all"].filter((k) => st.match[k] !== undefined);
    if (modes.length !== 1) return { ok: false, reason: "step.match needs exactly one of any|all" };
    const conds = st.match[modes[0]];
    if (!Array.isArray(conds) || conds.length === 0 || conds.length > MAX_CONDITIONS_PER_RULE) {
      return { ok: false, reason: "step conditions must be a non-empty bounded array" };
    }
    const allowed = FIELDS_BY_TARGET[t];
    for (const c of conds) {
      if (!c || typeof c.field !== "string" || !allowed.has(c.field)) return { ok: false, reason: `bad step condition field for target ${t}` };
      const matchers = ["regex", "contains", "equals"].filter((k) => c[k] !== undefined);
      if (matchers.length !== 1) return { ok: false, reason: "step condition needs exactly one of regex|contains|equals" };
      if (typeof c[matchers[0]] !== "string" || !c[matchers[0]] || c[matchers[0]].length > MAX_PATTERN_LEN) {
        return { ok: false, reason: "step condition matcher must be a bounded non-empty string" };
      }
      if (matchers[0] === "regex" && isCatastrophicRegex(c.regex)) return { ok: false, reason: "step regex rejected (ReDoS risk)" };
    }
  }
  return { ok: true };
}

function compileSequenceRule(rule) {
  const seq = rule.sequence;
  return {
    id: rule.id,
    name: rule.name,
    severity: rule.severity ? String(rule.severity).toLowerCase() : "high",
    mitre: rule.mitre || null,
    response: rule.response ? String(rule.response).toLowerCase() : "detect",
    builtin: rule.builtin === true,
    join: seq.join,
    withinMs: Number(seq.withinSecs) * 1000,
    maxKeys: DEFAULT_SEQ_MAX_KEYS,
    steps: seq.steps.map((st) => {
      const target = String(st.target).toLowerCase();
      return { target, ...compileMatchConditions(st.match, target) };
    }),
  };
}

/**
 * PURE sequence state transition for one join key. `prev` is {step, startedAt} or
 * null (step = the next expected step index). `expectedMatched` is whether the
 * current event matched the expected step. Returns { state, fired }:
 *   - an expired partial (older than withinMs) is dropped, so a match restarts at 0
 *   - matching the last step fires and resets the key (state=null)
 *   - a non-matching event leaves the (still-valid) partial untouched
 * Never throws.
 */
function sequenceAdvance(prev, expectedMatched, nowMs, withinMs, totalSteps) {
  const cur = (prev && (nowMs - prev.startedAt) <= withinMs) ? prev : null;
  if (!expectedMatched) return { state: cur, fired: false };
  const expectedIdx = cur ? cur.step : 0;
  const startedAt = cur ? cur.startedAt : nowMs;
  const nextStep = expectedIdx + 1;
  if (nextStep >= totalSteps) return { state: null, fired: true };
  return { state: { step: nextStep, startedAt }, fired: false };
}

// ── Factory ───────────────────────────────────────────────────────────────────
/**
 * createPreDetect(deps) — deps: { now?, log?, maxRules?, perEvalMs?,
 *   maxWindowEntries? }.
 *   now() -> ms   (default Date.now)
 *   log(msg)      (default noop; the agent passes a console.warn)
 */
function createPreDetect(deps = {}) {
  const now = typeof deps.now === "function" ? deps.now : () => Date.now();
  const log = typeof deps.log === "function" ? deps.log : () => {};
  const maxRules = deps.maxRules || DEFAULT_MAX_RULES;
  const perEvalMs = deps.perEvalMs || DEFAULT_PER_EVAL_MS;
  const maxWindowEntries = deps.maxWindowEntries || DEFAULT_MAX_WINDOW_ENTRIES;
  // Inline-prevention arming. DETECT-only unless the operator explicitly sets
  // "enforce"; any unknown value fails safe to "detect".
  const preventionMode = VALID_PREVENTION_MODES.has(String(deps.preventionMode || "detect").toLowerCase())
    ? String(deps.preventionMode).toLowerCase()
    : "detect";

  let compiledRules = [];
  let compiledSequences = [];
  // seqState: ruleId → (joinKey → { step, startedAt }). Bounded per rule; expired
  // partials are dropped lazily on access + swept periodically.
  const seqState = new Map();
  let _lastSeqSweep = 0;
  const loggedOnce = new Set();
  function logOnce(key, msg) {
    if (loggedOnce.has(key)) return;
    loggedOnce.add(key);
    log(msg);
  }

  /**
   * Load (recompile) the rule set. The built-in process rules are always
   * compiled first (unless includeDefaults===false) so out-of-the-box behavior
   * is preserved; the caller's `rules` array (server-pulled + inline, already
   * merged) is added after. Duplicate ids are skipped, defaults winning. Never
   * throws — a malformed rule is skipped with a warning. Returns a summary.
   */
  function load(cfg = {}) {
    const warnings = [];
    const includeDefaults = cfg.includeDefaults !== false;
    const seen = new Set();
    compiledRules = [];
    compiledSequences = [];
    seqState.clear(); // partial-sequence state never carries across a rule reload

    const add = (r, isDefault) => {
      if ((compiledRules.length + compiledSequences.length) >= maxRules) { warnings.push("rule set truncated at cap"); return false; }
      if (r && r.id && seen.has(r.id)) { warnings.push(`duplicate rule id '${r.id}' skipped`); return true; }
      // A rule with a `sequence` field is a multi-step correlation rule.
      if (r && r.sequence !== undefined) {
        const v = validateSequenceRule(r);
        if (!v.ok) { warnings.push(`skipped sequence rule '${r && r.id}': ${v.reason}`); return true; }
        seen.add(r.id);
        try { compiledSequences.push(compileSequenceRule(isDefault ? { ...r, builtin: true } : r)); }
        catch (e) { warnings.push(`failed to compile sequence '${r.id}': ${e.message}`); }
        return true;
      }
      const v = validateDetectionRule(r);
      if (!v.ok) { warnings.push(`skipped rule '${r && r.id}': ${v.reason}`); return true; }
      seen.add(r.id);
      try { compiledRules.push(compileDetectionRule(isDefault ? { ...r, builtin: true } : r)); }
      catch (e) { warnings.push(`failed to compile rule '${r.id}': ${e.message}`); }
      return true;
    };

    if (includeDefaults) {
      for (const r of DEFAULT_PROCESS_RULES) { if (!add(r, true)) break; }
    }
    const rules = Array.isArray(cfg.rules) ? cfg.rules : [];
    for (const r of rules) {
      if (r && r.enabled === false) continue;
      if (!add(r, false)) break;
    }

    loggedOnce.clear();
    return {
      ruleCount: compiledRules.length,
      processRuleCount: compiledRules.filter((r) => r.target === "process").length,
      logRuleCount: compiledRules.filter((r) => r.target === "log").length,
      connectionRuleCount: compiledRules.filter((r) => r.target === "connection").length,
      containerRuleCount: compiledRules.filter((r) => r.target === "container").length,
      thresholdRuleCount: compiledRules.filter((r) => r.threshold).length,
      sequenceRuleCount: compiledSequences.length,
      warnings,
    };
  }

  function isActive() { return compiledRules.length > 0 || compiledSequences.length > 0; }

  // Does one event (target + fields) satisfy a compiled sequence STEP? Same
  // any/all semantics as matchRule, but over the step's own compiled conditions.
  function matchStep(step, target, fields) {
    if (step.target !== target) return false;
    let all = true;
    for (const c of step.conditions) {
      let hit;
      const v = fields[c.field];
      try { hit = c.test(v == null ? "" : String(v)); } catch { hit = false; }
      if (step.mode === "any") { if (hit) return true; }
      else if (!hit) { all = false; }
    }
    return step.mode === "all" ? all : false;
  }

  // Feed one event into every sequence rule, advancing/firing per join key.
  // Bounded + expiry-swept so a flood of distinct keys can't grow unbounded.
  function feedSequences(target, fields, ctx, events) {
    if (compiledSequences.length === 0) return;
    const nowMs = now();
    // Periodic sweep of expired partials across all rules (cheap; every ~30s).
    if (nowMs - _lastSeqSweep > 30_000) {
      _lastSeqSweep = nowMs;
      for (const seq of compiledSequences) {
        const byKey = seqState.get(seq.id);
        if (!byKey) continue;
        for (const [k, st] of byKey) if (nowMs - st.startedAt > seq.withinMs) byKey.delete(k);
      }
    }
    for (const seq of compiledSequences) {
      const joinVal = fields[seq.join];
      if (joinVal == null || joinVal === "") continue;
      const key = String(joinVal);
      let byKey = seqState.get(seq.id);
      if (!byKey) { byKey = new Map(); seqState.set(seq.id, byKey); }
      const prev = byKey.get(key) || null;
      const expectedIdx = (prev && (nowMs - prev.startedAt) <= seq.withinMs) ? prev.step : 0;
      const matched = matchStep(seq.steps[expectedIdx], target, fields);
      const r = sequenceAdvance(prev, matched, nowMs, seq.withinMs, seq.steps.length);
      if (r.state) {
        // Bound distinct in-flight keys per rule — evict an arbitrary existing one
        // (Map insertion order → oldest) before admitting a brand-new key.
        if (!byKey.has(key) && byKey.size >= seq.maxKeys) {
          const oldest = byKey.keys().next().value;
          if (oldest !== undefined) byKey.delete(oldest);
        }
        byKey.set(key, r.state);
      } else {
        byKey.delete(key);
      }
      if (r.fired) events.push(buildSequenceEvent(seq, target, fields, key, ctx));
    }
  }

  function buildSequenceEvent(seq, target, fields, joinKey, ctx) {
    const level = severityToLevel(seq.severity);
    const enforcement = resolveEnforcement(seq.response, preventionMode);
    const metadata = {
      ruleId: seq.id,
      ruleName: seq.name,
      severity: seq.severity,
      correlation: "sequence",
      steps: seq.steps.length,
      join: seq.join,
      joinValue: truncate(joinKey, 240),
      builtin: seq.builtin,
      response: seq.response || "detect",
      enforcement,
    };
    if (seq.mitre) metadata.mitre = seq.mitre;
    if (ctx && ctx.who) metadata.who = ctx.who;
    return {
      message: `Pre-detection (sequence): ${seq.name} [${seq.join}=${truncate(joinKey, 80)}]`,
      source: "pre-detection",
      level,
      category: "detection",
      metadata,
    };
  }
  function summary() {
    return {
      ruleCount: compiledRules.length,
      processRuleCount: compiledRules.filter((r) => r.target === "process").length,
      logRuleCount: compiledRules.filter((r) => r.target === "log").length,
      connectionRuleCount: compiledRules.filter((r) => r.target === "connection").length,
      containerRuleCount: compiledRules.filter((r) => r.target === "container").length,
    };
  }

  // Evaluate one rule's conditions against a field-bag. Returns the matched
  // field value (truncated) on a hit, or null.
  function matchRule(rule, fields) {
    let firstMatched = null;
    let allMatched = true;
    for (const c of rule.conditions) {
      const v = fields[c.field];
      let hit;
      try { hit = c.test(v == null ? "" : String(v)); }
      catch { hit = false; } // a pathological regex on this input — treat as no match
      if (hit) {
        if (firstMatched === null) firstMatched = truncate(v, MAX_MATCHED_LEN);
        if (rule.mode === "any") return firstMatched;
      } else {
        allMatched = false;
        if (rule.mode === "all") return null;
      }
    }
    if (rule.mode === "all" && allMatched) {
      return firstMatched != null ? firstMatched : truncate(fields[rule.conditions[0].field], MAX_MATCHED_LEN);
    }
    return null;
  }

  // Thresholded sliding window. Prunes entries older than the window, records
  // this match, and fires (resetting the window) exactly when the Nth match
  // lands inside the window. Returns { fired, count }.
  function bumpWindow(rule, t) {
    const w = rule.window;
    const cutoff = t - rule.threshold.windowMs;
    // Prune expired timestamps from the front (window is append-ordered).
    let i = 0;
    while (i < w.length && w[i] < cutoff) i++;
    if (i > 0) w.splice(0, i);
    w.push(t);
    if (w.length > maxWindowEntries) w.splice(0, w.length - maxWindowEntries);
    if (w.length >= rule.threshold.count) {
      const count = w.length;
      rule.window = [];
      return { fired: true, count };
    }
    return { fired: false, count: w.length };
  }

  function buildEvent(rule, target, fields, matchedOn, ctx, windowInfo) {
    const level = severityToLevel(rule.severity);
    const label = target === "process"
      ? `PID ${fields.pid != null ? fields.pid : "?"}`
      : target === "connection"
      ? `${fields.remoteIp || "?"}:${fields.remotePort != null ? fields.remotePort : "?"}`
      : target === "container"
      ? `${fields.name || fields.containerId || "container"}`
      : `${fields.source || "log"}`;
    // Inline prevention: `response` is what the rule REQUESTED; `enforcement` is
    // what the agent will actually do given its arming (detect-only unless armed).
    const enforcement = resolveEnforcement(rule.response, preventionMode);
    const metadata = {
      ruleId: rule.id,
      ruleName: rule.name,
      severity: rule.severity,
      target,
      matchedOn: truncate(matchedOn, MAX_MATCHED_LEN),
      builtin: rule.builtin,
      response: rule.response || "detect",
      enforcement,
    };
    if (rule.mitre) metadata.mitre = rule.mitre;
    if (target === "process") {
      if (fields.pid != null) metadata.pid = fields.pid;
      if (fields.user != null) metadata.user = fields.user;
      if (fields.cmd != null) metadata.command = truncate(fields.cmd, 500);
      // Lineage / exec context, when the match came from the process-exec stream.
      if (fields.ppid != null) metadata.ppid = fields.ppid;
      if (fields.parentName != null) metadata.parentName = truncate(fields.parentName, 240);
      if (fields.exe != null) metadata.exe = truncate(fields.exe, 500);
      if (fields.cwd != null) metadata.cwd = truncate(fields.cwd, 500);
    } else if (target === "connection") {
      if (fields.remoteIp != null) metadata.remoteIp = fields.remoteIp;
      if (fields.remotePort != null) metadata.remotePort = fields.remotePort;
      if (fields.localPort != null) metadata.localPort = fields.localPort;
      if (fields.proto != null) metadata.proto = fields.proto;
      if (fields.direction != null) metadata.direction = fields.direction;
      if (fields.state != null) metadata.state = fields.state;
      if (fields.process != null) metadata.process = fields.process;
      if (fields.pid != null) metadata.pid = fields.pid;
    } else if (target === "container") {
      if (fields.containerId != null) metadata.containerId = fields.containerId;
      if (fields.name != null) metadata.name = fields.name;
      if (fields.image != null) metadata.image = fields.image;
      if (fields.privileged != null) metadata.privileged = fields.privileged;
      if (fields.hostNetwork != null) metadata.hostNetwork = fields.hostNetwork;
      if (fields.hostPid != null) metadata.hostPid = fields.hostPid;
      if (fields.mountsSock != null) metadata.mountsSock = fields.mountsSock;
      if (fields.rootUser != null) metadata.rootUser = fields.rootUser;
      if (fields.state != null) metadata.state = fields.state;
      if (fields.runtime != null) metadata.runtime = fields.runtime;
    } else {
      if (fields.source != null) metadata.sourceLog = fields.source;
    }
    if (windowInfo) { metadata.count = windowInfo.count; metadata.windowSecs = rule.threshold.windowMs / 1000; }
    if (ctx && ctx.who) metadata.who = ctx.who;
    return {
      message: `Pre-detection: ${rule.name} [${label}]${windowInfo ? ` (${windowInfo.count} in ${rule.threshold.windowMs / 1000}s)` : ""}`,
      source: "pre-detection",
      level,
      category: "detection",
      metadata,
    };
  }

  // Shared evaluation over a field-bag for one target. Returns ready-to-enqueue
  // detection events (possibly empty). Never throws.
  function evalTarget(target, fields, ctx) {
    const events = [];
    // Multi-step sequence correlation sees EVERY event (it joins across targets).
    feedSequences(target, fields, ctx, events);
    if (compiledRules.length === 0) return events;
    const started = now();
    for (const rule of compiledRules) {
      if (rule.target !== target) continue;
      if (now() - started > perEvalMs) {
        logOnce("eval-timeout", "Pre-detection hit per-event time budget; remaining rules skipped for this event");
        break;
      }
      let matchedOn;
      try { matchedOn = matchRule(rule, fields); }
      catch { matchedOn = null; }
      if (matchedOn === null) continue;
      if (rule.threshold) {
        const res = bumpWindow(rule, now());
        if (!res.fired) continue;
        events.push(buildEvent(rule, target, fields, matchedOn, ctx, res));
      } else {
        events.push(buildEvent(rule, target, fields, matchedOn, ctx, null));
      }
    }
    return events;
  }

  /**
   * Evaluate a NEW process. `proc`: { pid, cmd, user? }. Returns detection
   * events for every matching process rule.
   */
  function evalProcess(proc, ctx) {
    try {
      if (!proc) return [];
      return evalTarget("process", {
        pid: proc.pid,
        cmd: proc.cmd || "",
        user: proc.user,
        // Lineage / exec fields (only present on the process-exec stream).
        ppid: proc.ppid,
        parentName: proc.parentName,
        exe: proc.exe,
        cwd: proc.cwd,
      }, ctx);
    } catch (e) {
      logOnce("proc-failure", `Pre-detection process eval failure (isolated): ${e && e.message ? e.message : String(e)}`);
      return [];
    }
  }

  /**
   * Evaluate one LOG line. `entry`: { line, source }. Guards against a feedback
   * loop: the engine's own detection events (source 'pre-detection') are never
   * re-evaluated.
   */
  function evalLog(entry, ctx) {
    try {
      if (!entry) return [];
      const source = entry.source;
      if (source === "pre-detection") return []; // never re-ingest our own output
      return evalTarget("log", { line: entry.line || "", source: source || "" }, ctx);
    } catch (e) {
      logOnce("log-failure", `Pre-detection log eval failure (isolated): ${e && e.message ? e.message : String(e)}`);
      return [];
    }
  }

  /**
   * Evaluate one network CONNECTION (from exsiem-netmon.js). `conn`:
   * { remoteIp, remotePort, localPort, proto, direction, process, pid, state }.
   * Returns detection events for every matching connection rule.
   */
  function evalConnection(conn, ctx) {
    try {
      if (!conn) return [];
      return evalTarget("connection", {
        remoteIp: conn.remoteIp,
        remotePort: conn.remotePort,
        localPort: conn.localPort,
        proto: conn.proto,
        direction: conn.direction,
        process: conn.process,
        pid: conn.pid,
        state: conn.state,
      }, ctx);
    } catch (e) {
      logOnce("conn-failure", `Pre-detection connection eval failure (isolated): ${e && e.message ? e.message : String(e)}`);
      return [];
    }
  }

  /**
   * Evaluate one CONTAINER (from exsiem-container.js). `container`:
   * { image, imageId, name, containerId, command, ports, privileged,
   *   hostNetwork, hostPid, rootUser, mountsSock, capabilities, state, runtime }.
   * Boolean fields (privileged/hostNetwork/hostPid/rootUser/mountsSock) are
   * stringified so `equals: "true"` matches, mirroring how evalConnection
   * stringifies its numeric ports/pid. Returns detection events for every
   * matching container rule.
   */
  function evalContainer(container, ctx) {
    try {
      if (!container) return [];
      const bool = (v) => (v === true ? "true" : v === false ? "false" : v);
      const caps = Array.isArray(container.capabilities) ? container.capabilities.join(" ") : container.capabilities;
      return evalTarget("container", {
        image: container.image,
        imageId: container.imageId,
        name: container.name,
        containerId: container.containerId,
        command: container.command,
        ports: container.ports,
        privileged: bool(container.privileged),
        hostNetwork: bool(container.hostNetwork),
        hostPid: bool(container.hostPid),
        rootUser: bool(container.rootUser),
        mountsSock: bool(container.mountsSock),
        capabilities: caps,
        state: container.state,
        runtime: container.runtime,
      }, ctx);
    } catch (e) {
      logOnce("container-failure", `Pre-detection container eval failure (isolated): ${e && e.message ? e.message : String(e)}`);
      return [];
    }
  }

  return { load, evalProcess, evalLog, evalConnection, evalContainer, isActive, summary };
}

module.exports = {
  createPreDetect,
  // Pure helpers exported for unit tests and server-side reuse.
  validateDetectionRule,
  compileDetectionRule,
  severityToLevel,
  DEFAULT_PROCESS_RULES,
  VALID_SEVERITIES,
  VALID_TARGETS,
  FIELDS_BY_TARGET,
  // Inline prevention (Tier 1) — decision layer, detect-only by default.
  resolveEnforcement,
  PREVENTION_ACTIONS,
  VALID_PREVENTION_MODES,
  // On-device sequence correlation (Tier 5).
  validateSequenceRule,
  compileSequenceRule,
  sequenceAdvance,
  isCatastrophicRegex,
};

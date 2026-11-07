/**
 * Server-side agent detection-rule validation + agent distribution assembly.
 *
 * This is the authoritative validator the admin API runs on every detection
 * rule operators submit, and the assembler that turns a tenant's enabled
 * agent_detection_rules rows into the compact block endpoint agents pull from
 * GET /api/agents/detection-rules.
 *
 * It is a faithful TypeScript mirror of the validator shipped in
 * agent/exsiem-predetect.js (validateDetectionRule + the field/matcher/threshold
 * grammar). The agent could not be imported directly here: it is a zero-
 * dependency CJS file whose on-disk location is probed at runtime (see the
 * agentDir resolution in routes.ts), so it is not safe to `require` from the
 * bundled server. The two implementations are kept in lockstep and each has its
 * own test (tests/agent-detection-rules-api.test.ts here,
 * tests/agent-predetect.test.ts for the agent). If you change the rule grammar,
 * change BOTH.
 *
 * NOTE: this is the AGENT-SIDE pre-detection engine (source 'pre-detection'),
 * distinct from the server-side correlation engine backed by the detection_rules
 * table. The agent rules live in agent_detection_rules.
 *
 * #StumpIndustriesLLC;)
 */

import type { AgentDetectionRule } from "@shared/schema";

// Must match agent/exsiem-predetect.js.
const MAX_CONDITIONS_PER_RULE = 32;
const MAX_PATTERN_LEN = 8192;
const MAX_WINDOW_SECS = 86400;
const MAX_THRESHOLD_COUNT = 100000;

export const VALID_TARGETS = new Set(["process", "log", "connection", "container"]);
const FIELDS_BY_TARGET: Record<string, Set<string>> = {
  // cmd/user come from the periodic process monitor; the process-EXEC telemetry
  // stream (exsiem-proctree.js) additionally supplies lineage fields
  // ppid/parentName plus exe/cwd, so an admin can author lineage rules like
  // parentName=='winword.exe' AND cmd contains 'powershell'. All optional.
  process: new Set(["cmd", "user", "ppid", "parentName", "exe", "cwd"]),
  log: new Set(["line", "source"]),
  // Network connections enumerated by exsiem-netmon.js. remotePort/localPort/pid
  // arrive as numbers; the agent matchers stringify them.
  connection: new Set(["remoteIp", "remotePort", "localPort", "proto", "direction", "process", "pid", "state"]),
  // Containers enumerated by exsiem-container.js. privileged/hostNetwork/hostPid/
  // rootUser/mountsSock arrive as booleans; the agent matchers stringify them
  // (e.g. `equals: "true"`). image is a regex/substring target.
  container: new Set(["image", "imageId", "name", "containerId", "command", "ports", "privileged", "hostNetwork", "hostPid", "rootUser", "mountsSock", "capabilities", "state", "runtime"]),
};

// severity → agent log level; the keys here are the accepted severity values.
const SEVERITY_TO_LEVEL: Record<string, string> = {
  critical: "error", high: "error",
  medium: "warn",
  low: "info",
};
export const VALID_SEVERITIES = new Set(Object.keys(SEVERITY_TO_LEVEL));

export interface ValidationResult { ok: boolean; reason?: string; }

// True when a regex risks catastrophic backtracking. MUST stay in lockstep with
// agent/exsiem-predetect.js's isCatastrophicRegex — the agent .test()'s these
// server-pushed patterns synchronously with no preemption, so a `(a+)+$` freezes
// the endpoint's event loop. The agent already rejected them; this server-side
// validator (which authors rules before they are ever pushed) did not, so a
// catastrophic pattern could be STORED and shipped. Restores the missing half.
function isCatastrophicRegex(pattern: string): boolean {
  const p = String(pattern);
  return /(\([^)]*[+*][^)]*\)|\{\d+,?\d*\})\s*[+*{]/.test(p)
      || /[+*]\s*[+*]/.test(p)
      || /\([^)]*\|[^)]*\)\s*[+*{]/.test(p)
      // Polynomial degree >= 3 (.*a.*a.*b) and .*.* — mirrors the agent.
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

// ── Detection-rule validation ─────────────────────────────────────────────────
export function validateDetectionRule(rule: any): ValidationResult {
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
      // Reject catastrophic-backtracking patterns BEFORE compiling — same guard
      // the agent applies (see isCatastrophicRegex). A nested/adjacent/alternation
      // quantifier like `(a+)+$` is O(2^n) and hangs the agent's scan loop.
      if (isCatastrophicRegex(c.regex)) {
        return { ok: false, reason: `condition regex risks catastrophic backtracking (nested quantifier)` };
      }
      try { new RegExp(c.regex, c.nocase ? "i" : ""); }
      catch (e: any) { return { ok: false, reason: `invalid regex — ${e.message}` }; }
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

// ── Assemble the agent-facing block from a tenant's enabled rules ─────────────
export interface DetectionRuleBlock { rules: any[]; }

/**
 * Turn the tenant's enabled agent_detection_rules rows into the {rules:[...]}
 * block agents pull. Each emitted rule is the row's `definition` with the row's
 * name/severity/enabled applied so admin edits to the row take effect without
 * rewriting the JSON. Invalid or disabled rows are skipped.
 */
export function assembleDetectionRuleBlock(rows: AgentDetectionRule[]): DetectionRuleBlock {
  const rules: any[] = [];
  for (const r of rows) {
    if (r.enabled === false) continue;
    const def: any = r.definition;
    if (!def || typeof def !== "object") continue;
    const merged = {
      ...def,
      id: def.id || r.id,
      name: r.name || def.name,
      severity: (r.severity || def.severity || "high"),
      target: r.target || def.target,
      mitre: r.mitre || def.mitre || undefined,
      enabled: true,
    };
    if (!validateDetectionRule(merged).ok) continue;
    rules.push(merged);
  }
  return { rules };
}

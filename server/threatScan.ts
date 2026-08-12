/**
 * Server-side threat-scan rule validation + agent distribution assembly.
 *
 * This is the authoritative validator the admin API runs on every hash/YARA
 * rule that operators submit, and the assembler that turns the tenant's enabled
 * threat_rules rows into the compact block endpoint agents pull from
 * GET /api/agents/threat-rules.
 *
 * It is a faithful TypeScript mirror of the YARA-subset validator shipped in
 * agent/exsiem-threatscan.js (validateYaraRule / validateHashEntry / the hex +
 * condition grammar). The agent could not be imported directly here: it is a
 * zero-dependency CJS file whose on-disk location is probed at runtime (see the
 * agentDir resolution in routes.ts), so it is not safe to `require` from the
 * bundled server. The two implementations are kept in lockstep and each has its
 * own test (tests/threat-rules-api.test.ts here, tests/agent-threatscan.test.ts
 * for the agent). If you change the rule grammar, change BOTH.
 *
 * #StumpIndustriesLLC;)
 */

import type { ThreatRule } from "@shared/schema";

// Must match agent/exsiem-threatscan.js.
const MAX_STRINGS_PER_RULE = 64;
const MAX_PATTERN_LEN = 8192;
const MAX_CONDITION_TOKENS = 200;

export const SUPPORTED_ALGOS = new Set(["md5", "sha1", "sha256"]);
const ALGO_BY_HEXLEN: Record<number, string> = { 32: "md5", 40: "sha1", 64: "sha256" };

// severity → agent log level; the keys here are the accepted severity values.
const SEVERITY_TO_LEVEL: Record<string, string> = {
  critical: "error", high: "error", error: "error",
  medium: "warn", warn: "warn", warning: "warn",
  low: "info", info: "info",
};
export const VALID_SEVERITIES = new Set(Object.keys(SEVERITY_TO_LEVEL));

export interface ValidationResult { ok: boolean; reason?: string; }
export interface HashValidationResult extends ValidationResult {
  normalized?: { algo: string; hash: string; name: string; severity: string; source: string };
}

// ── Hash-entry validation / normalization ─────────────────────────────────────
export function validateHashEntry(entry: any): HashValidationResult {
  let hash: any, algo: any, name: any, severity: any, source: any;
  if (typeof entry === "string") {
    hash = entry;
  } else if (entry && typeof entry === "object") {
    ({ hash, algo, name, severity, source } = entry);
  } else {
    return { ok: false, reason: "hash entry must be a string or object" };
  }
  if (typeof hash !== "string") return { ok: false, reason: "hash must be a string" };
  const hex = hash.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(hex)) return { ok: false, reason: "hash must be hex" };
  if (algo === undefined || algo === null || algo === "") {
    algo = ALGO_BY_HEXLEN[hex.length];
    if (!algo) return { ok: false, reason: `cannot infer algo from ${hex.length}-char hash` };
  } else {
    algo = String(algo).toLowerCase();
    if (!SUPPORTED_ALGOS.has(algo)) return { ok: false, reason: `unsupported algo '${algo}'` };
    const wantLen = ({ md5: 32, sha1: 40, sha256: 64 } as Record<string, number>)[algo];
    if (hex.length !== wantLen) return { ok: false, reason: `${algo} hash must be ${wantLen} hex chars` };
  }
  const sev = severity ? String(severity).toLowerCase() : "high";
  return {
    ok: true,
    normalized: {
      algo,
      hash: hex,
      name: name ? String(name).slice(0, 200) : `known-bad ${algo}`,
      severity: VALID_SEVERITIES.has(sev) ? sev : "high",
      source: source ? String(source).slice(0, 120) : "hash-list",
    },
  };
}

// ── YARA-subset: hex-pattern parsing ──────────────────────────────────────────
export function parseHexPattern(hex: string): { ok: boolean; reason?: string; source?: string } {
  const compact = String(hex).replace(/\s+/g, "");
  if (compact.length === 0) return { ok: false, reason: "empty hex pattern" };
  if (compact.length % 2 !== 0) return { ok: false, reason: "hex pattern has an odd nibble count" };
  let src = "";
  for (let i = 0; i < compact.length; i += 2) {
    const tok = compact.slice(i, i + 2);
    if (tok === "??") { src += "[\\s\\S]"; }
    else if (/^[0-9a-fA-F]{2}$/.test(tok)) { src += "\\x" + parseInt(tok, 16).toString(16).padStart(2, "0"); }
    else return { ok: false, reason: `invalid hex token '${tok}'` };
  }
  return { ok: true, source: src };
}

// ── YARA-subset: condition parsing ────────────────────────────────────────────
export function parseCondition(condition: any, stringIds: string[]): ValidationResult {
  const raw = String(condition == null ? "any" : condition).trim();
  const lower = raw.toLowerCase();

  const q = lower.match(/^(all|any|\d+)(?:\s+of\s+them)?$/);
  if (q && (lower === "all" || lower === "any" || / of them$/.test(lower) || /^\d+$/.test(lower))) {
    return { ok: true };
  }

  const tokens = raw.match(/\$[A-Za-z0-9_]+|\(|\)|&&|\|\||[A-Za-z]+/g) || [];
  if (tokens.length === 0) return { ok: false, reason: "empty condition" };
  if (tokens.length > MAX_CONDITION_TOKENS) return { ok: false, reason: "condition too long" };

  const idSet = new Set(stringIds);
  let pos = 0;
  const peek = () => tokens[pos];
  const next = () => tokens[pos++];

  function parseExpr(): void { parseAnd(); while (peek() && (peek().toLowerCase() === "or" || peek() === "||")) { next(); parseAnd(); } }
  function parseAnd(): void { parseNot(); while (peek() && (peek().toLowerCase() === "and" || peek() === "&&")) { next(); parseNot(); } }
  function parseNot(): void { if (peek() && peek().toLowerCase() === "not") { next(); parseNot(); return; } parseAtom(); }
  function parseAtom(): void {
    const t = next();
    if (t === "(") { parseExpr(); if (next() !== ")") throw new Error("unbalanced parentheses"); return; }
    if (typeof t === "string" && t[0] === "$") {
      if (!idSet.has(t)) throw new Error(`unknown string id '${t}'`);
      return;
    }
    throw new Error(`unexpected token '${t}'`);
  }

  try {
    parseExpr();
    if (pos !== tokens.length) throw new Error("trailing tokens in condition");
  } catch (e: any) {
    return { ok: false, reason: e.message };
  }
  return { ok: true };
}

// ── YARA-subset: rule validation ──────────────────────────────────────────────
export function validateYaraRule(rule: any): ValidationResult {
  if (!rule || typeof rule !== "object" || Array.isArray(rule)) return { ok: false, reason: "rule must be an object" };
  if (typeof rule.id !== "string" || !rule.id.trim()) return { ok: false, reason: "rule.id (string) is required" };
  if (rule.id.length > 200) return { ok: false, reason: "rule.id too long" };
  if (typeof rule.name !== "string" || !rule.name.trim()) return { ok: false, reason: "rule.name (string) is required" };
  if (rule.name.length > 200) return { ok: false, reason: "rule.name too long" };
  if (rule.severity !== undefined && !VALID_SEVERITIES.has(String(rule.severity).toLowerCase())) {
    return { ok: false, reason: `invalid severity '${rule.severity}'` };
  }
  if (rule.meta !== undefined && (typeof rule.meta !== "object" || rule.meta === null || Array.isArray(rule.meta))) {
    return { ok: false, reason: "rule.meta must be an object" };
  }
  if (!Array.isArray(rule.strings) || rule.strings.length === 0) return { ok: false, reason: "rule.strings must be a non-empty array" };
  if (rule.strings.length > MAX_STRINGS_PER_RULE) return { ok: false, reason: `too many strings (max ${MAX_STRINGS_PER_RULE})` };

  const ids = new Set<string>();
  for (const s of rule.strings) {
    if (!s || typeof s !== "object") return { ok: false, reason: "each string must be an object" };
    if (typeof s.id !== "string" || !/^\$[A-Za-z0-9_]+$/.test(s.id)) return { ok: false, reason: `string id '${s.id}' must match $name` };
    if (ids.has(s.id)) return { ok: false, reason: `duplicate string id '${s.id}'` };
    ids.add(s.id);
    const kinds = ["text", "hex", "regex"].filter((k) => s[k] !== undefined);
    if (kinds.length !== 1) return { ok: false, reason: `string ${s.id} must have exactly one of text|hex|regex` };
    const kind = kinds[0];
    if (typeof s[kind] !== "string" || s[kind].length === 0) return { ok: false, reason: `string ${s.id} ${kind} must be a non-empty string` };
    if (s[kind].length > MAX_PATTERN_LEN) return { ok: false, reason: `string ${s.id} pattern too long` };
    if (kind === "hex") {
      const h = parseHexPattern(s.hex);
      if (!h.ok) return { ok: false, reason: `string ${s.id}: ${h.reason}` };
    } else if (kind === "regex") {
      // Reject catastrophic-backtracking patterns BEFORE compiling. MUST stay in
      // lockstep with agent/exsiem-threatscan.js — a YARA regex is .test()'d
      // against file content on the agent's single event loop with no preemption,
      // so a nested-quantifier rule freezes the EDR agent. The agent already
      // rejected these; this server-side validator (which authors the rules that
      // get pushed) did not, so a catastrophic pattern could be STORED and shipped.
      if (/(\([^)]*[+*][^)]*\)|\{\d+,?\d*\})\s*[+*{]/.test(s.regex) || /[+*]\s*[+*]/.test(s.regex)
          || /\([^)]*\|[^)]*\)\s*[+*{]/.test(s.regex)) {   // alternation-group quantifier, e.g. (a|a)+
        return { ok: false, reason: `string ${s.id}: regex risks catastrophic backtracking (nested quantifier)` };
      }
      // Adjacent SAME-set unbounded quantifiers with no separating literal.
      if (/(\\[dwsSDW])[+*]\1[+*]/.test(s.regex) || /\.[*+]\.[*+]/.test(s.regex)
          || /(\[[^\]]*\])[+*]\1[+*]/.test(s.regex)) {   // identical adjacent class, e.g. [a-z]+[a-z]+
        return { ok: false, reason: `string ${s.id}: regex risks catastrophic backtracking (adjacent overlapping quantifiers)` };
      }
      // Polynomial degree >=3: three or more broad greedy runs give O(n^k).
      if ((s.regex.match(/(\.\s*[*+]|\\[SDW]\s*[*+]|\[\^[^\]]*\]\s*[*+])/g) || []).length >= 3) {
        return { ok: false, reason: `string ${s.id}: regex risks catastrophic backtracking (polynomial greedy degree)` };
      }
      try { new RegExp(s.regex, s.nocase ? "i" : ""); }
      catch (e: any) { return { ok: false, reason: `string ${s.id}: invalid regex — ${e.message}` }; }
    }
  }

  const cond = parseCondition(rule.condition, [...ids]);
  if (!cond.ok) return { ok: false, reason: `condition: ${cond.reason}` };
  return { ok: true };
}

// ── Validate a threat_rules row's definition by its kind ──────────────────────
export function validateThreatRuleDefinition(kind: string, definition: any): ValidationResult {
  if (kind === "hash") {
    const v = validateHashEntry(definition);
    return v.ok ? { ok: true } : { ok: false, reason: v.reason };
  }
  if (kind === "yara") {
    return validateYaraRule(definition);
  }
  return { ok: false, reason: `unknown rule kind '${kind}'` };
}

// ── Assemble the agent-facing block from a tenant's enabled rules ─────────────
export interface ThreatScanBlock {
  hashes: Array<{ hash: string; algo?: string; name: string; severity: string; source?: string }>;
  yaraRules: any[];
}

export function assembleThreatScanBlock(rules: ThreatRule[]): ThreatScanBlock {
  const hashes: ThreatScanBlock["hashes"] = [];
  const yaraRules: any[] = [];
  for (const r of rules) {
    if (r.enabled === false) continue;
    const def: any = r.definition;
    if (r.kind === "hash") {
      const v = validateHashEntry(def);
      if (!v.ok || !v.normalized) continue;
      hashes.push({
        hash: v.normalized.hash,
        algo: v.normalized.algo,
        name: r.name || v.normalized.name,
        severity: r.severity || v.normalized.severity,
        source: r.source || v.normalized.source,
      });
    } else if (r.kind === "yara") {
      if (!validateYaraRule(def).ok) continue;
      // Let the row's name/severity override the embedded rule fields so admin
      // edits to the row take effect without rewriting the JSON.
      yaraRules.push({ ...def, name: r.name || def.name, severity: r.severity || def.severity });
    }
  }
  return { hashes, yaraRules };
}

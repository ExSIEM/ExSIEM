/**
 * ExSIEM on-endpoint threat scanning for FIM events.
 *
 * When File Integrity Monitoring flags a file as added or modified, this module
 * scans that file — and ONLY that file (it piggybacks FIM; there is no separate
 * filesystem walk) — against two server-distributed detection sources:
 *
 *   1. Known-bad hash lists. FIM already computes a SHA-256 of every watched
 *      file, so a SHA-256 hit is a free O(1) set lookup. MD5/SHA-1 digests are
 *      computed lazily and ONLY when the loaded hash list actually contains
 *      entries of that algorithm, so a hash list of pure SHA-256 never rehashes
 *      a file three times.
 *
 *   2. A YARA-*subset* rule engine — a small pure-JS matcher over a compact JSON
 *      rule schema the SERVER compiles/ships. This is deliberately NOT a full
 *      .yar grammar parser: rules arrive as validated JSON objects, never as
 *      YARA source. File CONTENT is never executed; the bytes are only searched.
 *
 * Zero dependencies (Node core only) so it ships next to exsiem-agent.js with
 * nothing to install — no external `yara` binary, no native addon. All I/O
 * (readFile, clock, log) is injectable through createThreatScan() so the engine
 * is fully unit-testable without touching a real filesystem, exactly like
 * exsiem-rootcheck.js / exsiem-actions.js.
 *
 * ── YARA-subset JSON rule schema ──────────────────────────────────────────────
 *   {
 *     "id":       "eicar_test",              // required, unique-ish string
 *     "name":     "EICAR test string",       // required, human name
 *     "severity": "critical",                // critical|high|error|medium|warn|low|info
 *     "meta":     { "author": "...", "ref": "..." },   // optional free-form
 *     "strings": [
 *       { "id": "$a", "text": "malware",  "nocase": true },
 *       { "id": "$b", "hex":  "4D 5A 90 00" },          // ?? = wildcard byte
 *       { "id": "$c", "regex": "ev[il]+[0-9]+", "nocase": false },
 *       { "id": "$d", "text": "unicode", "wide": true } // UTF-16LE match
 *     ],
 *     "condition": "any"        // or "all", "2 of them", "$a and ($b or $c)"
 *   }
 *
 * String types: text (nocase/wide/ascii modifiers), hex (with `??` wildcards),
 * regex (JS RegExp; nocase adds the `i` flag). Conditions: "any", "all",
 * "N of them" (also "all of them"/"any of them"), and boolean expressions over
 * the string ids using and/or/not and parentheses (e.g. "$a and ($b or $c)").
 *
 * ── Honest limits vs. real YARA ───────────────────────────────────────────────
 *   - Not the YARA language: no modules (pe, math, hash), no `at`/`in` offset
 *     conditions, no `filesize`, no string counts (#a > 3), no jumps in hex
 *     ([4-6]) — only fixed-length hex with `??` byte wildcards.
 *   - Regex is JavaScript RegExp semantics, run against a Latin-1 view of the
 *     bytes; `wide` is ignored for regex strings.
 *   - Bounded by design: file size cap (threatScanMaxBytes), a per-file wall-
 *     clock budget, a max rule count, and a per-scan-cycle event cap. A file
 *     over the size cap is skipped for content/MD5/SHA-1 matching (its SHA-256
 *     hash lookup still runs, since FIM already produced that digest).
 *   - Piggybacks FIM: it only ever sees files on the FIM watch list, and only
 *     when they are added/modified — a file already malicious at first baseline
 *     is not scanned until it next changes.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const crypto = require("crypto");

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_MAX_BYTES = 10 * 1024 * 1024; // 10 MB content-scan cap
const MIN_MAX_BYTES = 4096;
const DEFAULT_MAX_RULES = 512;               // compiled YARA rules kept
const MAX_STRINGS_PER_RULE = 64;
const MAX_PATTERN_LEN = 8192;                // per string pattern
const DEFAULT_MAX_HASHES = 500000;           // hash-set entries kept
const DEFAULT_PER_FILE_TIME_MS = 2000;       // YARA wall-clock budget per file
const DEFAULT_MAX_EVENTS_PER_CYCLE = 50;     // threat events per FIM scan cycle
const MAX_CONDITION_TOKENS = 200;

const SUPPORTED_ALGOS = new Set(["md5", "sha1", "sha256"]);
const ALGO_BY_HEXLEN = { 32: "md5", 40: "sha1", 64: "sha256" };

// Map a rule/hash `severity` onto the agent log-pipeline levels.
const SEVERITY_TO_LEVEL = {
  critical: "error", high: "error", error: "error",
  medium: "warn", warn: "warn", warning: "warn",
  low: "info", info: "info",
};
const VALID_SEVERITIES = new Set(Object.keys(SEVERITY_TO_LEVEL));

function severityToLevel(sev) {
  return SEVERITY_TO_LEVEL[String(sev || "").toLowerCase()] || "error";
}

// ── Hash-entry validation / normalization (exported for tests + server) ───────
/**
 * Accepts { hash, algo?, name?, severity?, source? } (algo inferred from the
 * hex length when omitted) or a bare hex string. Returns { ok, reason?,
 * normalized? } with normalized = { algo, hash(lowercased hex), name, severity,
 * source }. Never throws.
 */
function validateHashEntry(entry) {
  let hash, algo, name, severity, source;
  if (typeof entry === "string") {
    hash = entry;
  } else if (entry && typeof entry === "object") {
    hash = entry.hash;
    algo = entry.algo;
    name = entry.name;
    severity = entry.severity;
    source = entry.source;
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
    const wantLen = { md5: 32, sha1: 40, sha256: 64 }[algo];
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
/**
 * Parse a hex string like "4D 5A ?? 00" (whitespace optional) into a RegExp
 * over a Latin-1 byte view. `??` (or `?`) is a single-byte wildcard. Returns
 * { ok, reason?, source? } where source is the RegExp source string.
 */
function parseHexPattern(hex) {
  const compact = String(hex).replace(/\s+/g, "");
  if (compact.length === 0) return { ok: false, reason: "empty hex pattern" };
  // Tokenize two chars at a time; each is a byte or a wildcard.
  if (compact.length % 2 !== 0) return { ok: false, reason: "hex pattern has an odd nibble count" };
  let src = "";
  let bytes = 0;
  for (let i = 0; i < compact.length; i += 2) {
    const tok = compact.slice(i, i + 2);
    if (tok === "??") {
      src += "[\\s\\S]"; // any single byte (Latin-1 char), including newline
    } else if (/^[0-9a-fA-F]{2}$/.test(tok)) {
      const code = parseInt(tok, 16);
      src += "\\x" + code.toString(16).padStart(2, "0");
    } else {
      return { ok: false, reason: `invalid hex token '${tok}'` };
    }
    bytes++;
  }
  return { ok: true, source: src, bytes };
}

// ── YARA-subset: condition parsing ────────────────────────────────────────────
// A condition is either a quantifier ("any" | "all" | "N of them") or a boolean
// expression over string ids (and/or/not/parentheses). We build a tiny AST at
// compile time and evaluate it against the set of matched string ids per file.
function parseCondition(condition, stringIds) {
  const raw = String(condition == null ? "any" : condition).trim();
  const lower = raw.toLowerCase();

  // Quantifier forms.
  const q = lower.match(/^(all|any|\d+)(?:\s+of\s+them)?$/);
  if (q && (lower === "all" || lower === "any" || / of them$/.test(lower) || /^\d+$/.test(lower))) {
    const total = stringIds.length;
    let need;
    if (q[1] === "all") need = total;
    else if (q[1] === "any") need = 1;
    else need = Math.min(parseInt(q[1], 10), total);
    return { ok: true, evalFn: (matched) => matched.size >= need };
  }

  // Boolean expression. Tokenize into $ids, parens and and/or/not.
  const tokens = raw.match(/\$[A-Za-z0-9_]+|\(|\)|&&|\|\||[A-Za-z]+/g) || [];
  if (tokens.length === 0) return { ok: false, reason: "empty condition" };
  if (tokens.length > MAX_CONDITION_TOKENS) return { ok: false, reason: "condition too long" };

  const idSet = new Set(stringIds);
  let pos = 0;
  const peek = () => tokens[pos];
  const next = () => tokens[pos++];

  // Recursive-descent: expr := or; or := and ('or' and)*; and := not ('and' not)*
  function parseExprLocal() {
    let node = parseAnd();
    while (peek() && (peek().toLowerCase() === "or" || peek() === "||")) { next(); node = { op: "or", l: node, r: parseAnd() }; }
    return node;
  }
  function parseAnd() {
    let node = parseNot();
    while (peek() && (peek().toLowerCase() === "and" || peek() === "&&")) { next(); node = { op: "and", l: node, r: parseNot() }; }
    return node;
  }
  function parseNot() {
    if (peek() && peek().toLowerCase() === "not") { next(); return { op: "not", l: parseNot() }; }
    return parseAtom();
  }
  function parseAtom() {
    const t = next();
    if (t === "(") { const node = parseExprLocal(); if (next() !== ")") throw new Error("unbalanced parentheses"); return node; }
    if (typeof t === "string" && t[0] === "$") {
      if (!idSet.has(t)) throw new Error(`unknown string id '${t}'`);
      return { op: "id", id: t };
    }
    throw new Error(`unexpected token '${t}'`);
  }

  let ast;
  try {
    ast = parseExprLocal();
    if (pos !== tokens.length) throw new Error("trailing tokens in condition");
  } catch (e) {
    return { ok: false, reason: e.message };
  }

  const evalNode = (node, matched) => {
    switch (node.op) {
      case "id": return matched.has(node.id);
      case "not": return !evalNode(node.l, matched);
      case "and": return evalNode(node.l, matched) && evalNode(node.r, matched);
      case "or": return evalNode(node.l, matched) || evalNode(node.r, matched);
      default: return false;
    }
  };
  return { ok: true, evalFn: (matched) => evalNode(ast, matched) };
}

// ── YARA-subset: rule validation (exported for tests + server reuse) ──────────
/**
 * Validate a JSON rule object against the documented subset schema. Returns
 * { ok, reason? }. Pure and never throws — the server calls this on admin input
 * and the agent calls it at load time; a bad rule is rejected, not crashed on.
 */
function validateYaraRule(rule) {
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

  const ids = new Set();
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
      // Reject catastrophic-backtracking patterns: a YARA regex is .test()'d
      // against up to maxBytes of file content with no execution timeout (JS
      // has no regex preemption), so a nested-quantifier rule like `(a+)+$`
      // would hang the FIM-driven scan for minutes on a matching file.
      // Kept in LOCKSTEP with exsiem-logpipe.js's guard. threatscan previously carried
      // only the first two checks, so an alternation-group quantifier such as
      // `^([\s\S]|[\s\S])+ZZZZ$` — no quantifier INSIDE the parens and no adjacent pair,
      // so both checks pass — validated fine and then backtracked forever: verified to
      // hang indefinitely on a 40-BYTE subject, and these rules are server-pushed
      // (threatYaraRules) and .test()'d against file content on the root agent's single
      // event loop with no preemption. One rule = a permanently frozen EDR agent.
      if (/(\([^)]*[+*][^)]*\)|\{\d+,?\d*\})\s*[+*{]/.test(s.regex) || /[+*]\s*[+*]/.test(s.regex)
          || /\([^)]*\|[^)]*\)\s*[+*{]/.test(s.regex)) {   // alternation-group quantifier, e.g. (a|a)+
        return { ok: false, reason: `string ${s.id}: regex risks catastrophic backtracking (nested quantifier)` };
      }
      // Adjacent OVERLAPPING unbounded quantifiers with no separating literal (\d+\d+,
      // \w+\w+, \S+\S+, .*.*, \d+\w+, [^x]+[^y]+) — polynomial backtracking the checks
      // above miss because an atom sits between the two quantifiers. Evaluated on a
      // copy with group syntax removed: `\d+(?:\d+)x` backtracks exactly like
      // `\d+\d+x`. Kept in lockstep with exsiem-logpipe.js (tests/agent-threatscan-
      // redos-parity pins both).
      {
        const flat = s.regex.replace(/\((?:\?[:=!<]?)?/g, "").replace(/\)/g, "");
        const WIDE = String.raw`(?:\\[dwsSDW]|\.|\[[^\]]*\])`;
        const same = new RegExp(String.raw`(\\[dwsSDW]|\[[^\]]*\])[+*]\1[+*]`);
        const dotdot = /\.[*+]\.[*+]/;
        const broadPair = new RegExp(String.raw`(?:\[\^[^\]]*\]|\\[SDW]|\.)[+*]${WIDE}[+*]|${WIDE}[+*](?:\[\^[^\]]*\]|\\[SDW]|\.)[+*]`);
        const wordDigit = /\\[dw][+*](?:\\[dw]|\[[^\]^][^\]]*\])[+*]|\[[^\]^][^\]]*\][+*]\\[dw][+*]/;
        if (same.test(flat) || dotdot.test(flat) || broadPair.test(flat) || wordDigit.test(flat)) {
          return { ok: false, reason: `string ${s.id}: regex risks catastrophic backtracking (adjacent overlapping quantifiers)` };
        }
      }
      // Polynomial degree >=3: three or more broad greedy runs (.* .+ \S* \S+ [^..]*)
      // give O(n^k) that no file-size cap tames (e.g. .*a.*a.*b).
      if ((s.regex.match(/(\.\s*[*+]|\\[SDW]\s*[*+]|\[\^[^\]]*\]\s*[*+])/g) || []).length >= 3) {
        return { ok: false, reason: `string ${s.id}: regex risks catastrophic backtracking (polynomial greedy degree)` };
      }
      try { new RegExp(s.regex, s.nocase ? "i" : ""); }
      catch (e) { return { ok: false, reason: `string ${s.id}: invalid regex — ${e.message}` }; }
    }
  }

  const cond = parseCondition(rule.condition, [...ids]);
  if (!cond.ok) return { ok: false, reason: `condition: ${cond.reason}` };
  return { ok: true };
}

// ── YARA-subset: rule compilation ─────────────────────────────────────────────
// Assumes validateYaraRule already passed. Builds per-string matchers over a
// Latin-1 byte view of the file (`hay`), with a lazily-lowercased view for
// nocase text/regex. Compiled once per rule-set load.
function compileYaraRule(rule) {
  const ids = rule.strings.map((s) => s.id);
  const strings = rule.strings.map((s) => {
    if (s.text !== undefined) {
      const wide = !!s.wide;
      const ascii = s.ascii === true;
      const nocase = !!s.nocase;
      // wide alone → wide only; wide+ascii → both; neither wide → ascii.
      const wantAscii = !wide || ascii;
      const wantWide = wide;
      const asciiNeedle = s.text; // Latin-1: JS string chars are the bytes.
      const wideNeedle = s.text.split("").map((c) => c + "\x00").join("");
      const needles = [];
      if (wantAscii) needles.push(nocase ? asciiNeedle.toLowerCase() : asciiNeedle);
      if (wantWide) needles.push(nocase ? wideNeedle.toLowerCase() : wideNeedle);
      return {
        id: s.id,
        test: (hay, lowerHay) => {
          const target = nocase ? lowerHay() : hay;
          for (const n of needles) if (target.indexOf(n) !== -1) return true;
          return false;
        },
      };
    }
    if (s.hex !== undefined) {
      const parsed = parseHexPattern(s.hex);
      const re = new RegExp(parsed.source);
      return { id: s.id, test: (hay) => re.test(hay) };
    }
    // regex
    const re = new RegExp(s.regex, s.nocase ? "i" : "");
    return { id: s.id, test: (hay) => re.test(hay) };
  });
  const cond = parseCondition(rule.condition, ids);
  return {
    id: rule.id,
    name: rule.name,
    severity: rule.severity ? String(rule.severity).toLowerCase() : "high",
    meta: rule.meta || {},
    strings,
    evalCondition: cond.evalFn,
  };
}

// ── Factory ───────────────────────────────────────────────────────────────────
/**
 * createThreatScan(deps) — deps: { readFile?, statSize?, now?, log? }.
 *   readFile(path) -> Buffer   (default fs.readFileSync)
 *   statSize(path) -> number|null (default fs.statSync().size)
 *   now() -> ms                (default Date.now)
 *   log(msg)                   (default noop; the agent passes a console.warn)
 */
function createThreatScan(deps = {}) {
  const readFile = deps.readFile || ((p) => fs.readFileSync(p));
  const statSize = deps.statSize || ((p) => { try { return fs.statSync(p).size; } catch { return null; } });
  const now = typeof deps.now === "function" ? deps.now : () => Date.now();
  const log = typeof deps.log === "function" ? deps.log : () => {};

  let hashIndex = new Map();      // "algo:hexlower" -> normalized entry
  let neededAlgos = new Set();    // algos present in the hash list
  let compiledRules = [];
  let maxBytes = DEFAULT_MAX_BYTES;
  const maxRules = deps.maxRules || DEFAULT_MAX_RULES;
  const maxHashes = deps.maxHashes || DEFAULT_MAX_HASHES;
  const perFileTimeMs = deps.perFileTimeMs || DEFAULT_PER_FILE_TIME_MS;
  const maxEventsPerCycle = deps.maxEventsPerCycle || DEFAULT_MAX_EVENTS_PER_CYCLE;

  let cycleEvents = 0;
  let cycleCapNoted = false;
  const loggedOnce = new Set();
  const LOGGED_ONCE_MAX = 4096; // bound growth: keyed by file path, could accumulate forever otherwise
  function logOnce(key, msg) {
    if (loggedOnce.has(key)) return;
    if (loggedOnce.size >= LOGGED_ONCE_MAX) loggedOnce.clear(); // coarse eviction; worst case re-logs once
    loggedOnce.add(key);
    log(msg);
  }

  /**
   * Load (recompile) the hash list + YARA rules. Merges are the caller's job;
   * this replaces the active rule set wholesale. Never throws — a malformed
   * entry is skipped with a warning. Returns a summary for the banner/logs.
   */
  function load(cfg = {}) {
    maxBytes = Math.max(MIN_MAX_BYTES, parseInt(cfg.threatScanMaxBytes, 10) || DEFAULT_MAX_BYTES);
    const warnings = [];

    hashIndex = new Map();
    neededAlgos = new Set();
    const hashes = Array.isArray(cfg.threatHashes) ? cfg.threatHashes : [];
    for (const h of hashes) {
      if (hashIndex.size >= maxHashes) { warnings.push("hash list truncated at cap"); break; }
      const v = validateHashEntry(h);
      if (!v.ok) { warnings.push(`skipped hash entry: ${v.reason}`); continue; }
      hashIndex.set(`${v.normalized.algo}:${v.normalized.hash}`, v.normalized);
      neededAlgos.add(v.normalized.algo);
    }

    compiledRules = [];
    const rules = Array.isArray(cfg.threatYaraRules) ? cfg.threatYaraRules : [];
    const seenRuleIds = new Set();
    for (const r of rules) {
      if (compiledRules.length >= maxRules) { warnings.push("rule set truncated at cap"); break; }
      const v = validateYaraRule(r);
      if (!v.ok) { warnings.push(`skipped rule '${r && r.id}': ${v.reason}`); continue; }
      if (seenRuleIds.has(r.id)) { warnings.push(`duplicate rule id '${r.id}'`); continue; }
      seenRuleIds.add(r.id);
      try { compiledRules.push(compileYaraRule(r)); }
      catch (e) { warnings.push(`failed to compile rule '${r.id}': ${e.message}`); }
    }

    loggedOnce.clear();
    return {
      hashCount: hashIndex.size,
      ruleCount: compiledRules.length,
      neededAlgos: [...neededAlgos],
      maxBytes,
      warnings,
    };
  }

  // Reset the per-scan-cycle event cap. Call at the start of each FIM scan.
  function beginCycle() {
    cycleEvents = 0;
    cycleCapNoted = false;
  }

  function isActive() {
    return hashIndex.size > 0 || compiledRules.length > 0;
  }

  function summary() {
    return {
      hashCount: hashIndex.size,
      ruleCount: compiledRules.length,
      neededAlgos: [...neededAlgos].filter((a) => a !== "sha256"),
      maxBytes,
    };
  }

  function hashLookup(algo, hex) {
    if (!hex) return null;
    return hashIndex.get(`${algo}:${hex}`) || null;
  }

  function runYara(buf) {
    const out = [];
    if (compiledRules.length === 0) return out;
    const hay = buf.toString("latin1");
    let lowerCache = null;
    const lowerHay = () => (lowerCache === null ? (lowerCache = hay.toLowerCase()) : lowerCache);
    const started = now();
    for (const rule of compiledRules) {
      if (now() - started > perFileTimeMs) { logOnce("yara-timeout", "YARA scan hit per-file time budget; remaining rules skipped for this file"); break; }
      const matched = new Set();
      for (const s of rule.strings) {
        try { if (s.test(hay, lowerHay)) matched.add(s.id); }
        catch { /* a pathological regex on this input — treat as no match */ }
      }
      let hit;
      try { hit = rule.evalCondition(matched); } catch { hit = false; }
      if (hit) out.push({ matchType: "yara", severity: rule.severity, name: rule.name, ruleId: rule.id, matchedStrings: [...matched] });
    }
    return out;
  }

  function buildEvent(match, ctx) {
    const level = severityToLevel(match.severity);
    const base = match.matchType === "hash"
      ? `Threat scan: known-bad ${match.algo} hash on ${ctx.filePath} — ${match.name}`
      : `Threat scan: YARA rule '${match.name}' matched ${ctx.filePath}`;
    const metadata = {
      path: ctx.filePath,
      hash: ctx.sha256,
      matchType: match.matchType,
      severity: match.severity,
    };
    if (match.matchType === "hash") {
      metadata.hashName = match.name;
      metadata.algo = match.algo;
      if (match.source) metadata.hashSource = match.source;
    } else {
      metadata.ruleId = match.ruleId;
      metadata.ruleName = match.name;
      if (Array.isArray(match.matchedStrings)) metadata.matchedStrings = match.matchedStrings;
    }
    if (ctx.who) metadata.who = ctx.who;
    return { message: base, source: "threat-scan", level, category: "malware", metadata };
  }

  /**
   * Scan one FIM-flagged file. `input`: { filePath, sha256, size?, who? }.
   * sha256 is the digest FIM already computed. Returns an array of ready-to-
   * enqueue threat events (possibly empty). Never throws — a failure logs once
   * and yields no events so FIM is never broken.
   */
  function scan(input) {
    const events = [];
    try {
      const filePath = input && input.filePath;
      if (!filePath) return events;
      const sha256 = (input.sha256 || "").toLowerCase();
      const who = input.who;
      const matches = [];

      // 1) Free SHA-256 lookup (FIM already produced this digest, any size).
      const sha256Hit = hashLookup("sha256", sha256);
      if (sha256Hit) matches.push({ matchType: "hash", algo: "sha256", name: sha256Hit.name, severity: sha256Hit.severity, source: sha256Hit.source });

      // 2) Content-dependent work (MD5/SHA-1 lookups + YARA) needs the bytes,
      //    and only if the loaded rule set actually requires them.
      const needMd5 = neededAlgos.has("md5");
      const needSha1 = neededAlgos.has("sha1");
      const needBuffer = compiledRules.length > 0 || needMd5 || needSha1;
      if (needBuffer) {
        const size = typeof input.size === "number" ? input.size : statSize(filePath);
        if (size != null && size > maxBytes) {
          logOnce(`oversize:${filePath}`, `Threat scan skipped content match on ${filePath} (${size} bytes > ${maxBytes} cap)`);
        } else {
          let buf = null;
          try { buf = readFile(filePath); } catch { buf = null; }
          if (buf && buf.length > maxBytes) {
            logOnce(`oversize:${filePath}`, `Threat scan skipped content match on ${filePath} (${buf.length} bytes > ${maxBytes} cap)`);
          } else if (buf) {
            if (needMd5) {
              const hit = hashLookup("md5", crypto.createHash("md5").update(buf).digest("hex"));
              if (hit) matches.push({ matchType: "hash", algo: "md5", name: hit.name, severity: hit.severity, source: hit.source });
            }
            if (needSha1) {
              const hit = hashLookup("sha1", crypto.createHash("sha1").update(buf).digest("hex"));
              if (hit) matches.push({ matchType: "hash", algo: "sha1", name: hit.name, severity: hit.severity, source: hit.source });
            }
            for (const ym of runYara(buf)) matches.push(ym);
          }
        }
      }

      for (const m of matches) {
        if (cycleEvents >= maxEventsPerCycle) {
          if (!cycleCapNoted) {
            cycleCapNoted = true;
            events.push({
              message: `Threat scan: per-cycle event cap (${maxEventsPerCycle}) reached — further matches this scan cycle suppressed`,
              source: "threat-scan", level: "warn", category: "malware",
              metadata: { capped: true, maxEventsPerCycle },
            });
          }
          break;
        }
        cycleEvents++;
        events.push(buildEvent(m, { filePath, sha256, who }));
      }
    } catch (e) {
      logOnce("scan-failure", `Threat scan failure (isolated from FIM): ${e && e.message ? e.message : String(e)}`);
    }
    return events;
  }

  return { load, beginCycle, scan, isActive, summary };
}

// ── Built-in rules ───────────────────────────────────────────────────────────
// A fresh install has no tenant rules (the server serves only what an
// administrator added), so with nothing built in "threat scanning" did nothing
// at all, not even for the EICAR test file. These few always load, after the
// tenant's rules; a tenant rule with the same id replaces the built-in.
// Chosen to be near-certain: each matches a thing, not a topic. The agent's
// own files and ExSIEM's documentation are scanned against them in
// tests/linux-agent-features-end-to-end.test.ts and must not match; what does
// match in the repository is attack-simulation content that really contains a
// reverse shell or webshell (art-runner, the purple-team engine, detection
// fixtures), none of it on a default FIM watch list. Text is written as hex so
// this file never carries the strings it looks for.
const BUILTIN_THREAT_RULES = [
  // The anti-malware test file: harmless, and the way to check scanning works.
  { id: "builtin-eicar", name: "EICAR anti-malware test file", severity: "high", meta: { ref: "https://www.eicar.org/download-anti-malware-testfile/" },
    strings: [{ id: "$a", hex: "58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A" }], condition: "any" },
  // A PHP webshell: code that hands request input straight to eval or a shell.
  { id: "builtin-php-webshell", name: "PHP webshell (request input passed to eval or a shell)", severity: "critical", meta: { mitre: "T1505.003" },
    strings: [{ id: "$a", regex: "\\b(eval|assert|system|passthru|shell_exec|popen|proc_open)\\s*\\(\\s*(base64_decode|gzinflate|str_rot13)?\\s*\\(?\\s*\\$_(POST|GET|REQUEST|COOKIE|SERVER)\\s*\\[", nocase: true }],
    condition: "any" },
  // An interactive shell wired to a TCP socket: the classic reverse shell.
  { id: "builtin-reverse-shell", name: "Reverse shell (interactive shell redirected to /dev/tcp)", severity: "critical", meta: { mitre: "T1059.004" },
    strings: [{ id: "$a", regex: "\\b(ba|z|k)?sh\\s+-i\\b[^\\n;|]{0,40}?[<>]&?\\s*/dev/(tcp|udp)/[0-9A-Za-z.:\\-]+/[0-9]{1,5}" }],
    condition: "any" },
  // An XMRig config.json: a pool list with a host:port URL and a donate level.
  { id: "builtin-xmrig-config", name: "XMRig cryptominer configuration", severity: "high", meta: { mitre: "T1496" },
    strings: [
      { id: "$pools", regex: "\"pools\"\\s*:\\s*\\[" },
      { id: "$url", regex: "\"url\"\\s*:\\s*\"(stratum\\+(tcp|ssl|tls)://)?[0-9A-Za-z.\\-]+:[0-9]{2,5}\"" },
      { id: "$donate", regex: "\"donate-level\"\\s*:\\s*[0-9]" },
    ],
    condition: "all" },
];

/** The tenant's rules first, then each built-in whose id they do not already use. */
function withBuiltinRules(rules) {
  const list = Array.isArray(rules) ? rules : [];
  const taken = new Set(list.map((r) => r && r.id));
  return [...list, ...BUILTIN_THREAT_RULES.filter((r) => !taken.has(r.id))];
}

module.exports = {
  BUILTIN_THREAT_RULES,
  withBuiltinRules,
  createThreatScan,
  // Pure helpers exported for unit tests and server-side reuse.
  validateYaraRule,
  validateHashEntry,
  compileYaraRule,
  parseHexPattern,
  parseCondition,
  severityToLevel,
  SUPPORTED_ALGOS,
  VALID_SEVERITIES,
};

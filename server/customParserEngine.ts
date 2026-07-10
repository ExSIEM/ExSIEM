/**
 * ExSIEM Custom Parser Engine v0.4.0
 *
 * QRadar DSM Editor equivalent — lets analysts create, test, and deploy
 * regex-based log parsers without code changes or restarts.
 *
 * How it works:
 *   1. Custom parsers are stored in the `custom_parsers` table
 *   2. On startup + every 60 seconds, active parsers are loaded into memory
 *   3. For every log line, custom parsers are tried BEFORE built-in parsers
 *   4. If a custom parser's `overridesBuiltIn` matches a built-in parser name,
 *      the built-in is skipped and the custom one runs instead
 *
 * Field Extraction Rules format:
 *   [
 *     { "field": "sourceIp",  "regex": "src=([\\d.]+)",     "group": 1 },
 *     { "field": "message",   "regex": "msg=\"([^\"]+)\"",  "group": 1 },
 *     { "field": "level",     "regex": "severity=(\\w+)",   "group": 1, "map": { "critical": "error", "high": "warn", "medium": "info", "low": "debug" } },
 *     { "field": "port",      "regex": "dpt=(\\d+)",        "group": 1, "type": "number" },
 *     { "field": "timestamp", "regex": "(\\d{4}-\\d{2}-\\d{2}T[\\d:]+)",  "group": 1 },
 *     { "field": "user",      "value": "static-value" }
 *   ]
 *
 * Supported field names:
 *   timestamp, source, level, category, message, sourceIp, destinationIp,
 *   port, protocol, action, user, hostname, application
 *
 * Special features:
 *   - "map" object: maps extracted values to normalized values (e.g., severity names → levels)
 *   - "type": "number" — converts extracted string to integer
 *   - "value" (no regex) — sets a static value
 *   - "default" — fallback if regex doesn't match
 */

import { db } from "./db";
import { customParsers } from "@shared/schema";
import { eq, and, desc, sql, asc } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("custom-parser");

// ── Types ────────────────────────────────────────────────────────────────────

export interface FieldExtractionRule {
  field: string;           // "sourceIp", "message", "level", etc.
  regex?: string;          // Regex pattern to extract the value
  group?: number;          // Capture group number (default 1)
  value?: string;          // Static value (no regex needed)
  default?: string;        // Fallback if regex doesn't match
  map?: Record<string, string>; // Value mapping (e.g., {"critical":"error"})
  type?: "string" | "number";   // Type conversion
}

export interface CompiledParser {
  id: string;
  name: string;
  priority: number;
  detectRegex: RegExp;
  detectContains?: string;
  fieldRules: (FieldExtractionRule & { compiledRegex?: RegExp })[];
  defaultSource?: string;
  defaultCategory?: string;
  defaultLevel?: "error" | "warn" | "info" | "debug";
  timestampField?: string;
  timestampFormat?: string;
  overridesBuiltIn?: string;
  tenantId?: string;
}

export interface NormalizedLog {
  timestamp: Date;
  source: string;
  level: "error" | "warn" | "info" | "debug";
  category: string;
  message: string;
  sourceIp?: string;
  destinationIp?: string;
  port?: number;
  protocol?: string;
  action?: string;
  user?: string;
  hostname?: string;
  application?: string;
  rawLine: string;
  parserUsed?: string;
}

// ── ReDoS Guard ──────────────────────────────────────────────────────────────
// Heuristic check for catastrophically backtracking patterns.
const REDOS_PATTERNS = [
  /(\+|\*|\{[0-9,]+\})[+*?]/,          // quantifier-on-quantifier: (.+)* (.*)+ etc.
  /\([^)]*(\+|\*)[^)]*\)(\+|\*|\?)/,   // (q+) followed by another quantifier
  /\(\?:[^)]*\|[^)]*\)(\+|\*|\{)/,     // non-capture group alternation + quantifier: (?:a|b)*
  /\([^)]*\|[^)]*\)(\+|\*|\{)/,        // alternation group + quantifier: (a|b)+
  /(\([^)]+\)){3,}/,                    // three or more consecutive groups: (a)(b)(c)...
  /(\.\*){2,}/,                         // multiple ADJACENT .* (catastrophic with long input)
  /\(\?=.*\)\+/,                        // quantified lookahead
];
// NOTE on the `.*X.*Y` (two greedy stars separated by a literal) class: at DEGREE 2 it is
// only O(n²) on a long non-matching input, which the CALL-SITE input caps (parseLogLine
// truncates to 16 KB; the test endpoint to 2 KB; hot-path rule eval / matchMitrePatterns /
// UEBA detectors all cap first) keep tractable — and it is the dominant shape across ~1750
// trusted built-in rules, so rejecting degree-2 wholesale would silently disable most
// shipped content. But DEGREE ≥3 (`.*X.*Y.*Z…`) is O(nᵏ) polynomial backtracking that NO
// practical length cap tames — empirically `.*a.*a.*a.*a.*b` hangs the event loop at n≈1000,
// far under the 16 KB ingest cap — so `broadUnboundedQuantifierCount` below rejects it. This
// closes a cross-tenant ingest DoS reachable via user custom parsers and Sigma `|re` imports.

// Count "broad unbounded" quantifiers that can OVERLAP: a matcher that matches
// almost every character — `.`, a NEGATED class `[^…]`, or a negated shorthand
// `\S \D \W` — immediately followed by an unbounded quantifier (`*`, `+`, `{n,}`).
// Three or more of these in sequence give O(nᵏ) (k≥3) catastrophic backtracking on
// a non-matching input, which no input-length cap tames.
//
// POSITIVE shorthands (`\d \w \s`) and small positive classes are deliberately NOT
// counted: they match a narrow subset, so a separating literal the atom cannot match
// (the `.` in `\d+\.\d+\.\d+\.\d+`, the `@` in `\w+@\w+`) segments the greedy runs
// into disjoint spans — no overlap, no super-linear backtracking. Counting them would
// wrongly reject ubiquitous, safe IPv4/email/field parsers.
function broadUnboundedQuantifierCount(re: string): number {
  let count = 0;
  for (let i = 0; i < re.length; i++) {
    const c = re[i];
    let broadAtom = false;
    if (c === "\\") {
      const n = re[i + 1];
      if (n === "S" || n === "D" || n === "W") broadAtom = true; // negated shorthands only
      i++; // consume the escaped char
    } else if (c === ".") {
      broadAtom = true;
    } else if (c === "[") {
      const start = i;
      i++;
      if (re[i] === "^") i++;
      if (re[i] === "]") i++; // a `]` in first position is a literal member
      while (i < re.length && re[i] !== "]") { if (re[i] === "\\") i++; i++; }
      const body = re.slice(start + 1, i);
      broadAtom = body.startsWith("^"); // only NEGATED classes match near-everything
    }
    if (broadAtom) {
      const q = re[i + 1];
      if (q === "*" || q === "+") {
        count++;
      } else if (q === "{") {
        let k = i + 2, body = "";
        while (k < re.length && re[k] !== "}") { body += re[k]; k++; }
        if (/^\d*,$/.test(body)) count++; // {n,} is open-ended
      }
    }
  }
  return count;
}

// Balanced-paren walk for NESTED quantifiers. The regex heuristics above use
// `[^)]*`, which stops at the first `)` and so miss a double-paren wrap like
// `((a+))+$` (matching-equivalent to the classic evil `(a+)+$`). This walks the
// paren nesting: a group that itself contains a quantifier or alternation and is
// then quantified is catastrophic regardless of how deeply it's wrapped.
function hasNestedQuantifier(re: string): boolean {
  // Only UNBOUNDED quantifiers (`+`, `*`, `{n,}`) or alternation create the
  // ambiguity that makes nesting exponential — bounded `{n}` / `{n,m}` (e.g. the
  // IPv4 `(\d{1,3}\.){3}`) are polynomial and safe.
  const braceInfo = (j: number): { unbounded: boolean; end: number } => {
    let k = j + 1, body = '';
    while (k < re.length && re[k] !== '}') { body += re[k]; k++; }
    return { unbounded: /^\d+,$/.test(body), end: k }; // {n,} is open-ended
  };
  const stack: boolean[] = []; // per open group: contains an unbounded quantifier / alternation?
  for (let i = 0; i < re.length; i++) {
    const c = re[i];
    if (c === '\\') { i++; continue; }
    if (c === '[') { // skip character class (its contents aren't groups)
      i++;
      while (i < re.length && re[i] !== ']') { if (re[i] === '\\') i++; i++; }
      continue;
    }
    if (c === '{') { // a quantifier on the preceding atom
      const info = braceInfo(i);
      if (info.unbounded && stack.length) stack[stack.length - 1] = true;
      i = info.end;
      continue;
    }
    if (c === '(') { stack.push(false); continue; }
    if ((c === '|' || c === '+' || c === '*') && stack.length) {
      stack[stack.length - 1] = true;
    }
    if (c === ')') {
      const inner = stack.pop() || false;
      const n = re[i + 1];
      let quantified = n === '+' || n === '*';
      if (n === '{') quantified = braceInfo(i + 1).unbounded;
      else if (n === '?' && (re[i + 2] === '+' || re[i + 2] === '*')) quantified = true;
      if (inner && quantified) return true;
      if (inner && stack.length) stack[stack.length - 1] = true; // propagate up the nesting
    }
  }
  return false;
}

export function isSafeRegex(pattern: string): boolean {
  // Hard length cap — complex alternation can be catastrophic well below 2000 chars
  if (pattern.length > 500) return false;
  for (const check of REDOS_PATTERNS) {
    if (check.test(pattern)) return false;
  }
  if (hasNestedQuantifier(pattern)) return false;
  // Reject the non-adjacent greedy-star class at degree ≥3 (`.*X.*Y.*Z…`), which
  // the adjacent-only `(\.\*){2,}` heuristic and the quantifier-count cap both miss.
  // This is O(nᵏ) polynomial backtracking that input-length caps cannot tame.
  if (broadUnboundedQuantifierCount(pattern) >= 3) return false;
  // Count total quantifiers — excessive quantifiers increase backtracking risk
  const quantifierCount = (pattern.match(/[+*?]/g) || []).length;
  if (quantifierCount > 10) return false;
  return true;
}

function safeRegex(pattern: string, context: string): RegExp {
  if (!isSafeRegex(pattern)) {
    throw new Error(`Regex rejected (potential ReDoS): ${context} — ${pattern.substring(0, 80)}`);
  }
  return new RegExp(pattern);
}

// ── In-Memory Parser Cache ───────────────────────────────────────────────────

let compiledParsers: CompiledParser[] = [];
// Inverted index — parsers without a tenantId live in `parsersGlobal`,
// parsers scoped to a tenant in `parsersByTenant[tenantId]`. tryCustom
// Parsers walks only the relevant buckets per log instead of the full
// list. On a 100-tenant install with ~5 custom parsers each, that's
// ~50× fewer iterations per log on the hot ingest path.
let parsersGlobal: CompiledParser[] = [];
let parsersByTenant: Map<string, CompiledParser[]> = new Map();
let overriddenBuiltIns = new Set<string>();
let lastRefresh = 0;
const REFRESH_INTERVAL = 60_000; // Reload from DB every 60 seconds

function compileParser(row: any): CompiledParser | null {
  try {
    const fieldRules = (typeof row.fieldRules === "string" ? JSON.parse(row.fieldRules) : row.fieldRules) as FieldExtractionRule[];

    return {
      id: row.id,
      name: row.name,
      priority: row.priority || 100,
      detectRegex: safeRegex(row.detectRegex, `parser "${row.name}" detectRegex`),
      detectContains: row.detectContains || undefined,
      fieldRules: fieldRules.map(rule => ({
        ...rule,
        compiledRegex: rule.regex ? safeRegex(rule.regex, `parser "${row.name}" field "${rule.field}"`) : undefined,
      })),
      defaultSource: row.defaultSource,
      defaultCategory: row.defaultCategory,
      defaultLevel: row.defaultLevel,
      timestampField: row.timestampField,
      timestampFormat: row.timestampFormat,
      overridesBuiltIn: row.overridesBuiltIn,
      tenantId: row.tenantId,
    };
  } catch (err: any) {
    log.error(`Failed to compile parser "${row.name}": ${err instanceof Error ? err.message : String(err)}`);
    // Update error in DB
    db.update(customParsers).set({
      errorCount: sql`COALESCE(error_count, 0) + 1`,
      lastError: `Compilation: ${err instanceof Error ? err.message : String(err)}`,
    }).where(eq(customParsers.id, row.id)).catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));
    return null;
  }
}

export async function refreshCustomParsers(): Promise<number> {
  try {
    const rows = await db.select().from(customParsers)
      .where(eq(customParsers.isEnabled, true))
      .orderBy(asc(customParsers.priority));

    const compiled: CompiledParser[] = [];
    const overrides = new Set<string>();

    for (const row of rows) {
      const parser = compileParser(row);
      if (parser) {
        compiled.push(parser);
        if (parser.overridesBuiltIn) {
          overrides.add(parser.overridesBuiltIn);
        }
      }
    }

    compiledParsers = compiled;
    // Re-bucket the inverted index every refresh so tryCustomParsers can
    // dispatch in O(tenantBucket + globalBucket) instead of O(all).
    const globalBucket: CompiledParser[] = [];
    const tenantBucket = new Map<string, CompiledParser[]>();
    for (const p of compiled) {
      if (p.tenantId) {
        const list = tenantBucket.get(p.tenantId);
        if (list) list.push(p);
        else tenantBucket.set(p.tenantId, [p]);
      } else {
        globalBucket.push(p);
      }
    }
    parsersGlobal = globalBucket;
    parsersByTenant = tenantBucket;
    overriddenBuiltIns = overrides;
    lastRefresh = Date.now();

    if (compiled.length > 0) {
      log.info(`Loaded ${compiled.length} custom parsers (${overrides.size} built-in overrides)`);
    }

    return compiled.length;
  } catch (err: any) {
    log.error(`Custom parser refresh failed: ${err instanceof Error ? err.message : String(err)}`);
    return 0;
  }
}

// ── Runtime Parser Execution ─────────────────────────────────────────────────

function executeParser(parser: CompiledParser, line: string): NormalizedLog | null {
  try {
    // Detection check
    if (parser.detectContains && !line.includes(parser.detectContains)) return null;
    if (!parser.detectRegex.test(line)) return null;

    // Extract fields
    const extracted: Record<string, any> = {};

    for (const rule of parser.fieldRules) {
      let value: string | undefined;

      if (rule.value !== undefined) {
        // Static value
        value = rule.value;
      } else if (rule.compiledRegex) {
        // Regex extraction — guard group index against null match and out-of-bounds
        const match = line.match(rule.compiledRegex);
        if (match) {
          const groupIdx = rule.group || 1;
          value = (groupIdx < match.length ? match[groupIdx] : match[0]) ?? undefined;
        }
      }

      // Apply mapping
      if (value && rule.map) {
        value = rule.map[value] || rule.map[value.toLowerCase()] || value;
      }

      // Apply default
      if (!value && rule.default) {
        value = rule.default;
      }

      // Type conversion
      if (value) {
        if (rule.type === "number") {
          extracted[rule.field] = parseInt(value) || 0;
        } else {
          extracted[rule.field] = value;
        }
      }
    }

    // Build timestamp
    let timestamp = new Date();
    if (parser.timestampField && extracted[parser.timestampField]) {
      const ts = new Date(extracted[parser.timestampField]);
      if (!isNaN(ts.getTime())) timestamp = ts;
    } else if (extracted.timestamp) {
      const ts = new Date(extracted.timestamp);
      if (!isNaN(ts.getTime())) timestamp = ts;
    }

    // Validate level
    const level = (["error", "warn", "info", "debug"].includes(extracted.level) 
      ? extracted.level 
      : parser.defaultLevel || "info") as "error" | "warn" | "info" | "debug";

    return {
      timestamp,
      source: extracted.source || parser.defaultSource || "custom",
      level,
      category: extracted.category || parser.defaultCategory || "custom",
      message: extracted.message || line.substring(0, 500),
      sourceIp: extracted.sourceIp,
      destinationIp: extracted.destinationIp,
      port: extracted.port,
      protocol: extracted.protocol,
      action: extracted.action,
      user: extracted.user,
      hostname: extracted.hostname,
      application: extracted.application,
      rawLine: line,
      parserUsed: `custom:${parser.name}`,
    };
  } catch (err: any) {
    // Record error without crashing
    db.update(customParsers).set({
      errorCount: sql`COALESCE(error_count, 0) + 1`,
      lastError: `Runtime: ${err instanceof Error ? err.message : String(err)}`,
    }).where(eq(customParsers.id, parser.id)).catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));
    return null;
  }
}

// ── Public API: Try Custom Parsers on a Log Line ─────────────────────────────

export function tryCustomParsers(line: string, tenantId?: string): NormalizedLog | null {
  // Auto-refresh if stale
  if (Date.now() - lastRefresh > REFRESH_INTERVAL) {
    refreshCustomParsers().catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));
  }

  // Inverted-index dispatch: walk only the tenant's own bucket plus the
  // global bucket, instead of iterating every custom parser ever loaded.
  // Both buckets are kept priority-sorted by refreshCustomParsers (rows
  // are ORDER BY priority ASC), so we honour that ordering by walking
  // the tenant bucket first when present.
  const buckets: CompiledParser[][] = [];
  if (tenantId) {
    const tenantBucket = parsersByTenant.get(tenantId);
    if (tenantBucket) buckets.push(tenantBucket);
  }
  buckets.push(parsersGlobal);

  for (const list of buckets) for (const parser of list) {
    const result = executeParser(parser, line);
    if (result) {
      // Update match stats (fire-and-forget)
      db.update(customParsers).set({
        matchCount: sql`COALESCE(match_count, 0) + 1`,
        lastMatchAt: new Date(),
      }).where(eq(customParsers.id, parser.id)).catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));

      return result;
    }
  }

  return null;
}

// ── Check if a built-in parser is overridden ─────────────────────────────────

export function isBuiltInOverridden(parserName: string): boolean {
  return overriddenBuiltIns.has(parserName);
}

// ── Live Test (for the API — test a parser against sample lines) ─────────────

export function testParser(
  config: {
    detectRegex: string;
    detectContains?: string;
    fieldRules: FieldExtractionRule[];
    defaultSource?: string;
    defaultCategory?: string;
    defaultLevel?: string;
    timestampField?: string;
  },
  sampleLines: string[],
): { results: (NormalizedLog | null)[]; errors: string[] } {
  const errors: string[] = [];

  // Validate and compile
  let detectRegex: RegExp;
  try {
    detectRegex = safeRegex(config.detectRegex, "detectRegex");
  } catch (e: any) {
    return { results: [], errors: [`Invalid detect regex: ${e.message}`] };
  }

  const compiledRules = config.fieldRules.map(rule => {
    let compiledRegex: RegExp | undefined;
    if (rule.regex) {
      try {
        compiledRegex = safeRegex(rule.regex, `field "${rule.field}"`);
      } catch (e: any) {
        errors.push(`Invalid regex for field "${rule.field}": ${e.message}`);
      }
    }
    return { ...rule, compiledRegex };
  });

  if (errors.length > 0) return { results: [], errors };

  const parser: CompiledParser = {
    id: "test",
    name: "test",
    priority: 0,
    detectRegex,
    detectContains: config.detectContains,
    fieldRules: compiledRules,
    defaultSource: config.defaultSource,
    defaultCategory: config.defaultCategory,
    defaultLevel: config.defaultLevel as any,
    timestampField: config.timestampField,
  };

  const results = sampleLines.map(line => executeParser(parser, line.trim()));
  return { results, errors };
}

// ── Get Current Custom Parser Stats ──────────────────────────────────────────

export function getCustomParserStats(): {
  loaded: number;
  overrides: string[];
  lastRefresh: number;
} {
  return {
    loaded: compiledParsers.length,
    overrides: Array.from(overriddenBuiltIns),
    lastRefresh,
  };
}

// ── Periodic Refresh ─────────────────────────────────────────────────────────

let refreshTimer: NodeJS.Timeout | null = null;

export function startCustomParserRefresh(): void {
  refreshCustomParsers().catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));
  refreshTimer = setInterval(() => refreshCustomParsers().catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`)), REFRESH_INTERVAL);
  refreshTimer.unref();
}

export function stopCustomParserRefresh(): void {
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
}

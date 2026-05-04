/**
 * test-all-rules-with-data.ts
 *
 * Comprehensive coverage test for ALL 1800 out-of-box correlation rules.
 * For each rule, synthetic matching data is generated and the rule is evaluated.
 *
 * Run: npx tsx test-all-rules-with-data.ts
 */

import { OUT_OF_BOX_RULES } from "./server/outOfBoxRules.js";

// ── Rule evaluator (same logic as existing test files) ────────────────────────

const REDOS_CHECKS = [
  /(\+|\*|\{[0-9,]+\})[+*?]/,
  /\([^)]*(\+|\*)[^)]*\)(\+|\*|\?)/,
];

function safeRegex(pattern: string): RegExp | null {
  if (!pattern || pattern.length > 2000) return null;
  const cleaned = pattern.replace(/^\(\?[imsx]+\)/i, "");
  if (REDOS_CHECKS.some((c) => c.test(cleaned))) return null;
  try {
    return new RegExp(cleaned, "i");
  } catch {
    return null;
  }
}

function evalRule(log: Record<string, string>, rule: (typeof OUT_OF_BOX_RULES)[0]): boolean {
  return (rule.conditions as any[]).every((c) => {
    const val = String(log[c.field ?? "message"] ?? log.message ?? "");
    switch (c.operator ?? "contains") {
      case "contains":
        return val.toLowerCase().includes(c.value.toLowerCase());
      case "equals":
      case "eq":
        return val === c.value;
      case "not_contains":
        return !val.toLowerCase().includes(c.value.toLowerCase());
      case "regex":
        return safeRegex(c.value)?.test(val) ?? false;
      default:
        return val.toLowerCase().includes(c.value.toLowerCase());
    }
  });
}

// ── Regex-to-example generator ────────────────────────────────────────────────

/**
 * Takes a regex pattern string and returns a plain string that will match it.
 * Algorithm:
 *  1. Strip leading flag groups (?i), (?m), etc.
 *  2. Iteratively collapse innermost (a|b|c) groups by picking the FIRST alternative
 *  3. Expand character classes and quantifiers to literal examples
 *  4. Clean up remaining regex metacharacters
 */
function regexToExample(pattern: string): string {
  if (!pattern) return "example";

  let s = pattern;

  // Step 1: Strip leading flag groups like (?i), (?im), (?imsx), etc.
  s = s.replace(/^\(\?[imsx]+\)/i, "");

  // Step 2: Iteratively collapse innermost (a|b|c) groups (no parens inside)
  // Pick the FIRST alternative, strip ? and * quantifiers from the result
  let prev = "";
  let iterations = 0;
  while (s !== prev && iterations < 200) {
    prev = s;
    // Match innermost group: parens with no parens inside
    s = s.replace(/\(([^()]*)\)(\?|\*)?/g, (_match, inner, quant) => {
      // Skip non-capturing group syntax like (?:...) — just unwrap first alt
      // Handle named groups (?P<name>...) or (?<name>...)
      let content = inner.replace(/^\?(?:P?<[^>]+>|:)/, "");
      // Pick first alternative (split on unescaped |)
      const alts = splitOnPipe(content);
      let chosen = alts[0] ?? "";
      // If quantifier is ? or *, the group is optional — keep content but strip quant
      // (quant === '?' means zero or one — keep one copy)
      return chosen;
    });
    iterations++;
  }

  // Step 3: Handle \d quantifiers
  // \d{N,M} or \d{N} → N digit chars (capped at 8)
  s = s.replace(/\\d\{(\d+)(?:,(\d+))?\}/g, (_m, n, _m2) => {
    const count = Math.min(parseInt(n, 10), 8);
    return "1".repeat(count);
  });
  // \d+ → 123
  s = s.replace(/\\d\+/g, "123");
  // \d* → empty
  s = s.replace(/\\d\*/g, "");
  // \d → 1
  s = s.replace(/\\d/g, "1");

  // Step 4: \w quantifiers
  s = s.replace(/\\w\{(\d+)(?:,(\d+))?\}/g, (_m, n, _m2) => {
    const count = Math.min(parseInt(n, 10), 8);
    return "w".repeat(count);
  });
  s = s.replace(/\\w[+*]/g, "word");
  s = s.replace(/\\w\?/g, "w");
  s = s.replace(/\\w/g, "w");

  // Step 5: \s variants
  s = s.replace(/\\s[+*?]/g, " ");
  s = s.replace(/\\s/g, " ");

  // Step 6: Other common escapes
  s = s.replace(/\\b/g, " ");
  s = s.replace(/\\n/g, " ");
  s = s.replace(/\\t/g, " ");
  s = s.replace(/\\r/g, " ");

  // Step 7: Literal escaped special chars
  s = s.replace(/\\\\/g, "\\");
  s = s.replace(/\\\(/g, "(");
  s = s.replace(/\\\)/g, ")");
  s = s.replace(/\\\./g, ".");
  s = s.replace(/\\\$/g, "$");
  s = s.replace(/\\\^/g, "^");
  s = s.replace(/\\\+/g, "+");
  s = s.replace(/\\\*/g, "*");
  s = s.replace(/\\\?/g, "?");
  s = s.replace(/\\\[/g, "[");
  s = s.replace(/\\\]/g, "]");
  s = s.replace(/\\\{/g, "{");
  s = s.replace(/\\\}/g, "}");
  s = s.replace(/\\\//g, "/");
  s = s.replace(/\\-/g, "-");
  s = s.replace(/\\!/g, "!");
  s = s.replace(/\\:/g, ":");

  // Step 8: Character classes
  // Base64-style: [A-Za-z0-9+/=]{N,} → N copies of 'A'
  s = s.replace(/\[A-Za-z0-9\+\/=\]\{(\d+)(?:,[^}]*)?\}/g, (_m, n) => {
    const count = Math.min(parseInt(n, 10), 30);
    return "A".repeat(count);
  });
  s = s.replace(/\[A-Za-z0-9\+\/=\][+*]/g, "AAAAAAAAAA");
  // [A-Za-z0-9] style with quantifier
  s = s.replace(/\[[^\]]*\]\{(\d+)(?:,[^}]*)?\}/g, (_m, n) => {
    const count = Math.min(parseInt(n, 10), 8);
    return "x".repeat(count);
  });
  s = s.replace(/\[[^\]]*\][+*?]/g, "x");
  // Remaining character classes → 'x'
  s = s.replace(/\[[^\]]*\]/g, "x");

  // Step 9: Dot quantifiers
  // .{0,N} → ' ' (optional)
  s = s.replace(/\.\{0,\d+\}/g, " ");
  // .{1,N} or .{N,M} or .{N} → ' x '
  s = s.replace(/\.\{[^}]+\}/g, " x ");
  // .* → ' '
  s = s.replace(/\.\*/g, " ");
  // .+ → ' x '
  s = s.replace(/\.\+/g, " x ");
  // lone . → 'x'
  s = s.replace(/\./g, "x");

  // Step 10: Remove anchors and remaining regex metacharacters
  s = s.replace(/\^/g, "");
  s = s.replace(/\$/g, "");
  // Remove remaining unescaped | (alternatives not captured in groups)
  s = s.replace(/\|/g, " ");
  // Remove standalone quantifiers not already handled
  s = s.replace(/(?<![\\])[+*?]/g, "");
  // Remove remaining grouping chars
  s = s.replace(/[(){}]/g, "");

  // Step 11: Collapse multiple spaces and trim
  s = s.replace(/\s+/g, " ").trim();

  return s || "example";
}

/**
 * Split a string on unescaped pipe characters (top-level |)
 */
function splitOnPipe(s: string): string[] {
  const parts: string[] = [];
  let current = "";
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === "\\" && i + 1 < s.length) {
      current += ch + s[++i];
      continue;
    }
    if (ch === "(") depth++;
    else if (ch === ")") depth--;
    else if (ch === "|" && depth === 0) {
      parts.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  parts.push(current);
  return parts;
}

// ── Build synthetic log from rule conditions ──────────────────────────────────

function buildLog(rule: (typeof OUT_OF_BOX_RULES)[0]): Record<string, string> {
  const log: Record<string, string> = {
    message: "",
    source: "",
    level: "",
    category: "",
    event_type: "",
    process_name: "",
    parent_process: "",
  };

  for (const cond of rule.conditions as any[]) {
    const field: string = cond.field ?? "message";
    const operator: string = cond.operator ?? "contains";
    const value: string = cond.value ?? "";

    // Skip not_contains — we don't need to add anything for it
    if (operator === "not_contains") continue;

    // Generate the example value for this condition
    let example: string;
    if (operator === "regex") {
      example = regexToExample(value);
    } else {
      // contains, equals, eq — use the value directly
      example = value;
    }

    // Map field to log object
    switch (field) {
      case "message":
        // Append to message (handle multiple message conditions)
        if (log.message) {
          log.message = log.message + " " + example;
        } else {
          log.message = example;
        }
        break;
      case "source":
        log.source = example;
        break;
      case "level":
        log.level = example;
        break;
      case "category":
        log.category = example;
        break;
      case "event_type":
        log.event_type = example;
        break;
      case "process_name":
        log.process_name = example;
        break;
      case "parent_process":
        log.parent_process = example;
        break;
      default:
        // For unknown fields, also put in message as fallback
        if (log.message) {
          log.message = log.message + " " + example;
        } else {
          log.message = example;
        }
    }
  }

  return log;
}

// ── Main test loop ────────────────────────────────────────────────────────────

function main(): void {
  const total = OUT_OF_BOX_RULES.length;
  let passed = 0;
  let failed = 0;
  const failures: Array<{ name: string; conditions: any[] }> = [];

  for (const rule of OUT_OF_BOX_RULES) {
    const log = buildLog(rule);
    const result = evalRule(log, rule);

    if (result) {
      passed++;
    } else {
      failed++;
      failures.push({ name: rule.name, conditions: rule.conditions });
      console.log(`❌ [${rule.name}] | conditions: ${JSON.stringify(rule.conditions)}`);
    }
  }

  const passedPct = ((passed / total) * 100).toFixed(1);

  console.log("\n═".repeat(38));
  console.log("RULE COVERAGE: ALL " + total + " RULES");
  console.log("═".repeat(38));
  console.log(`Total:   ${total}`);
  console.log(`Passed:  ${passed} (${passedPct}%)`);
  console.log(`Failed:  ${failed}`);
  console.log("═".repeat(38));

  process.exit(failed > 0 ? 1 : 0);
}

main();

/**
 * test-all-rules-with-data.ts
 *
 * Comprehensive coverage test for ALL 1800 out-of-box correlation rules.
 * For each rule, synthetic matching data is generated and the rule is evaluated.
 *
 * Run: DATABASE_URL=postgresql://dummy npx tsx scripts/dev/test-all-rules-with-data.ts
 */

import { OUT_OF_BOX_RULES } from "../../server/outOfBoxRules.js";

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
 *
 * Uses placeholder tokens (\x00-\x08) to protect literal chars from later steps.
 */
function regexToExample(pattern: string): string {
  if (!pattern) return "example";

  // Placeholder tokens (characters that can't appear in rule patterns):
  // \x00 = protected literal dot (from \.)
  // \x01 = protected literal dollar sign (from \$)
  // \x02 = protected literal open-brace (from \{)
  // \x03 = protected literal close-brace (from \})
  // \x04 = protected literal open-paren (from \()
  // \x05 = protected literal close-paren (from \))
  // \x06 = protected literal backslash (from \\)
  // \x07 = protected literal asterisk (from \*)
  // \x08 = protected literal plus (from \+)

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
    s = s.replace(/\(([^()]*)\)(\?|\*)?/g, (_match, inner, _quant) => {
      // Handle named groups (?P<name>...) or (?<name>...)
      let content = inner.replace(/^\?(?:P?<[^>]+>|:)/, "");
      // Handle lookahead/lookbehind: (?=...) (?!...) (?<=...) (?<!...)
      if (/^\?[=!]/.test(content) || /^\?<[=!]/.test(content)) return "";
      // Pick first alternative (split on unescaped |)
      const alts = splitOnPipe(content);
      const chosen = alts[0] ?? "";
      return chosen;
    });
    iterations++;
  }

  // Step 3: Handle \d quantifiers (BEFORE \. processing to avoid conflicts)
  // \d{N,} or \d{N,M} or \d{N} → N digit chars (capped at 20)
  s = s.replace(/\\d\{(\d+),?\d*\}/g, (_m, n) => {
    const count = Math.min(parseInt(n, 10), 20);
    return "1".repeat(count);
  });
  // \d+ → 123
  s = s.replace(/\\d\+/g, "123");
  // \d* → empty
  s = s.replace(/\\d\*/g, "");
  // \d → 1
  s = s.replace(/\\d/g, "1");

  // Step 4: \w quantifiers
  s = s.replace(/\\w\{(\d+),?\d*\}/g, (_m, n) => {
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
  // \b → empty (word boundary — no literal char needed)
  s = s.replace(/\\b/g, "");
  s = s.replace(/\\n/g, " ");
  // \t → actual TAB character so tab-delimited patterns match
  s = s.replace(/\\t/g, "\t");
  s = s.replace(/\\r/g, "");

  // Step 7: Literal escaped special chars — use placeholders where needed
  // to protect from later cleanup steps
  s = s.replace(/\\\\/g, "\x06");   // \\ → placeholder for backslash
  s = s.replace(/\\\(/g, "\x04");   // \( → placeholder for (
  s = s.replace(/\\\)/g, "\x05");   // \) → placeholder for )
  s = s.replace(/\\\./g, "\x00");   // \. → placeholder for literal dot
  s = s.replace(/\\\$/g, "\x01");   // \$ → placeholder for literal $
  s = s.replace(/\\\^/g, "^");
  s = s.replace(/\\\+/g, "\x08");   // \+ → placeholder for literal +
  s = s.replace(/\\\*/g, "\x07");   // \* → placeholder for literal *
  s = s.replace(/\\\?/g, "?");
  s = s.replace(/\\\[/g, "[");
  s = s.replace(/\\\]/g, "]");
  s = s.replace(/\\\{/g, "\x02");   // \{ → placeholder for {
  s = s.replace(/\\\}/g, "\x03");   // \} → placeholder for }
  s = s.replace(/\\\//g, "/");
  s = s.replace(/\\-/g, "-");
  s = s.replace(/\\!/g, "!");
  s = s.replace(/\\:/g, ":");

  // Step 8: Character classes
  // Base64-style: [A-Za-z0-9+/=]{N,} or {N,M} → N copies of 'A'
  s = s.replace(/\[A-Za-z0-9\+\/=\]\{(\d+),?\d*\}/g, (_m, n) => {
    const count = parseInt(n, 10);  // use actual N, no cap — ensures {N,} min is satisfied
    return "A".repeat(count);
  });
  s = s.replace(/\[A-Za-z0-9\+\/=\][+*]/g, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
  // General char class with quantifier {N,} or {N,M} or {N}
  // Produce appropriate chars: digits if class contains digits/digit-range
  s = s.replace(/\[([^\]]*)\]\{(\d+),?\d*\}/g, (_m, cls, n) => {
    const count = parseInt(n, 10);  // use actual N to satisfy minimum
    const ch = charClassExample(cls);
    return ch.repeat(count);
  });
  // Char class with + or * or ? quantifier
  s = s.replace(/\[([^\]]*)\]([+*?])/g, (_m, cls, quant) => {
    if (quant === "*") return "";  // zero or more — use empty
    return charClassExample(cls);  // + or ? → one example char
  });
  // Remaining char class (no quantifier)
  s = s.replace(/\[([^\]]*)\]/g, (_m, cls) => charClassExample(cls));

  // Step 9: Dot quantifiers
  // .{0,N} → ' ' (optional wildcard → space separator)
  s = s.replace(/\.\{0,\d+\}/g, " ");
  // .{N,} or .{N,M} or .{N} → ' x '
  s = s.replace(/\.\{[^}]+\}/g, " x ");
  // .* → 'x' (single char that satisfies the wildcard)
  s = s.replace(/\.\*/g, "x");
  // .+ → 'x' (one char)
  s = s.replace(/\.\+/g, "x");
  // lone . → 'x'
  s = s.replace(/\./g, "x");

  // Step 10: Remove anchors and remaining regex metacharacters
  s = s.replace(/\^/g, "");
  s = s.replace(/\$/g, "");          // remove $ anchors (protected \$ already → \x01)
  // Remove remaining unescaped | (alternatives not captured in groups)
  s = s.replace(/\|/g, " ");
  // Remove standalone quantifiers not already handled
  s = s.replace(/[+*?]/g, "");
  // Remove remaining grouping chars — but NOT { and } which may be literal
  s = s.replace(/[()]/g, "");
  // Remove { and } only if they look like stray quantifiers (no digits inside)
  s = s.replace(/\{[^}\d]*\}/g, "");

  // Step 11: Restore placeholders to their literal chars
  s = s.replace(/\x00/g, ".");   // protected dot
  s = s.replace(/\x01/g, "$");   // protected dollar
  s = s.replace(/\x02/g, "{");   // protected {
  s = s.replace(/\x03/g, "}");   // protected }
  s = s.replace(/\x04/g, "(");   // protected (
  s = s.replace(/\x05/g, ")");   // protected )
  s = s.replace(/\x06/g, "\\");  // protected backslash
  s = s.replace(/\x07/g, "*");   // protected asterisk
  s = s.replace(/\x08/g, "+");   // protected plus

  // Step 12: Collapse multiple consecutive spaces (preserve tabs and trailing space),
  // only trim leading spaces (trailing space may be required by pattern)
  s = s.replace(/[ ]{2,}/g, " ");
  s = s.replace(/^[ ]+/, "");

  return s || "example";
}

/**
 * Given the contents of a regex character class (between [ and ]),
 * return one representative character that the class matches.
 */
function charClassExample(cls: string): string {
  if (!cls) return "x";
  // Negated class [^...] → produce a letter (unlikely to be excluded)
  if (cls.startsWith("^")) return "Z";
  // Single printable char
  if (cls.length === 1) {
    if (/[a-zA-Z0-9_\-'"]/.test(cls)) return cls;
    return "x";
  }
  // Quotes like ['"] or ["']
  if (cls === `'"` || cls === `"'`) return `'`;
  if (cls === `'`) return `'`;
  if (cls === `"`) return `"`;
  // Pure digit characters only (like [46], [89], [789], [1-5]) — check BEFORE generic digit check
  // Explicit digit range like [5-9], [1-9], [2-9]
  const digitRange = cls.match(/^(\d)-(\d)$/);
  if (digitRange) return digitRange[1];
  // Pure list of digits like [46] or [789] (no non-digit chars except range dash)
  if (/^\d+$/.test(cls)) return cls[0];
  // Digit range embedded like [0-9]
  if (cls === "0-9") return "5";
  // Class contains digit range 0-9
  if (cls.includes("0-9")) return "5";
  // Class contains any digit range (n-m where n,m are digits)
  const embeddedDigitRange = cls.match(/(\d)-(\d)/);
  if (embeddedDigitRange) return embeddedDigitRange[1];
  // Class contains plain digits → return first digit
  const firstDigit = cls.match(/(\d)/);
  if (firstDigit) return firstDigit[1];
  // Alpha range a-z → produce first char
  const alphaRange = cls.match(/([a-z])-([a-z])/);
  if (alphaRange) return alphaRange[1];
  // Alpha range A-Z
  const upperRange = cls.match(/([A-Z])-([A-Z])/);
  if (upperRange) return upperRange[1];
  // Mixed alpha [a-zA-Z]
  if (/[a-zA-Z]/.test(cls)) return cls.match(/[a-zA-Z]/)![0];
  // Special chars like [-_] → return the first non-range char
  const nonRange = cls.replace(/-/g, "");
  if (nonRange.length > 0 && /[a-zA-Z0-9_]/.test(nonRange[0])) return nonRange[0];
  return "x";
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

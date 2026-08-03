/**
 * Static precision audit of the shipped detection library.
 *
 * WHY. Every false positive found so far has had the SAME shape: an alternation
 * branch that is a BARE NUMBER or a BARE SHORT WORD, matching text that has
 * nothing to do with the detection.
 *
 *   \b1102\b   in Log Clearing Detected   matched TCP port 1102
 *   \b4672\b   in Special Privileges      matched any log containing 4672
 *   \b4776\b   in NTLM Validation         (listed twice) same
 *   r57        in Web Shell Detection     matched the username "user57"
 *   play       in Ransomware Indicator    matched "displayName"
 *   svc_       in Service Account Login   matched any service-account line
 *
 * Those were found one at a time, by a benign corpus happening to contain the
 * colliding string. That does not scale: the corpus can only ever cover the
 * traffic someone thought to write down. This finds the whole CLASS by reading
 * the rules instead — every remaining branch with the same shape, whether or not
 * any corpus line happens to hit it.
 *
 * It is a LINT, not a test of behaviour: a flagged rule is a candidate for review,
 * not proof of a defect. Some bare numbers are genuinely specific (a CVE year, an
 * ATT&CK id); some short words are real malware family names. So the output is
 * ranked and explained, and the gate threshold counts only the highest-confidence
 * category. Judgement stays with a human — the tool's job is to make sure nobody
 * has to find these one benign log line at a time.
 *
 *   npx tsx tools/audit-rule-precision.ts [--all]
 */

import { resolveRuleLibrary, OUT_OF_BOX_RULES } from "../server/outOfBoxRules";

const SHOW_ALL = process.argv.includes("--all");

interface Finding {
  rule: string;
  severity: string;
  kind: "bare-number" | "bare-short-word" | "duplicate-branch";
  branch: string;
  why: string;
}

/**
 * Split a regex body into TOP-LEVEL alternation branches, respecting nesting.
 * `(a|b(c|d))|e` → ["a", "b(c|d)", "e"]. A naive split on "|" would shred groups
 * and character classes and produce nonsense branches.
 */
function topLevelBranches(src: string): string[] {
  const out: string[] = [];
  let depth = 0, cls = false, cur = "";
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") { cur += c + (src[i + 1] ?? ""); i++; continue; }
    if (cls) { cur += c; if (c === "]") cls = false; continue; }
    if (c === "[") { cls = true; cur += c; continue; }
    if (c === "(") depth++;
    if (c === ")") depth--;
    if (c === "|" && depth === 0) { out.push(cur); cur = ""; continue; }
    cur += c;
  }
  out.push(cur);
  return out;
}

/** True when the whole string is ONE group — "(a|b)" yes, "(a)|(b)" no. */
function isWholeGroup(s: string): boolean {
  if (!/^\((?:\?:)?[\s\S]*\)$/.test(s)) return false;
  let depth = 0, cls = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "\\") { i++; continue; }
    if (cls) { if (c === "]") cls = false; continue; }
    if (c === "[") { cls = true; continue; }
    if (c === "(") depth++;
    if (c === ")") { depth--; if (depth === 0 && i < s.length - 1) return false; }
  }
  return depth === 0;
}

/**
 * Strip the OUTERMOST wrapping group. Unconditional by design: the shape every
 * rule uses is `(?i)(A|B|C)`, so refusing to unwrap when the group contains
 * alternation — which it always does — made the audit report zero findings on a
 * library that demonstrably had them. (Caught by testing the tool against the
 * exact `\b1102\b` pattern already known to be broken; a lint that returns zero
 * is worthless until it has been shown to return non-zero on a known defect.)
 */
function stripOuterGroup(b: string): string {
  let s = b.trim();
  while (isWholeGroup(s)) {
    const next = s.replace(/^\((?:\?:)?/, "").replace(/\)$/, "").trim();
    if (next === s) break;
    s = next;
  }
  return s;
}

/** Per-BRANCH tidy: unwrap only when it does not change the branch's meaning. */
function unwrap(b: string): string {
  let s = b.trim();
  for (;;) {
    if (!isWholeGroup(s)) break;
    const inner = s.replace(/^\((?:\?:)?/, "").replace(/\)$/, "").trim();
    // A nested alternation is meaningful — keep the group so "(a|b)" stays one branch.
    if (topLevelBranches(inner).length > 1) break;
    if (inner === s) break;
    s = inner;
  }
  return s;
}

export function analyse(ruleName: string, severity: string, pattern: string): Finding[] {
  const body = pattern.replace(/^\(\?[imsx]+\)/i, "");
  const found: Finding[] = [];

  // Branches of the OUTERMOST group are what matter: `(?i)(A|B|C)` is the shape
  // every one of these rules uses.
  const inner = stripOuterGroup(body);
  // Keep the RAW branch alongside the tidied one. Trimming is needed to compare
  // branches, but whitespace inside a branch is SIGNIFICANT: `nc ` (netcat plus a
  // space) cannot match inside "instance"/"compliance"/"advanced", while a trimmed
  // `nc` looks like a dangerous bare token. Reporting that as a defect sent me
  // chasing a rule that was already correct, so the classifier now sees both forms.
  const rawBranches = topLevelBranches(inner).filter((b) => b.trim());
  const branches = rawBranches.map(unwrap).filter(Boolean);
  if (branches.length < 2) return found;

  const seen = new Map<string, number>();
  for (let bi = 0; bi < branches.length; bi++) {
    const b = branches[bi];
    const raw = rawBranches[bi] ?? b;
    // Adjacent whitespace anchors the token — treat it as already bounded.
    const whitespaceAnchored = raw !== raw.trim();
    seen.set(b, (seen.get(b) ?? 0) + 1);

    // A branch that is ONLY a word-bounded integer. This matched a TCP port, a
    // byte count and a session id in three separate shipped rules.
    if (/^\\b\d{2,6}\\b$/.test(b) || /^\d{2,6}$/.test(b)) {
      found.push({ rule: ruleName, severity, kind: "bare-number", branch: b,
        why: "matches this integer ANYWHERE — a port, byte count, session or process id. Require the field that makes it an event id (e.g. `EventID\\D{0,4}1102`)." });
      continue;
    }

    // A branch that is a short bare token with no boundary anchors: it matches as
    // a SUBSTRING of longer words ("r57" in "user57", "play" in "displayName").
    if (!whitespaceAnchored && /^[A-Za-z][A-Za-z0-9_]{1,5}$/.test(b)) {
      found.push({ rule: ruleName, severity, kind: "bare-short-word", branch: b,
        why: "unanchored short token — matches inside longer words. Add \\b…\\b, and require context if the word is ordinary English." });
    }
  }
  for (const [b, n] of seen) {
    if (n > 1) {
      found.push({ rule: ruleName, severity, kind: "duplicate-branch", branch: b,
        why: "the same branch is listed more than once — dead weight, and a sign the pattern was edited without being re-read." });
    }
  }
  return found;
}

function main(): void {
  const rules = resolveRuleLibrary(OUT_OF_BOX_RULES);
  const findings: Finding[] = [];
  for (const r of rules) {
    for (const c of (r.conditions ?? []) as any[]) {
      if (c?.operator !== "regex" || typeof c.value !== "string") continue;
      findings.push(...analyse(r.name, r.outputSeverity, c.value));
    }
  }

  const byKind = (k: Finding["kind"]) => findings.filter((f) => f.kind === k);
  const sevRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  ExSIEM detection-library precision audit");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  rules scanned      : ${rules.length}`);
  console.log(`  bare-number branch : ${byKind("bare-number").length}`);
  console.log(`  bare-short-word    : ${byKind("bare-short-word").length}`);
  console.log(`  duplicate branch   : ${byKind("duplicate-branch").length}`);
  console.log("───────────────────────────────────────────────────────────────");

  for (const kind of ["bare-number", "bare-short-word", "duplicate-branch"] as const) {
    const list = byKind(kind).sort((a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9));
    if (!list.length) continue;
    console.log(`\n  ${kind.toUpperCase()}  (${list.length})`);
    console.log(`    ${list[0].why}`);
    const show = SHOW_ALL ? list : list.slice(0, 25);
    for (const f of show) console.log(`      [${f.severity.padEnd(8)}] ${f.rule}   ←  ${f.branch}`);
    if (!SHOW_ALL && list.length > show.length) {
      console.log(`      … and ${list.length - show.length} more (run with --all)`);
    }
  }

  console.log("\n───────────────────────────────────────────────────────────────");
  console.log("  This is a LINT: a flagged branch is a candidate for review, not a");
  console.log("  proven defect. Some bare numbers are genuinely specific and some");
  console.log("  short tokens are real malware family names. Confirm against");
  console.log("  tools/bench-false-positives.ts before and after any change, and pin");
  console.log("  the result with a fixture in tests/rule-fixtures.ts.\n");
}

main();

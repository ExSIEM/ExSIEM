/**
 * ExSIEM rule-vocabulary audit — does a rule speak the language its logs arrive in?
 *
 * THE FAILURE THIS FINDS. A log line does not reach a correlation rule in the
 * shape the vendor emitted. `parseLogLine` rewrites it: the syslog header is
 * stripped, JSON becomes a `key=value` summary, hex codes may be translated to
 * names. Rule conditions then read `log.message` — and ONLY the top-level entry
 * fields, because `evaluateCondition` resolves `log[cond.field]` with no access
 * to the raw payload and no fallback.
 *
 * So a rule whose pattern requires the vendor's RAW vocabulary — `"EventID":4769`,
 * `TicketEncryptionType`, `SourceImage` — matches a hand-written JSON fixture
 * perfectly and never fires on a single real event. It is not a broken rule in
 * any way a human reading it would notice. It looks like coverage, it counts as
 * coverage, and it is not coverage.
 *
 * That is exactly the class this platform keeps removing, and it had a real
 * instance in the shipped set: "Kerberoasting - RC4 Service Ticket Request"
 * required the literal strings `EventID` and `TicketEncryptionType`, both of
 * which parseWindowsKerberosJson replaces.
 *
 * HOW IT WORKS. Every record in tests/fixtures/parser-corpus is real vendor
 * telemetry. For each rule, we ask two questions:
 *
 *   1. does it match some corpus record in its RAW form?
 *   2. does it match that same record after parseLogLine?
 *
 * A rule that answers yes-then-no is a candidate: it demonstrably keys on
 * something normalisation removes. That is much stronger evidence than reading
 * the pattern, because it names the exact record that would have been missed.
 *
 * A FINDING IS A CANDIDATE, NOT A PROVEN DEFECT — the same caveat the sibling
 * audits carry, and it is meant literally. A rule may legitimately target a
 * source this corpus does not contain, or be written for a pre-parse ingest path
 * that passes an explicit message through. Confirm before changing anything, and
 * pin the fix with a fixture in tests/rule-fixtures.ts.
 *
 * Usage:
 *   npx tsx tools/audit-rule-vocabulary.ts          summary + top findings
 *   npx tsx tools/audit-rule-vocabulary.ts --all    every finding
 */

import { readFileSync, readdirSync } from "fs";
import { join } from "path";
import { OUT_OF_BOX_RULES } from "../server/outOfBoxRules";
import { parseLogLine } from "../server/logParsers";

const showAll = process.argv.includes("--all");
const CORPUS_DIR = join(import.meta.dirname ?? ".", "..", "tests", "fixtures", "parser-corpus");

// ── Load the corpus ──────────────────────────────────────────────────────────
function loadCorpus(): string[] {
  const out: string[] = [];
  for (const f of readdirSync(CORPUS_DIR).filter((x) => x.endsWith(".json"))) {
    let doc: any;
    try { doc = JSON.parse(readFileSync(join(CORPUS_DIR, f), "utf8")); } catch { continue; }
    const walk = (v: any): void => {
      if (typeof v === "string") { if (v.length > 15) out.push(v); return; }
      if (Array.isArray(v)) { v.forEach(walk); return; }
      if (v && typeof v === "object") {
        // A corpus entry is usually { line | raw | sample: "<the log>" }.
        const direct = v.line ?? v.raw ?? v.sample ?? v.input;
        if (typeof direct === "string") { out.push(direct); return; }
        Object.values(v).forEach(walk);
      }
    };
    walk(doc);
  }
  return out;
}

// ── Rule matching, mirroring the engine ──────────────────────────────────────
function rx(pattern: string): RegExp | undefined {
  try { return new RegExp(pattern.replace(/^\(\?[imsx]+\)/i, ""), "i"); } catch { return undefined; }
}

function matchCond(cond: any, entry: any): boolean {
  // Same resolution the engine uses: the named field, no fallback to message.
  const val = String(entry[cond.field || "message"] ?? "");
  const cv = String(cond.value ?? "");
  switch (cond.operator) {
    case "regex": { const r = rx(cv); return r ? r.test(val) : false; }
    case "not_regex": { const r = rx(cv); return r ? !r.test(val) : true; }
    case "contains": return val.toLowerCase().includes(cv.toLowerCase());
    case "not_contains": return !val.toLowerCase().includes(cv.toLowerCase());
    case "contains_any": return cv.split(/[|,]/).some((n) => n.trim() && val.toLowerCase().includes(n.trim().toLowerCase()));
    case "equals": return val === cv;
    case "not_equals": return val !== cv;
    case "starts_with": return val.toLowerCase().startsWith(cv.toLowerCase());
    case "ends_with": return val.toLowerCase().endsWith(cv.toLowerCase());
    case "exists": return val !== "";
    case "not_exists": return val === "";
    default: return false;
  }
}

const fires = (rule: any, entry: any): boolean =>
  rule.conditions.length > 0 && rule.conditions.every((c: any) => matchCond(c, entry));

// ── Run ──────────────────────────────────────────────────────────────────────
const corpus = loadCorpus();
const rules = (OUT_OF_BOX_RULES as any[]).filter((r) => r.isEnabled !== false && Array.isArray(r.conditions) && r.conditions.length);

interface Finding { rule: string; key: string; sample: string; parsedMessage: string; parser: string; failing: string }
const findings: Finding[] = [];
let rawHits = 0, parsedHits = 0;

/**
 * Rule identity, NOT rule name. The shipped set contains genuine duplicate
 * names — "AWS GuardDuty Finding - High Severity" exists twice with completely
 * different conditions — so keying findings by name alone attributes one rule's
 * defect to its namesake and sends a reader to inspect a rule that is fine.
 * Fingerprinting the conditions keeps the two apart.
 */
function ruleKey(rule: any): string {
  return rule.name + "::" + rule.conditions.map((c: any) => `${c.field}|${c.operator}|${c.value}`).join("&&");
}

/** Which condition stopped matching after parsing — the actionable half. */
function firstFailing(rule: any, entry: any): string {
  for (const c of rule.conditions) {
    if (!matchCond(c, entry)) return `${c.field}.${c.operator} = ${String(c.value ?? "").slice(0, 100)}`;
  }
  return "(none)";
}

for (const line of corpus) {
  // The RAW entry: what a hand-written fixture looks like.
  const rawEntry: any = { source: "corpus", level: "info", category: "general", message: line };
  // The PARSED entry: what production actually stores.
  let p: any = null;
  try { p = parseLogLine(line); } catch { p = null; }
  if (!p) continue; // unparsed lines tell us nothing about normalisation
  const parsedEntry: any = {
    source: p.source, level: p.level, category: p.category, message: p.message,
    sourceIp: p.sourceIp, destinationIp: p.destinationIp, user: p.user, action: p.action, hostname: p.hostname,
  };

  for (const rule of rules) {
    const raw = fires(rule, rawEntry);
    const parsed = fires(rule, parsedEntry);
    if (raw) rawHits++;
    if (parsed) parsedHits++;
    if (raw && !parsed) {
      findings.push({
        rule: rule.name,
        key: ruleKey(rule),
        sample: line.slice(0, 110),
        parsedMessage: String(p.message ?? "").slice(0, 110),
        parser: String(p.parserUsed ?? "?"),
        failing: firstFailing(rule, parsedEntry),
      });
    }
  }
}

// One entry per RULE IDENTITY — the same rule losing 40 records is one problem,
// but two same-named rules are two problems.
const byRule = new Map<string, Finding>();
for (const f of findings) if (!byRule.has(f.key)) byRule.set(f.key, f);

console.log("\n═══════════════════════════════════════════════════════════════");
console.log("  ExSIEM rule-vocabulary audit — do rules speak the parsed language?");
console.log("═══════════════════════════════════════════════════════════════");
console.log(`  corpus records parsed : ${corpus.length}`);
console.log(`  enabled rules         : ${rules.length}`);
console.log(`  matches on RAW text   : ${rawHits}`);
console.log(`  matches after parsing : ${parsedHits}`);
console.log(`  RAW-ONLY rules        : ${byRule.size}`);
console.log("───────────────────────────────────────────────────────────────");

if (byRule.size === 0) {
  console.log("\n  ✅ no rule depends on vocabulary that normalisation removes.\n");
} else {
  console.log("\n  RULES THAT MATCH THE RAW LINE BUT NOT THE PARSED ONE");
  console.log("    Each keys on something parseLogLine rewrites or drops, so it");
  console.log("    cannot fire on real ingested telemetry — only on a raw fixture.\n");
  const shown = showAll ? [...byRule.values()] : [...byRule.values()].slice(0, 20);
  for (const f of shown) {
    console.log(`    · ${f.rule}`);
    console.log(`        raw    : ${f.sample}`);
    console.log(`        parsed : ${f.parsedMessage}   [${f.parser}]`);
    console.log(`        blocked by: ${f.failing}`);
  }
  if (!showAll && byRule.size > shown.length) {
    console.log(`\n    … and ${byRule.size - shown.length} more (run with --all)`);
  }
}

console.log("───────────────────────────────────────────────────────────────");
console.log("  A finding is a CANDIDATE, not a proven defect. A rule may target");
console.log("  a source this corpus lacks, or a pre-parse ingest path that passes");
console.log("  an explicit message through. Confirm, then pin the fix with a");
console.log("  fixture in tests/rule-fixtures.ts.\n");

/** ExSIEM — release regression test. */
/**
 * No current document or screen compares ExSIEM to a named competing SIEM.
 *
 * The rule is the project owner's, for legal reasons, and it had no gate: at
 * 2.1405.0 the README said the product was "built to rival commercial SIEMs
 * like Splunk, QRadar, and Palo Alto XSIAM", listed "XSIAM-Style Intelligence"
 * and "Splunk-Style Storage" as features, and described search as what those
 * products' analysts "already know". Nine such phrases across four documents.
 *
 * What is NOT a comparison, and stays allowed: a vendor or product named as a
 * log source, a format, an integration or a field mapping ("Splunk HEC
 * receiver", "IBM QRadar LEEF", "Splunk CIM cross-mappings", a parser list).
 * The check is therefore a comparison word AND a competing SIEM's name in the
 * same sentence, not the name alone.
 *
 * Out of scope on purpose: CHANGELOG.md, docs/RELEASE_HISTORY.md and the dated
 * audit records — they are a record of what was written at the time.
 *
 * Run: npx tsx tests/no-competitor-comparison.test.ts
 */
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export const COMPETITOR = /\b(splunk|qradar|(?:cortex )?xsiam|(?:microsoft|azure) sentinel|logrhythm|exabeam|elastic (?:siem|security)|chronicle|sumo logic|wazuh|arcsight|securonix)\b/i;
export const COMPARISON = /(\brival\w*|\b[a-z]+-style\b|-like\b|\bsimilar to\b|\bunlike\b|\b(?:better|cheaper|faster|simpler|easier) than\b|\balternative to\b|\breplacement for\b|\breplaces?\b|\bversus\b|\bvs\.?(?=\s)|\bcompared (?:to|with)\b|\bcomparable to\b|\bon par with\b|\boutperform\w*|\bbeats?\b|\banalysts already know\b|\bequivalent (?:to|of)\b|\bthe way [^.]{0,40} does\b|\bwhat [^.]{0,40} (?:is|are) to\b)/i;

/** The comparison sentences in a text: [line number, sentence]. */
export function comparisonsIn(text: string): [number, string][] {
  const found: [number, string][] = [];
  text.split("\n").forEach((line, i) => {
    // A sentence, a table cell or a "·"-separated list item is one unit: a
    // feature list that names a format in one item and a comparison word in
    // another is not a comparison.
    for (const unit of line.split(/(?<=[.!?])\s+|\s[·|]\s|^\s*\|\s*|\s*\|\s*$/)) {
      if (unit && COMPETITOR.test(unit) && COMPARISON.test(unit)) found.push([i + 1, unit.trim()]);
    }
  });
  return found;
}

function walk(dir: string, ext: RegExp, out: string[] = []): string[] {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, ext, out);
    else if (ext.test(e.name)) out.push(p);
  }
  return out;
}

const HISTORICAL = /(^|\/)(CHANGELOG\.md|docs\/RELEASE_HISTORY\.md|docs\/[A-Z0-9_-]*(AUDIT|VALIDATION)[A-Z0-9_.-]*\.md|[A-Z0-9_]*(AUDIT|REVIEW|REMEDIATION|TRIAGE|SWEEP|DELTA)[A-Z0-9_.-]*\.md)$/;
const files = [
  ...fs.readdirSync(ROOT).filter((f) => f.endsWith(".md")).map((f) => path.join(ROOT, f)),
  ...walk(path.join(ROOT, "docs"), /\.md$/),
  ...walk(path.join(ROOT, "client", "src"), /\.(tsx|ts)$/),
].filter((f) => !HISTORICAL.test(path.relative(ROOT, f).split(path.sep).join("/")));

let passed = 0;
const failures: string[] = [];
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) { passed++; console.log(`  ✓ ${name}`); }
  else { failures.push(name); console.log(`  ✗ ${name}${detail ? `\n${detail}` : ""}`); }
};

// The detector itself: it must see the phrases that were on main, and must not
// see a product named as a source, a format or a mapping.
const WAS_ON_MAIN = [
  "platform built to rival commercial SIEMs like Splunk, QRadar, and Palo Alto XSIAM",
  "- **XSIAM-Style Intelligence** — alert stitching",
  "- **Splunk-Style Storage** — hot/warm/cold/frozen tiering",
  "ExQL query language (similar to Splunk SPL / QRadar AQL), saved searches",
  "the same deterministic search QRadar, Splunk or XSIAM analysts already know",
  "the whole estate the way Wazuh's vulnerability module does: severity totals",
  "a **Custom Parser Engine** — the equivalent of QRadar's DSM Editor",
  "ExSIEM's normalized data model — what Splunk's CIM and Elastic's ECS are to those products",
];
for (const phrase of WAS_ON_MAIN) check(`detects: "${phrase.slice(0, 60)}…"`, comparisonsIn(phrase).length === 1);
const ALLOWED = [
  "macOS/AIX, with eBPF and ETW add-ons) · **Splunk HEC receiver** · **Elastic Beats",
  "**LEEF (IBM QRadar format):**",
  "| **LEEF** | IBM QRadar Log Event Extended Format |",
  "Splunk, IBM QRadar, LogRhythm, Elastic SIEM, Graylog, Datadog, Microsoft Sentinel, Exabeam",
  "1,068 built-in data fields aligned to Elastic ECS with Splunk CIM cross-mappings, all queryable in ExQL",
  "Push events as JSON, CEF or LEEF, to a Splunk HTTP Event Collector",
];
for (const phrase of ALLOWED) check(`allows: "${phrase.slice(0, 60)}…"`, comparisonsIn(phrase).length === 0,
  `      ${JSON.stringify(comparisonsIn(phrase))}`);

// The tree.
check(`scanned a real set of files (${files.length})`, files.length > 150);
const hits: string[] = [];
for (const f of files) {
  for (const [line, unit] of comparisonsIn(fs.readFileSync(f, "utf8"))) {
    hits.push(`      ${path.relative(ROOT, f)}:${line}: ${unit.slice(0, 160)}`);
  }
}
check("no current document or screen compares ExSIEM to a named competing SIEM", hits.length === 0, hits.slice(0, 20).join("\n"));

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) { console.log(`✓ no competitor comparison: ${passed} assertions passed`); process.exit(0); }
console.log(`✗ ${failures.length} failed`);
process.exit(1);

#!/usr/bin/env node
// Severity calibration audit.
//
// 87% of the shipped library is high-or-critical and 0.8% is low. That is not a
// finding on its own — "too many criticals" is a taste argument, and a Log4Shell
// attempt genuinely IS critical. Ranking rules by gut feel and demoting the
// bottom half would be indefensible.
//
// So this audit only reports classes where the rule's OWN TEXT contradicts its
// severity — where the condition can only match evidence that the stated severity
// misdescribes. Those are checkable claims, not opinions:
//
//   PREVENTED   the condition REQUIRES a blocked/denied/quarantined verdict, so
//               the only events it can match are ones where a control already
//               stopped the attack. Paging an analyst at 3am to be told the
//               firewall worked is the purest form of alert fatigue.
//   RECON       outputCategory is Reconnaissance — pre-compromise by definition —
//               yet the rule is critical.
//   ATTEMPT     the condition can ONLY match failed/attempted/refused actions.
//
// A rule is only flagged when EVERY alternative in its verdict-bearing condition
// is a prevention token; a rule that matches "blocked OR succeeded" is not making
// a claim about the outcome and is left alone.
//
// Run: node tools/rule-severity-audit.mjs [--json]

import { readFileSync, readdirSync } from "node:fs";

// The rule definitions were mechanically split out of server/outOfBoxRules.ts
// into server/rules/packNN-*.ts; scan the barrel plus every pack.
const src = ["server/outOfBoxRules.ts",
  ...readdirSync("server/rules").filter((f) => /^pack\d+.*\.ts$/.test(f)).sort().map((f) => `server/rules/${f}`)]
  .map((f) => readFileSync(f, "utf8")).join("\n");

function extractRules(text) {
  const out = [];
  const re = /^\s{2}\{\n\s{4}name: "/gm;
  let m;
  while ((m = re.exec(text))) {
    const start = text.indexOf("{", m.index);
    let depth = 0, i = start, inStr = null, esc = false;
    for (; i < text.length; i++) {
      const c = text[i];
      if (inStr) {
        if (esc) { esc = false; continue; }
        if (c === "\\") { esc = true; continue; }
        if (c === inStr) inStr = null;
        continue;
      }
      if (c === '"' || c === "'" || c === "`") { inStr = c; continue; }
      if (c === "/" && text[i + 1] === "/") { i = text.indexOf("\n", i); if (i < 0) break; continue; }
      if (c === "{") depth++;
      else if (c === "}") { depth--; if (depth === 0) break; }
    }
    const body = text.slice(start, i + 1);
    const g = (pat) => { const mm = body.match(pat); return mm ? mm[1] : null; };
    const conds = [];
    const cre = /operator: "(regex|contains)", value: "((?:[^"\\]|\\.)*)"/g;
    let cm;
    while ((cm = cre.exec(body))) {
      try { conds.push(JSON.parse('"' + cm[2] + '"')); } catch { /* skip */ }
    }
    out.push({
      line: text.slice(0, start).split("\n").length,
      name: g(/\n\s*name: "((?:[^"\\]|\\.)*)"/),
      severity: g(/\n\s*outputSeverity: "([^"]*)"/),
      category: g(/\n\s*outputCategory: "([^"]*)"/),
      enabled: !/isEnabled: false/.test(body),
      conds,
    });
  }
  return out;
}

// A verdict token that means "the control stopped it". Deliberately excludes
// ambiguous words: "detected"/"alert" say nothing about outcome, and "denied" in
// a firewall log is a block but in an auth log means a failed login, which is a
// different (still pre-compromise) story handled by ATTEMPT.
const PREVENTED = /^(blocked|block|prevented|prevent|quarantined|quarantine|denied|deny|dropped|drop|rejected|reject|remediated|cleaned|removed|contained|terminated|killed|disallowed|refused)$/i;
const ATTEMPTED = /^(failed|failure|attempt|attempted|unsuccessful|invalid|refused|timeout|timed?out)$/i;

// Split a regex alternation into its top-level alternatives, ignoring escapes
// and nesting. Returns null when the pattern is not a single alternation group,
// because then "every alternative is a prevention token" is not a claim we can
// make about it.
function topLevelAlternatives(pat) {
  let p = pat.replace(/^\(\?i\)/i, "").trim();
  // Unwrap one enclosing group if the WHOLE pattern is that group.
  if (/^\((\?:)?/.test(p) && p.endsWith(")")) {
    const inner = p.replace(/^\((\?:)?/, "");
    let depth = 1, ok = true;
    for (let i = 0; i < inner.length - 1; i++) {
      if (inner[i] === "\\") { i++; continue; }
      if (inner[i] === "(") depth++;
      else if (inner[i] === ")") { depth--; if (depth === 0) { ok = false; break; } }
    }
    if (ok) p = inner.slice(0, -1);
  }
  const parts = [];
  let cur = "", depth = 0, cls = false;
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === "\\") { cur += c + (p[i + 1] ?? ""); i++; continue; }
    if (cls) { cur += c; if (c === "]") cls = false; continue; }
    if (c === "[") { cls = true; cur += c; continue; }
    if (c === "(") depth++;
    if (c === ")") depth--;
    if (c === "|" && depth === 0) { parts.push(cur); cur = ""; continue; }
    cur += c;
  }
  parts.push(cur);
  return parts;
}

// Reduce an alternative to a bare word if it is one (allowing \b anchors and
// surrounding whitespace tokens). Anything with real regex structure returns null.
function bareWord(alt) {
  const s = alt.replace(/\\b/g, "").replace(/\\s\*/g, "").trim();
  return /^[A-Za-z]+$/.test(s) ? s : null;
}

function classify(rule) {
  // Does the rule have a condition whose EVERY alternative is a prevention verb?
  for (const c of rule.conds) {
    const alts = topLevelAlternatives(c);
    if (!alts || alts.length < 1) continue;
    const words = alts.map(bareWord);
    if (words.some((w) => w === null)) continue;      // structural regex — no claim
    if (words.length === 0) continue;
    if (words.every((w) => PREVENTED.test(w))) return "prevented";
    if (words.every((w) => ATTEMPTED.test(w))) return "attempt";
  }
  return null;
}

const rules = extractRules(src).filter((r) => r.enabled);
const prevented = [], attempt = [], recon = [];
for (const r of rules) {
  if (r.severity !== "critical") continue;
  const k = classify(r);
  if (k === "prevented") prevented.push(r);
  else if (k === "attempt") attempt.push(r);
  else if (r.category === "Reconnaissance") recon.push(r);
}

if (process.argv.includes("--json")) {
  console.log(JSON.stringify({ prevented, attempt, recon }, null, 2));
  process.exit(0);
}

const bySev = {};
for (const r of rules) bySev[r.severity] = (bySev[r.severity] ?? 0) + 1;
console.log("═══════════════════════════════════════════════════");
console.log(`  Severity calibration over ${rules.length} enabled rules`);
console.log("═══════════════════════════════════════════════════");
for (const k of ["critical", "high", "medium", "low"]) {
  console.log(`  ${k.padEnd(9)}${String(bySev[k] ?? 0).padStart(5)}  ${(100 * (bySev[k] ?? 0) / rules.length).toFixed(1)}%`);
}
const sec = (t, a) => {
  console.log(`\n── ${t}: ${a.length} ──`);
  for (const r of a.slice(0, 40)) console.log(`  L${r.line}  [${r.category}] ${r.name}`);
  if (a.length > 40) console.log(`  … and ${a.length - 40} more`);
};
sec("CRITICAL, but the condition only matches a PREVENTED action", prevented);
sec("CRITICAL, but the condition only matches an ATTEMPT/failure", attempt);
sec("CRITICAL, but the category is Reconnaissance (pre-compromise)", recon);
console.log(`\n  contradicted-by-own-text: ${prevented.length + attempt.length + recon.length}`);

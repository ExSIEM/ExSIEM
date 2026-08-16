#!/usr/bin/env node
// Find rule literals that match ONLY as a substring of a longer word.
//
// "emotet" is a substring of "CreateRemoteThread" — Creat-eRemoteT-hread — so an
// unanchored `emotet` alternative fired a CRITICAL naming a banking trojan on
// every process-injection event on every Windows host. That was found by
// accident. This finds the class on purpose.
//
// THE TEST, and why it is precise. For each bare alphabetic alternative in a
// shipped rule, scan the real vendor corpora for lines the UNANCHORED literal
// matches. If EVERY such line fails the WORD-ANCHORED form, the literal is only
// ever matching inside a longer word — which is never what a rule author meant
// by naming a tool, a family, or a command.
//
// Lines where both forms match are ignored: that is the literal doing its job.
// Stemming (`connect` inside `NetworkConnect`, `creat` inside `Created`) shows up
// as BOTH-match on some line and is correctly not reported.
//
// A LITERAL matching is not the same as a RULE firing. A rule with a second ANDed
// condition may filter the collision out entirely, in which case the literal is
// merely dead weight inside an alternation, not a false positive. So every hit is
// re-checked by evaluating the WHOLE rule against the offending line, and the
// output separates the two. Only "rule fires" is a defect; "literal only" is a
// tidy-up. Reporting them together would inflate the count.
//
// Run: node tools/rule-substring-audit.mjs [--json]

import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

// The out-of-box rule definitions were mechanically split into server/rules/packNN-*.ts.
const SOURCES = [
  "server/outOfBoxRules.ts",
  ...readdirSync("server/rules").filter((f) => /^pack\d+.*\.ts$/.test(f)).sort().map((f) => `server/rules/${f}`),
  "server/cloudDetectionRules.ts",
];
const src = SOURCES.map((f) => readFileSync(f, "utf8")).join("\n");

// A TS double-quoted literal, unescaped WITHOUT JSON.parse (which rejects the
// regex escapes \. \d \b that these patterns are full of).
const unesc = (s) => s.replace(/\\(.)/g, (_m, c) =>
  c === "n" ? "\n" : c === "t" ? "\t" : c === "\\" ? "\\" : c === '"' ? '"' : "\\" + c);

function topLevelAlternatives(body) {
  const out = []; let cur = "", depth = 0, cls = false;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === "\\") { cur += c + (body[i + 1] || ""); i++; continue; }
    if (cls) { cur += c; if (c === "]") cls = false; continue; }
    if (c === "[") { cls = true; cur += c; continue; }
    if (c === "(") depth++;
    if (c === ")") depth--;
    if (c === "|" && depth === 0) { out.push(cur); cur = ""; continue; }
    cur += c;
  }
  out.push(cur); return out;
}

// ── Corpus: every real vendor line the repo ships ──────────────────────────
const corpus = [];
for (const dir of ["tests/fixtures/parser-corpus"]) {
  for (const f of readdirSync(dir)) {
    const j = JSON.parse(readFileSync(join(dir, f), "utf8"));
    for (const it of (Array.isArray(j) ? j : (j.lines ?? []))) {
      const s = typeof it === "string" ? it : (it.line ?? it.raw);
      if (s) corpus.push(s);
    }
  }
}
// …plus the benign templates, which are the traffic a customer sees all day.
try {
  const bt = readFileSync("tests/fixtures/benign-corpus.ts", "utf8");
  for (const m of bt.matchAll(/line: `([^`]*)`/g)) corpus.push(m[1]);
} catch { /* optional */ }

// ── Walk the rules ─────────────────────────────────────────────────────────
const idx = [];
{
  const re = /\n\s*name: "((?:[^"\\]|\\.)*)"/g; let m;
  while ((m = re.exec(src))) idx.push({ name: unesc(m[1]), at: m.index });
}
const findings = [];
const seen = new Set();
for (let k = 0; k < idx.length; k++) {
  const body = src.slice(idx[k].at, k + 1 < idx.length ? idx[k + 1].at : src.length);
  const sev = (body.match(/outputSeverity: "(\w+)"/) || [])[1] ?? "?";
  for (const mm of body.matchAll(/operator: "regex", value: "((?:[^"\\]|\\.)*)"/g)) {
    const pat = unesc(mm[1]).replace(/^\(\?i\)/, "").replace(/^\((.*)\)$/s, "$1");
    for (const alt of topLevelAlternatives(pat)) {
      // Bare alphabetic word, no anchors, no metacharacters. 4+ chars: shorter
      // tokens collide with everything and are a different (already-audited) class.
      if (!/^[A-Za-z]{4,}$/.test(alt)) continue;
      const key = idx[k].name + "|" + alt.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      const loose = new RegExp(alt, "i");
      // LEFT boundary only. The first version required both (`\balt\b`) and was
      // wrong on 6 of the 7 rules it accused: `\bchang\b` fails on "changed",
      // `\bwebshell\b` on an EDR verdict named "Webshell_Dropper", and
      // `\bvolatility\b` on "Volatility3" — all three are the literal doing
      // exactly its job, matched as a stem or a prefix. A trailing word character
      // is a SUFFIX; that is where stemming lives and it is legitimate.
      //
      // Every genuine collision found so far violated the LEFT boundary and only
      // that: "emotet" inside CreateRem[emotet]hread, "MPRESS" inside
      // co[mpress]ion, "add" inside sourceIPA[add]ress. A literal starting
      // mid-word is never what an author meant by naming a tool or a family.
      const tight = new RegExp("\\b" + alt, "i");
      let substringOnly = 0, proper = 0;
      const examples = [];
      for (const line of corpus) {
        if (!loose.test(line)) continue;
        if (tight.test(line)) { proper++; if (proper > 0) break; }   // doing its job
        substringOnly++;
        if (examples.length < 2) {
          const at = line.search(loose);
          examples.push(line.slice(Math.max(0, at - 25), at + alt.length + 25));
        }
      }
      if (proper === 0 && substringOnly > 0) {
        // Does the WHOLE rule fire on a colliding line, or does another ANDed
        // condition save it?
        const conds = [...body.matchAll(/operator: "(regex|contains|equals)", value: "((?:[^"\\]|\\.)*)"/g)]
          .map((c) => ({ op: c[1], v: unesc(c[2]) }));
        const fires = (line) => conds.every((c) => {
          if (c.op === "contains") return line.includes(c.v);
          if (c.op === "equals") return line === c.v;
          try { return new RegExp(c.v.replace(/^\(\?i\)/, ""), "i").test(line); } catch { return false; }
        });
        // A threshold>1 rule has NOT fired from one line — counting it would
        // inflate the defect list exactly the way the multiplicity bench refuses
        // to. "Cloud Secrets Manager Bulk Retrieval" (GetSecret stemming
        // GetSecretValue, threshold 10 per user) is the case this exempts.
        const thrM = body.match(/threshold:\s*(\d+)/);
        const isThreshold = thrM ? Number(thrM[1]) > 1 : false;
        let ruleFires = 0;
        const firing = [];
        for (const line of corpus) {
          if (!loose.test(line) || tight.test(line)) continue;
          if (!isThreshold && fires(line)) { ruleFires++; if (firing.length < 2) firing.push(line.slice(0, 110)); }
        }
        findings.push({ rule: idx[k].name, sev, literal: alt, lines: substringOnly,
                        ruleFires, conds: conds.length, examples, firing });
      }
    }
  }
}
findings.sort((a, b) => b.ruleFires - a.ruleFires || b.lines - a.lines);
const defects = findings.filter((f) => f.ruleFires > 0);
const deadweight = findings.filter((f) => f.ruleFires === 0);

if (process.argv.includes("--json")) {
  console.log(JSON.stringify(findings, null, 2));
  process.exit(findings.length ? 1 : 0);
}
console.log("═══════════════════════════════════════════════════");
console.log(`  Substring-collision audit — ${corpus.length} real vendor/benign lines`);
console.log("═══════════════════════════════════════════════════");
console.log(`\nDEFECTS — the WHOLE RULE fires on a substring collision: ${defects.length}`);
for (const f of defects) {
  console.log(`\n  [${f.sev}] "${f.literal}"  in  ${f.rule}   (${f.conds} condition(s))`);
  console.log(`        fires on ${f.ruleFires} real line(s) where the literal is only part of a word:`);
  for (const e of f.firing) console.log(`          ${e}`);
}
if (!defects.length) console.log("  none");

console.log(`\nDEAD WEIGHT — literal never matches as a word, but another condition`);
console.log(`saves the rule (tidy-up, not a false positive): ${deadweight.length}`);
for (const f of deadweight) console.log(`  [${f.sev}] "${f.literal}"  in  ${f.rule}`);

process.exit(defects.length ? 1 : 0);

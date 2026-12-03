#!/usr/bin/env node
// ── Rule evidence overlap: which rules read the SAME log line? ────────────────
//
// The name-collision audit next door asks whether two rules are called the same
// thing. This one asks the question that actually decides a merge: do they read
// the same EVIDENCE. Those are different questions, and each finds duplicates the
// other cannot see.
//
// It exists because of a mistake, and the mistake is worth stating plainly.
// Release 2.1107.0 rewrote twelve prose-chain rules on real vendor evidence, and
// the multiplicity bench then reported that THREE of the twelve fired with an
// existing rule on 100% of the events they shared:
//
//     Email Account Takeover - Rule Creation Post-Login  ↔ Business Email Compromise Setup
//     Kubernetes ClusterRoleBinding Privilege Escalation ↔ Kubernetes RBAC Cluster Admin Binding Created
//     Use-After-Free Memory Corruption Detected          ↔ Use-After-Free Memory Exploitation
//
// In every case the rule that already existed was bounded, correct, and better.
// The rewrites were redundant before they were written. Nothing caught that until
// a full corpus run, a database, and a bench — by which point the work was done.
//
// The names would not have found them either: "Use-After-Free Memory Corruption
// Detected" and "Use-After-Free Memory Exploitation" score well on the name
// audit, but "Email Account Takeover - Rule Creation Post-Login" and "Business
// Email Compromise Setup" share not one significant word. What they share is
// New-InboxRule, ForwardTo, DeleteMessage — the tokens a log line actually
// contains.
//
// So: extract the literal tokens each rule matches on, and compare THOSE.
//
// LEADS, NOT VERDICTS. This is not a build gate, for the same reasons the name
// audit is not one:
//
//   · High overlap can be correct. "Server-Side Request Forgery" and "Cloud
//     Instance Metadata Service (IMDS) Abuse" share 169.254.169.254 and always
//     will — one is the vector, the other the target, and a responder wants both.
//   · Low overlap does not mean distinct. Two rules can read different halves of
//     the same event and still be one detection.
//   · A human decides every merge. The multiplicity bench remains the ground
//     truth, because it measures rules firing on real lines rather than tokens
//     resembling each other.
//
// A KNOWN BLIND SPOT, measured rather than assumed. This tool pairs BOUNDED rules
// well and PROSE CHAINS badly. A prose chain's literals are English description
// words -- "detect", "network", "group", "activity" -- not evidence, and the noise
// list strips many of them, so two rules describing one technique in different
// prose barely intersect. "Turla Snake/Uroburos Rootkit" and "Turla Snake Rootkit
// Network Indicator" scored ZERO here and are obviously one rule by their names.
// The name audit is what finds those. The two are complementary, and neither
// replaces reading the pair.
//
// What this buys is ORDER: run it before rewriting a rule, not after, and the
// neighbourhood is on screen in a second instead of an afternoon.
//
// Usage:  node tools/rule-evidence-overlap-audit.mjs [--min 0.34] [--rule "<name>"]
//         npm run rules:evidence

import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { randomBytes } from "crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

const argOf = (flag, dflt) => {
  const i = process.argv.indexOf(flag);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
};
const MIN = Number(argOf("--min", "0.34"));
const ONLY = argOf("--rule", null);

// ── Tokens ───────────────────────────────────────────────────────────────────
//
// A regex is mostly syntax. What identifies the evidence is the LITERALS: the
// API names, file names, event ids and command words a log line has to contain.
// Everything else — character classes, bounded gaps, anchors — is machinery.
//
// Tokens shorter than four characters are dropped. They are overwhelmingly regex
// fragments (`0,4`, `sz`, `n`) rather than evidence, and the few real ones (`rar`,
// `sc`) are too common to distinguish anything.
const NOISE = new Set([
  // Regex machinery that survives the strip, plus words so common across the
  // library that sharing them says nothing about two rules being the same.
  "true", "false", "null", "http", "https", "detected", "detection", "attack",
  "attempt", "activity", "suspicious", "unauthorised", "unauthorized", "malicious",
  "anomaly", "anomalous", "exec", "exe", "dll", "user", "users", "name", "type",
  "value", "data", "file", "files", "path", "host", "source", "target", "system",
  "windows", "linux", "server", "service", "process", "access", "account",
  "create", "created", "delete", "deleted", "modify", "modified", "change",
  "changed", "enable", "enabled", "disable", "disabled", "failed", "error",
]);

function literals(rx) {
  // Strip the inline flag, then the regex operators, leaving runs of word
  // characters. Escaped punctuation (\. \/ \\) becomes a separator, which is
  // what it is in a path or a domain.
  return new Set(
    rx
      .replace(/^\(\?[imsx]+\)/i, "")
      .replace(/\\[dwsWSDbB]/g, " ")          // \d \w \s and friends: not evidence
      .replace(/\[[^\]]*\]/g, " ")            // character classes
      .replace(/\{[^}]*\}/g, " ")             // quantifiers
      .replace(/\\./g, " ")                   // escaped punctuation
      .replace(/[()|?*+^$./:;,'"=<>!@#%&~`-]/g, " ")
      .toLowerCase()
      .split(/\s+/)
      .filter((t) => t.length >= 4 && !NOISE.has(t) && !/^\d+$/.test(t)));
}

const jaccard = (a, b) => {
  if (!a.size || !b.size) return 0;
  let hit = 0;
  for (const t of a) if (b.has(t)) hit++;
  return hit / (a.size + b.size - hit);
};
/** How much of the SMALLER rule is contained in the larger — catches strict subsets. */
const containment = (a, b) => {
  const [s, l] = a.size <= b.size ? [a, b] : [b, a];
  if (!s.size) return 0;
  let hit = 0;
  for (const t of s) if (l.has(t)) hit++;
  return hit / s.size;
};

async function main() {
  const [oob, cloud, ai, engine] = await Promise.all([
    import("../server/outOfBoxRules.ts"),
    import("../server/cloudDetectionRules.ts"),
    import("../server/aiSecurityRules.ts"),
    import("../server/customParserEngine.ts"),
  ]);
  const lib = [
    ...oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, engine.isSafeRegexShape),
    ...cloud.ALL_CLOUD_RULES,
    ...ai.ALL_AI_SECURITY_RULES,
  ];

  const rules = lib.map((r) => {
    const toks = new Set();
    for (const c of r.conditions ?? []) {
      if (!/regex/i.test(String(c.operator))) continue;
      if (String(c.operator) === "not_regex") continue;   // exclusions are not evidence
      for (const t of literals(String(c.value ?? ""))) toks.add(t);
    }
    return { name: r.name, tech: (r.mitreTechniqueIds ?? []).join(","), toks };
  }).filter((r) => r.toks.size > 0);

  const pairs = [];
  for (let i = 0; i < rules.length; i++) {
    for (let j = i + 1; j < rules.length; j++) {
      const a = rules[i], b = rules[j];
      if (ONLY && a.name !== ONLY && b.name !== ONLY) continue;
      const j1 = jaccard(a.toks, b.toks);
      // Containment is only meaningful once the smaller rule has enough tokens to
      // be describing something. Two rules whose entire shared vocabulary is
      // `googleapis, google, cloud` score 1.00 and mean nothing — that says the
      // smaller rule is THIN, not that the pair is one detection.
      const c1 = Math.min(a.toks.size, b.toks.size) >= 5 ? containment(a.toks, b.toks) : 0;
      // A pair is interesting if the sets look alike OR one is nearly swallowed
      // by the other. The second catches the shape that keeps turning up: a small
      // prose-chain rule whose every token is already in a bigger, better rule.
      if (j1 >= MIN || c1 >= 0.7) pairs.push({ a, b, j1, c1 });
    }
  }
  pairs.sort((x, y) => (y.c1 + y.j1) - (x.c1 + x.j1));

  const sameTech = pairs.filter((p) => p.a.tech && p.a.tech === p.b.tech);
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  RULE EVIDENCE OVERLAP — which rules read the same log line?");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  rules audited      ${String(rules.length).padStart(6)}`);
  console.log(`  candidate pairs    ${String(pairs.length).padStart(6)}   token overlap >= ${MIN}, or one rule >= 70% contained in the other`);
  console.log(`   · same technique  ${String(sameTech.length).padStart(6)}   strongest signal — judge these first`);
  console.log("───────────────────────────────────────────────────────────────");

  const show = (list, cap) => {
    for (const p of list.slice(0, cap)) {
      const flag = p.c1 >= 0.9 ? "SUBSET " : p.a.tech && p.a.tech === p.b.tech ? "same tech" : "         ";
      console.log(`  ⚠ ${flag}  overlap ${p.j1.toFixed(2)}  containment ${p.c1.toFixed(2)}`);
      console.log(`      ${p.a.name}`);
      console.log(`      ${p.b.name}`);
      const shared = [...p.a.toks].filter((t) => p.b.toks.has(t)).slice(0, 8);
      console.log(`      shared: ${shared.join(", ")}${shared.length === 8 ? " …" : ""}`);
    }
    if (list.length > cap) console.log(`  … and ${list.length - cap} more pairs not shown`);
  };
  show(sameTech.length ? sameTech : pairs, 25);

  console.log("───────────────────────────────────────────────────────────────");
  console.log("  Read before quoting: these are LEADS and this tool is NOT a");
  console.log("  gate. High overlap can be correct — SSRF and IMDS abuse share");
  console.log("  169.254.169.254 and always will, because one is the vector and");
  console.log("  the other the target. Low overlap does not prove two rules are");
  console.log("  distinct either; they can read different halves of one event.");
  console.log("  The multiplicity bench is the ground truth, because it measures");
  console.log("  rules firing on real lines rather than tokens resembling each");
  console.log("  other. What this buys is ORDER: run it BEFORE rewriting a rule.");
  console.log("───────────────────────────────────────────────────────────────");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });

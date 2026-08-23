#!/usr/bin/env node
// ── Rule name collision audit: which rules are the same detection twice? ──────
//
// Five releases of this session found duplicate rules the expensive way: rewrite
// a rule that could not fire, watch it start firing, and see the multiplicity
// bench light up with the rules it had silently duplicated for years. That works,
// but it only finds a cluster once something in it fires, so the backlog was
// unmeasurable — every release could say "we folded N more" and nothing about
// how many were left.
//
// 2.1070.0 found ten at once by a much cheaper route: listing the library by name
// and reading the collisions off it. "Token Impersonation / Token Theft",
// "Token Impersonation for Privilege Escalation" and "Windows Token
// Impersonation/Theft" are three names for one technique, and no corpus run is
// needed to see that. This tool is that route, made repeatable.
//
// It reports LEADS, not verdicts, and it is deliberately NOT a build gate:
//
//   · Two rules can share most of their name words and be genuinely different.
//     "AWS Root Account Login" and "AWS Root Account Created" differ by one word
//     and by everything that matters.
//   · Two rules with different names can still be duplicates — the ADCS trio was
//     only partly visible this way, and "Credential Dumping Tool Signatures"
//     being a strict SUBSET of "Credential Dumping Tool Detected" needed the
//     patterns compared, not the names.
//   · A human decides every merge. Automating it would fold rules that a
//     responder wants separate.
//
// So this prints a worklist ordered by how likely a pair is to be one detection,
// and says plainly what it cannot see.
//
// Run: node tools/rule-name-collision-audit.mjs

import { randomBytes } from "node:crypto";
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");

const { OUT_OF_BOX_RULES } = await import("../server/outOfBoxRules.ts");

// Words that carry no discriminating power in a detection name. "Detected",
// "Attempt" and "Activity" appear in hundreds of rules and mean nothing about
// what the rule reads — which is exactly why so many duplicate pairs differ only
// by which of them the author happened to pick.
const NOISE = new Set([
  "detected", "detection", "detect", "attempt", "attempts", "activity", "alert",
  "suspicious", "malicious", "unauthorized", "unauthorised", "possible",
  "potential", "anomaly", "anomalous", "abuse", "attack", "the", "a", "an",
  "of", "for", "via", "in", "on", "to", "and", "or", "with", "from", "by",
]);

const words = (name) =>
  new Set(String(name).toLowerCase().match(/[a-z0-9]+/g)?.filter((w) => w.length > 1 && !NOISE.has(w)) ?? []);

const jaccard = (a, b) => {
  if (!a.size || !b.size) return 0;
  let shared = 0;
  for (const w of a) if (b.has(w)) shared++;
  return shared / (a.size + b.size - shared);
};

const rules = OUT_OF_BOX_RULES.filter((r) => r?.name);
const prepared = rules.map((r) => ({
  name: r.name,
  sev: String(r.outputSeverity ?? "").toLowerCase(),
  tech: (r.mitreTechniqueIds ?? []).join(","),
  w: words(r.name),
}));

const pairs = [];
for (let i = 0; i < prepared.length; i++) {
  for (let j = i + 1; j < prepared.length; j++) {
    const a = prepared[i], b = prepared[j];
    const score = jaccard(a.w, b.w);
    if (score < 0.6) continue;
    // A shared ATT&CK technique is the strongest corroboration a name-only check
    // can get: same words AND same technique is very rarely two real detections.
    const sameTech = Boolean(a.tech) && a.tech === b.tech;
    pairs.push({ a: a.name, b: b.name, score, sameTech, sevA: a.sev, sevB: b.sev });
  }
}
pairs.sort((x, y) => (y.sameTech - x.sameTech) || (y.score - x.score) || x.a.localeCompare(y.a));

console.log("═══════════════════════════════════════════════════════════════");
console.log("  RULE NAME COLLISIONS — candidate duplicate pairs");
console.log("═══════════════════════════════════════════════════════════════");
console.log(`  rules audited        ${String(rules.length).padStart(5)}`);
console.log(`  candidate pairs      ${String(pairs.length).padStart(5)}   name overlap >= 0.60 after dropping filler words`);
console.log(`   · same technique    ${String(pairs.filter((p) => p.sameTech).length).padStart(5)}   strongest signal — judge these first`);
console.log(`   · different/no tech ${String(pairs.filter((p) => !p.sameTech).length).padStart(5)}`);
console.log("───────────────────────────────────────────────────────────────");
const show = pairs.slice(0, 40);
for (const p of show) {
  console.log(`  ${p.sameTech ? "⚠ same technique" : "  name only     "}  ${p.score.toFixed(2)}`);
  console.log(`      [${p.sevA}] ${p.a}`);
  console.log(`      [${p.sevB}] ${p.b}`);
}
if (pairs.length > show.length) console.log(`  … and ${pairs.length - show.length} more pairs not shown`);
console.log("───────────────────────────────────────────────────────────────");
console.log("  Read before quoting: these are LEADS and this tool is NOT a gate.");
console.log("  A high score is not a defect — two rules can share most of their");
console.log("  name and read completely different evidence. And the reverse is");
console.log("  worse: this check CANNOT see a duplicate whose names differ, and");
console.log("  several folded this session were exactly that. It is a cheap first");
console.log("  pass over a backlog that used to be found only by making a dead");
console.log("  rule fire, not a measurement of how many duplicates remain.");
console.log("───────────────────────────────────────────────────────────────");

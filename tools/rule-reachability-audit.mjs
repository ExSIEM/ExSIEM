#!/usr/bin/env node
/**
 * Rule reachability audit — the floor every shipped rule must clear.
 *
 * The verification ledger reports how many rules a corpus has REACHED. That is a
 * statement about the corpus, not about the rule: 1,296 rules sat at UNTESTED
 * not because they were broken but because no scenario happened to touch them,
 * and adding scenarios ten at a time was never going to close that.
 *
 * This asks a question that can be answered for every rule at once, and answers
 * it through the SAME matcher production uses: build a record that satisfies the
 * rule's own conditions, and see whether the rule fires.
 *
 *   REACHABLE      the rule can fire. Not proof it is CORRECT — a reachable rule
 *                  can still be noisy, mislabelled, or keyed on the wrong field —
 *                  but a rule that cannot fire protects nobody, and nothing else
 *                  about it matters until this holds.
 *   DEAD-BY-FIELD  a source/category/level condition demands a value no parser in
 *                  this codebase emits. This is the `source contains
 *                  "googleapis.com"` defect that switched seven cloud rules off
 *                  silently: the parsed source of a GCP record is `gcp`, and the
 *                  rule looked perfectly reasonable while matching nothing.
 *   UNKNOWN        neither constructed nor previously proven by a real line. The
 *                  residual, and the number this gate keeps at zero.
 *
 * Exits non-zero if any rule is unreachable.
 */
import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { randomBytes } from "node:crypto";

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");

const ROOT = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const rp = await import(ROOT + "/server/realtimePipeline.ts");
await rp.ensureRulesLoaded(60000);
const all = rp._compiledRulesSnapshot().filter((r) => (r.tenantId || "") === "default");

let LEDGER = {};
try {
  LEDGER = JSON.parse(readFileSync(ROOT + "/tests/fixtures/rule-verification-ledger.json", "utf8")).byRule ?? {};
} catch { /* first run, or the ledger has not been written yet */ }
const provenByCorpus = (n) => ["PROVEN", "NOISY", "POLICY"].includes(LEDGER[n]);

/* ── what the parsers actually emit ────────────────────────────────────────── */
const EMITTED = { source: new Set(), category: new Set(), level: new Set() };
for (const dir of ["/server/parsers", "/server"]) {
  if (!existsSync(ROOT + dir)) continue;
  for (const f of readdirSync(ROOT + dir)) {
    if (!f.endsWith(".ts")) continue;
    let text = "";
    try { text = readFileSync(ROOT + dir + "/" + f, "utf8"); } catch { continue; }
    for (const key of Object.keys(EMITTED))
      for (const m of text.matchAll(new RegExp(key + '\\s*:\\s*"([^"\\n]{1,60})"', "g")))
        EMITTED[key].add(m[1].toLowerCase());
  }
}

/* ── generate a string that satisfies a regex ──────────────────────────────── */
// Models the subset these rules use: literals, alternation, groups, classes,
// bounded repeats and the common escapes. `gap` fills a bounded wildcard with a
// SPACE rather than nothing — because the shortest string is not always a
// SATISFYING one: `4672\b[^\n]{0,200}(SeDebugPrivilege)` shrinks to
// `4672SeDebugPrivilege`, where the `\b` cannot match.
function sample(src, gap = false) {
  let i = 0, wild = false;
  const s = src;
  const alt = () => {
    const opts = [seq()];
    while (s[i] === "|") { i++; opts.push(seq()); }
    return opts.reduce((a, b) => (a === null ? b : b === null ? a : a.length <= b.length ? a : b));
  };
  const seq = () => {
    let out = "";
    while (i < s.length && s[i] !== "|" && s[i] !== ")") {
      const piece = atom();
      if (piece === null) return null;
      out += piece;
    }
    return out;
  };
  const quant = (base) => {
    const c = s[i];
    const zero = gap && wild ? " " : "";
    if (c === "*" || c === "?") { i++; if (s[i] === "?") i++; return zero; }
    if (c === "+") { i++; if (s[i] === "?") i++; return base; }
    if (c === "{") {
      const m = /^\{(\d+)(,(\d*)?)?\}/.exec(s.slice(i));
      if (!m) return base;
      i += m[0].length;
      if (s[i] === "?") i++;
      return Number(m[1]) === 0 ? zero : base.repeat(Number(m[1]));
    }
    return base;
  };
  const atom = () => {
    const c = s[i];
    if (c === "(") {
      i++;
      if (s.startsWith("?:", i)) i += 2;
      else if (s.startsWith("?i)", i)) { i += 3; return ""; }
      else if (s[i] === "?" && "=!<".includes(s[i + 1])) {
        let d = 1; i++;
        while (i < s.length && d > 0) { if (s[i] === "\\") i++; else if (s[i] === "(") d++; else if (s[i] === ")") d--; i++; }
        return quant("");
      }
      const inner = alt();
      if (s[i] !== ")") return null;
      i++;
      return inner === null ? null : quant(inner);
    }
    if (c === "[") {
      const start = i;
      i++;
      if (s[i] === "^") i++;
      if (s[i] === "]") i++;
      while (i < s.length && s[i] !== "]") { if (s[i] === "\\") i++; i++; }
      if (s[i] !== "]") return null;
      const body = s.slice(start + 1, i);
      i++;
      // Pick a character the class actually CONTAINS. Rewriting every escape to
      // "a" was wrong whenever the class LED with one: `[\s_=:-]` became
      // `a_=:-`, the sampler emitted "a", and the class does not contain "a" —
      // so a rule that fires perfectly well was reported unreachable. The
      // escapes are mapped to a real member instead, and a leading literal is
      // still preferred over an escape when the class offers both.
      const CLASS_MEMBER = { s: " ", d: "1", w: "a", n: "\n", t: "\t", r: "\r", ".": ".", "-": "-", "\\": "\\", "/": "/" };
      const pickMember = (b) => {
        for (let k = 0; k < b.length; k++) {
          if (b[k] === "\\") { const m = CLASS_MEMBER[b[k + 1]]; if (m !== undefined) return m; k++; continue; }
          if (b[k] === "[" || b[k] === "]") continue;
          // a range like a-z: the low end is a member
          return b[k];
        }
        return "a";
      };
      const ch = body.startsWith("^") ? "x" : pickMember(body);
      wild = body.startsWith("^");
      const q = quant(ch);
      wild = false;
      return q;
    }
    if (c === "\\") {
      const n = s[i + 1];
      i += 2;
      if ("bBAZz".includes(n)) return quant("");
      const map = { d: "1", w: "a", s: " ", S: "a", W: " ", D: "a", n: "\n", t: "\t", r: "\r" };
      return quant(map[n] ?? n);
    }
    if (c === "^" || c === "$") { i++; return ""; }
    if (c === ".") { i++; wild = true; const q = quant("a"); wild = false; return q; }
    i++;
    return quant(c);
  };
  try {
    const out = alt();
    return i >= s.length ? out : null;
  } catch { return null; }
}

const strip = (v) => String(v).replace(/^\(\?i\)/, "");
const matches = (cond, hay) => {
  const v = strip(cond.value);
  if (cond.operator === "regex") { try { return new RegExp(v, "i").test(hay); } catch { return false; } }
  return String(hay).toLowerCase().includes(v.toLowerCase());
};

/** A value for a non-message field that satisfies its conditions. */
function pickField(field, conds) {
  const pos = conds.filter((c) => c.field === field && !String(c.operator).startsWith("not_") && c.value);
  if (!pos.length) return { value: null, dead: false };
  const ok = (v) => pos.every((c) => {
    const val = strip(c.value);
    if (c.operator === "equals") return v === val.toLowerCase();
    if (c.operator === "contains") return v.includes(val.toLowerCase());
    if (c.operator === "regex") { try { return new RegExp(val, "i").test(v); } catch { return false; } }
    return v === val.toLowerCase();
  });
  const emitted = [...(EMITTED[field] ?? [])].find(ok);
  if (emitted) return { value: emitted, dead: false };
  // A regex condition can be satisfied by a value the harvester never saw, so
  // derive one from the pattern before accusing the rule of anything.
  for (const c of pos) {
    if (c.operator !== "regex") continue;
    const derived = sample(strip(c.value).replace(/^\^/, "").replace(/\$$/, ""));
    if (derived && ok(derived.toLowerCase())) return { value: derived.toLowerCase(), dead: false };
  }
  const literalOnly = pos.every((c) => c.operator === "equals" || c.operator === "contains");
  return { value: strip(pos[0].value).toLowerCase(), dead: literalOnly };
}

/* ── the audit ─────────────────────────────────────────────────────────────── */
const out = { reachable: [], corpusOnly: [], deadField: [], unknown: [] };
for (const r of all) {
  const conds = r.conditions ?? [];
  const msgPos = conds.filter((c) => c.field === "message" && !String(c.operator).startsWith("not_") && c.value);
  const msgNeg = conds.filter((c) => c.field === "message" && String(c.operator).startsWith("not_") && c.value);

  let message = "";
  for (const c of msgPos) {
    const piece = c.operator === "regex" ? (sample(strip(c.value), true) ?? sample(strip(c.value))) : strip(c.value);
    if (piece == null) { message = null; break; }
    message += (message ? " " : "") + piece;
  }
  if (message !== null && !msgPos.every((c) => matches(c, message))) message = null;
  if (message !== null && !msgNeg.every((c) => !matches({ ...c, operator: c.operator.replace("not_", "") }, message))) message = null;

  if (message === null) {
    (provenByCorpus(r.name) ? out.corpusOnly : out.unknown).push({ r, why: "no satisfying message could be constructed" });
    continue;
  }

  const src = pickField("source", conds), cat = pickField("category", conds), lvl = pickField("level", conds);
  const deadFields = [["source", src], ["category", cat], ["level", lvl]].filter(([, v]) => v.dead).map(([k]) => k);

  const ev = {
    tenantId: "default",
    source: src.value ?? "syslog",
    level: lvl.value ?? "info",
    category: cat.value ?? "general",
    message,
    rawPayload: { raw: message },
    timestamp: new Date(),
  };
  // Rules also key on action, user, protocol, hostname and port. Seven Azure
  // rules read `action contains "SetContainerACL"` and nothing else.
  for (const c of conds) {
    if (["message", "source", "level", "category"].includes(c.field)) continue;
    // A PRESENCE requirement is satisfiable, and skipping it made the rule
    // holding one look unsatisfiable. `not_equals ""` on a non-message field
    // means "this field must be populated" — the evaluator resolves an absent
    // field to "" — which is how a threshold rule keeps its groupBy pivot
    // meaningful instead of bucketing every destination-less record together.
    // Because the value is EMPTY, both guards below skipped the condition, the
    // field was never set, and the constructed record then failed the very
    // condition the audit had declined to satisfy. It was reported as
    // "conditions could not be satisfied together" while the rule fired
    // perfectly well on real traffic.
    if ((c.operator === "not_equals" || c.operator === "not_in") && !c.value) {
      if (ev[c.field] == null) ev[c.field] = /ip$/i.test(c.field) ? "203.0.113.9" : "present";
      continue;
    }
    // `exists` is the SAME CLASS and was not handled, so the paragraph above
    // fixed half the problem and left the other half reading identically.
    //
    // An `exists` condition carries no `value`, so the `!c.value` guard below
    // skipped it, the field was never set, and the constructed record then
    // failed the condition the audit had declined to satisfy — reported as
    // "conditions could not be satisfied together". The two reported-phishing
    // rules from the mailbox poller are exactly this: they ask for
    // `threat.indicator.file.hash.sha256` and `url.full` to be PRESENT, which
    // the poller populates on every message it ingests, and both were called
    // unreachable while firing perfectly well.
    //
    // Dotted ECS paths are written as the nested shape as well as the flat key,
    // because a rule field like `url.full` is resolved by walking the payload,
    // not by an own-property lookup on the entry.
    if (c.operator === "exists" || c.operator === "not_empty") {
      const filler = /(\bip|ip)$/i.test(c.field) ? "203.0.113.9"
        : /sha256$/i.test(c.field) ? "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        : /^url\./i.test(c.field) ? "https://example.invalid/a" : "present";
      if (ev[c.field] == null) ev[c.field] = filler;
      continue;
    }
    if (String(c.operator).startsWith("not_") || !c.value) continue;
    if (c.operator === "regex") {
      const lit = (strip(c.value).match(/[A-Za-z0-9_.@/-]{3,}/) ?? [null])[0];
      if (lit) ev[c.field] = lit;
    } else ev[c.field] = strip(c.value);
  }

  if (rp._fullScanMatchIds(ev).has(r.id)) out.reachable.push(r);
  else if (deadFields.length) out.deadField.push({ r, why: deadFields.join(", ") + " demands a value no parser emits" });
  else if (provenByCorpus(r.name)) out.corpusOnly.push({ r, why: "constructed record did not fire it, but a real line has" });
  else out.unknown.push({ r, why: "conditions could not be satisfied together" });
}

const total = all.length;
const good = out.reachable.length + out.corpusOnly.length;
const pct = (n) => ((n / total) * 100).toFixed(1) + "%";
console.log("\n═══════════════════════════════════════════════════════════════");
console.log("  RULE REACHABILITY — can each rule fire at all?");
console.log("═══════════════════════════════════════════════════════════════\n");
console.log(`  rules audited      ${String(total).padStart(5)}`);
console.log(`  REACHABLE          ${String(good).padStart(5)}  ${pct(good).padStart(6)}`);
console.log(`    · constructed    ${String(out.reachable.length).padStart(5)}          a record built from the rule's own conditions fires it`);
console.log(`    · corpus-proven  ${String(out.corpusOnly.length).padStart(5)}          the generator declined; a real attack line already fired it`);
console.log(`  DEAD-BY-FIELD      ${String(out.deadField.length).padStart(5)}  ${pct(out.deadField.length).padStart(6)}  a source/category/level no parser emits`);
console.log(`  UNKNOWN            ${String(out.unknown.length).padStart(5)}  ${pct(out.unknown.length).padStart(6)}  neither constructed nor corpus-proven`);
console.log(`\n  parser vocabularies harvested: ${EMITTED.source.size} sources, ${EMITTED.category.size} categories, ${EMITTED.level.size} levels`);

for (const [label, rows] of [["DEAD BY FIELD", out.deadField], ["UNKNOWN", out.unknown]]) {
  if (!rows.length) continue;
  console.log(`\n  ── ${label} ──`);
  for (const { r, why } of rows) console.log(`    ${r.name}\n        ${why}`);
}

console.log("\n───────────────────────────────────────────────────────────────");
console.log("  Read before quoting: REACHABLE is a FLOOR, not a pass. It proves");
console.log("  a rule CAN fire; it says nothing about whether the thing that");
console.log("  fires it is an attack. Precision is what the false-positive bench");
console.log("  and the verification ledger measure, and they are separate gates.");
console.log("───────────────────────────────────────────────────────────────");

const failed = out.deadField.length + out.unknown.length;
if (failed) {
  console.error(`\n❌ ${failed} rule(s) cannot be shown to fire. A rule that cannot fire protects nobody.`);
  process.exit(1);
}
console.log("\n✅ Every shipped rule is reachable.\n");
process.exit(0);

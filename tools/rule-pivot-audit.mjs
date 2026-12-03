/**
 * Which threshold pivots has nothing in the corpus ever populated?
 *
 * A threshold rule counts inside a group: `groupBy` picks the bucket, and
 * `uniqueField` counts DISTINCT values of a field instead of counting events.
 * Both are resolved at run time by resolveGroupKey, which returns "" for a field
 * the event does not carry — and an empty distinct set means the count is 0 and
 * the rule cannot fire.
 *
 * WHAT THIS TOOL CAN AND CANNOT TELL YOU, learned by getting it wrong twice.
 *
 * The first version parsed each corpus line and stopped. Ingest does not: it
 * also runs normalizeParsedLine and stores the result in normalized_payload,
 * which resolveEntryField reads. That version reported seventeen rules as unable
 * to fire; nine of those fields resolve perfectly well once the normaliser is in
 * the path. Three rules were edited on that reading and had to be put back.
 *
 * The second version added the normaliser and reported six. All six resolve too
 * — through the OTHER ingest path. A JSON event goes through normalizeLog, which
 * stores the raw object as raw_payload, and the resolver's raw-payload tier
 * finds `repository`, `file_id`, `email_id` and `dst_host` there by name. The
 * corpus simply had no GitHub, Drive, Exchange or WinRM JSON in it.
 *
 * So this is a LEAD GENERATOR, not a gate, and it says one thing only: no line
 * in either corpus populates this pivot, through either ingest path. That is
 * worth knowing — an untested pivot is an untested rule — but the answer is
 * usually "add a line for the vendor format that rule targets", not "the rule is
 * broken". It follows tools/rule-promises in printing leads and letting a human
 * decide, for the same reason: its false positives are structural.
 */
import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
import { readFileSync, readdirSync, existsSync } from "fs";
import { join } from "path";

const ROOT = process.cwd();
const rp = await import(join(ROOT, "server/realtimePipeline.ts"));
const { parseLogLine } = await import(join(ROOT, "server/logParsers.ts"));
// THE NORMALISER IS PART OF THE ANSWER, and leaving it out is how the first
// version of this audit got the answer wrong. Ingest does not hand rules the
// parser's output directly: logGate runs normalizeParsedLine over it and stores
// the result as normalized_payload, which is a real column and is carried into
// the threshold recount by hydrateThresholdRow. resolveEntryField reads that ECS
// tree — `host` resolves through host.name, `file_path` through file.path — so
// an audit that parses and stops reports fields as dead when production resolves
// them fine. Mirror the ingest call exactly.
const { normalizeParsedLine, normalizeLog } = await import(join(ROOT, "server/logNormalizer.ts"));

/* ── the pivots the shipped library uses ─────────────────────────────────── */
const files = ["server/outOfBoxRules.ts", "server/cloudDetectionRules.ts", "server/aiSecurityRules.ts",
  ...readdirSync(join(ROOT, "server/rules")).filter((f) => /^pack\d+.*\.ts$/.test(f)).sort()
    .map((f) => "server/rules/" + f)];
const uses = [];
for (const f of files) {
  if (!existsSync(join(ROOT, f))) continue;
  const src = readFileSync(join(ROOT, f), "utf8").replace(/^[ \t]*\/\/[^\n]*$/gm, "");
  for (const m of src.matchAll(/name: "((?:[^"\\]|\\.)*)",\s*\n\s*description:/g)) {
    const name = JSON.parse('"' + m[1] + '"');
    const nx = src.indexOf('name: "', m.index + 5);
    const blk = src.slice(m.index, nx < 0 ? src.length : nx);
    if (/isEnabled:\s*false/.test(blk)) continue;           // parked on purpose
    const logic = /ruleLogic: \{([^}]*)\}/.exec(blk)?.[1] ?? "";
    const sev = /outputSeverity: "(\w+)"/.exec(blk)?.[1] ?? "?";
    // The rule's own conditions, so the second report below can ask whether the
    // pivot resolves on the lines THIS rule matches rather than on some line
    // somewhere. Positives and negations are kept apart; a `source` condition is
    // kept separately because it is matched against a different value.
    const pos = [], neg = [], srcPos = [];
    for (const cm of blk.matchAll(/field: "(\w+)", operator: "(not_)?regex", value: "((?:[^"\\]|\\.)*)"/g)) {
      let rx; try { rx = new RegExp(JSON.parse('"' + cm[3] + '"').replace(/^\(\?[imsx]+\)/i, ""), "i"); } catch { continue; }
      if (cm[1] === "source") srcPos.push(rx); else (cm[2] ? neg : pos).push(rx);
    }
    for (const kind of ["groupBy", "uniqueField"]) {
      const v = new RegExp(kind + ':\\s*"([^"]+)"').exec(logic)?.[1];
      if (v) uses.push({ name, kind, field: v, sev, file: f.split("/").pop(), pos, neg, srcPos });
    }
  }
}

/* ── every line the corpora produce, parsed as ingest would ──────────────── */
const lines = [];
const scen = readFileSync(join(ROOT, "tests/detection-efficacy.scenarios.ts"), "utf8");
for (const m of scen.matchAll(/line: "((?:[^"\\]|\\.)*)"/g)) lines.push(JSON.parse('"' + m[1] + '"'));
const ben = readFileSync(join(ROOT, "tests/fixtures/benign-corpus.ts"), "utf8");
for (const m of ben.matchAll(/line: `([^`]*)`/g)) lines.push(m[1].replace(/\{i\}/g, "3").replace(/\{user\}/g, "bob"));

const events = [];
for (const raw of lines) {
  // Path 1: syslog text — parseLogLine, then the normaliser logGate runs.
  const p = parseLogLine(raw);
  let np;
  try { np = normalizeParsedLine(p, undefined, raw); } catch { np = undefined; }
  events.push({ ...(p ?? {}), tenantId: "default", message: p?.message ?? raw,
    normalizedPayload: np, rawPayload: { raw },
    // The surface a POSITIVE message condition is matched against at run time is
    // the message AND the original raw line (see compileRule's SEARCHABLE_KEY).
    // An audit that matched the message alone would call rules unmatched that
    // fire in production on the raw text.
    _surface: `${p?.message ?? ""}\n${raw}`, _source: p?.source ?? "" });
  // Path 2: structured JSON — normalizeLog, which keeps the raw OBJECT as
  // raw_payload. Omitting this is what made the previous run call six working
  // rules dead: `repository`, `file_id`, `email_id` and `dst_host` all resolve
  // from that object by name, and only ever appear in JSON.
  const t = raw.trim();
  if (t.startsWith("{")) {
    try {
      const obj = JSON.parse(t);
      const norm = normalizeLog(obj);
      events.push({ tenantId: "default", message: t, ...norm, _surface: `${norm?.message ?? ""}\n${t}`, _source: norm?.source ?? "" });
    } catch { /* not JSON after all */ }
  }
}

const resolvable = new Map();
for (const { field } of uses) {
  if (resolvable.has(field)) continue;
  let hits = 0;
  for (const ev of events) { if (rp.resolveGroupKey(ev, field)) { hits++; if (hits > 2) break; } }
  resolvable.set(field, hits);
}

/* ── report ──────────────────────────────────────────────────────────────── */
const dead = uses.filter((u) => !resolvable.get(u.field));
const RANK = { critical: 0, high: 1, medium: 2, low: 3 };
dead.sort((a, b) => (RANK[a.sev] ?? 9) - (RANK[b.sev] ?? 9) || a.name.localeCompare(b.name));

console.log("───────────────────────────────────────────────────────────────");
console.log(`  Pivot fields in use: ${resolvable.size}   across ${uses.length} rule/pivot pairs`);
console.log(`  Corpus events parsed: ${events.length}`);
console.log("───────────────────────────────────────────────────────────────");
const ok = [...resolvable].filter(([, n]) => n).map(([f]) => f).sort();
console.log(`\n  RESOLVES (${ok.length}): ${ok.join(", ")}`);
const bad = [...resolvable].filter(([, n]) => !n).map(([f]) => f).sort();
console.log(`\n  NEVER RESOLVES (${bad.length}): ${bad.join(", ") || "none"}`);

const inert = dead.filter((d) => d.kind === "uniqueField");
if (inert.length) {
  console.log("\n  ── uniqueField that never resolves: THE RULE CANNOT FIRE ──");
  for (const d of inert) console.log(`    [${d.sev.padEnd(8)}] ${d.name}  (uniqueField "${d.field}")`);
}
const wide = dead.filter((d) => d.kind === "groupBy");
if (wide.length) {
  console.log("\n  ── groupBy that never resolves: one shared bucket ──");
  for (const d of wide) console.log(`    [${d.sev.padEnd(8)}] ${d.name}  (groupBy "${d.field}")`);
}
/* ── THE OTHER QUESTION, and the one four releases of defects were hiding in ──
 *
 * The report above asks "does ANY corpus line populate this field?". That is
 * the wrong question for the failure that keeps happening. `object_key`
 * resolves — on SharePoint records — and resolved on NONE of the S3 data events
 * the rule counting them matches. `target_user` resolves somewhere, and on no
 * Entra sign-in. In both cases the rule matched real attack traffic, said HIT in
 * the probe, and counted zero forever.
 *
 * So ask it per rule: of the corpus lines THIS rule matches, on how many does
 * its pivot resolve? A rule that matches lines and resolves on none of them is
 * a rule that cannot fire on the traffic it was written for — and unlike the
 * report above, that is not a corpus gap. The corpus has the line; the rule
 * cannot count it.
 *
 * Matching here is the source-text approximation the gates use — every positive
 * regex against message+raw, no negation matching, and a `source` condition
 * against the parsed source — not the compiled engine. It is close enough to
 * find this class and it needs no database.
 */
const MIN_MATCHES = 2;   // one matching line is an anecdote, not a pattern
const cannotCount = [];
for (const u of uses) {
  if (!u.pos.length) continue;
  let matched = 0, resolved = 0;
  for (const ev of events) {
    const surface = ev._surface ?? String(ev.message ?? "");
    if (!u.pos.every((rx) => rx.test(surface))) continue;
    if (u.neg.some((rx) => rx.test(surface))) continue;
    if (u.srcPos.length && !u.srcPos.every((rx) => rx.test(ev._source ?? ""))) continue;
    matched++;
    if (rp.resolveGroupKey(ev, u.field)) resolved++;
  }
  if (matched >= MIN_MATCHES && resolved === 0) cannotCount.push({ ...u, matched });
}
cannotCount.sort((a, b) => (RANK[a.sev] ?? 9) - (RANK[b.sev] ?? 9) || a.name.localeCompare(b.name));

/* ── `--rule "<name>"`: show the lines behind one lead ────────────────────────
 *
 * A lead is only actionable if you can see what it matched. Every one of the
 * leads fixed so far was settled the same way — print the lines the rule
 * matches, look at what they are, and decide whether the pivot is wrong or the
 * PATTERN is. Twice it was the pattern: a rule "counting distinct resources"
 * was matching a PLC block download and a threat-feed update, which no pivot
 * could have rescued.
 */
const ONE = (() => {
  const i = process.argv.indexOf("--rule");
  return i >= 0 ? process.argv[i + 1] : null;
})();
if (ONE) {
  const u = uses.find((x) => x.name === ONE);
  // exit 2, not 1. A build-failing 1 from this file would mean "the measurement
  // says the library is broken", and this audit deliberately never says that —
  // see the note above and the assertion in tests/security-regression.test.ts
  // that pins it. This is a usage error: you named a rule that has no pivot.
  if (!u) { console.log(`\n  no rule named ${JSON.stringify(ONE)} uses a pivot`); process.exit(2); }
  console.log(`\n  ── ${u.name} — ${u.kind} "${u.field}" ──`);
  let n = 0;
  for (const ev of events) {
    const surface = ev._surface ?? String(ev.message ?? "");
    if (!u.pos.length || !u.pos.every((rx) => rx.test(surface))) continue;
    if (u.neg.some((rx) => rx.test(surface))) continue;
    if (u.srcPos.length && !u.srcPos.every((rx) => rx.test(ev._source ?? ""))) continue;
    n++;
    const v = rp.resolveGroupKey(ev, u.field);
    console.log(`    ${v ? "RESOLVES " : "empty    "} ${u.field}=${JSON.stringify(v).padEnd(22)} ${String(ev.message ?? "").slice(0, 96)}`);
  }
  console.log(`\n  ${n} matching line(s)`);
  process.exit(0);
}

console.log("\n  ── MATCHES CORPUS TRAFFIC BUT CANNOT COUNT IT ──");
if (!cannotCount.length) {
  console.log("    none — every rule that matches a corpus line resolves its pivot on at least one");
} else {
  for (const d of cannotCount) {
    console.log(`    [${d.sev.padEnd(8)}] ${d.name}`);
    console.log(`               ${d.kind} "${d.field}" resolves on 0 of ${d.matched} matching line(s)   (${d.file})`);
  }
}

console.log("\n───────────────────────────────────────────────────────────────");
console.log("  Read before quoting: these are LEADS and this is NOT a gate.");
console.log("  A pivot listed here means no line in either corpus populated it");
console.log("  through either ingest path — usually a corpus gap, because the");
console.log("  rule targets a vendor format the corpus does not carry. Two");
console.log("  earlier versions of this tool reported 17 and then 6 rules as");
console.log("  unable to fire; every one of them resolved once the real ingest");
console.log("  path was used. Check by hand before editing a rule.");
console.log("───────────────────────────────────────────────────────────────");
console.log(`\n${inert.length} uniqueField and ${wide.length} groupBy pivot(s) have no corpus coverage.`);
console.log(`${cannotCount.length} rule(s) match corpus traffic they cannot count.`);
console.log("Nothing here fails a build; a human decides.");

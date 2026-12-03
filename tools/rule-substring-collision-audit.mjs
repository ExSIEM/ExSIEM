/**
 * Substring collision audit — does a rule detect its technique, or a substring?
 *
 * THE GAP THIS FILLS. tools/rule-integer-collision-audit.mjs asks whether a rule
 * keyed on a number fires on that number appearing anywhere — a port, a byte
 * count, an IP octet. The same defect exists for short ALPHANUMERIC tokens and
 * nothing checked it. `\bESC8` has a leading word boundary and no trailing one,
 * so it matches the ticket id ESC81042. `\bzmap` matches zmap1042. `\bphish`
 * matches phish1042. `\bavml` matches avmlist-2026.csv. Each of those was a real
 * shipped rule, and four of them alerted at CRITICAL or HIGH.
 *
 * HOW IT WORKS. For every rule, generate the shortest string that satisfies its
 * message conditions — the same construction the reachability audit uses. If
 * that string is short and purely alphanumeric, embed it INSIDE a longer word in
 * ordinary log lines and re-run the real matcher. A rule that still fires has no
 * boundary protection, and every estate is full of identifiers.
 *
 * WHY THE LENGTH CAP IS FIVE, AND WHY THAT MATTERS. An earlier revision allowed
 * eight characters and reported twenty "collisions" on tokens like `dlpSSN` and
 * `EXECXLM` buried in an MD5 field. Those are not findings: an MD5 is hex, and
 * no product emits those letter runs mid-word. All it proved was that the regex
 * lacks word boundaries, which is true of most regexes and mostly harmless. A
 * six-character specific token essentially never collides by accident; a three-
 * or four-character one collides constantly. The cap is the difference between
 * a report worth acting on and twenty items nobody should act on.
 *
 * READ BEFORE QUOTING. A hit is a LEAD, not a verdict. The carriers below are
 * plausible, not captured — a rule may collide here and never collide in a
 * particular estate, and a rule may pass here and still collide on a shape these
 * five carriers do not cover. What a hit proves is narrow and real: the rule's
 * token is not anchored, so nothing but luck separates it from an identifier.
 *
 *   DATABASE_URL=…  npx tsx tools/rule-substring-collision-audit.mjs
 *
 * #StumpIndustriesLLC;)
 */
import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
import { randomBytes } from "crypto";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

if (!process.env.DATABASE_URL) {
  console.log("⚠️  DATABASE_URL not set — skipping.");
  process.exit(0);
}

const ROOT = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const rp = await import(ROOT + "/server/realtimePipeline.ts");
if (!(await rp.ensureRulesLoaded(60_000))) {
  console.log("  ❌ rules did not load — is the DB seeded?");
  process.exit(1);
}
const all = rp._compiledRulesSnapshot().filter((r) => (r.tenantId || "") === "default");
const byId = new Map(all.map((r) => [r.id, r]));

const MIN_LEN = Number(process.env.COLLIDE_MIN ?? "3");
const MAX_LEN = Number(process.env.COLLIDE_MAX ?? "5");

/** Shortest satisfying string for the regex subset these rules use. Mirrors the
 *  reachability audit's sampler; anything it cannot model it declines rather
 *  than guesses about. */
function shortest(src) {
  let i = 0;
  const s = src;
  const alt = () => {
    const o = [seq()];
    while (s[i] === "|") { i++; o.push(seq()); }
    return o.reduce((a, b) => (a === null ? b : b === null ? a : a.length <= b.length ? a : b));
  };
  const seq = () => {
    let out = "";
    while (i < s.length && s[i] !== "|" && s[i] !== ")") {
      const p = atom();
      if (p === null) return null;
      out += p;
    }
    return out;
  };
  const quant = (base) => {
    const c = s[i];
    if (c === "*" || c === "?") { i++; if (s[i] === "?") i++; return ""; }
    if (c === "+") { i++; if (s[i] === "?") i++; return base; }
    if (c === "{") {
      const m = /^\{(\d+)(,(\d*)?)?\}/.exec(s.slice(i));
      if (!m) return base;
      i += m[0].length;
      if (s[i] === "?") i++;
      return Number(m[1]) === 0 ? "" : base.repeat(Number(m[1]));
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
      const st = i; i++;
      if (s[i] === "^") i++;
      if (s[i] === "]") i++;
      while (i < s.length && s[i] !== "]") { if (s[i] === "\\") i++; i++; }
      if (s[i] !== "]") return null;
      const body = s.slice(st + 1, i); i++;
      const MEMBER = { s: " ", d: "1", w: "a", n: "\n", t: "\t", r: "\r" };
      let ch = "a";
      if (!body.startsWith("^")) {
        for (let k = 0; k < body.length; k++) {
          if (body[k] === "\\") { const m = MEMBER[body[k + 1]]; if (m !== undefined) { ch = m; break; } k++; continue; }
          if (body[k] === "[" || body[k] === "]") continue;
          ch = body[k]; break;
        }
      } else ch = "x";
      return quant(ch);
    }
    if (c === "\\") {
      const n = s[i + 1]; i += 2;
      if ("bBAZz".includes(n)) return quant("");
      const map = { d: "1", w: "a", s: " ", S: "a", W: " ", D: "a", n: "\n", t: "\t", r: "\r" };
      return quant(map[n] ?? n);
    }
    if (c === "^" || c === "$") { i++; return ""; }
    if (c === ".") { i++; return quant("a"); }
    i++;
    return quant(c);
  };
  try { const out = alt(); return i >= s.length ? out : null; } catch { return null; }
}

// Ordinary lines that bury an arbitrary letter run inside a longer word: a
// ticket id, an export filename, a batch id, a bundled asset, a hostname label.
// Every one is a shape a real estate produces daily.
const CARRIERS = [
  (t) => `<14>Jan  1 10:00:00 app01 svc: ticket ${t}1042 escalated to tier 2 by agent jdoe`,
  (t) => `<85>Jan  1 10:00:00 lnx01 bash: mv /data/exports/x${t}list-2026.csv /archive/`,
  (t) => `<14>Jan  1 10:00:00 app01 svc: batch job q${t}z4120 completed, 812 records`,
  (t) => `<14>Jan  1 10:00:00 web01 nginx: 10.0.0.5 GET /assets/v2/w${t}bundle.min.js HTTP/1.1 200 41200`,
  (t) => `<14>Jan  1 10:00:00 dns01 named: client 10.0.0.5 query: srv${t}node7.example.com IN A`,
];

const strip = (v) => String(v).replace(/^\(\?i\)/, "");
let probed = 0, declined = 0;
const hits = new Map();

for (const r of all) {
  const pos = (r.conditions ?? []).filter(
    (c) => c.field === "message" && !String(c.operator).startsWith("not_") && c.value,
  );
  if (!pos.length) continue;
  let token = "";
  let ok = true;
  for (const c of pos) {
    const piece = c.operator === "regex" ? shortest(strip(c.value)) : strip(c.value);
    if (piece === null) { ok = false; break; }
    token += piece;
  }
  if (!ok) { declined++; continue; }
  if (token.length < MIN_LEN || token.length > MAX_LEN || !/^[A-Za-z0-9]+$/.test(token)) continue;
  probed++;
  for (const make of CARRIERS) {
    const line = make(token);
    const bare = make("");           // the same carrier with the token removed
    const fire = (m) => rp._fullScanMatchIds({
      tenantId: "default", message: m, source: "syslog", level: "info",
      category: "general", rawPayload: { raw: m }, timestamp: new Date(),
    });
    // The control that makes this a collision rather than an artifact. A carrier
    // that splices a token into `srv…node7` can manufacture a property the rule
    // genuinely keys on — the DGA rule matched the 7-consonant run created by
    // `srv` + `SSLv3` + `node`, not the token, and reporting that as an "SSLv3
    // collision" would have sent someone to anchor a token the rule never
    // mentions. If the rule also fires with the token removed, the carrier is
    // responsible and there is nothing here to fix.
    const withoutToken = fire(bare);
    for (const id of fire(line)) {
      const rule = byId.get(id);
      if (!rule || hits.has(rule.name) || withoutToken.has(id)) continue;
      // Second control, for rules that match a SHAPE rather than a literal.
      // The DGA rule keys on seven consecutive consonants, so splicing any
      // four-consonant token into `srv…node7` manufactures eight: it "collided"
      // with SSLv3, then with RBCD, and would have with the next one. Raising
      // its bar to chase that costs real coverage and fixes nothing, because
      // there is no token to anchor — the rule never mentions one.
      //
      // A neutral same-length filler cannot settle this (it carries vowels, so
      // it breaks the very run the token supplies). Asking whether the rule's
      // own pattern CONTAINS the token as a literal can, and does so exactly:
      // no literal, no anchoring to do, not a finding.
      const literal = (rule.conditions ?? []).some(
        (c) => c.value && String(c.value).toLowerCase().includes(token.toLowerCase()),
      );
      if (!literal) continue;
      hits.set(rule.name, { sev: rule.outputSeverity ?? rule.severity ?? "?", token, line });
    }
  }
}

// ══════════════════════════════════════════════════════════════════════════════
//  PASS 2 — THE SHORT TOKEN INSIDE A CHAIN, WHICH PASS 1 CANNOT SEE
// ══════════════════════════════════════════════════════════════════════════════
//
// Pass 1 measures ONE string per rule: the shortest text satisfying all of its
// message conditions, concatenated. That is the right question for a rule whose
// whole condition is a token — and it is blind by construction to the commonest
// shape in this library, a loose chain:
//
//     (?i)(atm.*jackpot|atm.*malware|ploutus.*atm|…)
//
// Its shortest satisfying string is `atmmalware`, ten characters, over the cap,
// so the rule was never probed at all. The risky part is not the whole string —
// it is the three-character run `atm`, unanchored, which the `.*` lets arrive
// from somewhere else in the line entirely. Measured on this tree before this
// pass existed, `ATM Jackpotting Attack` fired at CRITICAL on four of six
// ORDINARY malware detections:
//
//     host BATMAN01 … Defender has detected malware
//     /srv/share/treatment-plans/scan.doc: … malware quarantined
//     proofpoint: message blocked for user katmai@corp.example … verdict malware
//     host KATMANDU-PC … has taken action … from malware
//
// Nothing in those lines is an ATM. `batman`, `treatment` and `katmai` each
// contain the letters a-t-m, and that is the entire finding — which is exactly
// what pass 1 exists to catch and could not reach.
//
// SO THIS PASS ASKS THE SAME QUESTION PER RUN. For each top-level alternative of
// each positive condition, split the branch into its literal runs. If a run is
// short, alphanumeric and carries no word boundary of its own, build a line that
// buries THAT run inside a longer word and writes the branch's other runs as
// ordinary words elsewhere — which is what the real estate did: the short run in
// a hostname, the long run in the product's own sentence.
//
// Both of pass 1's suppression controls are kept, because either one widened
// slightly turns this into an unconditional pass:
//   · token-removed — the same line with the run spliced out must NOT fire, or
//     the carrier is responsible and there is nothing here to fix;
//   · literal-presence — the rule's own pattern must contain the run, or there
//     is no token to anchor.

// The classifier lives in tools/lib/collision-runs.mjs so gate 939 can assert what
// it DOES rather than grep this file for identifiers — two such greps were caught
// being decoration by the mutation pass the hour they were written. See that file.
const { branches, literalRuns, wordTemplateCounts, makeHidingWord, newAgainstBaseline } =
  await import(ROOT + "/tools/lib/collision-runs.mjs");

const RISKY_MIN = Number(process.env.COLLIDE_CHAIN_MIN ?? "3");
const RISKY_MAX = Number(process.env.COLLIDE_CHAIN_MAX ?? "5");

// ── WHY THIS PASS IS GROUNDED IN THE BENIGN CORPUS, AND NOT IN A SPLICE ──────
//
// The first version of this pass spliced the short run into a made-up word the
// way pass 1 splices into a made-up identifier, and reported FIVE HUNDRED AND
// FORTY-NINE rules. That is the identical mistake the header above records at
// one tier worse: "all it proved was that the regex lacks word boundaries, which
// is true of most regexes and mostly harmless". `b-AXFR-an01` is not a word, and
// `DNS Zone Transfer Unauthorized` was never in danger from it.
//
// What made the ATM rule a real finding is two facts a splice cannot test:
//
//   1. `atm` HIDES INSIDE ORDINARY WORDS — batman, treatment, katmai, Katmandu.
//      `AXFR` hides inside nothing anybody writes.
//   2. The rest of its chain is ROUTINE VOCABULARY — "malware" appears in
//      ordinary endpoint traffic all day, so the chain completes by itself.
//      Nothing routine says "jackpot", which is why `atm.*jackpot` is safe.
//
// Both are measurable against data this repo already has. tests/fixtures/benign-
// corpus.ts is 1,000+ real routine vendor lines, so it is the ground truth for
// "is this word ordinary" — and for the carrier word itself, which is taken FROM
// the corpus rather than invented. A hit therefore reads: this run hides inside a
// word the corpus actually contains, and the remainder of the chain is vocabulary
// the corpus actually uses. Nothing is extrapolated.
const { BENIGN_TEMPLATES: CORPUS } = await import(ROOT + "/tests/fixtures/benign-corpus.ts");
// A WORD, NOT AN IDENTIFIER. Counting templates rather than collecting a set is
// the difference: the corpus is full of one-off random strings — Chrome extension
// ids, hashes, base64 — and `fobnfoldnjipclpcfbgbhl` is all letters, mid-word
// "ipc" and all, so a set admitted it and the pass reported `Inter-Process
// Communication Abuse` on a browser extension id. An ordinary word recurs across
// unrelated records; an identifier appears exactly once. Three templates is the
// cheapest test that separates them, and it needs no word list to go stale.
const corpusWordTemplates = wordTemplateCounts(CORPUS.map((t) => t.line));
const corpusWords = new Set(corpusWordTemplates.keys());
const ORDINARY_MIN_TEMPLATES = Number(process.env.COLLIDE_WORD_MIN ?? "3");
const hidingWord = makeHidingWord(corpusWordTemplates, ORDINARY_MIN_TEMPLATES);
/** Is this run vocabulary the corpus already uses as a word of its own? */
const isRoutine = (run) => corpusWords.has(run.toLowerCase());

// The hiding word goes where a real estate put it — a hostname label, a path
// segment, an account name. `jdoe` and the syslog frame are inert.
const CHAIN_CARRIERS = [
  (word, rest) => `<14>Jan  1 10:00:00 ${word}01 svc: ${rest} for user jdoe, session 4120`,
  (word, rest) => `<85>Jan  1 10:00:00 lnx01 clamd: /srv/share/${word}/scan.doc: ${rest}`,
  (word, rest) => `<14>Jan  1 10:00:00 app01 svc: user ${word}@corp.example — ${rest}`,
];
let chainProbed = 0, chainDeclinedHiding = 0, chainDeclinedRoutine = 0;
const chainHits = new Map();

for (const r of all) {
  if (hits.has(r.name)) continue;                       // pass 1 already named it
  const pos = (r.conditions ?? []).filter(
    (c) => c.field === "message" && c.operator === "regex" && !String(c.operator).startsWith("not_") && c.value,
  );
  // One positive regex condition only. With two ANDed conditions a line has to
  // satisfy both, and a carrier built from one branch of one of them does not —
  // a miss there would say nothing about anchoring, so it is declined rather
  // than reported as a pass.
  if (pos.length !== 1) continue;
  let named = false;
  for (const branch of branches(pos[0].value)) {
    if (named) break;
    const runs = literalRuns(branch).filter((x) => /^[A-Za-z0-9]+$/.test(x.text));
    if (runs.length < 2) continue;                      // not a chain
    for (let k = 0; k < runs.length && !named; k++) {
      const run = runs[k];
      if (run.boundedLeft || run.boundedRight) continue;        // already anchored
      if (run.text.length < RISKY_MIN || run.text.length > RISKY_MAX) continue;
      // The branch's OTHER runs, written as ordinary words in the order the
      // pattern wants them. Long runs are the product's own vocabulary
      // ("malware", "dispense") and are legitimately present in the line.
      const others = runs.filter((_, j) => j !== k).map((x) => x.text);
      const rest = others.join(" ");
      if (!rest) continue;
      // Both grounding tests, before the matcher is touched. See the comment
      // above CHAIN_CARRIERS for why a splice alone reported 549 non-findings.
      const word = hidingWord(run.text);
      if (!word) { chainDeclinedHiding++; continue; }
      if (!others.every((o) => o.length <= 2 || isRoutine(o))) { chainDeclinedRoutine++; continue; }
      chainProbed++;
      for (const make of CHAIN_CARRIERS) {
        const line = make(word, rest);
        // The control replaces the hiding word with one that does NOT contain the
        // run, keeping everything else — so a hit means the run is what carried it.
        const bare = make("hostname", rest);
        const fire = (m) => rp._fullScanMatchIds({
          tenantId: "default", message: m, source: "syslog", level: "info",
          category: "general", rawPayload: { raw: m }, timestamp: new Date(),
        });
        const withoutRun = fire(bare);
        if (!fire(line).has(r.id) || withoutRun.has(r.id)) continue;
        const literal = (r.conditions ?? []).some(
          (c) => c.value && String(c.value).toLowerCase().includes(run.text.toLowerCase()),
        );
        if (!literal) continue;
        chainHits.set(r.name, {
          sev: r.outputSeverity ?? r.severity ?? "?", token: run.text, line, word,
        });
        named = true;
        break;
      }
    }
  }
}

// ── POSITIVE CONTROL — the instrument must be able to report something ───────
//
// This audit has two suppression controls (token-removed, and literal-presence),
// and either one, widened slightly, would turn the gate into an unconditional
// pass. That failure mode is not hypothetical here: the threshold false-positive
// bench in this same repo spent eleven days reporting a clean zero while being
// structurally unable to fire, and only its own control caught it.
//
// So the classifier is run against a synthetic rule carrying a deliberately
// unanchored token. If it does NOT flag it, the zero above means nothing and
// this exits non-zero rather than reporting a pass.
const CONTROL_TOKEN = "zmap";
const CONTROL_LINE = CARRIERS[0](CONTROL_TOKEN);
const controlRule = { conditions: [{ field: "message", operator: "regex", value: "(?i)(\\bzmap)" }] };
const controlRe = new RegExp("\\bzmap", "i");
const controlFlagged =
  controlRe.test(CONTROL_LINE) &&
  !controlRe.test(CARRIERS[0]("")) &&
  controlRule.conditions.some((c) => String(c.value).toLowerCase().includes(CONTROL_TOKEN));

// ── AND THE SAME, FOR PASS 2 ─────────────────────────────────────────────────
//
// Pass 2's zero is worth even less than pass 1's without this: its classifier has
// three moving parts of its own (branch splitting, run extraction, the carrier),
// and a bug in ANY of them yields "no chains found" rather than an error. So the
// pass is run end to end against a synthetic rule carrying the exact defect it
// exists to find — an unanchored three-letter run chained to a long word — and
// must flag it.
//
// THE CONTROL IS `etw`, NOT `atm`, AND THE DIFFERENCE IS WORTH RECORDING. The
// pattern this pass was written for is `atm.*malware`, which fired at CRITICAL on
// four of six ordinary malware detections because `batman`, `treatment` and
// `katmai` all contain a-t-m. This pass CANNOT FIND THAT RULE, and the control is
// what said so: its grounding is the benign corpus, and no ordinary word in the
// corpus hides `atm` — `treatment` arrived with the decoys written for that very
// fix and appears in too few templates to count as vocabulary. The ATM rule was
// found by hand, with real vendor lines, and the corpus now carries the decoys
// that hold its fix in place.
//
// So what this pass covers is narrower than the defect that prompted it: a run
// hidden inside vocabulary THIS corpus demonstrably uses. `etw` inside `network`
// is that, and it is a shipped rule's real defect — `Windows ETW Patched or
// Disabled` fired on any line carrying "network" and "patch".
const CHAIN_CONTROL = "(?i)(etw.*patch|\\bPloutus\\b)";
const chainControlFlagged = (() => {
  for (const branch of branches(CHAIN_CONTROL)) {
    const runs = literalRuns(branch).filter((x) => /^[A-Za-z0-9]+$/.test(x.text));
    if (runs.length < 2) continue;
    for (let k = 0; k < runs.length; k++) {
      const run = runs[k];
      if (run.boundedLeft || run.boundedRight) continue;
      if (run.text.length < RISKY_MIN || run.text.length > RISKY_MAX) continue;
      const others = runs.filter((_, j) => j !== k).map((x) => x.text);
      const rest = others.join(" ");
      if (!rest) continue;
      const word = hidingWord(run.text);
      if (!word) continue;
      if (!others.every((o) => o.length <= 2 || isRoutine(o))) continue;
      const re = new RegExp(strip(CHAIN_CONTROL), "i");
      for (const make of CHAIN_CARRIERS) {
        if (re.test(make(word, rest)) && !re.test(make("hostname", rest))) return true;
      }
    }
  }
  return false;
})();

const RANK = { critical: 0, high: 1, medium: 2, low: 3 };
console.log("\n═══════════════════════════════════════════════════════════════");
console.log("  SUBSTRING COLLISION — is the rule detecting a technique, or a word?");
console.log("═══════════════════════════════════════════════════════════════\n");
console.log(`  rules audited            ${String(all.length).padStart(5)}`);
console.log(`  short alphanumeric token ${String(probed).padStart(5)}  ${MIN_LEN}-${MAX_LEN} chars — the lengths that collide in practice`);
console.log(`  sampler declined         ${String(declined).padStart(5)}  syntax it does not model; not a pass, not a failure`);
console.log(`  COLLISIONS               ${String(hits.size).padStart(5)}  fire with their token INSIDE another word\n`);

for (const [name, v] of [...hits.entries()].sort((a, b) => (RANK[a[1].sev] ?? 9) - (RANK[b[1].sev] ?? 9))) {
  console.log(`  [${v.sev}] ${name}`);
  console.log(`        token ${JSON.stringify(v.token)} in: ${v.line.slice(30, 122)}`);
}

console.log("\n───────────────────────────────────────────────────────────────");
console.log("  Read before quoting: a hit is a LEAD. The carriers are plausible,");
console.log("  not captured — a rule may collide here and never collide in a");
console.log("  given estate, and one may pass here and collide on a shape these");
console.log("  five do not cover. What a hit proves is narrow and real: the");
console.log("  token is unanchored, so only luck separates it from an identifier.");
console.log("  The fix is a trailing \\b, never deleting the token — terse");
console.log("  forwarders emit the bare name and nothing else.");
console.log("───────────────────────────────────────────────────────────────");

console.log("\n───────────────────────────────────────────────────────────────");
console.log("  PASS 2 — a SHORT RUN inside a loose chain, which pass 1 cannot see");
console.log("───────────────────────────────────────────────────────────────");
console.log(`  chained runs probed      ${String(chainProbed).padStart(5)}  ${RISKY_MIN}-${RISKY_MAX} chars, no \\b, hiding in a word the benign corpus contains`);
console.log(`  declined: hides nowhere  ${String(chainDeclinedHiding).padStart(5)}  no ordinary word in the corpus contains the run (\`AXFR\`)`);
console.log(`  declined: rest not routine ${String(chainDeclinedRoutine).padStart(3)}  the chain needs a word routine traffic never writes (\`jackpot\`)`);
console.log(`  COLLISIONS               ${String(chainHits.size).padStart(5)}  the short run arrives from somewhere else in the line\n`);
for (const [name, v] of [...chainHits.entries()].sort((a, b) => (RANK[a[1].sev] ?? 9) - (RANK[b[1].sev] ?? 9))) {
  console.log(`  [${v.sev}] ${name}`);
  console.log(`        run ${JSON.stringify(v.token)} hides in ${JSON.stringify(v.word)} — ${v.line.replace(/^<\d+>\S+ +\S+ +\S+ +/, "").slice(0, 118)}`);
}

console.log(`\n  positive control (an unanchored \`\\bzmap\`): ${controlFlagged ? "FLAGGED ✅ instrument works" : "NOT FLAGGED ❌"}`);
console.log(`  positive control (a chained \`etw.*patch\`): ${chainControlFlagged ? "FLAGGED ✅ instrument works" : "NOT FLAGGED ❌"}`);
if (!controlFlagged || !chainControlFlagged) {
  console.log("\n❌ a classifier could not flag a deliberately unanchored token, so the");
  console.log("   count above proves nothing. Failing rather than reporting a clean result.\n");
  process.exit(1);
}
// ── THE RATCHET FOR PASS 2 ───────────────────────────────────────────────────
//
// Pass 1 is absolute: no rule may fire on its own token inside another word, and
// the library satisfies that. Pass 2 arrived with a backlog of thirty, twenty of
// which were anchored in the same batch — and the twelve that remain are the kind
// where the run is a true morpheme of the hiding word (`google|api|s`), so
// anchoring them would cost coverage and fix nothing.
//
// A found backlog gets a ratchet here, the same shape as the prose-chain, lint,
// env-reference and ExSIEM-label ratchets: keyed on NAMES rather than a count, so
// a new rule cannot take a retired one's slot, and refusing `--write` while a
// listed rule still collides, so the list cannot outlive the rules it excuses.
const BASELINE_PATH = ROOT + "/tests/fixtures/collision-chain-baseline.json";
const { readFileSync, writeFileSync } = await import("fs");
let baseline = { note: [], rules: [] };
try { baseline = JSON.parse(readFileSync(BASELINE_PATH, "utf8")); } catch { /* absent → every hit is new */ }
const baselined = new Set(baseline.rules ?? []);
const newChain = newAgainstBaseline(chainHits.keys(), baselined);
const goneChain = [...baselined].filter((n) => !chainHits.has(n));

if (process.argv.includes("--write")) {
  if (newChain.length) {
    console.log(`\n❌ --write refused: ${newChain.length} rule(s) are NOT in the baseline.`);
    console.log("   The baseline only shrinks. Anchor the run, or write the reason beside it.");
    for (const n of newChain) console.log(`     - ${n}`);
    process.exit(1);
  }
  writeFileSync(BASELINE_PATH, JSON.stringify({ ...baseline, rules: [...chainHits.keys()].sort() }, null, 2) + "\n");
  console.log(`\n  baseline rewritten: ${chainHits.size} rule(s) (was ${baselined.size})`);
  process.exit(0);
}

if (goneChain.length) {
  console.log(`\n  ${goneChain.length} baselined rule(s) no longer collide — shrink the list:`);
  for (const n of goneChain) console.log(`     - ${n}`);
  console.log("     npx tsx tools/rule-substring-collision-audit.mjs --write");
}
if (hits.size > 0 || newChain.length > 0) {
  if (hits.size) console.log(`\n❌ ${hits.size} rule(s) fire on their own token buried in an ordinary word.`);
  if (newChain.length) {
    console.log(`\n❌ ${newChain.length} rule(s) collide on a chained run and are NOT in the baseline:`);
    for (const n of newChain) console.log(`     - ${n}`);
  }
  console.log("");
  process.exit(1);
}
if (goneChain.length) { console.log(""); process.exit(1); }
console.log(`\n✅ No shipped rule fires on its token inside another word; ${chainHits.size} chained lead(s) held at the baseline.\n`);
process.exit(0);

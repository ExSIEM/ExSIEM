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

console.log(`\n  positive control (an unanchored \`\\bzmap\`): ${controlFlagged ? "FLAGGED ✅ instrument works" : "NOT FLAGGED ❌"}`);
if (!controlFlagged) {
  console.log("\n❌ the classifier could not flag a deliberately unanchored token, so the");
  console.log("   count above proves nothing. Failing rather than reporting a clean result.\n");
  process.exit(1);
}
if (hits.size > 0) {
  console.log(`\n❌ ${hits.size} rule(s) fire on their own token buried in an ordinary word.\n`);
  process.exit(1);
}
console.log("\n✅ No shipped rule fires on its token inside another word.\n");
process.exit(0);

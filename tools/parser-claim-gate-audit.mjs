/**
 * Parser claim-gate audit — does a parser claim lines it does not understand?
 *
 * WHY THIS EXISTS. A parser decides a line is "its" line with an early test, and
 * a surprising number of those tests are a bare product token. The Metasploit
 * parser's was `/metasploit|Metasploit|msf/i`, so
 * `cp /opt/etl/transforms/msf-mapping.yaml /etc/etl/` — an ETL config file being
 * copied — became a Metasploit record whose message was rewritten from the
 * parser's own template, `[Metasploit] module target= result=`. Two exploitation
 * rules then fired on a sentence no device ever wrote, one at CRITICAL.
 *
 * That matters more than an ordinary mis-parse. A rule can be written carefully
 * and still be wrong if a parser puts words into the record that were never in
 * the log. No amount of rule tuning defends against fabricated evidence.
 *
 * METHOD. Harvest each parser's trigger tokens from its claim gate, inject each
 * one into a NEUTRAL line as an ordinary filename or ticket id, and see which
 * parser claims it. None of the carriers is any vendor's format, so a specialist
 * claiming one is claiming on the token alone.
 *
 * THE NUMBER THAT MATTERS IS THE SECOND ONE. A mis-claim is untidy; a mis-claim
 * that makes a RULE FIRE is an alert about an event that did not happen. Those
 * are listed individually and are what this gate fails on. The mis-claim count
 * is printed for context and deliberately NOT gated — most of those parsers
 * produce a harmless mangled message that no rule looks at, and failing the
 * build on all of them would mean re-gating hundreds of parsers to buy nothing.
 *
 * READ BEFORE QUOTING. The carriers are plausible, not captured. A filename like
 * `nikto-mapping.yaml` is a real thing to find in a log-processing estate and an
 * odd thing to find elsewhere, so a hit here is a lead about a rule's or a
 * parser's scoping, not proof that any customer sees it.
 *
 *   DATABASE_URL=…  npx tsx tools/parser-claim-gate-audit.mjs
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync, readdirSync } from "fs";
import { randomBytes } from "crypto";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

if (!process.env.DATABASE_URL) {
  console.log("⚠️  DATABASE_URL not set — skipping.");
  process.exit(0);
}

const ROOT = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const { parseLogLine } = await import(ROOT + "/server/logParsers.ts");
const rp = await import(ROOT + "/server/realtimePipeline.ts");
if (!(await rp.ensureRulesLoaded(60_000))) {
  console.log("  ❌ rules did not load — is the DB seeded?");
  process.exit(1);
}
const byId = new Map(
  rp._compiledRulesSnapshot().filter((r) => (r.tenantId || "") === "default").map((r) => [r.id, r]),
);

// Harvest tokens from every `if (!/…/.test(line)) return null;` claim gate.
// Only short, purely alphanumeric triggers: those are what a filename or an
// identifier collides with. A long distinctive token ("CrowdStrike Falcon") is
// not a realistic accident and listing it would be noise.
const tokens = new Set();
for (const f of readdirSync(ROOT + "/server/parsers")) {
  if (!f.endsWith(".ts")) continue;
  const src = readFileSync(ROOT + "/server/parsers/" + f, "utf8");
  for (const m of src.matchAll(/if\s*\(\s*!\s*\/([^/\n]{2,400})\/[a-z]*\.test\(line\)\s*\)\s*return null/g)) {
    for (const alt of m[1].split("|")) {
      const t = alt.replace(/\\b|\\s|\[[^\]]*\]|[()^$?*+{}.\\]/g, "").trim();
      if (/^[A-Za-z0-9_-]{3,7}$/.test(t)) tokens.add(t);
    }
  }
}

const CARRIERS = [
  (t) => `<85>Jan  1 10:00:00 build01 bash: cp /opt/etl/transforms/${t}-mapping.yaml /etc/etl/`,
  (t) => `<14>Jan  1 10:00:00 app01 svc: ticket ${t}-1042 escalated to tier 2 by agent jdoe`,
  (t) => `<85>Jan  1 10:00:00 lnx01 bash: mv /data/exports/${t}-report-2026.csv /archive/`,
];

const rows = new Map();
for (const t of tokens) {
  for (const make of CARRIERS) {
    const line = make(t);
    let p = null;
    try { p = parseLogLine(line); } catch { continue; }
    const used = p?.parserUsed ?? "";
    // A generic parser claiming a syslog line is correct behaviour, not a hit.
    if (!used || /^(syslog|rfc|generic|kv|json|cef|leef|unknown|raw)/i.test(used)) continue;
    const k = used + " ‖ " + t;
    if (rows.has(k)) continue;

    const toks = (x) => new Set(String(x).toLowerCase().match(/[a-z0-9]{3,}/g) ?? []);
    const src = toks(line.replace(/^<\d{1,3}>/, ""));
    const out = toks(p.message ?? "");
    let kept = 0;
    for (const x of src) if (out.has(x)) kept++;

    // The harm test: does a rule fire on the record the parser produced?
    const ev = {
      tenantId: "default", message: p.message ?? line, source: p.source ?? "syslog",
      level: p.level ?? "info", category: p.category ?? "general",
      rawPayload: { ...p, raw: line }, timestamp: new Date(),
    };
    const fired = [...rp._fullScanMatchIds(ev)].map((i) => byId.get(i)).filter(Boolean);
    rows.set(k, {
      parser: used, token: t, line, msg: p.message ?? "",
      pct: src.size ? Math.round((kept / src.size) * 100) : 100,
      fired: fired.map((r) => `[${r.outputSeverity ?? r.severity ?? "?"}] ${r.name}`),
    });
  }
}

const all = [...rows.values()].sort((a, b) => a.pct - b.pct);
const harmful = all.filter((r) => r.fired.length);

console.log("\n═══════════════════════════════════════════════════════════════");
console.log("  PARSER CLAIM GATES — does a parser claim what it cannot read?");
console.log("═══════════════════════════════════════════════════════════════\n");
console.log(`  claim-gate tokens harvested  ${String(tokens.size).padStart(5)}  short, alphanumeric — the ones an identifier collides with`);
console.log(`  specialist claims a neutral line ${String(all.length).padStart(3)}  context only; NOT gated (see header)`);
console.log(`  …and a RULE FIRES on it      ${String(harmful.length).padStart(5)}  an alert about an event that did not happen\n`);

for (const r of harmful) {
  console.log(`  ⚠️  ${r.parser} claimed on ${JSON.stringify(r.token)}, kept ${r.pct}% of the line`);
  console.log(`        line : ${r.line.slice(30, 118)}`);
  console.log(`        msg  : ${String(r.msg).slice(0, 118)}`);
  for (const f of r.fired) console.log(`        FIRES: ${f}`);
}

const SHOW = Number(process.env.CLAIM_SHOW ?? "12");
if (all.length) {
  console.log(`\n  ── mis-claims that fire nothing (${all.length - harmful.length}), worst retention first ──`);
  for (const r of all.filter((r) => !r.fired.length).slice(0, SHOW))
    console.log(`    ${r.parser.padEnd(22)} ${JSON.stringify(r.token).padEnd(11)} kept ${String(r.pct).padStart(3)}%  →  ${String(r.msg).slice(0, 58)}`);
}

console.log("\n───────────────────────────────────────────────────────────────");
console.log("  Read before quoting: the carriers are plausible, not captured.");
console.log("  A filename like `nikto-mapping.yaml` is a real thing to find in");
console.log("  a log-processing estate and an odd thing to find elsewhere, so a");
console.log("  hit is a lead about scoping — a parser's or a rule's — and not");
console.log("  proof that any customer sees it. The mis-claim count is context:");
console.log("  most of those produce a mangled message no rule reads, and");
console.log("  failing on all of them would mean re-gating hundreds of parsers");
console.log("  to buy nothing.");
console.log("───────────────────────────────────────────────────────────────");

if (harmful.length > 0) {
  console.log(`\n❌ ${harmful.length} parser mis-claim(s) make a rule fire on a line the rule's technique never touched.\n`);
  process.exit(1);
}
console.log("\n✅ No parser mis-claim causes a rule to fire.\n");
process.exit(0);

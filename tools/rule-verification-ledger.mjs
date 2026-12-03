#!/usr/bin/env node
// What has actually been TESTED, rule by rule — and what has not.
//
// Every other gate in this repo answers a question about the library as a whole:
// "is the false-positive rate 0?", "do 112 attack scenarios raise an alert?",
// "does every regex compile?" Each is true and each is useful, and together they
// still leave the only question a customer asks unanswered:
//
//     For THIS rule — the one that says it detects ransomware — has anyone ever
//     shown it a log line and watched what happened?
//
// For most of the library the answer was no, and nothing in the suite said so. A
// rule nobody has ever exercised is not passing. It is unexamined, and it reads
// identically to a working rule in the console: enabled, named, severity set.
//
// This builds the ledger that distinguishes them. Every rule gets a status
// derived from measurement, never from a checkbox:
//
//   PROVEN    A real attack line from the efficacy corpus satisfies every
//             condition, and no benign template does. The logic works, on real
//             vendor text, and it is quiet on routine traffic.
//   NOISY     A SINGLE-EVENT rule that a CLEAN benign template satisfies. That is
//             a false positive by definition and the gate fails on it. Threshold
//             rules are deliberately excluded — see ACCUMULATES below.
//   POLICY    Only POLICY-bucket templates satisfy it — traffic where alerting is
//             a tuning choice (a DBA's nightly dump). Not a defect.
//   DEAD      It cannot fire at all: a condition's regex does not compile or is
//             rejected by the runtime shape gate, so it ships enabled and inert.
//   UNTESTED  It compiles, and nothing in either corpus has ever reached it.
//             Neither working nor broken — unexamined. This is the worklist.
//
// Plus one FLAG, orthogonal to status:
//
//   accumulatesOnBenign   A THRESHOLD rule whose pattern matches clean traffic.
//             Routine volume counts toward its window. Not a defect on its own —
//             the threshold exists precisely to demand volume — but it is the
//             mechanism by which a rule titled "High Volume File Download Before
//             Resignation" built a case against anyone who saves files to their
//             Downloads folder. No other gate reports this per rule: the
//             single-event FP bench excludes threshold rules by design, and the
//             threshold bench answers the different question of whether benign
//             volume ALONE fills a window.
//
// HONESTY ABOUT THRESHOLD RULES. A single log line cannot fire a rule that needs
// 5 events in 5 minutes, so for those PROVEN means "every condition matched a
// real attack line" — the pattern is proven, the window is not. The ledger says
// which kind of proof each rule has rather than blurring them, because a
// threshold rule whose pattern works can still never fire if its groupBy field
// is unresolvable, and that is a different test (tests/unique-field-resolution).
//
// The output is written to tests/fixtures/rule-verification-ledger.json and
// checked in, so the status of every rule is diffable in review: a change that
// moves a rule from PROVEN to UNTESTED shows up as a line in the PR.
//
// Run: DATABASE_URL=… npx tsx tools/rule-verification-ledger.mjs [--write] [--json]

import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
import { randomBytes } from "node:crypto";

// ── Runner shim (B36 audit T-01) ──────────────────────────────────────────────
// This launcher imports TypeScript implementation modules, which plain `node`
// cannot load (ERR_UNKNOWN_FILE_EXTENSION). Probe for a TS-capable loader and,
// when absent, re-exec through the project's tsx runner — so `node tools/….mjs`
// and `pnpm exec tsx tools/….mjs` both work identically.
try {
  await import("./lib/ts-probe.ts");
} catch (e) {
  if (e?.code === "ERR_UNKNOWN_FILE_EXTENSION" || e?.code === "ERR_MODULE_NOT_FOUND"
      || /Unknown file extension|Cannot find module/i.test(String(e?.message ?? e))) {
    const { spawnSync } = await import("node:child_process");
    const r = spawnSync("npx", ["--no-install", "tsx", process.argv[1], ...process.argv.slice(2)], {
      stdio: "inherit", shell: process.platform === "win32",
    });
    process.exit(r.status ?? 1);
  }
  throw e;
}
import { writeFileSync } from "node:fs";

/** Ledger status → what the product says about a rule. Anything not PROVEN is not proof. */
function proofOf(row) {
  if (row.status === "PROVEN") return "proven";
  if (row.status === "UNTESTED" && row.producerGate) return "producer_gated";
  return "unexamined";
}

/** shared/ruleProof.generated.ts — deterministic: sorted by name, no timestamp. */
function renderProofModule(rows) {
  const entries = [...rows].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((r) => `  ${JSON.stringify(r.name)}: ${JSON.stringify(proofOf(r))},`);
  return [
    "/** ExSIEM — generated by tools/rule-verification-ledger.mjs --write. Do not hand-edit. */",
    "export type RuleProofStatus = \"proven\" | \"producer_gated\" | \"unexamined\";",
    "export const RULE_PROOF: Readonly<Record<string, RuleProofStatus>> = {",
    ...entries,
    "};",
    "",
  ].join("\n");
}

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const WRITE = process.argv.includes("--write");
const JSON_OUT = process.argv.includes("--json");
// --json-out=<path> writes the full report to a FILE. stdout is not a reliable
// channel for it: the server modules this tool imports log their own startup
// lines there, so a caller scraping stdout for the first "{" gets a log line.
const JSON_OUT_FILE = (process.argv.find((a) => a.startsWith("--json-out=")) ?? "").slice("--json-out=".length);
const TENANT = process.env.BENCH_TENANT ?? "default";
const LEDGER_PATH = new URL("../tests/fixtures/rule-verification-ledger.json", import.meta.url).pathname;
const PROOF_PATH = new URL("../shared/ruleProof.generated.ts", import.meta.url).pathname;

const expand = (line, i) =>
  line.replace(/\{i\}/g, String(i))
      .replace(/\{ip\}/g, `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`)
      .replace(/\{user\}/g, `user${i % 250}`)
      .replace(/\{host\}/g, `HOST-${i % 120}`)
      .replace(/\{port\}/g, String(1024 + (i % 60000)));

export async function buildLedger() {
  const rp = await import("../server/realtimePipeline.ts");
  const { parseLogLine } = await import("../server/logParsers.ts");
  const { normalizeParsedLine } = await import("../server/logNormalizer.ts");
  const { isSafeRegexShape } = await import("../server/customParserEngine.ts");
  const { SCENARIOS } = await import("../tests/detection-efficacy.scenarios.ts");
  const { BENIGN_TEMPLATES } = await import("../tests/fixtures/benign-corpus.ts");

  if (!/^(1|true|yes)$/i.test(process.env.BENCH_NO_RESEED ?? "")) {
    // The bench tenant must EXIST before seeding: seedOutOfBoxRules seeds
    // per-tenant and returns "No tenants found" as a benign no-op when the
    // tenants table is empty. In CI's db-simulation job, forty-odd DB tests run
    // before this ledger and clean up their tenants — the first real execution
    // of the workflow hit exactly that window and measured a 0-rule library
    // against a 1,403-rule baseline. Upserting the row makes the ledger
    // hermetic instead of dependent on which test ran before it.
    const { db } = await import("../server/db.ts");
    const { sql } = await import("drizzle-orm");
    await db.execute(sql`
      INSERT INTO tenants (id, name, contact_email)
      VALUES (${TENANT}, ${TENANT}, ${"bench@" + TENANT + ".invalid"})
      ON CONFLICT (id) DO NOTHING`);
    const { seedOutOfBoxRules } = await import("../server/outOfBoxRules.ts");
    const { seedCloudDetectionRules } = await import("../server/cloudDetectionRules.ts");
    await seedOutOfBoxRules();
    await seedCloudDetectionRules(TENANT);
  }
  if (!(await rp.ensureRulesLoaded(60_000))) throw new Error("rules did not load — is the DB seeded?");

  const rules = rp._compiledRulesSnapshot().filter((r) => (r.tenantId || "") === TENANT);

  // Rules seeded but SWITCHED OFF. The compiled snapshot only carries enabled
  // rules, so every count in this ledger — and the "1,673 detection rules" on
  // the README — silently excluded them, and nothing anywhere said a number of
  // shipped rules never run. Each of the current ones is disabled for a reason
  // recorded next to it (Azure Activity Logs are immutable, so there is no
  // clear-log operation to detect; a role name lives in a nested property the
  // compact message drops), which is exactly why they should be VISIBLE rather
  // than quietly absent: a reason that stops being true is only revisited if
  // somebody can see the rule is off.
  let disabled = [];
  try {
    const pg = (await import("pg")).default;
    const c = new pg.Client({ connectionString: process.env.DATABASE_URL });
    await c.connect();
    const q = await c.query(
      `SELECT name, output_severity FROM correlation_rules
        WHERE tenant_id = $1 AND is_enabled = false ORDER BY output_severity, name`, [TENANT]);
    disabled = q.rows;
    await c.end();
  } catch { /* the ledger still reports without it */ }

  // Events built exactly as ingest builds them, so a rule reading `source` or
  // `action` sees what it would see in production rather than a tidy stub.
  const mkEvent = (raw) => {
    const p = parseLogLine(raw) ?? {};
    // The ExNorm document ingest attaches (syslogWorker, logGate, ruleEvaluator
    // all call normalizeParsedLine(p, undefined, raw)). Without it a rule that
    // reads a COLUMN — `event.outcome`, `url.full` — resolved nothing here, so it
    // could never be PROVEN however many real failed logins the corpus held:
    // both brute-force rules, one of them critical, sat in UNTESTED for that
    // reason alone. "Exactly as ingest builds them" has to include this.
    let normalizedPayload;
    try { normalizedPayload = normalizeParsedLine(p, undefined, raw); } catch { normalizedPayload = undefined; }
    return {
      normalizedPayload,
      tenantId: TENANT, source: p.source ?? "unknown", level: p.level ?? "info",
      category: p.category ?? "general", message: p.message ?? "",
      sourceIp: p.sourceIp, destinationIp: p.destinationIp, user: p.user,
      action: p.action, protocol: p.protocol, hostname: p.hostname, port: p.port,
      rawPayload: { raw }, timestamp: new Date(),
    };
  };
  // ── An attack line proves a rule only on the row ingest STORES ─────────────
  // Until 2026-11-14 the attack events were parser output, as the benign ones
  // still are. That measured the matcher and skipped the log gate, which sits
  // in front of it and discards what it scores as noise: 1,065 of the 1,788
  // attack lines here were scored 0, and 406 of the 1,035 PROVEN rules had no
  // proving event that survived. A rule was "proven" that could not fire.
  //
  // So each attack line now goes through the real gate first — tenant gate
  // rules, noise patterns, score, and the gate's own question to the engine —
  // and is then evaluated in the shape the syslog path stores: `source` is the
  // sender (the record's hostname), the product name survives only as
  // rawPayload.parsedSource / parserUsed, and the fields are the ones the gate
  // returned. A line the gate drops proves nothing, and is listed.
  //
  // The benign corpus is deliberately NOT gated: NOISY must be judged against
  // every benign event that could be stored, not only today's survivors.
  const G = await import("../server/logGate.ts");
  const { seedDefaultGateRules } = await import("../server/defaultGateRules.ts");
  await seedDefaultGateRules();
  G.invalidateTenantRuleCache(TENANT);
  const attack = [];
  const gateDropped = [];
  let n = 0;
  for (const s of SCENARIOS) {
    const label = `${s.technique} ${s.desc}`;
    const p = parseLogLine(s.line) ?? {};
    // One sender per line: the duplicate window and the per-source rate limit
    // are about one host repeating itself, which a corpus read in a loop is not.
    const g = await G.gateLog(s.line, `ledger-host-${++n}`, "info", "syslog", TENANT);
    if (g.action !== "store") { gateDropped.push({ label, reason: String(g.reason).replace(/:[0-9a-f-]{36}$/, "") }); continue; }
    const pf = g.parsedFields ?? {};
    let normalizedPayload = g.normalizedPayload;
    if (!normalizedPayload) { try { normalizedPayload = normalizeParsedLine(p, undefined, s.line); } catch { normalizedPayload = undefined; } }
    const rawPayload = { raw: s.line };
    if (g.parserUsed) rawPayload.parserUsed = g.parserUsed;
    if (pf.source) rawPayload.parsedSource = pf.source;
    attack.push({ label, ev: {
      normalizedPayload, tenantId: TENANT, source: pf.hostname ?? "ledger-host",
      level: g.level ?? "info", category: g.category ?? "general", message: g.message ?? "",
      sourceIp: pf.sourceIp, destinationIp: pf.destinationIp, user: pf.user, action: pf.action,
      protocol: pf.protocol, hostname: pf.hostname, port: pf.port, application: pf.application,
      rawPayload, timestamp: new Date(),
    } });
  }
  const benign = [];
  for (const t of BENIGN_TEMPLATES) {
    // Three expansions: the templates vary user/ip/port and a rule can key on any.
    for (let i = 0; i < 3; i++) benign.push({ id: t.id, bucket: t.bucket, ev: mkEvent(expand(t.line, i)) });
  }
  const lcOf = new Map();
  for (const e of [...attack.map((a) => a.ev), ...benign.map((b) => b.ev)]) lcOf.set(e, rp.buildLowerCache(e));

  const rows = [];
  for (const r of rules) {
    // DEAD is decided first and structurally. A rule whose regex the shape gate
    // rejects compiles to nothing, so it would silently score UNTESTED — the one
    // status that sounds harmless — when in fact it can never fire at all.
    const bad = (r.conditions ?? []).filter((c) => {
      if (c.operator !== "regex" && c.operator !== "not_regex") return false;
      const body = String(c.value ?? "").replace(/^\(\?[imsx]+\)/i, "");
      if (!isSafeRegexShape(body)) return true;
      try { new RegExp(body, "i"); return false; } catch { return true; }
    });

    const match = r.match ?? rp.compileRule(r);
    const attackHits = bad.length ? [] : attack.filter((a) => match(a.ev, lcOf.get(a.ev))).map((a) => a.label);
    const benignHits = bad.length ? [] : benign.filter((b) => match(b.ev, lcOf.get(b.ev)));
    const cleanHits = [...new Set(benignHits.filter((b) => b.bucket === "clean").map((b) => b.id))];
    const policyHits = [...new Set(benignHits.filter((b) => b.bucket === "policy").map((b) => b.id))];

    const isThreshold = (r.threshold ?? 1) > 1;
    // NOISY is reserved for SINGLE-EVENT rules. The first version of this ledger
    // called every rule matching clean traffic NOISY and reported 8 of them while
    // tools/bench-false-positives.ts reported 0.00% — and the bench was right.
    // All 8 were threshold rules, where matching one benign event is not a false
    // positive: "Multiple Simultaneous VPN Sessions" is SUPPOSED to match a VPN
    // connect, it just needs two of them. A status that contradicts a correct
    // measurement is worse than no status.
    //
    // The real signal for a threshold rule is a separate flag: its pattern takes
    // benign traffic as input, so routine volume counts toward its window. That
    // is not a defect on its own — whether benign volume ALONE can fill the
    // window is what tools/bench-threshold-false-positives.ts measures — but it
    // is exactly the mechanism behind "High Volume File Download Before
    // Resignation" accruing a case against anyone who saves files to Downloads,
    // and no other gate in the suite reports it per rule.
    const accumulatesOnBenign = isThreshold && cleanHits.length > 0;
    const status = bad.length ? "DEAD"
      : (cleanHits.length && !isThreshold) ? "NOISY"
      : attackHits.length ? "PROVEN"
      : policyHits.length ? "POLICY"
      : "UNTESTED";

    rows.push({
      name: r.name,
      severity: r.severity ?? "?",
      category: r.outputCategory ?? null,
      status,
      // Which KIND of proof this rule has. Blurring these would let a threshold
      // rule claim an alert was observed when only its pattern was.
      proof: status !== "PROVEN" ? null
        : isThreshold ? "pattern matched a real attack line as ingest stores it (threshold window not simulated)"
        : "a single stored event matched — the line passed the log gate and the rule fired on the row",
      threshold: r.threshold ?? 1,
      accumulatesOnBenign,
      attackEvidence: attackHits.slice(0, 4),
      cleanEvidence: cleanHits.slice(0, 4),
      policyEvidence: policyHits.slice(0, 4),
      deadReason: bad.length ? `${bad.length} condition(s) with a regex the runtime shape gate rejects or JS cannot compile` : null,
    });
  }

  // A rule the ENGINE refused never reaches the loop above. The shape check here
  // is one of two gates; the other measures a pattern against an adversarial
  // battery. A rule failing either is not merely skipped: the engine sets
  // is_enabled = false on its row, writes a `correlation_rule_disabled` audit
  // event, and leaves it out of the compiled snapshot. So it was not DEAD in
  // this ledger — it was absent. The rule count dropped by one, UNTESTED fell by
  // one, and "DEAD 0" stayed true of the rules that were left: a rewrite of a
  // shipped rule did exactly that and the summary read as an improvement. Ask
  // the database which of this tenant's rules the engine switched off, and call
  // them what they are.
  {
    const { db } = await import("../server/db.ts");
    const { sql } = await import("drizzle-orm");
    const r = await db.execute(sql`
      SELECT cr.name, cr.output_severity, cr.output_category
        FROM correlation_rules cr
       WHERE cr.tenant_id = ${TENANT} AND cr.is_enabled = false
         AND EXISTS (SELECT 1 FROM security_audit_events e
                      WHERE e.event_type = 'correlation_rule_disabled' AND e.resource_id = cr.id)`);
    const running = new Set(rules.map((x) => x.name));
    for (const row of (r.rows ?? r)) {
      if (running.has(row.name)) continue;
      rows.push({
        name: row.name, severity: row.output_severity ?? "?", category: row.output_category ?? null,
        status: "DEAD", proof: null, threshold: 1, accumulatesOnBenign: false,
        attackEvidence: [], cleanEvidence: [], policyEvidence: [],
        deadReason: "the engine refused this rule at load (regex shape or execution budget) and switched it off",
      });
    }
  }

  rows.sort((a, b) => a.name.localeCompare(b.name));
  const count = (s) => rows.filter((r) => r.status === s).length;
  const summary = {
    rules: rows.length,
    proven: count("PROVEN"), noisy: count("NOISY"), policy: count("POLICY"),
    dead: count("DEAD"), untested: count("UNTESTED"),
    accumulatesOnBenign: rows.filter((r) => r.accumulatesOnBenign).length,
    attackLines: SCENARIOS.length, attackLinesStored: attack.length, benignEvents: benign.length,
    // Attack lines the log gate discards. Each is either a deliberate GAP line
    // (nothing should fire) or a detection the gate is hiding — read the list.
    gateDropped,
    disabled,
  };

  // UNTESTED means "no RAW LINE reached it" — and some rules can never be
  // reached by one. The AI pack's events are built in the server (the Agent
  // Identity Service, the compliance ingest) or stamped by the endpoint agent;
  // none of them passes parseLogLine, so this ledger's method cannot see them
  // fire. The `*-rules-fire-on-real-logs` gates drive exactly those producers
  // through the same compiled matcher, per rule, by name. Counting such a rule
  // in the debt overstated it: three of the four "untested criticals" were
  // rules a gate fires on every run. The status is NOT changed — this ledger
  // did not observe the match — but the number that is truly unexamined is
  // reported beside it.
  const { readdirSync, readFileSync: read } = await import("node:fs");
  const gateDir = new URL("../tests/", import.meta.url).pathname;
  const gates = readdirSync(gateDir).filter((f) => f.endsWith("-rules-fire-on-real-logs.test.ts")).sort()
    .map((f) => ({ f, text: read(gateDir + f, "utf8") }));
  // One more producer whose gate is not named for a rule pack: the reported-
  // phishing mailbox poller. Its events are built by buildMailboxEvent from a
  // message fetched over the Graph or Gmail API, never from a raw line, and
  // tests/mailbox-ingestion.test.ts polls a mailbox through the real poller and
  // runs the result through the compiled matcher, rule by rule, by name. It
  // names a rule as byName("<rule>"), so that is the spelling looked for.
  const namedGates = ["mailbox-ingestion.test.ts"]
    .map((f) => ({ f, text: read(gateDir + f, "utf8") }))
    .filter((g) => /fire[12]?\(/.test(g.text) && /compileRule/.test(g.text));
  const producerGated = {};
  for (const r of rows) {
    if (r.status !== "UNTESTED") continue;
    const key = JSON.stringify(r.name) + ":";
    const g = gates.find((x) => x.text.includes(key))
      ?? namedGates.find((x) => x.text.includes(`byName(${JSON.stringify(r.name)})`));
    if (g) { r.producerGate = g.f; producerGated[r.name] = g.f; }
  }
  summary.untestedButProducerGated = Object.keys(producerGated).length;
  summary.unexamined = summary.untested - summary.untestedButProducerGated;
  return { summary, rows };
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }
  const { summary, rows } = await buildLedger();

  if (WRITE) {
    // Only the fields that should move a review's attention: evidence lists are
    // long and churn with every corpus edit, so the checked-in ledger carries
    // status per rule and the counts. A rule flipping PROVEN → UNTESTED is one
    // changed line in the diff.
    const payload = {
      note: "Generated by tools/rule-verification-ledger.mjs --write. Do not hand-edit.",
      summary,
      byRule: Object.fromEntries(rows.map((r) => [r.name, r.accumulatesOnBenign ? `${r.status}+accumulates` : r.status])),
      // UNTESTED rules a producer gate fires, and which gate (see untestedButProducerGated).
      producerGated: Object.fromEntries(rows.filter((r) => r.producerGate).map((r) => [r.name, r.producerGate])),
    };
    writeFileSync(LEDGER_PATH, JSON.stringify(payload, null, 2) + "\n");
    console.log(`  ledger written: ${LEDGER_PATH}`);
    // The same verdicts, shipped. The ledger lived only under tests/, so the
    // product could not say which of its rules had ever been seen to fire: a
    // coverage cell was green on a rule no record had reached. The server reads
    // this module (shared/ruleProof.ts); tests/rule-proof-ships-with-the-product
    // refuses a copy that disagrees with the ledger.
    writeFileSync(PROOF_PATH, renderProofModule(rows));
    console.log(`  proof map written: ${PROOF_PATH}`);
  }
  if (JSON_OUT_FILE) { writeFileSync(JSON_OUT_FILE, JSON.stringify({ summary, rows })); return; }
  if (JSON_OUT) { console.log(JSON.stringify({ summary, rows }, null, 2)); return; }

  const pct = (n) => `${((100 * n) / summary.rules).toFixed(1)}%`;
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Rule verification ledger — what has actually been tested");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  ${summary.rules} rules, measured against ${summary.attackLines} real attack lines`);
  console.log(`  — each sent through the log gate and evaluated as the row ingest stores`);
  console.log(`  (${summary.attackLinesStored} stored, ${summary.gateDropped.length} dropped by the gate) — and ${summary.benignEvents} benign events.`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log(`  PROVEN    ${String(summary.proven).padStart(5)}  ${pct(summary.proven).padStart(6)}  a real attack line fires it, no clean traffic does`);
  console.log(`  POLICY    ${String(summary.policy).padStart(5)}  ${pct(summary.policy).padStart(6)}  fires only on traffic where alerting is a choice`);
  console.log(`  NOISY     ${String(summary.noisy).padStart(5)}  ${pct(summary.noisy).padStart(6)}  fires on CLEAN traffic — a false positive`);
  console.log(`  DEAD      ${String(summary.dead).padStart(5)}  ${pct(summary.dead).padStart(6)}  cannot fire: a regex does not compile, or the engine refused the rule at load`);
  console.log(`  UNTESTED  ${String(summary.untested).padStart(5)}  ${pct(summary.untested).padStart(6)}  nothing has ever reached it — UNEXAMINED, not passing`);
  console.log(`            ${String(summary.untestedButProducerGated).padStart(5)}          …of those are fired by a producer gate (server-built events no raw line can carry)`);
  console.log(`            ${String(summary.unexamined).padStart(5)}  ${pct(summary.unexamined).padStart(6)}  truly unexamined`);
  console.log("───────────────────────────────────────────────────────────────");
  if (summary.gateDropped.length) {
    console.log(`  DROPPED BY THE LOG GATE: ${summary.gateDropped.length} attack line(s) never reach a rule.`);
    for (const d of summary.gateDropped) console.log(`     [${d.reason}] ${d.label.slice(0, 110)}`);
    console.log("─────────────────────────────────────────────────────────────────────");
  }
  const disabled = summary.disabled ?? [];
  if (disabled.length) {
    const crit = disabled.filter((r) => r.output_severity === "critical").length;
    console.log(`  SWITCHED OFF: ${disabled.length} rule(s) are seeded but DISABLED and never run` +
      (crit ? ` — ${crit} of them CRITICAL.` : "."));
    console.log("  Each is disabled for a reason recorded beside it in source. They are");
    console.log("  listed because a reason that stops being true is only revisited if");
    console.log("  somebody can see the rule is off — and because a shipped-rule count");
    console.log("  that includes them overstates what is running.");
    for (const r of disabled) console.log(`     [${r.output_severity}] ${r.name}`);
    console.log("───────────────────────────────────────────────────────────────");
  }
  console.log(`  FLAG: ${summary.accumulatesOnBenign} threshold rule(s) count BENIGN traffic toward their window.`);
  console.log("  Not defects — the threshold is what demands volume — but this is");
  console.log("  where a slow false positive comes from, and it is the only place");
  console.log("  in the suite that names them. Whether benign volume alone fills a");
  console.log("  window is measured by tools/bench-threshold-false-positives.ts.");
  for (const r of rows.filter((x) => x.accumulatesOnBenign))
    console.log(`    [${r.severity}] ${r.name}  (needs ${r.threshold}) ← ${r.cleanEvidence.join(", ")}`);
  console.log("───────────────────────────────────────────────────────────────");

  for (const s of ["DEAD", "NOISY"]) {
    const bad = rows.filter((r) => r.status === s);
    if (!bad.length) continue;
    console.log(`  ${s}:`);
    for (const r of bad) console.log(`    [${r.severity}] ${r.name}${r.deadReason ? ` — ${r.deadReason}` : ` — fires on ${r.cleanEvidence.join(", ")}`}`);
    console.log("───────────────────────────────────────────────────────────────");
  }

  // The worklist, and the order to work it in. An UNTESTED critical is the
  // highest-value scenario anyone can write: it is the rule most likely to be
  // relied on and least likely to have been checked.
  const rank = { critical: 0, high: 1, medium: 2, low: 3 };
  const untested = rows.filter((r) => r.status === "UNTESTED" && !r.producerGate)
    .sort((a, b) => (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9) || a.name.localeCompare(b.name));
  const bySev = {};
  for (const r of untested) bySev[r.severity] = (bySev[r.severity] ?? 0) + 1;
  console.log("  UNEXAMINED by severity: " + Object.entries(bySev).map(([k, v]) => `${k} ${v}`).join("   "));
  console.log("  Next 20 to write a scenario for (highest severity first):");
  for (const r of untested.slice(0, 20)) console.log(`    [${r.severity}] ${r.name}`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  Read before quoting: PROVEN on a THRESHOLD rule means its pattern");
  console.log("  matched a real attack line — the window is not simulated here.");
  console.log("  UNTESTED is not a failure and not a pass. It is the honest count");
  console.log("  of rules the suite cannot say anything about, and the only way to");
  console.log("  shrink it is more real vendor log lines.");
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().then(() => process.exit(0)).catch((e) => { console.error("crash:", e); process.exit(2); });
}

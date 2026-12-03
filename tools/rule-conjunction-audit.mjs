#!/usr/bin/env node
// Rules whose conditions describe two DIFFERENT events — and are ANDed against one.
//
// The correlation engine evaluates a rule like this:
//
//     rule.conditions.every(cond => evaluateCondition(log, cond))   // ONE log
//
// Every condition must hold on a SINGLE log line. `ruleType` is not consulted
// anywhere in the pipeline — grep it, there are no hits — so the 36 rules
// declared `ruleType: "sequence"` and the 10 declared `"aggregation"` are
// evaluated exactly like a `pattern_match`: one line, all conditions.
//
// That makes a whole authoring style silently dead. "Ransomware Kill Chain
// Sequence" wants `(phish email click|malware initial drop|…)` AND
// `(shadow copy delete|VSS delete|…)`. Both halves are real, both describe real
// telemetry, and no single log line has ever contained both — a phishing click
// is a proxy event and a shadow-copy deletion is an endpoint event, minutes to
// days apart. The rule is enabled, looks like coverage of the most important
// attack a small business faces, and cannot fire.
//
// Reading the patterns and judging is not evidence, so this measures instead.
// Against a corpus of real vendor lines — the attack scenarios the efficacy gate
// uses plus the benign templates the false-positive bench uses — each condition
// is evaluated on its own, and the rule is classified:
//
//   SATISFIABLE  some single line matched EVERY condition. Reachable.
//   SPLIT        every condition matched some line, but no line matched them
//                all. This is the finding: two live halves that never co-occur.
//   UNEXERCISED  at least one condition matched nothing in the corpus, so
//                nothing can be concluded. Reported, never counted as a defect.
//
// The corpus is the honest bound here. SPLIT is evidence, not proof — a line
// this corpus lacks might satisfy both. But a rule whose halves are separately
// well-represented and never once together is a rule to look at, and every one
// examined so far has been a genuine multi-stage detection written as a
// single-event AND.
//
// Run: DATABASE_URL=… npx tsx tools/rule-conjunction-audit.mjs [--json]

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

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const JSON_OUT = process.argv.includes("--json");
const TENANT = process.env.BENCH_TENANT ?? "default";

const expand = (line, i) =>
  line.replace(/\{i\}/g, String(i))
      .replace(/\{ip\}/g, `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`)
      .replace(/\{user\}/g, `user${i % 250}`)
      .replace(/\{host\}/g, `HOST-${i % 120}`)
      .replace(/\{port\}/g, String(1024 + (i % 60000)));

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }
  const rp = await import("../server/realtimePipeline.ts");
  const { parseLogLine } = await import("../server/logParsers.ts");
  const { SCENARIOS } = await import("../tests/detection-efficacy.scenarios.ts");
  const { BENIGN_TEMPLATES } = await import("../tests/fixtures/benign-corpus.ts");

  if (!/^(1|true|yes)$/i.test(process.env.BENCH_NO_RESEED ?? "")) {
    const { seedOutOfBoxRules } = await import("../server/outOfBoxRules.ts");
    await seedOutOfBoxRules();
  }
  if (!(await rp.ensureRulesLoaded(60_000))) { console.log("  ❌ rules did not load"); process.exit(1); }

  const rules = rp._compiledRulesSnapshot()
    .filter((r) => (r.tenantId || "") === TENANT && (r.conditions ?? []).length > 1);

  // One event object per corpus line, built the way ingest builds it.
  const events = [];
  const push = (raw) => {
    const p = parseLogLine(raw) ?? {};
    events.push({
      tenantId: TENANT, source: p.source ?? "unknown", level: p.level ?? "info",
      category: p.category ?? "general", message: p.message ?? "",
      sourceIp: p.sourceIp, destinationIp: p.destinationIp, user: p.user,
      action: p.action, protocol: p.protocol, hostname: p.hostname, port: p.port,
      rawPayload: { raw }, timestamp: new Date(),
    });
  };
  for (const s of SCENARIOS) push(s.line);
  for (const t of BENIGN_TEMPLATES) for (let i = 0; i < 3; i++) push(expand(t.line, i));

  // Per-condition matchers built by the ENGINE'S OWN compiler, one condition at a
  // time. A hand-rolled matcher here would be a second implementation of
  // evaluateCondition, and it was wrong within ten minutes of being written: it
  // searched message+raw for EVERY field, so a condition on `source` was tested
  // against the whole line and reported as matching traffic it cannot see. The
  // compiled path widens the raw-line search for `message` positives ONLY.
  const lcCache = events.map((ev) => rp.buildLowerCache(ev));

  const rows = [];
  for (const r of rules) {
    const conds = r.conditions;
    const matchers = conds.map((c) => rp.compileRule({ ...r, conditions: [c] }));
    const perCond = conds.map(() => 0);
    let allTogether = 0;
    for (let e = 0; e < events.length; e++) {
      let all = true;
      for (let i = 0; i < conds.length; i++) {
        if (matchers[i](events[e], lcCache[e])) perCond[i]++; else all = false;
      }
      if (all) allTogether++;
    }
    const liveConds = perCond.filter((n) => n > 0).length;
    const verdict = allTogether > 0 ? "SATISFIABLE"
      : liveConds === conds.length ? "SPLIT"
      : "UNEXERCISED";
    rows.push({ name: r.name, severity: r.severity ?? r.outputSeverity ?? "?",
                ruleType: r.ruleType ?? "?", conds: conds.length, perCond, allTogether, verdict,
                patterns: conds.map((c) => `${c.field} ${c.operator} ${String(c.value).slice(0, 70)}`) });
  }

  const split = rows.filter((r) => r.verdict === "SPLIT");
  const sat = rows.filter((r) => r.verdict === "SATISFIABLE");
  const unex = rows.filter((r) => r.verdict === "UNEXERCISED");
  const report = { corpusLines: events.length, multiConditionRules: rows.length,
                   satisfiable: sat.length, split: split.length, unexercised: unex.length, rows };
  if (JSON_OUT) { console.log(JSON.stringify(report, null, 2)); return; }

  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Conjunction audit — multi-condition rules ANDed against ONE log");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  corpus lines: ${report.corpusLines}   multi-condition rules: ${report.multiConditionRules}`);
  console.log(`  satisfiable ${sat.length}   split ${split.length}   unexercised ${unex.length}`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  SPLIT — every condition matched real traffic, no ONE line matched");
  console.log("  them all. A multi-stage detection written as a single-event AND.");
  if (!split.length) console.log("    none");
  for (const r of split) {
    console.log(`   [${r.severity}] ${r.name}   (declared ${r.ruleType})`);
    r.patterns.forEach((p, i) => console.log(`        cond${i + 1} matched ${r.perCond[i]} line(s): ${p}`));
  }
  console.log("───────────────────────────────────────────────────────────────");
  console.log(`  UNEXERCISED (${unex.length}) — a condition matched nothing in this corpus, so`);
  console.log("  the rule is neither cleared nor accused. Widen the corpus to decide.");
  for (const r of unex.slice(0, 15)) console.log(`        [${r.severity}] ${r.name}`);
  if (unex.length > 15) console.log(`        … +${unex.length - 15} more`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  Read before quoting: SPLIT is evidence, not proof. A line this");
  console.log("  corpus lacks could satisfy both halves. But `ruleType` is never");
  console.log("  read by the pipeline (grep it), so a rule declared \"sequence\" is");
  console.log("  evaluated as a one-line AND regardless of what its author meant.");
}

main().then(() => process.exit(0)).catch((e) => { console.error("crash:", e); process.exit(2); });

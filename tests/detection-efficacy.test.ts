// ── Detection efficacy: do real attacks actually raise an alert? ─────────────
//
// Every other test in this repo proves the engine is FAST or CONSISTENT. This
// one asks the only question a customer cares about: if a real attack lands in
// the log stream, does a rule fire? It walks the true protection path —
//     raw vendor line → parseLogLine (the real ingest parser) → correlation
// — because that is what production does. Matching a hand-built object with a
// tidy `message` proves nothing: the parser REPLACES the message with a terse
// summary, and rules that only read `message` never see the attack payload.
//
// Each scenario is a real-world log line for a technique the shipped rule set
// claims to cover. A scenario is DETECTED when ≥1 correlation rule matches the
// parsed event.
//
// Run: tsx tests/detection-efficacy.test.ts   (needs DATABASE_URL)

import { ensureRulesLoaded, _fullScanMatchIds } from "../server/realtimePipeline";
import { parseLogLine } from "../server/logParsers";
import type { BatchLogEntry } from "../server/batchLogWriter";

// The attack corpus lives in detection-efficacy.scenarios.ts so
// tools/bench-alert-multiplicity.ts measures the SAME events this gate proves
// are detected — two numbers about one corpus, not two that can drift apart.
import { SCENARIOS, type Scenario } from "./detection-efficacy.scenarios";

(async () => {
  const ok = await ensureRulesLoaded(60_000);
  if (!ok) { console.error("rules failed to load"); process.exit(1); }

  const detected: Scenario[] = [];
  const missed: Scenario[] = [];

  for (const s of SCENARIOS) {
    const p: any = parseLogLine(s.line);
    const ev = {
      tenantId: "default",
      source: p.source ?? "unknown",
      level: p.level ?? "info",
      category: p.category ?? "general",
      message: p.message ?? "",
      sourceIp: p.sourceIp,
      destinationIp: p.destinationIp,
      user: p.user,
      action: p.action,
      protocol: p.protocol,
      rawPayload: { raw: s.line, parserUsed: p.parserUsed },
      timestamp: new Date(),
    } as unknown as BatchLogEntry;
    if (_fullScanMatchIds(ev).size > 0) detected.push(s);
    else missed.push({ ...s, line: `${s.line.slice(0, 80)} | parsed.message="${String(p.message).slice(0, 70)}"` });
  }

  const pct = (100 * detected.length / SCENARIOS.length).toFixed(0);
  console.log("═══════════════════════════════════════════════════════════");
  console.log(`  Attack scenarios detected: ${detected.length}/${SCENARIOS.length} (${pct}%)`);
  console.log("═══════════════════════════════════════════════════════════");
  if (missed.length) {
    console.log("\nMISSED (no rule fired on a real attack):");
    for (const m of missed) console.log(`  ✗ ${m.technique} — ${m.desc}`);
  }
  if (detected.length) {
    console.log("\nDetected:");
    for (const d of detected) console.log(`  ✓ ${d.technique} — ${d.desc}`);
  }

  // Gate: this is a protection floor. Ratchet it up as coverage improves; never
  // let it fall. A SIEM that misses most of these is not protecting anyone.
  const FLOOR = Number(process.env.EFFICACY_FLOOR ?? "127");
  if (detected.length < FLOOR) {
    console.error(`\n❌ Detection efficacy ${detected.length}/${SCENARIOS.length} is below the required floor of ${FLOOR}`);
    process.exit(1);
  }
  console.log(`\n✅ Detection efficacy ${detected.length}/${SCENARIOS.length} (floor ${FLOOR})`);
  process.exit(0);
})();

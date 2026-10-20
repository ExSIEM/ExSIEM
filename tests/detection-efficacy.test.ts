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

/**
 * How many built-in rules in this database hold logic older than the source.
 *
 * Uses the same comparison seedOutOfBoxRules() uses to decide what to refresh —
 * conditions differing from the resolved library, on a row untouched since
 * creation — so the answer means exactly "a seed would change this row". Rows a
 * customer has tuned are excluded: those are meant to differ.
 */
async function staleBuiltinCount(): Promise<number> {
  const { resolveRuleLibrary, OUT_OF_BOX_RULES } = await import("../server/outOfBoxRules");
  const { isSafeRegexShape } = await import("../server/customParserEngine");
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  // isSafeRegexShape is load-bearing, not decoration. resolveRuleLibrary uses it to
  // decide whether two same-named rules merge into one regex or stay split under
  // generated names, so resolving with the default `() => true` produces a
  // DIFFERENT library — and comparing against it reported all 70,317 rows stale
  // when exactly one was. The seeder resolves with this predicate; so must this.
  const builtin = new Map(
    resolveRuleLibrary(OUT_OF_BOX_RULES as any, isSafeRegexShape).map((r: any) => [r.name, r.conditions]));
  const res: any = await db.execute(sql`
    SELECT name, conditions FROM correlation_rules
     WHERE EXTRACT(EPOCH FROM (COALESCE(updated_at, created_at) - created_at)) <= 2`);
  // Canonical key order before comparing: `conditions` is jsonb and Postgres
  // returns it with its own key ordering, so a raw JSON.stringify diff calls every
  // built-in rule stale. That is the same trap seedOutOfBoxRules fell into.
  const canon = (v: any): any =>
    Array.isArray(v) ? v.map(canon)
    : (v && typeof v === "object")
      ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])]))
      : v;
  let stale = 0;
  for (const row of ((res?.rows ?? res ?? []) as any[])) {
    const want = builtin.get(row.name);
    if (want === undefined) continue;                                  // user-authored
    if (JSON.stringify(canon(want ?? null)) !== JSON.stringify(canon(row.conditions ?? null))) stale++;
  }
  return stale;
}

// ── `--reseed`, AND A REFUSAL TO IGNORE ANYTHING ELSE ────────────────────────
//
// This file had NO argv handling at all, so `tsx tests/detection-efficacy.test.ts
// --reseed` — the form the probe documents and three release sweeps in this repo's
// history used — was silently ignored. The run then measured whatever the database
// happened to hold, which is the exact failure the staleness check below exists to
// explain after the fact. It misled two batches in one day: a scenario reported as
// MISSED whose rule was simply absent from the snapshot, and two false positives that
// went on being reported after the fix because no reseed had reached the rules.
//
// A flag that does nothing is the same defect as a gate that cannot fail, so unknown
// arguments are now refused rather than dropped. `tools/bench-false-positives.ts`
// reseeds UNCONDITIONALLY for the same reason and its header records the same incident
// from the other direction — a stale database once scored 14.67% and named ten noisy
// rules that source had already repaired.
const ARGS = process.argv.slice(2);
const RESEED = ARGS.includes("--reseed");
{
  const unknown = ARGS.filter((a) => a !== "--reseed");
  if (unknown.length) {
    console.error(`\n✗ unknown argument(s): ${unknown.join(", ")}`);
    console.error(`  usage: tsx tests/detection-efficacy.test.ts [--reseed]`);
    console.error(`  Refusing rather than ignoring: a flag that is dropped silently makes`);
    console.error(`  the run measure a database that may have nothing to do with this tree.`);
    process.exit(2);
  }
}

(async () => {
  if (RESEED) {
    const t0 = Date.now();
    const { seedOutOfBoxRules } = await import("../server/outOfBoxRules");
    const { seedCloudDetectionRules } = await import("../server/cloudDetectionRules");
    await seedOutOfBoxRules();
    await seedCloudDetectionRules(process.env.BENCH_TENANT ?? "default");
    console.log(`  reseeded built-in + cloud rules from source (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
  }
  const ok = await ensureRulesLoaded(60_000);
  if (!ok) { console.error("rules failed to load"); process.exit(1); }

  const detected: Scenario[] = [];
  const missed: Scenario[] = [];

  // ── THE PAYLOAD PRODUCTION STORES ──────────────────────────────────────────
  //
  // The header above is right that matching a hand-built object with a tidy
  // `message` proves nothing, and for the same reason this gate was still one step
  // short of the protection path: ingest runs `normalizeParsedLine` after the
  // parser, and that is where the ECS tree comes from. Without it
  // `resolveEntryField` loses four tiers — PAYLOAD_FIELD_PATHS (`process_name`,
  // `command_line`, `event_id`, `logon_type`, `file_path`, `dns_query`, `url`,
  // `user_agent`, …), the ExNorm spellings, the ~1,000 catalogued dotted paths and
  // the label fallback — so a rule reading any of them could not fire here no
  // matter what the scenario said. Those misses would read as detection gaps and
  // those detections as absent coverage; neither would be true of production.
  //
  // tools/bench-false-positives.ts gets the same repair in the same release, and
  // tools/bench-threshold-false-positives.ts got it one release earlier, where its
  // own positive control is what made the blindness visible.
  const { normalizeParsedLine } = await import("../server/logNormalizer");
  const normOf = (p: any, raw: string): Record<string, unknown> | undefined => {
    try {
      const np = normalizeParsedLine(p as any, undefined, raw) as any;
      return np && typeof np === "object" ? np : undefined;
    } catch { return undefined; }
  };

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
      normalizedPayload: normOf(p, s.line),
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

  // ── THE GAP LABELS HAVE TO BE TRUE ─────────────────────────────────────────
  //
  // Fourteen records in this corpus are marked `GAP —`: real attacks that reach
  // NOTHING, kept deliberately so the backlog is visible rather than omitted. A
  // label like that is a factual claim about the library, and the batch that
  // introduced them got one wrong — a punycode lookalike domain was filed as a gap
  // while two rules were in fact catching it. The claim was false in the flattering
  // direction for the label and the unflattering direction for the product, and
  // nothing would have caught it, because the gate that counted the gaps could not
  // run the matcher.
  //
  // This check belongs here, where detection has ALREADY been computed for every
  // scenario, so it cannot be decoration: both directions are enforced.
  //
  //   · a scenario marked GAP that fires is MISLABELLED — delete the marker and
  //     say which rule owns it;
  //   · a scenario that fires nothing and is NOT marked is an UNDECLARED gap —
  //     someone added an attack the library misses and said nothing about it.
  //
  // The one exception is listed by name, with its reason, rather than by a count.
  const KNOWN_UNDECLARED_MISSES = new Set([
    // Withdrawn ground: the rule that owned this needs a home-country reference set,
    // which this product does not hold. Recorded in the release that withdrew it.
    "MFA method registered from an unexpected country",
  ]);
  {
    const isGap = (d: string) => d.startsWith("GAP —");
    const mislabelled = detected.filter((s) => isGap(s.desc));
    // `missed` entries have had their line rewritten for the report, so match on desc.
    const undeclared = missed.filter((s) => !isGap(s.desc) && !KNOWN_UNDECLARED_MISSES.has(s.desc));
    if (mislabelled.length || undeclared.length) {
      console.error("\n❌ the GAP labels do not match what the library actually does.");
      for (const s of mislabelled) {
        console.error(`   MISLABELLED — marked GAP but DETECTED: ${s.technique} — ${s.desc.slice(0, 110)}`);
      }
      for (const s of undeclared) {
        console.error(`   UNDECLARED  — reaches nothing and is not marked GAP: ${s.technique} — ${s.desc.slice(0, 110)}`);
      }
      console.error("\n   A gap marker is a claim about coverage. Fix the rule, or fix the label.");
      process.exit(1);
    }
    const gaps = SCENARIOS.filter((s) => isGap(s.desc)).length;
    console.log(`\n  known gaps carried deliberately: ${gaps} — every one verified to reach nothing, and every`);
    console.log(`  record that reaches nothing verified to be declared.`);
  }

  // Gate: this is a protection floor. Ratchet it up as coverage improves; never
  // let it fall. A SIEM that misses most of these is not protecting anyone.
  const FLOOR = Number(process.env.EFFICACY_FLOOR ?? "1527");
  if (detected.length < FLOOR) {
    console.error(`\n❌ Detection efficacy ${detected.length}/${SCENARIOS.length} is below the required floor of ${FLOOR}`);
    // …but say WHICH failure this is. The rules come from the DATABASE, while the
    // fixes to them land in server/outOfBoxRules.ts, and the two are reconciled
    // only when seedOutOfBoxRules() runs. A database that predates a rule fix
    // therefore fails this gate in a way that is indistinguishable, from the
    // output alone, from the rules being genuinely broken — the misses look like
    // real detection gaps, and the rules they name are present and enabled, just
    // holding older logic. That reading cost a full investigation before the
    // database turned out to be one seed behind; without this check the next
    // person pays the same cost.
    try {
      const stale = await staleBuiltinCount();
      if (stale > 0) {
        console.error(
          `\n⚠  ${stale} built-in rule(s) in this database have OLDER logic than server/outOfBoxRules.ts.\n` +
          `   These misses may be staleness, not broken detections. Seed first, then re-run:\n` +
          `     npx tsx -e 'import("./server/outOfBoxRules").then(m => m.seedOutOfBoxRules())'`);
      } else {
        console.error(`\n(built-in rules are current with server/outOfBoxRules.ts — these are real detection gaps)`);
      }
    } catch (e: any) {
      console.error(`\n(could not check rule freshness: ${e?.message ?? String(e)})`);
    }
    process.exit(1);
  }
  console.log(`\n✅ Detection efficacy ${detected.length}/${SCENARIOS.length} (floor ${FLOOR})`);
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });

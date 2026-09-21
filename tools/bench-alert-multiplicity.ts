/**
 * Alert multiplicity — how many alerts does ONE attack event produce?
 *
 * THE MISSING HALF OF THE NOISE PICTURE. tools/bench-false-positives.ts asks how
 * often the library alerts on traffic containing no attack. This asks the other
 * question, and it is the one that actually fills a SOC queue during an incident:
 * when a REAL attack lands, how many separate alerts does the analyst have to
 * read, dismiss and correlate before they understand they are looking at ONE
 * thing?
 *
 * A library that fires five criticals on one mimikatz execution has not detected
 * five times as well as one that fires one. It has made the analyst do four
 * pieces of pointless triage at the worst possible moment, and it has made the
 * queue depth during an incident five times what the staffing assumed.
 *
 * WHAT IS MEASURED. Every line in the detection-efficacy scenario set — real
 * vendor log lines for real techniques — is parsed by the REAL parser and
 * evaluated against the REAL loaded rule library. For each event we count the
 * SINGLE-EVENT rules that fire (threshold > 1 rules have not fired anything from
 * one event, so counting them would inflate the number dishonestly).
 *
 * Two outputs, both actionable:
 *
 *  · MULTIPLICITY — mean and worst-case alerts per detected event. The headline.
 *  · CO-FIRING CLUSTERS — sets of rules that fire together on most of the events
 *    where any of them fires. A pair that co-fires on ~everything is either the
 *    same detection written twice, or one rule strictly subsuming another, and
 *    is a concrete consolidation task with a name attached.
 *
 * WHAT THIS IS NOT. Two rules firing on one event is not automatically wrong: an
 * EDR's own verdict and a behavioural rule that independently spotted the same
 * process are genuinely different evidence, and an analyst benefits from both.
 * The signal is a HIGH co-fire ratio combined with the same technique — which is
 * why the cluster report prints the ratio and the MITRE ids rather than just
 * asserting "duplicate".
 *
 *   DATABASE_URL=…  npx tsx tools/bench-alert-multiplicity.ts [--json]
 *   DATABASE_URL=…  npx tsx tools/bench-alert-multiplicity.ts --update-baseline
 *                                        [--allow-coverage-drop]  # and say why
 *
 * #StumpIndustriesLLC;)
 */

import { randomBytes } from "crypto";
import { readFileSync, writeFileSync, existsSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const JSON_OUT = process.argv.includes("--json");
const UPDATE = process.argv.includes("--update-baseline");
const ALLOW_COVERAGE_DROP = process.argv.includes("--allow-coverage-drop");
const __dirname = dirname(fileURLToPath(import.meta.url));
const BASELINE_PATH = join(__dirname, "..", "tests", "fixtures", "alert-multiplicity-baseline.json");
const TENANT = process.env.BENCH_TENANT ?? "default";
// Co-firing pairs are only interesting above this share of their joint events.
const CLUSTER_RATIO = Number(process.env.CLUSTER_RATIO ?? "0.8");
const MIN_JOINT = Number(process.env.CLUSTER_MIN_EVENTS ?? "2");

async function main(): Promise<void> {
  if (!process.env.DATABASE_URL) {
    console.log("⚠️  DATABASE_URL not set — skipping alert-multiplicity benchmark.");
    return;
  }

  const rp = await import("../server/realtimePipeline");
  const { parseLogLine } = await import("../server/logParsers");
  const { SCENARIOS } = await import("../tests/detection-efficacy.scenarios");

  if (!JSON_OUT) {
    console.log("\n═══════════════════════════════════════════════════════════════");
    console.log("  ExSIEM alert multiplicity — alerts raised per REAL attack event");
    console.log("═══════════════════════════════════════════════════════════════");
  }

  // Measure the SOURCE tree, not whatever an older checkout left in the database.
  // Same reasoning as bench-false-positives: the seeders only run at startup, so
  // without this the number describes a library that may no longer exist.
  if (!/^(1|true|yes)$/i.test(process.env.BENCH_NO_RESEED ?? "")) {
    const { seedOutOfBoxRules } = await import("../server/outOfBoxRules");
    const { seedCloudDetectionRules } = await import("../server/cloudDetectionRules");
    await seedOutOfBoxRules();
    await seedCloudDetectionRules(TENANT);
  }
  if (!(await rp.ensureRulesLoaded(60_000))) {
    console.log("  ❌ rules did not load — is the DB seeded?"); process.exit(1);
  }

  const meta = new Map<string, { name: string; sev: string; thr: number; tech: string[] }>();
  for (const r of rp._compiledRulesSnapshot() as any[]) {
    if ((r.tenantId || "") !== TENANT) continue;
    meta.set(r.id, {
      name: r.name, sev: r.severity ?? "?", thr: r.threshold ?? 1,
      tech: (r.mitreTechniqueIds ?? []) as string[],
    });
  }

  interface Row { technique: string; desc: string; names: string[]; crit: number }
  const rows: Row[] = [];
  // name -> events it fired on (index into rows)
  const firedOn = new Map<string, Set<number>>();

  for (const s of SCENARIOS) {
    const p: any = parseLogLine(s.line);
    const ev: any = {
      tenantId: TENANT,
      source: p?.source ?? "unknown", level: p?.level ?? "info",
      category: p?.category ?? "general", message: p?.message ?? "",
      sourceIp: p?.sourceIp, destinationIp: p?.destinationIp, user: p?.user,
      action: p?.action, protocol: p?.protocol, hostname: p?.hostname, port: p?.port,
      rawPayload: { raw: s.line }, timestamp: new Date(),
    };
    const hits = [...(rp._fullScanMatchIds(ev) as Set<string>)]
      .map((id) => meta.get(id)).filter(Boolean) as NonNullable<ReturnType<typeof meta.get>>[];
    const single = hits.filter((h) => h.thr <= 1);
    const idx = rows.length;
    rows.push({
      technique: s.technique, desc: s.desc,
      names: single.map((h) => h.name),
      crit: single.filter((h) => h.sev === "critical").length,
    });
    for (const h of single) {
      let set = firedOn.get(h.name);
      if (!set) { set = new Set<number>(); firedOn.set(h.name, set); }
      set.add(idx);
    }
  }

  const detected = rows.filter((r) => r.names.length > 0);
  const total = detected.reduce((a, r) => a + r.names.length, 0);
  const mean = detected.length ? total / detected.length : 0;
  const worst = [...detected].sort((a, b) => b.names.length - a.names.length);
  const critTotal = detected.reduce((a, r) => a + r.crit, 0);

  // ── Co-firing clusters ────────────────────────────────────────────────────
  // For every pair of rules that ever fire together, the share of their JOINT
  // event set on which they BOTH fire. 1.0 means "whenever either fires, both do".
  const names = [...firedOn.keys()];
  interface Pair { a: string; b: string; both: number; either: number; ratio: number }
  const pairs: Pair[] = [];
  for (let i = 0; i < names.length; i++) {
    for (let j = i + 1; j < names.length; j++) {
      const A = firedOn.get(names[i])!, B = firedOn.get(names[j])!;
      let both = 0;
      for (const e of A) if (B.has(e)) both++;
      if (both < MIN_JOINT) continue;
      const either = A.size + B.size - both;
      const ratio = both / either;
      if (ratio >= CLUSTER_RATIO) pairs.push({ a: names[i], b: names[j], both, either, ratio });
    }
  }
  pairs.sort((x, y) => y.ratio - x.ratio || y.both - x.both);

  const report = {
    scenarios: rows.length,
    detected: detected.length,
    alertsTotal: total,
    criticalsTotal: critTotal,
    meanAlertsPerEvent: Number(mean.toFixed(2)),
    maxAlertsOnOneEvent: worst[0]?.names.length ?? 0,
    coFiringPairs: pairs.map((p) => ({ ...p, ratio: Number(p.ratio.toFixed(2)) })),
  };

  if (JSON_OUT) { console.log(JSON.stringify(report, null, 2)); process.exit(0); }

  console.log(`  scenarios     : ${rows.length}   detected: ${detected.length}`);
  console.log(`  alerts raised : ${total}   (${critTotal} critical)`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log(`  ALERTS PER DETECTED EVENT   mean ${mean.toFixed(2)}   worst ${report.maxAlertsOnOneEvent}`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  WORST EVENTS  (one attack, this many alerts to triage)");
  for (const r of worst.slice(0, 10)) {
    console.log(`    ${String(r.names.length).padStart(3)}  [${r.technique}] ${r.desc}`);
    console.log(`         ${r.names.slice(0, 6).join(" | ")}${r.names.length > 6 ? " | …" : ""}`);
  }
  console.log("───────────────────────────────────────────────────────────────");
  console.log(`  CO-FIRING RULE PAIRS  (fire together on ≥${(CLUSTER_RATIO * 100).toFixed(0)}% of their joint events)`);
  if (pairs.length === 0) {
    console.log("    none — no two rules are near-indistinguishable on this corpus");
  } else {
    for (const p of pairs.slice(0, 25)) {
      console.log(`    ${(p.ratio * 100).toFixed(0)}%  (${p.both}/${p.either} events)`);
      console.log(`         ${p.a}`);
      console.log(`         ${p.b}`);
    }
    if (pairs.length > 25) console.log(`    … and ${pairs.length - 25} more pair(s)`);
  }
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  Read before quoting:");
  console.log("   · Threshold rules are excluded — one event has not fired them.");
  console.log("     This measures SINGLE-EVENT alert multiplicity specifically.");
  console.log("   · Two rules on one event is not automatically wrong. An EDR's own");
  console.log("     verdict and a behavioural rule are different evidence. The signal");
  console.log("     is a high co-fire ratio on the SAME technique — judge the pairs,");
  console.log("     do not merge on the ratio alone.");
  console.log("   · The corpus is the detection-efficacy scenario set: real vendor");
  console.log("     lines, but curated. A real estate sees techniques it omits.");

  // ── Ratchet ───────────────────────────────────────────────────────────────
  // Multiplicity only ever going down is the point: every rule added to the
  // library is a chance to raise it by accident, and nothing else in the repo
  // would notice. Detection coverage is protected separately (detection-efficacy
  // has its own floor), so a drop here cannot be bought by detecting less: the
  // detected-event count is pinned too.
  const baseline = existsSync(BASELINE_PATH)
    ? JSON.parse(readFileSync(BASELINE_PATH, "utf8"))
    : null;
  if (UPDATE || !baseline) {
    // Two numbers are pinned here and the check below treats them differently:
    // a rise in the mean is arguable (the extra alert may be genuinely
    // different evidence, which is what --update-baseline is FOR), while a drop
    // in `detected` is the one thing it says cannot be bought — "multiplicity
    // must come down by removing DUPLICATE alerts, never by detecting less".
    // The write path used to record either without a word, so one
    // --update-baseline could retire the coverage floor for good. Now it says
    // what it loosens, and refuses the coverage drop outright.
    if (baseline) {
      const dMean = Number((report.meanAlertsPerEvent - baseline.meanAlertsPerEvent).toFixed(4));
      const dDetected = report.detected - baseline.detected;
      if (dDetected < 0 && !ALLOW_COVERAGE_DROP) {
        console.log(`\n  ❌ REFUSING to record a LOWER coverage floor: detected ${baseline.detected} → ${report.detected} (${dDetected}).`);
        console.log("     --update-baseline accepts an honest rise in multiplicity, not a fall in what the");
        console.log("     library detects — that is the drop this bench exists to make unbuyable. Find the");
        console.log("     lost detections first. If the SCENARIO SET itself shrank, re-run with");
        console.log("     --allow-coverage-drop and say which scenarios went and why in the commit.");
        process.exit(1);
      }
      if (dDetected < 0) {
        console.log(`\n  ⚠ --allow-coverage-drop: the coverage floor LOWERS ${baseline.detected} → ${report.detected} (${dDetected}). Say why in the commit.`);
      }
      if (dMean > 0.005) {
        console.log(`\n  ⚠ the multiplicity cap LOOSENS: mean ${baseline.meanAlertsPerEvent} → ${report.meanAlertsPerEvent} (+${dMean}).`);
        console.log("     Name the extra alert in the commit and say why it is different evidence.");
      }
    }
    writeFileSync(BASELINE_PATH, JSON.stringify({
      meanAlertsPerEvent: report.meanAlertsPerEvent,
      maxAlertsOnOneEvent: report.maxAlertsOnOneEvent,
      detected: report.detected,
      alertsTotal: report.alertsTotal,
    }, null, 2) + "\n");
    console.log(`\n  baseline ${baseline ? "UPDATED" : "written"}: mean ${report.meanAlertsPerEvent}, worst ${report.maxAlertsOnOneEvent}, detected ${report.detected}`);
    return;
  }
  const worseMean = report.meanAlertsPerEvent > baseline.meanAlertsPerEvent + 0.005;
  const fewerDetected = report.detected < baseline.detected;
  console.log(`\n  baseline mean ${baseline.meanAlertsPerEvent} / detected ${baseline.detected}` +
    `   current mean ${report.meanAlertsPerEvent} / detected ${report.detected}`);
  if (fewerDetected) {
    console.log("  ❌ FEWER EVENTS DETECTED — a consolidation dropped coverage. Multiplicity");
    console.log("     must come down by removing DUPLICATE alerts, never by detecting less.");
    process.exit(1);
  }
  if (worseMean) {
    console.log("  ❌ ALERT MULTIPLICITY INCREASED — a rule change means one attack now");
    console.log("     raises more alerts to triage. Consolidate, or re-run with");
    console.log("     --update-baseline if the extra alert is genuinely different evidence.");
    process.exit(1);
  }
  console.log("  ✅ multiplicity did not increase and coverage did not drop.");
}

main().then(() => process.exit(0)).catch((e) => { console.error("crash:", e); process.exit(2); });

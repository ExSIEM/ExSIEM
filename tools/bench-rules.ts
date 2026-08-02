/**
 * Correlation-rule engine benchmark + prefilter soundness harness.
 *
 * THE GAP THIS FILLS: every other hot path in this repo is measured and pinned —
 * parsers (tools/bench-parsers.mjs), the COPY writer (tests/ingestion-load.bench.ts),
 * the cross-tier query path (tools/bench-cross-tier.ts), the cluster
 * (tools/bench-cluster.ts), worker affinity (tools/bench-affinity.mjs). The
 * correlation engine was NOT. It evaluates ~1,800 rules against EVERY event on
 * the flush path, which makes it the largest per-event CPU consumer after
 * parsing, and its central optimisation — the literal prefilter — had no number
 * attached to it anywhere. "It's faster" was an assertion, not a measurement.
 *
 * It reports two things, and the second matters more than the first:
 *
 *   1. THROUGHPUT — events/sec and per-event latency for the prefilter path vs
 *      the full scan, plus the candidate-reduction factor (how many of the ~1,800
 *      rules the prefilter actually has to evaluate). That is the number that
 *      says whether further optimisation (SIMD multi-pattern matching, moving the
 *      stage to Go) is worth anything, or whether the prefilter already took the
 *      win and the effort belongs elsewhere.
 *
 *   2. SOUNDNESS — for EVERY event, the prefilter's match set must equal the
 *      full scan's match set. The prefilter exists to skip rules that provably
 *      cannot match; if it ever skips one that WOULD have matched, that is a
 *      silent detection blackout — the worst failure this product can have, and
 *      one that no throughput number would reveal. A speed benchmark that does
 *      not check this is measuring how fast the engine can be wrong. Any
 *      divergence fails the run with a non-zero exit.
 *
 * Throughput is REPORTED, never asserted (hardware-dependent, would flake in CI).
 * Soundness IS asserted, because it is a property of the code.
 *
 * Requires DATABASE_URL with seeded correlation rules. Run:
 *   DATABASE_URL=postgres://…  npx tsx tools/bench-rules.ts [events]
 *
 * #StumpIndustriesLLC;)
 */

import { randomBytes } from "crypto";

// This project is ESM ("type": "module"), so `require` is not defined here.
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const EVENTS = parseInt(process.argv[2] ?? "20000", 10);

const now = () => Number(process.hrtime.bigint()) / 1e6; // ms, monotonic
const pct = (sorted: number[], p: number) =>
  sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))] : 0;

/**
 * A deliberately MIXED corpus. A benchmark built only from lines that match
 * nothing would flatter the prefilter (it skips everything); one built only from
 * lines that match would flatter the full scan. Real traffic is mostly noise with
 * a minority of security-relevant events, so the mix is weighted that way and the
 * matched/unmatched split is reported alongside the timings.
 */
function makeEvent(i: number): any {
  const ip = `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
  const ext = `203.0.113.${i & 255}`;
  const shapes = [
    { source: "linux_secure", level: "error", category: "authentication",
      message: `sshd[${1000 + (i % 5000)}]: Failed password for invalid user admin from ${ext} port 22 ssh2`,
      sourceIp: ext, user: "admin", action: "login_failure" },
    { source: "asa", level: "warn", category: "firewall",
      message: `%ASA-4-106023: Deny tcp src outside:${ext}/44321 dst inside:${ip}/443 by access-group "outside_access_in"`,
      sourceIp: ext, destinationIp: ip, port: 443, protocol: "tcp", action: "denied" },
    { source: "nginx", level: "info", category: "web",
      message: `${ip} - - [01/Aug/2026:12:00:00 +0000] "GET /health HTTP/1.1" 200 612 "-" "kube-probe/1.29"`,
      sourceIp: ip, port: 443, protocol: "tcp", action: "allowed" },
    { source: "named", level: "info", category: "dns",
      message: `client @0x7f ${ip}#54321 (telemetry.example.com): query: telemetry.example.com IN A + (10.0.0.53)`,
      sourceIp: ip },
    { source: "windows", level: "info", category: "authentication",
      message: `An account was successfully logged on. EventID 4624 Logon Type 3 Account Name: svc_backup`,
      user: "svc_backup", action: "login_success" },
    { source: "app", level: "info", category: "application",
      message: `heartbeat ok queue_depth=${i % 40} latency_ms=${i % 25}`, sourceIp: ip },
  ];
  const s = shapes[i % shapes.length];
  return { id: `bench-${i}`, tenantId: "bench-tenant", timestamp: new Date(), rawPayload: {}, ...s };
}

async function main(): Promise<void> {
  if (!process.env.DATABASE_URL) {
    console.log("⚠️  DATABASE_URL not set — skipping rule benchmark.");
    return;
  }

  const rp = await import("../server/realtimePipeline");
  const os = await import("os");

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  ExSIEM correlation-rule engine benchmark + prefilter soundness");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  host cores : ${os.cpus().length}`);

  const loaded = await rp.ensureRulesLoaded(60_000);
  if (!loaded) { console.log("  ❌ rules did not load — is the DB seeded?"); process.exit(1); }

  const events = Array.from({ length: EVENTS }, (_, i) => makeEvent(i));

  // Warm the JIT on both paths so neither is charged for compilation. Without
  // this the first-measured path absorbs the optimiser's cost and looks slower.
  for (let i = 0; i < Math.min(2000, EVENTS); i++) {
    rp._prefilterMatchIds(events[i]);
    rp._fullScanMatchIds(events[i]);
  }

  // ── Soundness FIRST: a fast wrong engine is worthless ──────────────────────
  let divergences = 0;
  const examples: string[] = [];
  let totalCandidates = 0, totalMatches = 0, eventsWithMatch = 0;
  for (const ev of events) {
    const cand = rp._prefilterCandidateIds(ev);
    const pre = rp._prefilterMatchIds(ev);
    const full = rp._fullScanMatchIds(ev);
    totalCandidates += cand.size;
    totalMatches += full.size;
    if (full.size > 0) eventsWithMatch++;
    if (pre.size !== full.size || [...full].some((id) => !pre.has(id))) {
      divergences++;
      if (examples.length < 3) {
        const missed = [...full].filter((id) => !pre.has(id));
        examples.push(`${ev.source}/${ev.category}: prefilter missed rule(s) ${missed.slice(0, 3).join(", ")}`);
      }
    }
  }

  // ── Throughput ────────────────────────────────────────────────────────────
  const timeOne = (fn: (e: any) => Set<string>) => {
    const lat: number[] = [];
    const t0 = now();
    for (const ev of events) { const s = now(); fn(ev); lat.push(now() - s); }
    const wall = now() - t0;
    lat.sort((a, b) => a - b);
    return { wall, eps: Math.round(EVENTS / (wall / 1000)), lat };
  };
  const pre = timeOne(rp._prefilterMatchIds);
  const full = timeOne(rp._fullScanMatchIds);

  const ruleCount = rp._fullScanRuleCount();
  const alwaysCount = rp._alwaysEvaluateCount();
  const avgCand = totalCandidates / EVENTS;

  console.log(`  rules loaded        : ${ruleCount || "(n/a)"}`);
  console.log(`  events              : ${EVENTS.toLocaleString()}   (${eventsWithMatch} matched at least one rule, ${totalMatches} total matches)`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log(`  PREFILTER  ${pre.eps.toLocaleString().padStart(9)} ev/s   p50 ${pct(pre.lat,0.5).toFixed(3)} ms  p95 ${pct(pre.lat,0.95).toFixed(3)} ms  p99 ${pct(pre.lat,0.99).toFixed(3)} ms`);
  console.log(`  FULL SCAN  ${full.eps.toLocaleString().padStart(9)} ev/s   p50 ${pct(full.lat,0.5).toFixed(3)} ms  p95 ${pct(full.lat,0.95).toFixed(3)} ms  p99 ${pct(full.lat,0.99).toFixed(3)} ms`);
  console.log("───────────────────────────────────────────────────────────────");
  const speedup = full.wall > 0 ? pre.wall > 0 ? (full.wall / pre.wall) : Infinity : 0;
  console.log(`  SPEEDUP             : ${speedup.toFixed(1)}x`);
  if (ruleCount) {
    console.log(`  rules evaluated/event: ${avgCand.toFixed(1)} of ${ruleCount}  (${((avgCand / ruleCount) * 100).toFixed(2)}% — the prefilter skips the rest)`);
    // Split the candidate count into the part the prefilter CHOSE (a literal in
    // this event matched) and the part it CANNOT avoid. The second is the floor:
    // rules with no sound required literal run against every event forever, so
    // if it dominates, further engine work is wasted and the fix is to rewrite
    // those rules with an extractable literal.
    const chosen = Math.max(0, avgCand - alwaysCount);
    const floorPct = avgCand > 0 ? (alwaysCount / avgCand) * 100 : 0;
    console.log(`    ├─ literal-matched  : ${chosen.toFixed(1)}  (event-specific — this is the prefilter working)`);
    console.log(`    └─ always-evaluate  : ${alwaysCount}  (${floorPct.toFixed(1)}% of the candidate set — no sound literal, runs on EVERY event)`);
    if (floorPct >= 50) {
      console.log(`  ⓘ  The floor dominates. Engine-side optimisation (SIMD/Hyperscan, porting the`);
      console.log(`     stage to Go) cannot beat it — those ${alwaysCount} rules are evaluated whatever`);
      console.log(`     the event says. The win is CONTENT-side: give them an extractable literal.`);
    }
  }
  console.log("───────────────────────────────────────────────────────────────");

  if (divergences > 0) {
    console.log(`  ❌ SOUNDNESS VIOLATED — the prefilter skipped a rule that WOULD have matched,`);
    console.log(`     on ${divergences}/${EVENTS} events. This is a silent detection blackout:`);
    console.log(`     the engine is fast because it is not looking.`);
    for (const e of examples) console.log(`       · ${e}`);
    process.exit(1);
  }
  console.log(`  ✅ SOUND — prefilter match set == full-scan match set on all ${EVENTS.toLocaleString()} events.`);
  console.log(`     (throughput is recorded, never asserted — it is hardware-dependent)\n`);
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });

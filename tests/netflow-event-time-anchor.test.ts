/**
 * NetFlow windowed detectors (port-scan, beaconing) must anchor on the flow's
 * OWN event/record time, not Date.now() arrival time (backlog item #204).
 *
 * The old code keyed both detectors on Date.now() at processing:
 *  - a replayed/backfilled/delayed flow batch collapsed into one wall-clock
 *    instant, fabricating a port-scan "burst" out of flows that were minutes or
 *    days apart in event time (and near-0ms regular "beacon" intervals);
 *  - with no event-time floor, ancient replayed flows polluted live windows;
 *  - genuine event-time cadence inside a delayed batch was masked.
 *
 * The fix mirrors realtimePipeline.ts fireIfThresholdMet's evtAnchorMs
 * convention: anchor on the record's event time (flowEndAt/flowStartAt) with an
 * invalid→arrival-time fallback, plus per-detector event-time floors
 * (SCAN_WINDOW_MS for port-scan, BEACON_MAX_AGE_MS for beaconing) and a
 * far-future clamp so a hostile stamp can't wedge a window anchor.
 *
 * DB-free (the pool is created but never queried). Trackers are module-level, so
 * each case uses its own src IP. Usage: npx tsx tests/netflow-event-time-anchor.test.ts
 */
process.env.DATABASE_URL ||= "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
process.env.SESSION_SECRET ||= "x".repeat(48);

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const { computeThreatScore, SCAN_WINDOW_MS, BEACON_MAX_AGE_MS } =
  await import("../server/netflowCollector.ts");

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const NOW = 1_800_000_000_000; // fixed injected wall clock
const DAY = 86_400_000;

function flow(srcIp: string, dstPort: number, eventTimeMs?: number, dstIp = "198.51.100.9") {
  return {
    srcIp, dstIp, srcPort: 50_000, dstPort,
    protocol: 6, bytes: 512, packets: 4, durationMs: 100, tcpFlags: 0x18,
    eventTimeMs,
  };
}

console.log("\n=== replayed ANCIENT port burst must not tag port-scan (event-time floor) ===");
{
  // 20 distinct dst ports, all with event times 2 days in the past, arriving now
  // in one burst. Old arrival-keyed code counted all 20 in the live 60s window.
  const tagsSeen = new Set<string>();
  for (let i = 0; i < 20; i++) {
    const { tags } = computeThreatScore(flow("10.99.0.1", 20_000 + i, NOW - 2 * DAY + i * 1000), NOW);
    tags.forEach((t: string) => tagsSeen.add(t));
  }
  ok(!tagsSeen.has("port-scan"), "2-day-old replayed 20-port burst does not tag port-scan");
  ok(!tagsSeen.has("horizontal-scan"), "…nor horizontal-scan");
}

console.log("\n=== genuine LIVE port scan still fires ===");
{
  let fired = false;
  for (let i = 0; i < 16; i++) {
    const { tags } = computeThreatScore(flow("10.99.0.2", 21_000 + i, NOW - 16_000 + i * 1000), NOW);
    if (tags.includes("port-scan")) fired = true;
  }
  ok(fired, "16 distinct ports inside the live 60s event-time window tag port-scan");
}

console.log("\n=== slow scan replayed as one burst is not compressed into a fake burst ===");
{
  // 20 ports spread over ~380s of EVENT time, delivered in a single arrival burst.
  // Old code: one wall-clock window holds all 20 → false port-scan. New code: the
  // event-time floor + event-time window keep at most the last 60s of ports (~4).
  const tagsSeen = new Set<string>();
  for (let i = 0; i < 20; i++) {
    const { tags } = computeThreatScore(flow("10.99.0.3", 22_000 + i, NOW - 380_000 + i * 20_000), NOW);
    tags.forEach((t: string) => tagsSeen.add(t));
  }
  ok(!tagsSeen.has("port-scan"), "a 6-minute-slow scan delivered in one batch is not tagged as a 60s burst");
}

console.log("\n=== missing/invalid event time falls back to arrival time (no regression) ===");
{
  let fired = false;
  for (let i = 0; i < 16; i++) {
    const { tags } = computeThreatScore(flow("10.99.0.4", 23_000 + i, undefined), NOW);
    if (tags.includes("port-scan")) fired = true;
  }
  ok(fired, "flows without a record timestamp still bucket by arrival and tag port-scan");
  const r = computeThreatScore(flow("10.99.0.5", 24_000, NaN), NOW);
  ok(Array.isArray(r.tags), "NaN event time is tolerated (falls back to now, no throw)");
}

console.log("\n=== far-future stamp cannot wedge the scan window open ===");
{
  // A hostile far-future stamp used to be able to pin windowStart ahead of the
  // clock so the window never rolled and a legit slow source accumulated ports
  // forever. With the clamp, windows keep rolling in event time.
  const tagsSeen = new Set<string>();
  const { tags: t0 } = computeThreatScore(flow("10.99.0.6", 25_000, NOW + 10 * DAY), NOW);
  t0.forEach((t: string) => tagsSeen.add(t));
  for (let i = 1; i <= 20; i++) {
    const wall = NOW + i * 20_000; // clock advances with the (legit, slow) flows
    const { tags } = computeThreatScore(flow("10.99.0.6", 25_000 + i, wall), wall);
    tags.forEach((t: string) => tagsSeen.add(t));
  }
  ok(!tagsSeen.has("port-scan"), "after a far-future stamp, a slow legit source (1 port / 20s) is never tagged port-scan");
}

console.log("\n=== replayed ANCIENT regular flows must not tag beaconing (event-time floor) ===");
{
  const tagsSeen = new Set<string>();
  for (let i = 0; i < 8; i++) {
    // Perfectly regular 30s cadence — but 2 days old. Must be ignored by the
    // live tracker entirely (older than BEACON_MAX_AGE_MS).
    const { tags } = computeThreatScore(flow("10.99.0.7", 443, NOW - 2 * DAY + i * 30_000), NOW);
    tags.forEach((t: string) => tagsSeen.add(t));
  }
  ok(!tagsSeen.has("beaconing"), "2-day-old replayed regular flows do not tag beaconing in the current window");
}

console.log("\n=== genuine event-time beacon delivered in ONE arrival burst still fires ===");
{
  // Six callbacks exactly 60s apart in EVENT time, all flushed to the collector
  // at the same wall-clock instant (batched export / ingestion lag). The old
  // arrival-keyed code saw ~0ms intervals (mean 0 → cv forced to 1) and MISSED it.
  let fired = false;
  for (let i = 0; i < 6; i++) {
    const { tags } = computeThreatScore(flow("10.99.0.8", 443, NOW - 300_000 + i * 60_000), NOW);
    if (tags.includes("beaconing")) fired = true;
  }
  ok(fired, "a regular 60s event-time cadence tags beaconing even when the batch arrives all at once");
}

console.log("\n=== irregular event times do not tag beaconing ===");
{
  const offs = [0, 7_000, 51_000, 65_000, 190_000, 213_000];
  let fired = false;
  for (const off of offs) {
    const { tags } = computeThreatScore(flow("10.99.0.9", 443, NOW - 300_000 + off), NOW);
    if (tags.includes("beaconing")) fired = true;
  }
  ok(!fired, "irregular event-time intervals (high cv) do not tag beaconing");
}

console.log("\n=== source invariants: the collector matches (fails if the fix is reverted) ===");
{
  const src = read("server/netflowCollector.ts");
  ok(typeof SCAN_WINDOW_MS === "number" && SCAN_WINDOW_MS === 60_000
    && typeof BEACON_MAX_AGE_MS === "number" && BEACON_MAX_AGE_MS === 3_600_000,
    "detector window constants are exported (60s scan window, 1h beacon history)");
  // evtAnchorMs convention (mirrors realtimePipeline.fireIfThresholdMet): event
  // time when valid, arrival-time fallback, far-future clamp.
  ok(/const evtAnchorMs = \(typeof rawEvt === "number" && Number\.isFinite\(rawEvt\) && rawEvt > 0\)\s*\n\s*\? Math\.min\(rawEvt, now \+ MAX_FUTURE_SKEW_MS\)\s*\n\s*: now;/.test(src),
    "detectors anchor on the flow's own event time with invalid→now fallback and a future clamp");
  // Event-time floors gate BOTH detectors.
  ok(/if \(evtAnchorMs >= now - SCAN_WINDOW_MS\) \{/.test(src),
    "port-scan tracker is gated by the SCAN_WINDOW_MS event-time floor");
  ok(/if \(evtAnchorMs >= now - BEACON_MAX_AGE_MS\) \{/.test(src),
    "beacon tracker is gated by the BEACON_MAX_AGE_MS event-time floor");
  // Windows/intervals are built from the anchor, never from arrival Date.now().
  ok(/evtAnchorMs - tracker\.windowStart > SCAN_WINDOW_MS/.test(src)
    && /windowStart: evtAnchorMs/.test(src),
    "the port-scan window rolls in event time (windowStart = evtAnchorMs)");
  ok(/beacon\.times\.push\(evtAnchorMs\);/.test(src)
    && !/beacon\.times\.push\(Date\.now\(\)\)/.test(src),
    "beacon inter-connection times are event time (not Date.now() arrival)");
  // persistFlow feeds the record's own time (end, then start) into the scorer.
  ok(/const eventTimeMs = \(Number\.isFinite\(endMs\) && endMs > 0\) \? endMs\s*\n\s*: \(Number\.isFinite\(startMs\) && startMs > 0\) \? startMs\s*\n\s*: undefined;/.test(src),
    "persistFlow derives eventTimeMs from flowEndAt/flowStartAt (undefined → arrival fallback)");
}

console.log(`\n=== netflow-event-time-anchor: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ NetFlow port-scan/beaconing detectors bucket by event time with a floor; replays cannot fake or mask detections.");
process.exit(0);

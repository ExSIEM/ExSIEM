/**
 * Parser health tracking + drift detection — behavioral contract.
 *
 *   1. recordParse tallies per-source parser distribution + fallback share
 *   2. getParserHealthStats ranks worst parse health first
 *   3. window roll stashes the previous window for drift comparison
 *   4. fallback-spike drift: healthy window → ≥30% fallback window ⇒ finding
 *   5. dominant-change drift: fortinet-dominant → cef-dominant ⇒ finding
 *   6. raw↔kv-generic dominant swaps are NOT drift (fallback noise)
 *   7. drift findings are deduped within the cooldown
 *   8. the source map is bounded with eviction
 *   9. field-loss drift: same parser, no fallback, and a core field that was on
 *      most lines is on almost none ⇒ finding, naming the field
 *
 * Pure module test (no DB). Run: npx tsx tests/parser-health.test.ts
 */
process.env.PARSER_HEALTH_WINDOW_MS = "50";   // fast window rolls for the test
process.env.PARSER_HEALTH_MIN_EVENTS = "10";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅ " + m); } else { failed++; console.log("  ❌ " + m); } };
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

async function main() {
  const { recordParse, getParserHealthStats, sweepParserDrift, _resetParserHealthForTest } =
    await import("../server/parserHealth");

  console.log("\n── 1/2. Tally + ranking ──");
  {
    _resetParserHealthForTest();
    for (let i = 0; i < 90; i++) recordParse("t1", "fw-good", "fortinet-fortigate");
    for (let i = 0; i < 10; i++) recordParse("t1", "fw-good", "raw");
    for (let i = 0; i < 50; i++) recordParse("t1", "fw-bad", "kv-generic");
    const stats = getParserHealthStats();
    ok(stats.sources === 2 && stats.recorded === 150, "two sources, 150 lines attributed");
    ok(stats.top[0].source === "fw-bad" && stats.top[0].fallbackPct === 100, "worst source (100% kv-generic) ranked first");
    const good = stats.top.find(s => s.source === "fw-good")!;
    ok(good.dominantParser === "fortinet-fortigate" && good.dominantSharePct === 90, "dominant parser + share correct");
    ok(good.fallbackPct === 10, "fallback share = raw fraction");
    ok(good.distribution["fortinet-fortigate"] === 90 && good.distribution["raw"] === 10, "full distribution exposed");
  }

  console.log("\n── 3/4. Window roll + fallback-spike drift ──");
  {
    _resetParserHealthForTest();
    for (let i = 0; i < 40; i++) recordParse("t1", "fw-drift", "fortinet-fortigate"); // healthy window
    await sleep(80); // let the 50ms window expire
    // Next record rolls the window (stashing prev), then the new window goes 60% fallback
    for (let i = 0; i < 12; i++) recordParse("t1", "fw-drift", "raw");
    for (let i = 0; i < 8; i++) recordParse("t1", "fw-drift", "fortinet-fortigate");
    const stats = getParserHealthStats();
    const row = stats.top.find(s => s.source === "fw-drift")!;
    ok(stats.windowRolls >= 1, "window rolled");
    ok(row.drift === "fallback-spike", "fallback-spike drift classified (0% → 60% fallback)");
    const findings = sweepParserDrift();
    ok(findings.length === 1 && findings[0].kind === "fallback-spike" && findings[0].source === "fw-drift",
      "sweep returns the fallback-spike finding");
    ok(findings[0].detail.includes("60.0%"), "finding carries the measured fallback share");
  }

  console.log("\n── 5. Dominant-parser change drift ──");
  {
    _resetParserHealthForTest();
    for (let i = 0; i < 40; i++) recordParse("t2", "fw-swap", "fortinet-fortigate");
    await sleep(80);
    for (let i = 0; i < 40; i++) recordParse("t2", "fw-swap", "cef");
    const findings = sweepParserDrift();
    ok(findings.length === 1 && findings[0].kind === "dominant-change", "dominant-change finding raised");
    ok(findings[0].detail.includes("fortinet-fortigate") && findings[0].detail.includes("cef"), "finding names both parsers");
  }

  console.log("\n── 6. Fallback↔fallback swap is NOT drift ──");
  {
    _resetParserHealthForTest();
    for (let i = 0; i < 40; i++) recordParse("t3", "noisy", "raw");
    await sleep(80);
    for (let i = 0; i < 40; i++) recordParse("t3", "noisy", "kv-generic");
    const findings = sweepParserDrift();
    ok(findings.length === 0, "raw → kv-generic dominant swap produces no drift finding");
  }

  console.log("\n── 7. Drift dedup within cooldown ──");
  {
    _resetParserHealthForTest();
    for (let i = 0; i < 40; i++) recordParse("t4", "fw-dup", "fortinet-fortigate");
    await sleep(80);
    for (let i = 0; i < 40; i++) recordParse("t4", "fw-dup", "raw");
    const first = sweepParserDrift();
    const second = sweepParserDrift();
    ok(first.length === 1 && second.length === 0, "second sweep within cooldown returns nothing");
  }

  console.log("\n── 8. Bounded map with eviction ──");
  {
    _resetParserHealthForTest();
    for (let i = 0; i < 10_100; i++) recordParse("t5", "src-" + i, "json");
    const stats = getParserHealthStats();
    ok(stats.sources <= 10_000, `source map bounded (${stats.sources} ≤ 10000)`);
    ok(stats.evictions >= 100, "evictions counted");
  }

  console.log("\n── 9. field-loss drift: the parser still matches and a field stops being extracted ──");
  {
    // The failure the other two kinds cannot see: after a firmware update the
    // same parser claims every line, nothing falls back — and `user` is no
    // longer lifted out of them.
    const { coreFieldMask } = await import("../server/parserHealth");
    _resetParserHealthForTest();
    const full = coreFieldMask({ sourceIp: "45.83.64.77", user: "alice", action: "deny" });
    const noUser = coreFieldMask({ sourceIp: "45.83.64.77", user: "", action: "deny" });
    ok(full !== noUser && coreFieldMask(null) === 0, "an empty value is not an extracted field");
    for (let i = 0; i < 40; i++) recordParse("t-fl", "fw-loss", "fortinet-fortigate", undefined, full);
    for (let i = 0; i < 40; i++) recordParse("t-fl", "fw-steady", "fortinet-fortigate", undefined, full);
    for (let i = 0; i < 40; i++) recordParse("t-fl", "fw-never", "fortinet-fortigate", undefined, noUser);
    await sleep(70);
    for (let i = 0; i < 40; i++) recordParse("t-fl", "fw-loss", "fortinet-fortigate", undefined, i < 2 ? full : noUser);
    for (let i = 0; i < 40; i++) recordParse("t-fl", "fw-steady", "fortinet-fortigate", undefined, full);
    for (let i = 0; i < 40; i++) recordParse("t-fl", "fw-never", "fortinet-fortigate", undefined, noUser);
    const findings = sweepParserDrift();
    const f = findings.find((x: any) => x.source === "fw-loss");
    ok(findings.length === 1 && f?.kind === "field-loss", `only the source that lost a field is reported, as field-loss  [${findings.map((x: any) => `${x.source}:${x.kind}`).join(", ")}]`);
    ok(/"user" was extracted from 100% .* and from 5%/.test(f?.detail ?? ""), `it names the field and both shares  [${(f?.detail ?? "").slice(0, 90)}…]`);
    ok(!/"sourceIp"|"action"/.test(f?.detail ?? ""), "fields that are still extracted are not named");
    ok(getParserHealthStats().top.find((r: any) => r.source === "fw-loss")?.drift === "field-loss", "the source's health row carries it");
    ok(sweepParserDrift().length === 0, "it is reported once per cooldown");
  }

  console.log("\n═══════════════════════════════════════════");
  console.log(`  parser-health: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════");
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });

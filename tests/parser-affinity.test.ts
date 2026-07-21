/**
 * Per-source sticky parser cache (parser affinity) — behavioral contract.
 *
 * parseLogLine(line, tenantId?, sourceKey?) remembers, per opaque sourceKey, the
 * top-level parser that last claimed a line from that source and tries it first
 * on the next line — AFTER the structural gates (custom hook/JSON/CEF/LEEF/
 * syslog), BEFORE the ~900 vendor gates. The contract under test:
 *
 *   1. a warm hit returns a result identical to cold dispatch
 *   2. a format switch to a structural format always wins over the memo
 *   3. a memo miss falls through to the full chain — identical result, self-heals
 *   4. the memo is bounded (_AFFINITY_MAX) with eviction
 *   5. syslog-envelope recursion never memoizes the INNER vendor parser
 *   6. PARSER_AFFINITY=off makes sourceKey completely inert
 *   7. the sampled verifier detects a greedy memoized parser (kv-generic
 *      shadowing Fortinet) and self-heals via divergence + re-record
 *
 * Pure parser test (no DB). Run: npx tsx tests/parser-affinity.test.ts
 * Tests 6–7 re-invoke this file as a subprocess with env overrides.
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { spawnSync } from "child_process";
import { fileURLToPath } from "url";
import { parseLogLine, getParserAffinityStats } from "../server/logParsers";

const SEP = String.fromCharCode(0);
const THIS_FILE = fileURLToPath(import.meta.url);

let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅ " + m); } else { failed++; console.log("  ❌ " + m); } };

// Compare two parse results ignoring the ingest-time timestamp.
const sameResult = (a: any, b: any) =>
  JSON.stringify({ ...a, timestamp: 0 }) === JSON.stringify({ ...b, timestamp: 0 });

const FORTINET = 'date=2026-07-21 time=14:01:02 devname="FGT-EDGE" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.1.1.50 dstip=8.8.8.8 srcport=51000 dstport=443 action="accept" policyid=42';
const LEEF = 'LEEF:2.0|PaloAlto|PA-5220|10.2|allow|devTime=Jul 21 2026 14:01:02|src=10.9.9.9|dst=1.2.3.4|srcPort=1111|dstPort=443|proto=tcp';
const JSON_LINE = '{"event":"login","user":"bob","src_ip":"10.0.0.1","result":"failure"}';
const NGINX = '192.168.1.10 - - [21/Jul/2026:14:01:02 +0000] "GET /admin HTTP/1.1" 403 154 "-" "curl/8.0"';
// Generic kv with no vendor keywords — falls to the kv-generic fallback.
const KV_PLAIN = 'sess=8842 src=172.16.4.9 dst=172.16.9.1 port=8443 action=deny reason=policy-check state=closed';

// ── Child modes (tests 6–7 run in a subprocess with env overrides) ──────────
if (process.env.AFF_TEST_CHILD === "off") {
  // PARSER_AFFINITY=off: sourceKey must be completely inert.
  const stats0 = getParserAffinityStats();
  if (stats0.enabled !== false) { console.error("child-off: expected enabled=false"); process.exit(1); }
  const key = ["10.7.7.7", "fw-off", ""].join(SEP);
  const cold = parseLogLine(FORTINET);
  parseLogLine(FORTINET, undefined, key);
  const warm = parseLogLine(FORTINET, undefined, key);
  const stats = getParserAffinityStats();
  const inert = stats.size === 0 && stats.hits === 0 && stats.misses === 0;
  if (!inert) { console.error("child-off: memo was consulted/populated while disabled: " + JSON.stringify(stats)); process.exit(1); }
  if (!sameResult(cold, warm)) { console.error("child-off: results diverged while disabled"); process.exit(1); }
  process.exit(0);
}
if (process.env.AFF_TEST_CHILD === "verify") {
  // PARSER_AFFINITY_VERIFY_N=2: a greedy memoized parser (kv-generic claims
  // Fortinet lines too — they ARE kv lines) must be caught by the sampled
  // verifier: divergence counted, memo re-records the true winner.
  const key = ["10.8.8.8", "fw-verify", ""].join(SEP);
  const kvFirst = parseLogLine(KV_PLAIN, undefined, key); // cold → records kv-generic
  if (kvFirst.parserUsed !== "kv-generic") { console.error("child-verify: seed line should be kv-generic, got " + kvFirst.parserUsed); process.exit(1); }
  const h1 = parseLogLine(FORTINET, undefined, key); // consult #1 (hits=1, odd) → kv fn claims it (the greedy-shadow case)
  const h2 = parseLogLine(FORTINET, undefined, key); // consult #2 (hits=2, even) → verify: full chain wins with fortinet → divergence + re-record
  const h3 = parseLogLine(FORTINET, undefined, key); // consult #3 → memo now holds fortinet → correct hit
  const stats = getParserAffinityStats();
  if (h1.parserUsed !== "kv-generic") { console.error("child-verify: expected consult#1 to hit the greedy kv memo, got " + h1.parserUsed); process.exit(1); }
  if (h2.parserUsed !== "fortinet-fortigate") { console.error("child-verify: verify pass should return the full-chain winner, got " + h2.parserUsed); process.exit(1); }
  if (stats.divergences < 1) { console.error("child-verify: expected divergences >= 1, got " + JSON.stringify(stats)); process.exit(1); }
  if (h3.parserUsed !== "fortinet-fortigate") { console.error("child-verify: memo did not self-heal to fortinet, got " + h3.parserUsed); process.exit(1); }
  process.exit(0);
}

function runChild(mode: string, env: Record<string, string>): { status: number | null; out: string } {
  const r = spawnSync("npx", ["tsx", THIS_FILE], {
    env: { ...process.env, AFF_TEST_CHILD: mode, ...env },
    encoding: "utf8",
    timeout: 120_000,
  });
  return { status: r.status, out: (r.stdout || "") + (r.stderr || "") };
}

function main() {
  console.log("\n── 1. Warm hit is byte-identical to cold dispatch ──");
  {
    const key = ["10.1.1.1", "FGT-EDGE", ""].join(SEP);
    const cold = parseLogLine(FORTINET);
    const before = getParserAffinityStats().hits;
    parseLogLine(FORTINET, undefined, key);          // records
    const warm = parseLogLine(FORTINET, undefined, key); // hit
    ok(cold.parserUsed === "fortinet-fortigate", "seed line parses as fortinet-fortigate cold");
    ok(warm.parserUsed === "fortinet-fortigate", "warm parse keeps the same parser");
    ok(sameResult(cold, warm), "warm result deep-equals cold result (timestamp aside)");
    ok(getParserAffinityStats().hits === before + 1, "hit counter incremented exactly once");
  }

  console.log("\n── 2. Format switch: structural gates always precede the memo ──");
  {
    const key = ["10.2.2.2", "switchy", ""].join(SEP);
    parseLogLine(FORTINET, undefined, key);
    parseLogLine(FORTINET, undefined, key); // memo now hot with fortinet
    const j = parseLogLine(JSON_LINE, undefined, key);
    ok(j.parserUsed === "json", "JSON line from a fortinet-memoized source parses as json");
    const l = parseLogLine(LEEF, undefined, key);
    ok(l.parserUsed === "leef", "LEEF line from the same source parses as leef");
    const lCold = parseLogLine(LEEF);
    ok(sameResult(l, lCold), "LEEF result identical to cold dispatch");
  }

  console.log("\n── 3. Memo miss: identical result, self-heals to the new winner ──");
  {
    const key = ["10.3.3.3", "misser", ""].join(SEP);
    parseLogLine(FORTINET, undefined, key);
    parseLogLine(FORTINET, undefined, key); // hot with fortinet
    const missesBefore = getParserAffinityStats().misses;
    const cold = parseLogLine(NGINX);
    const warm = parseLogLine(NGINX, undefined, key); // fortinet fn can't parse nginx → miss → full chain
    ok(sameResult(cold, warm), "miss result identical to cold dispatch");
    ok(getParserAffinityStats().misses === missesBefore + 1, "miss counter incremented");
    const again = parseLogLine(NGINX, undefined, key); // re-recorded as webaccess → hit
    ok(again.parserUsed === warm.parserUsed, "memo re-recorded the new winner after the miss");
  }

  console.log("\n── 4. Bounded cache with eviction ──");
  {
    const before = getParserAffinityStats();
    const max = parseInt(process.env.PARSER_AFFINITY_MAX ?? "5000", 10) || 5000;
    for (let i = 0; i < max + 100; i++) {
      parseLogLine(JSON_LINE, undefined, "bound-key-" + i);
    }
    const after = getParserAffinityStats();
    ok(after.size <= max, `memo size (${after.size}) stays within the cap (${max})`);
    ok(after.evictions > before.evictions, "evictions counted when the cap is exceeded");
  }

  console.log("\n── 5. Syslog-envelope recursion never memoizes the inner vendor parser ──");
  {
    const key = ["10.5.5.5", "wrapped", ""].join(SEP);
    const sizeBefore = getParserAffinityStats().size;
    // 3164-wrapped Fortinet: the outer structural syslog gate recurses into the
    // inner payload (depth > 0) — nothing may be recorded for this key.
    const wrapped = "<134>Jul 21 14:01:02 fw01 " + FORTINET;
    const r = parseLogLine(wrapped, undefined, key);
    ok(r.parserUsed === "fortinet-fortigate", "wrapped line still resolves the inner vendor parser");
    ok(getParserAffinityStats().size === sizeBefore, "no memo entry recorded from the recursive inner parse");
    // A plain JSON line on the same key must be untouched by any inner-fn ghost.
    const j = parseLogLine(JSON_LINE, undefined, key);
    ok(j.parserUsed === "json", "next line on the same key parses structurally (no inner-fn hijack)");
  }

  console.log("\n── 6. PARSER_AFFINITY=off: sourceKey completely inert (subprocess) ──");
  {
    const r = runChild("off", { PARSER_AFFINITY: "off" });
    ok(r.status === 0, "off-mode child passed" + (r.status === 0 ? "" : " — output:\n" + r.out.slice(-800)));
  }

  console.log("\n── 7. Sampled verifier catches a greedy memoized parser (subprocess) ──");
  {
    const r = runChild("verify", { PARSER_AFFINITY_VERIFY_N: "2" });
    ok(r.status === 0, "verifier child passed (kv-generic shadow → divergence → self-heal)" + (r.status === 0 ? "" : " — output:\n" + r.out.slice(-800)));
  }

  console.log("\n═══════════════════════════════════════════");
  console.log(`  parser-affinity: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════");
  process.exit(failed > 0 ? 1 : 0);
}

main();

#!/usr/bin/env node
/**
 * Parser-affinity benchmark — measures the per-source sticky parser cache win.
 *
 * Compares parseLogLine cost WITHOUT a sourceKey (cold dispatch: full vendor
 * chain every line) vs WITH a constant sourceKey (warm: structural gates + one
 * memoized parser call). Steady-format sources are the norm in production, so
 * the warm number is what a real per-device stream pays after its first line.
 *
 * Usage:
 *   npx esbuild server/logParsers.ts --bundle --platform=node \
 *     --format=esm --outfile=/tmp/parsers-standalone.mjs
 *   node tools/bench-affinity.mjs
 */
import { parseLogLine, getParserAffinityStats } from '/tmp/parsers-standalone.mjs';

const ITERS = 10_000;
const WARMUP = 1_000;
const SEP = String.fromCharCode(0);

const cases = [
  {
    label: "early-chain vendor (Fortinet kv, gate #9 — expect ~no change)",
    line: 'date=2026-07-21 time=14:01:02 devname="FGT-EDGE" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.1.1.50 dstip=8.8.8.8 srcport=51000 dstport=443 action="accept" policyid=42',
  },
  {
    label: "late-chain vendor (HiddenLayer, gate #1042 of ~1169)",
    line: 'hiddenlayer sensor=hl-prod-2 severity=high msg="model threat detected: adversarial input attack on classifier" src=10.44.2.7 model=fraud-clf-v9',
  },
  {
    label: "keyword-less kv (kv-generic fallback — full-chain worst case)",
    line: 'sess=8842 src=172.16.4.9 dst=172.16.9.1 port=8443 action=deny reason=policy-check state=closed bytes=1042 dur=13',
  },
  {
    label: "ugly bare syslog app line (webaccess late gate)",
    line: '192.168.1.10 - - [21/Jul/2026:14:01:02 +0000] "GET /admin/config.php HTTP/1.1" 403 154 "-" "Mozilla/5.0"',
  },
  {
    label: "LEEF (structural early gate — expect ~no change)",
    line: 'LEEF:2.0|PaloAlto|PA-5220|10.2|allow|devTime=Jul 21 2026 14:01:02|src=10.9.9.9|dst=1.2.3.4|srcPort=1111|dstPort=443|proto=tcp',
  },
];

function bench(fn) {
  const t0 = process.hrtime.bigint();
  for (let i = 0; i < ITERS; i++) fn();
  const t1 = process.hrtime.bigint();
  return Number(t1 - t0) / 1000 / ITERS; // µs per call
}

console.log(`parser-affinity bench — ${ITERS} iters/case (${WARMUP} warmup)\n`);
console.log("case".padEnd(62) + "cold µs".padStart(10) + "warm µs".padStart(10) + "speedup".padStart(10));
console.log("─".repeat(92));

for (const [idx, c] of cases.entries()) {
  const key = ["10.0.0." + idx, "bench-host-" + idx, "app"].join(SEP);
  // Warmup both paths (JIT + memo record)
  for (let i = 0; i < WARMUP; i++) { parseLogLine(c.line); parseLogLine(c.line, undefined, key); }
  const cold = bench(() => parseLogLine(c.line));
  const warm = bench(() => parseLogLine(c.line, undefined, key));
  const speedup = cold / warm;
  console.log(
    c.label.padEnd(62) +
    cold.toFixed(1).padStart(10) +
    warm.toFixed(1).padStart(10) +
    (speedup.toFixed(1) + "x").padStart(10),
  );
}

const stats = getParserAffinityStats();
console.log("\naffinity stats:", JSON.stringify(stats));
if (!stats.enabled || stats.hits === 0) {
  console.error("BENCH INVALID: affinity memo never hit — check PARSER_AFFINITY / wiring");
  process.exit(1);
}
console.log("\nEPS/core equivalents: 1,000,000 / µs-per-call (single-threaded).");

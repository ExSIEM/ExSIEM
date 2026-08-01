/**
 * Parser dispatch throughput benchmark.
 *
 * The Node parser chain is TWO linear chains — ~2,741 vendor sites in
 * parseLogLineInternal and ~800 object-parser sites inside parseJSON. Before
 * the 3-gram dispatch prefilter, a line matching no vendor executed every gate:
 * measured 736 lines/sec (1.36 ms/line) for structured-but-unmatched text.
 *
 * Baseline (pre-prefilter) → after, same machine, best-of-3:
 *   corpus (claimed)          1,749 → ~2,800 lines/sec   (1.6x)
 *   deep-chain text (no match)  736 → ~1,570 lines/sec   (2.1x)
 *   deep-chain json (no match) 2,441 → ~3,100 lines/sec  (1.3x)
 *
 * Not a pass/fail gate — throughput is machine-dependent. It exists so a future
 * change that re-linearizes the dispatch is visible as a number rather than as
 * a support ticket.
 *
 * Run: node tests/parser-throughput.bench.mjs
 *
 * #StumpIndustriesLLC;)
 */
import fs from "fs";
const { parseLogLine } = await import("/tmp/parsers-standalone.mjs");
const corpus = [];
for (const f of fs.readdirSync("tests/fixtures/parser-corpus")) if (f.endsWith(".json"))
  corpus.push(...JSON.parse(fs.readFileSync(`tests/fixtures/parser-corpus/${f}`)));

function bench(name, lines, iters=3) {
  for (const l of lines.slice(0,200)) parseLogLine(l);           // warm
  let best = Infinity;
  for (let it=0; it<iters; it++) {
    const t0 = process.hrtime.bigint();
    for (const l of lines) parseLogLine(l);
    const ms = Number(process.hrtime.bigint()-t0)/1e6;
    best = Math.min(best, ms);
  }
  const eps = Math.round(lines.length/(best/1000));
  console.log(`${name.padEnd(34)} ${lines.length} lines  ${best.toFixed(1)}ms  ${eps.toLocaleString()} lines/sec  ${(best*1000/lines.length).toFixed(1)}µs/line`);
  return eps;
}
const claimed = corpus.map(e=>e.line);
// Deep-chain lines: structured enough to defeat the fast-path raw exit but
// matching no vendor (worst realistic case).
const deep = Array.from({length:2000},(_,i)=>
  `2026-08-01T10:00:00Z host${i%50} someapp[${i}]: connection state=ok id=${i} region=us-east detail="routine periodic status report number ${i}"`);
const jsonDeep = Array.from({length:2000},(_,i)=>
  JSON.stringify({ts:"2026-08-01T10:00:00Z",svc:`svc${i%20}`,note:"routine",seq:i,region:"us-east"}));
bench("corpus (claimed)", claimed);
bench("deep-chain text (no vendor match)", deep);
bench("deep-chain json (no vendor match)", jsonDeep);

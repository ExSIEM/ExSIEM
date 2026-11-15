/** ExSIEM — release regression test. */
/**
 * EVERY PARSER IN THE LIBRARY, DRIVEN DIRECTLY, AGAINST INPUT NOBODY DESIGNED
 * IT FOR.
 *
 * The parser corpus exercises 677 distinct parsers. The library implements
 * 3,915 (plus four helpers whose names begin with `parse`, excluded below), so
 * roughly five sixths of it had never been executed by any gate. Those parsers
 * cannot be tested for CORRECTNESS without a real vendor log for each, which
 * this repo deliberately refuses to invent — two open ledger entries exist
 * precisely because fixture-invented product markers are not evidence.
 *
 * But they can be tested for everything that does NOT need a vendor schema:
 * that a parser handed rubbish declines instead of throwing, that anything it
 * does return satisfies the NormalizedLog contract, that it does not claim a
 * blank line, and that it finishes in time proportional to the line.
 *
 * WHAT THIS FOUND, on first run: 3,915 parsers × 18 hostile inputs = 70,470
 * calls, ZERO throws and zero contract violations. The library is robust. The
 * only finding was performance, and it was one parser.
 *
 * `parseHAProxyLog` was quadratic. Its pattern opened `(\\S+):(\\d+)\\s+\\[([^\\]]+)\\]`
 * with every quantifier unbounded, so on a line without the shape `\\S+`
 * consumed a whole run, backtracked the length of it looking for `:<digits>`,
 * failed, and the engine repeated that from the next start position. Measured
 * against every other parser on one 14KB line: 44ms of the 113ms that all
 * 3,915 spend, 39% of the total, and the ONLY parser over 1ms — the median
 * parser takes 0.002ms. Driven alone it reached 1,915ms on a 32KB line.
 *
 * It was reachable in production, which is the part that made it worth a
 * round. `_MAX_PARSE_BYTES` truncates at 16384 and the long-run guard routes
 * any 2048-character run of non-whitespace to raw normalization — but a 14KB
 * line of 2000-character runs separated by single spaces passes both, and that
 * is a stack trace, a long SQL statement or a base64 blob with spaces, not an
 * exotic attack. Through the dispatcher such a line cost 133ms against 0.1ms
 * for a realistic record.
 *
 * (That figure was published as 374ms in 2.1393.0 and is corrected here. It
 * had been measured with the warm-up on a short line only, so the first
 * long-line parse paid for JIT compilation of the long-line path. Re-measured
 * against a worktree at the pre-fix commit, warming each shape, it is 133ms.)
 *
 * Bounding every quantifier to the format's own limits took the 32KB case from
 * 1,915ms to 12.2ms and made it LINEAR (0.7 / 1.4 / 2.9 / 5.6 / 12.2 ms as the
 * length doubles), with zero behaviour change: the whole 3,255-record corpus
 * normalizes byte-identically and the field census is unchanged.
 *
 * WHAT THIS DELIBERATELY DOES NOT CLAIM. On the same 14KB line the dispatcher
 * spends ~240ms while the sum of all 3,915 parsers is ~113ms, so the larger
 * share is in the dispatch and post-parse layer — the pre-parse scans,
 * `_isJsonDoc`, the detector pre-checks, the backfills, the IOC sweep — and not
 * in the parsers this file drives. That is measured and left alone; attributing
 * it needs its own round, and guessing at it here would be inventing a cause.
 *
 * Usage: npx tsx tests/every-parser-survives-a-hostile-line.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readdirSync, readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nevery parser survives a hostile line\n");

// ── The library, enumerated from source rather than from a list ───────────
// Four exports match `parse[A-Z]` and are NOT line parsers. Each is named with
// what it actually is, because excluding by shape instead would also excuse a
// real parser that returned the wrong type:
//   parseCsvLine          — a CSV field splitter, returns string[]
//   parseSeverityFromPRI  — a syslog PRI decoder, returns a severity
//   parseLogFile          — takes a whole file, returns an array
//   parseLogLine          — the DISPATCHER; it is contractually total and
//                           answers every line, blank ones included, with the
//                           generic fallback. Driving it here would assert the
//                           opposite of its job.
const NOT_LINE_PARSERS = new Set(["parseCsvLine", "parseSeverityFromPRI", "parseLogFile", "parseLogLine"]);

const parsers = new Map<string, { fn: Function; file: string }>();
{
  const dir = join(ROOT, "server", "parsers");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".ts")).sort()) {
    let m: any;
    try { m = await import(join(dir, f)); } catch (e: any) {
      ok(false, `0: ${f} imports (${String(e?.message).slice(0, 80)})`);
      continue;
    }
    for (const [k, v] of Object.entries(m)) {
      if (typeof v === "function" && /^parse[A-Z]/.test(k) && !NOT_LINE_PARSERS.has(k) && !parsers.has(k)) {
        parsers.set(k, { fn: v as Function, file: f });
      }
    }
  }
  let lp: any;
  try { lp = await import(join(ROOT, "server", "logParsers.ts")); } catch { lp = {}; }
  for (const [k, v] of Object.entries(lp)) {
    if (typeof v === "function" && /^parse[A-Z]/.test(k) && !NOT_LINE_PARSERS.has(k) && !parsers.has(k)) {
      parsers.set(k, { fn: v as Function, file: "logParsers.ts" });
    }
  }
}
ok(parsers.size >= 3500, `0: the library enumerates ${parsers.size} line parsers (floor 3500; was 3900 before 392 unreachable names were withdrawn on 2026-11-14)`);
// Every excluded name must still EXIST, or the exclusion is hiding a deletion.
{
  const src = readdirSync(join(ROOT, "server", "parsers")).filter((x) => x.endsWith(".ts"))
    .map((f) => readFileSync(join(ROOT, "server", "parsers", f), "utf8")).join("\n")
    + readFileSync(join(ROOT, "server", "logParsers.ts"), "utf8");
  for (const n of NOT_LINE_PARSERS) {
    ok(new RegExp(`function ${n}\\b`).test(src), `0: the excluded helper ${n} still exists in source`);
  }
}

// ── 1. Hostile input: decline or comply, never throw ──────────────────────
const HOSTILE: Array<[string, string]> = [
  ["empty", ""],
  ["blank", "   "],
  ["json-empty-obj", "{}"],
  ["json-empty-arr", "[]"],
  ["json-null", "null"],
  ["json-truncated", '{"a":'],
  ["proto-pollution", '{"__proto__":{"polluted":1},"constructor":{"x":1}}'],
  ["pipes", "||||||||||"],
  ["commas", ",,,,,,,,,,"],
  ["equals", "=========="],
  ["cef-prefix", "CEF:0|"],
  ["cef-partial", "CEF:0|v|p|1|sig|name|5|"],
  ["control-chars", "\u0000\u0001\u0002\u001b[31m"],
  ["unicode", "‮لا 😀 ﻿"],
  ["delimiter-soup", "|,=:;/\\\"'`[]{}()<>"],
  ["crlf", "line1\r\nline2\r\n"],
  ["only-quotes", '""""""""""'],
  ["negative-numbers", "port=-1 status=-500 bytes=-9999999999999999999"],
];
const PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
{
  const problems: string[] = [];
  let calls = 0, threw = 0;
  for (const [name, { fn, file }] of parsers) {
    for (const [label, input] of HOSTILE) {
      calls++;
      let r: any;
      try { r = (fn as any)(input); }
      catch (e: any) { threw++; if (problems.length < 12) problems.push(`${name} [${file}] THREW on ${label}: ${String(e?.message ?? e).slice(0, 70)}`); continue; }
      if (r === null || r === undefined) continue;            // declining is correct
      const bad = (why: string) => { if (problems.length < 12) problems.push(`${name} [${file}] on ${label}: ${why}`); };
      if (typeof r !== "object" || Array.isArray(r)) { bad(`returned ${Array.isArray(r) ? "an array" : typeof r}`); continue; }
      if (typeof r.source !== "string" || !r.source.trim()) bad(`source is ${JSON.stringify(r.source)}`);
      if (typeof r.message !== "string") bad(`message is ${typeof r.message}`);
      if (typeof r.rawLine !== "string") bad(`rawLine is ${typeof r.rawLine}`);
      if (r.fields !== undefined && (typeof r.fields !== "object" || r.fields === null || Array.isArray(r.fields))) bad(`fields is ${typeof r.fields}`);
      if (r.fields) for (const k of Object.keys(r.fields)) if (PROTO_KEYS.has(k)) bad(`fields carries the prototype key ${k}`);
      if (r.port !== undefined && !(typeof r.port === "number" && Number.isInteger(r.port) && r.port >= 0 && r.port <= 65535)) bad(`port is ${JSON.stringify(r.port)}`);
      for (const f of ["sourceIp", "destinationIp"] as const) {
        const v = (r as any)[f];
        if (v !== undefined && (typeof v !== "string" || !/^[0-9a-fA-F:.]+$/.test(v))) bad(`${f} is ${JSON.stringify(v)}`);
      }
      // A parser that claims a blank line hijacks the dispatcher for every
      // blank line in a feed; only parseLogLine may answer one, and it is not
      // in this set.
      if (label === "empty" || label === "blank") bad(`claims a blank line as ${r.source}`);
    }
  }
  ok(calls >= 3500 * HOSTILE.length - 100, `1: ${calls} hostile calls made`);
  ok(threw === 0, `1: no parser throws on hostile input (${threw} do)`);
  ok(problems.length === 0,
    `1: every result satisfies the NormalizedLog contract (${problems.length} violations)\n      ${problems.join("\n      ")}`);
}

// ── 2. No parser is superlinear in the line length ────────────────────────
// The budget is deliberately generous — the median parser takes 0.002ms on
// these lines and the worst survivor under 1ms — so this fails on a quadratic
// pattern and not on an unlucky machine.
const FILLERS: Array<[string, (n: number) => string]> = [
  ["plain", (n) => "A".repeat(n)],
  ["colons", (n) => "a:".repeat(n / 2)],
  ["commas", (n) => "a,".repeat(n / 2)],
  ["equals", (n) => "a=".repeat(n / 2)],
  ["quotes", (n) => 'a"'.repeat(n / 2)],
  ["brackets", (n) => "[a".repeat(n / 2)],
  ["spaced-runs", (n) => ("a".repeat(1000) + " ").repeat(Math.max(1, Math.floor(n / 1001)))],
];
const BUDGET_MS = 25;
{
  const time = (fn: Function, s: string): number => {
    const t0 = performance.now();
    try { (fn as any)(s); } catch { /* a throw is section 1's finding */ }
    return performance.now() - t0;
  };
  // Warm up once so the first parser measured is not paying for JIT.
  for (const { fn } of parsers.values()) time(fn, "warm up line with a few tokens");
  const over: Array<{ name: string; file: string; filler: string; ms: number }> = [];
  for (const [name, { fn, file }] of parsers) {
    for (const [label, make] of FILLERS) {
      const first = time(fn, make(8000));
      if (first <= BUDGET_MS) continue;
      // Re-measure before reporting: a single sample over budget is usually GC
      // or JIT, and reporting it would make this gate a flake. The first run of
      // this sweep flagged 12 parsers and 11 of them came back under 1ms.
      const again = Math.min(time(fn, make(8000)), time(fn, make(8000)));
      if (again > BUDGET_MS) over.push({ name, file, filler: label, ms: Math.round(again) });
    }
  }
  ok(over.length === 0,
    `2: no parser exceeds ${BUDGET_MS}ms on an 8,000-character line (${over.length} do)\n      ${over.map((o) => `${o.name} [${o.file}] ${o.ms}ms on ${o.filler}`).join("\n      ")}`);
}

// ── 3. parseHAProxyLog specifically: bounded, linear, unchanged ───────────
{
  const { parseHAProxyLog } = await import("../server/parsers/pack01-cef");
  const src = readFileSync(join(ROOT, "server", "parsers", "pack01-cef.ts"), "utf8");
  const at = src.indexOf("const _HAPROXY_RE");
  ok(at > 0, "3: the HAProxy pattern is a named constant");
  const decl = src.slice(at, src.indexOf(";", at));
  // The unbounded forms that made it quadratic must not come back.
  ok(!/\(\\S\+\)/.test(decl) && !decl.includes("(\\S+)"),
    `3: no unbounded \\S+ group in the pattern`);
  ok(!/\(\\d\+\)/.test(decl) && !decl.includes("(\\d+)"),
    `3: no unbounded \\d+ group in the pattern`);
  ok(!decl.includes("[^\\]]+"), "3: the bracketed date group is bounded too");
  // A real record still parses, with the same fields it always had.
  const real = "Aug  8 14:22:31 lb-edge-01 haproxy[1847]: 203.0.113.72:51844 [08/Aug/2026:14:22:31.762] https-in~ payments-api/srv1 0/0/1/23/24 200 4321 - - ---- 12/10/0/0/0 0/0 \"GET /v1/pay HTTP/1.1\"";
  const r: any = parseHAProxyLog(real);
  ok(!!r, "3: a realistic HAProxy record still parses");
  ok(r?.sourceIp === "203.0.113.72", `3: …with its client address (${r?.sourceIp})`);
  ok(r?.port === 51844, `3: …and client port (${r?.port})`);
  ok(r?.action === "GET", `3: …and the method out of the quoted request (${r?.action})`);
  ok(r?.parserUsed === "haproxy", `3: …attributed to haproxy (${r?.parserUsed})`);
  // An IPv6 client keeps working: the address group must still allow colons.
  const v6: any = parseHAProxyLog("haproxy[1]: 2001:db8::1:51844 [08/Aug/2026:14:22:31.762] f b/s 0/0/0/0/0 200 10");
  ok(v6?.port === 51844, `3: an IPv6 client's port is still read (${v6?.port})`);
  // LINEARITY. Doubling the line may not more than triple the time.
  const t = (s: string) => { const t0 = performance.now(); parseHAProxyLog(s); return performance.now() - t0; };
  for (let i = 0; i < 50; i++) t("warm");
  const mk = (n: number) => "Aug  8 14:22:31 lb-edge-01 haproxy[1847]: " + ("a".repeat(1000) + " ").repeat(Math.floor(n / 1001));
  const t4 = Math.min(t(mk(4000)), t(mk(4000)), t(mk(4000)));
  const t16 = Math.min(t(mk(16000)), t(mk(16000)), t(mk(16000)));
  ok(t16 < BUDGET_MS, `3: a 16,000-character line costs ${t16.toFixed(1)}ms (was 451ms, budget ${BUDGET_MS})`);
  // 4x the length; quadratic would be ~16x. Allow 8x for measurement noise,
  // and guard the ratio against a near-zero denominator.
  const ratio = t4 > 0.05 ? t16 / t4 : 1;
  ok(ratio < 8, `3: and scales linearly, not quadratically (4x length -> ${ratio.toFixed(1)}x time)`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ every parser survives a hostile line");

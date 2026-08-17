/**
 * The Go firehose and the Node pipeline must normalize a vendor `level=` string to the
 * SAME bucket (go-processor/internal/parser/parser.go normalizeLevel vs
 * server/logParsers.ts normalizeLevel).
 *
 * The 500K-EPS Go firehose parses each raw line and, when it claims one, must produce
 * the same normalized fields Node would. The two hand-maintained normalizeLevel token
 * sets had drifted: FortiGate `level=notification` (FortiOS/syslog severity 5) mapped to
 * `warn` in Node but fell through to `info` in Go, and `level=panic` mapped to `error`
 * in Go but `info` in Node. So the SAME event got a different level depending on which
 * lane ingested it, and any `level >= warn` alert/retention/correlation gate fired
 * non-deterministically. The existing parity harness (tools/parity-go-node.mjs) only
 * diffs identity fields (ip/port/user), so `level` drift was invisible to CI — this test
 * closes that gap by cross-checking the two source-of-truth token sets directly.
 *
 * Extracts both classifiers from source (no Go build, no DB) and asserts agreement over
 * the FortiOS / syslog / CEF level vocabulary.
 * Run: npx tsx tests/loglevel-go-node-parity.test.ts
 */
import { readFileSync } from "fs";
import { join } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } };
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

// ── Extract the Go normalizeLevel: token -> bucket (default "info") ────────────
function goClassifier(): (t: string) => string {
  const src = read("go-processor/internal/parser/parser.go");
  const fn = src.slice(src.indexOf("func normalizeLevel("));
  const body = fn.slice(0, fn.indexOf("\n}") + 2);
  const map = new Map<string, string>();
  // each `case "a", "b", ...:` followed (after optional comments) by `return "X"`
  const re = /case\s+([^:]+):[\s\S]*?return\s+"(\w+)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body))) {
    const bucket = m[2];
    for (const tok of m[1].match(/"([^"]+)"/g) || []) map.set(tok.replace(/"/g, "").toLowerCase(), bucket);
  }
  return (t: string) => map.get(t.toLowerCase()) ?? "info";
}

// ── Extract the Node normalizeLevel: ordered [regex, bucket] (default "info") ──
function nodeClassifier(): (t: string) => string {
  // normalizeLevel is a shared parser helper — since the mechanical split of
  // logParsers.ts it lives in server/parsers/common.ts.
  const src = read("server/parsers/common.ts");
  const start = src.indexOf("function normalizeLevel(");
  const fn = src.slice(start, src.indexOf("\n}", start) + 2);
  const rules: Array<{ alts: string[]; bucket: string }> = [];
  const re = /if \(\/\^\(([^)]+)\)\$\/\.test\(l\)\)\s*return\s*"(\w+)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(fn))) rules.push({ alts: m[1].split("|").map(s => s.toLowerCase()), bucket: m[2] });
  return (t: string) => { const l = t.toLowerCase(); for (const r of rules) if (r.alts.includes(l)) return r.bucket; return "info"; };
}

function main() {
  const go = goClassifier();
  const node = nodeClassifier();

  // FortiOS severities + syslog words + CEF string severities + a few numerics.
  const vocab = [
    "emergency", "alert", "critical", "crit", "error", "err", "fatal", "panic",
    "warning", "warn", "notice", "notification", "high", "very-high",
    "information", "info", "notice", "debug", "trace", "verbose",
  ];
  for (const tok of vocab) {
    const g = go(tok), n = node(tok);
    ok(g === n, `parity: "${tok}" -> go=${g} node=${n}`);
  }

  // The two specific regressions this fix closes.
  ok(go("notification") === "warn" && node("notification") === "warn", "notification maps to warn in BOTH (the primary regression)");
  ok(go("panic") === "error" && node("panic") === "error", "panic maps to error in BOTH (the secondary regression)");
  // Sanity: a genuinely-info level stays info on both, so the fix didn't over-map.
  ok(go("information") === "info" && node("information") === "info", "information stays info in both (no over-mapping)");

  console.log("");
  console.log("  Go/Node log-level parity: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - the Go firehose and Node pipeline normalize every level token to the same bucket.");
  process.exit(0);
}

main();

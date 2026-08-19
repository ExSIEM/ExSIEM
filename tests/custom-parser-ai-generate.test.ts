/**
 * AI custom-parser generator — validation rails (no live model required)
 *
 * generateCustomParser trusts NOTHING the model returns: every regex goes
 * through the same isSafeRegex ReDoS gate as manually-authored parsers, and
 * the draft is executed against the caller's own sample lines via testParser
 * before it is handed back. These tests pin the rails themselves —
 * validateGeneratedParser — plus generateCustomParser's clean failure when no
 * AI model is configured.
 *
 * Run:  npx tsx tests/custom-parser-ai-generate.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

async function main() {
  const { validateGeneratedParser } = await import("../server/customParserGenerator");

  const samples = [
    'acmefw|2026-08-18 10:00:01|deny|src=203.0.113.7|dst=10.0.0.5|dpt=23|sess=91f2|msg=telnet blocked',
    'acmefw|2026-08-18 10:00:09|allow|src=198.51.100.2|dst=10.0.0.8|dpt=443|sess=91f9|msg=tls session',
  ];

  console.log("\n── a good draft validates with full coverage ──");
  const good = validateGeneratedParser({
    name: "AcmeFW pipe format",
    detectRegex: "^acmefw\\|",
    detectContains: "acmefw|",
    fieldRules: [
      { field: "timestamp", regex: "\\|(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2})\\|" },
      { field: "action", regex: "\\|(deny|allow)\\|" },
      { field: "sourceIp", regex: "src=([\\d.]+)" },
      { field: "destinationIp", regex: "dst=([\\d.]+)" },
      { field: "port", regex: "dpt=(\\d+)", type: "number" },
      { field: "sessionId", regex: "sess=(\\w+)" },
      { field: "message", regex: "msg=(.+)$" },
    ],
    defaultSource: "acmefw",
    defaultCategory: "firewall",
    defaultLevel: "info",
    timestampField: "timestamp",
    timestampFormat: "YYYY-MM-DD HH:mm:ss",
  } as any, samples);
  ok(good.errors.length === 0, `no errors (got: ${good.errors.join("; ")})`);
  ok(good.matchedLines === 2 && good.totalLines === 2, `matched 2/2 (got ${good.matchedLines}/${good.totalLines})`);
  ok(good.fieldCoverage.sourceIp === 2, `sourceIp covered on both lines (got ${good.fieldCoverage.sourceIp})`);
  ok(good.fieldCoverage.sessionId === 2, `custom field sessionId covered (got ${good.fieldCoverage.sessionId})`);

  console.log("\n── a ReDoS-shaped draft is rejected by the same gate as manual parsers ──");
  const evil = validateGeneratedParser({
    name: "evil",
    detectRegex: "(a+)+$",
    fieldRules: [{ field: "message", regex: "((\\w+))+" }],
  } as any, samples);
  ok(evil.errors.some(e => e.includes("detectRegex")), "catastrophic detectRegex rejected");
  ok(evil.errors.some(e => e.includes("message")), "catastrophic field regex rejected");

  console.log("\n── a draft that matches no sample line is an error, not a silent pass ──");
  const noMatch = validateGeneratedParser({
    name: "wrong format",
    detectRegex: "^ciscoasa%",
    fieldRules: [{ field: "message", regex: ": (.+)$" }],
  } as any, samples);
  ok(noMatch.errors.some(e => e.includes("NONE")), "zero-match detectRegex reported as error");

  console.log("\n── structural hazards: bad field names, rule with neither regex nor value ──");
  const structural = validateGeneratedParser({
    name: "structurally off",
    detectRegex: "^acmefw\\|",
    fieldRules: [
      { field: "__proto__", value: "x" },
      { field: "orphan" },
    ],
  } as any, samples);
  ok(structural.errors.some(e => e.includes("__proto__")), "reserved field name rejected");
  ok(structural.errors.some(e => e.includes("orphan")), "rule with neither regex nor value rejected");

  console.log("\n── partial match + dead field become warnings the analyst can act on ──");
  const partial = validateGeneratedParser({
    name: "partial",
    detectRegex: "\\|deny\\|",
    fieldRules: [
      { field: "sourceIp", regex: "src=([\\d.]+)" },
      { field: "deadField", regex: "nonexistent=(\\w+)" },
    ],
  } as any, samples);
  ok(partial.errors.length === 0, "partial coverage is not a hard error");
  ok(partial.matchedLines === 1, `matched only the deny line (got ${partial.matchedLines})`);
  ok(partial.warnings.some(w => w.includes("1/2")), "partial line coverage warned");
  ok(partial.warnings.some(w => w.includes("deadField")), "zero-extraction field warned");

  console.log("\n── generateCustomParser fails cleanly on empty input ──");
  const { generateCustomParser } = await import("../server/customParserGenerator");
  const empty = await generateCustomParser([], {});
  ok(empty.success === false && !!empty.error, "empty sampleLines → clean failure");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  AI parser generator rails: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) process.exit(1);
  console.log("\n✅ All AI parser-generator tests passed!");
}

main().catch(e => { console.error("crash:", e); process.exit(2); });

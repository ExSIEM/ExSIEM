/**
 * ExQL audit EXQL-001..005 — validator/engine parity + semantic integrity.
 *
 * P0 acceptance: the validator's KNOWN_PIPE_COMMANDS must be EXACTLY the set of
 * pipe commands the parser actually dispatches (the `case "…":` labels of the
 * pipe switch in _parseExQLRaw). Any drift produces one of two lies:
 *   - parser-only command → false "Unknown command … was ignored" warning for a
 *     query that executes fine (bucket/length/concat/regex, EXQL-004);
 *   - validator-only command → a query that validates clean but is silently
 *     dropped at execution time.
 * This test extracts the parser's dispatched set programmatically from the
 * source and asserts set equality in BOTH directions, plus regression cases for
 * the audit findings.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const enginePath = join(__dirname, "..", "server", "exqlEngine.ts");

// Dynamic import AFTER the env assignment (ESM hoists static imports, which
// would evaluate the db module before DATABASE_URL is set).
const { KNOWN_PIPE_COMMANDS, validateExQL, parseExQLQuery, detectUnknownSqlSource } =
  await import("../server/exqlEngine.ts");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string, detail?: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
}

// ── 1. Extract the parser's dispatched pipe-command set from the source ──────
console.log("\n=== validator ↔ parser pipe-command parity (both directions) ===");
const src = readFileSync(enginePath, "utf8");
const startAnchor = "// ── Parse pipes ──";
const endAnchor = "// ── Field normalization";
const startIdx = src.indexOf(startAnchor);
const endIdx = src.indexOf(endAnchor);
ok(startIdx !== -1 && endIdx !== -1 && endIdx > startIdx,
  "source anchors for the pipe-dispatch switch found (Parse pipes … Field normalization)");
const dispatchSrc = src.slice(startIdx, endIdx);
const dispatched = new Set<string>();
for (const m of dispatchSrc.matchAll(/^\s*case "([a-z0-9_]+)":/gm)) dispatched.add(m[1]);
ok(dispatched.size >= 45, `extracted a plausible dispatch set (${dispatched.size} case labels)`,
  [...dispatched].join(","));

const known = KNOWN_PIPE_COMMANDS as Set<string>;
const missingFromValidator = [...dispatched].filter(c => !known.has(c));
const missingFromParser = [...known].filter(c => !dispatched.has(c));
ok(missingFromValidator.length === 0,
  "every parser-dispatched command is in KNOWN_PIPE_COMMANDS (no false 'was ignored' warnings)",
  `missing: ${missingFromValidator.join(", ")}`);
ok(missingFromParser.length === 0,
  "every KNOWN_PIPE_COMMANDS entry is parser-dispatched (validator can't bless a dropped pipe)",
  `extra: ${missingFromParser.join(", ")}`);

// ── 2. EXQL-004 regressions: bucket/length/concat/regex validate clean AND parse ──
console.log("\n=== bucket / length / concat / regex validate clean and parse to real pipes ===");
{
  const cases: Array<[string, (pipes: any[]) => boolean, string]> = [
    ["logs last 1h | bucket threatScore span=10",
      p => p.some(x => x.type === "bin"), "bucket → bin pipe"],
    ["logs last 1h | length message as msglen",
      p => p.some(x => x.type === "len" && x.args.as === "msglen"), "length → len pipe with alias"],
    ["logs last 1h | concat source,message as combined",
      p => p.some(x => x.type === "concatv" && x.args.as === "combined"
        && Array.isArray(x.args.fields) && x.args.fields.length === 2
        && x.args.fields.includes("source") && x.args.fields.includes("message")),
      "concat with COMMA-separated fields → concatv over [source, message] (empty-output bug)"],
    ["logs last 1h | concat source message as combined",
      p => p.some(x => x.type === "concatv" && x.args.fields.length === 2), "concat with space-separated fields"],
    ['logs last 1h | regex message="Failed|denied"',
      p => p.some(x => x.type === "where" && x.args.operator === "regex"
        && x.args.field === "message" && x.args.value === "Failed|denied"),
      "regex pipe → where-regex filter (pattern with | preserved)"],
    ["logs last 1h | b64decode message as decoded",
      p => p.some(x => x.type === "base64decode" && x.args.as === "decoded"), "b64decode alias → base64decode pipe"],
  ];
  for (const [q, checkPipes, label] of cases) {
    const v = validateExQL(q);
    ok(v.valid && v.unknownCommands.length === 0, `validates clean: ${label}`,
      JSON.stringify({ unknownCommands: v.unknownCommands, warnings: v.warnings }));
    const parsed = parseExQLQuery(q);
    ok(checkPipes(parsed.pipes), `parses/executes (parse-level): ${label}`, JSON.stringify(parsed.pipes));
  }
}

// ── 3. EXQL-002: non-positive / non-numeric head-tail-top-rare N is a validation error ──
console.log("\n=== head/tail/top/rare argument validation (no more silent 0-row results) ===");
{
  for (const q of [
    "firewall last 24h | head -1",
    "firewall last 24h | head 0",
    "firewall last 24h | head abc",
    "firewall last 24h | tail -5",
    "firewall last 24h | limit 0",
    "logs | top 0 sourceIp",
    "logs | rare -3 user",
  ]) {
    const v = validateExQL(q);
    ok(!v.valid && v.argErrors.length > 0, `invalid: ${JSON.stringify(q)}`, JSON.stringify(v));
    ok(v.warnings.length > 0, `carries a clear warning: ${JSON.stringify(q)}`, JSON.stringify(v.warnings));
  }
  // Positive/absent arguments stay valid (including the bare default form)
  for (const q of [
    "firewall last 24h | head 10",
    "firewall last 24h | tail 5",
    "logs | top 10 sourceIp",
    "logs | rare 5 user",
    "firewall last 24h | head",
  ]) {
    const v = validateExQL(q);
    ok(v.valid, `still valid: ${JSON.stringify(q)}`, JSON.stringify(v.warnings));
  }
}

// ── 4. EXQL-001: unknown command → valid:false with unknownCommands populated ──
console.log("\n=== unknown commands are machine-readably rejected ===");
{
  const v = validateExQL("logs last 1h | frobnicate x");
  ok(!v.valid && v.unknownCommands.includes("frobnicate"),
    "unknown command yields valid:false with unknownCommands populated", JSON.stringify(v));
  const v2 = validateExQL("firewall | tabel source");
  ok(!v2.valid && v2.unknownCommands.includes("tabel") && v2.suggestions["tabel"] === "table",
    "did-you-mean suggestion is machine-readable (tabel → table)", JSON.stringify(v2.suggestions));
  // Shorthand pipes the parser executes as filters are NOT unknown
  for (const q of ["logs last 1h | level:error", "logs | severity:high | head 5", "logs | category:malware"]) {
    const v3 = validateExQL(q);
    ok(v3.unknownCommands.length === 0, `shorthand pipe not flagged unknown: ${JSON.stringify(q)}`, JSON.stringify(v3.unknownCommands));
  }
}

// ── 5. EXQL-005: SELECT … FROM unknown_source → structured error; prose stays NL ──
console.log("\n=== SQL-style SELECT from an unknown source is a structured error ===");
{
  const err = detectUnknownSqlSource("SELECT * FROM banana LIMIT 5");
  ok(!!err && err.unknownSource === "banana" && Array.isArray(err.supportedSources)
    && err.supportedSources.includes("logs") && err.supportedSources.includes("firewall"),
    "SELECT * FROM banana LIMIT 5 → { unknownSource, supportedSources } error shape", JSON.stringify(err));
  const err2 = detectUnknownSqlSource("SELECT sourceIp, count(*) FROM warehouse17 GROUP BY sourceIp");
  ok(!!err2 && err2.unknownSource === "warehouse17", "GROUP BY form also detected", JSON.stringify(err2));
  // Known sources — first-class and virtual — are NOT errors
  for (const q of [
    "SELECT * FROM logs LIMIT 5",
    "SELECT COUNT(*) FROM alerts",
    "SELECT * FROM firewall LIMIT 10",
    "SELECT sourceIp, count(*) FROM auth GROUP BY sourceIp",
  ]) ok(detectUnknownSqlSource(q) === null, `known source passes: ${JSON.stringify(q)}`);
  // Prose negatives — must keep routing to the natural-language path
  for (const q of [
    "select all failed logins from last week",
    "select failed logins from yesterday",
    "select the top talkers from dns logs please",
    "show me everything",
  ]) ok(detectUnknownSqlSource(q) === null, `prose stays NL (no error): ${JSON.stringify(q)}`);
}

console.log(`\n=== exql-validator-parser-parity: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Validator and parser agree on the pipe-command set; bad pipe args and unknown SQL sources fail loudly.");
process.exit(0);

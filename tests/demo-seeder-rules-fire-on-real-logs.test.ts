/**
 * Regression: the demo seeder's four seeded threat-hunt / saved-search queries
 * (server/demoSeeder.ts, seedSupportingTelemetry → huntDefs) were INERT — none
 * could ever return a hit on real ingested logs.
 *
 * Each query LED with a bare category word:
 *   "authentication | stats count by sourceIp | where count > 10"
 *   "network | where port not in (80,443,53) | stats count by destinationIp"
 *   "process_execution | search message=\"powershell* -enc*\""
 *   "file_system | search message=\"*.locked\" | stats count by source"
 *
 * ExQL (server/exqlEngine.ts) does NOT treat an unrecognized leading bareword as a
 * `category` filter. Verified with the REAL parser (parseExQLQuery):
 *   - "authentication" → base filter { message contains "authentication" }
 *     (the /^auth\b/ virtual-source rule does NOT match "authentication" — the \b
 *     needs a boundary after "auth"), so the query demands the literal word
 *     "authentication" appear in the MESSAGE body. Real auth logs say
 *     "Failed password for ..." — they never contain that word → 0 hits.
 *   - "process_execution" → base filter { message contains "process_execution" }
 *   - "file_system"       → base filter { message contains "file_system" }
 *     No real (or even demo) log message carries those synthetic tokens → 0 hits.
 *   - "network" → routes to the ASSETS source (line ~522), not logs at all, so the
 *     port/destinationIp aggregation runs against the wrong table → 0 log hits.
 *
 * The fix re-authors each query to key on REAL parsed-log tokens (proper
 * `category:` filters and message keyword searches), preserving each hunt's name
 * and detection intent:
 *   category:authentication message:"Failed" | stats count by sourceIp | where count > 10
 *   category:firewall | where port not in (80,443,53) | stats count by destinationIp
 *   search message contains "powershell" | search message contains "-enc"
 *   search message contains ".locked" | stats count by source
 *
 * This test drives the REAL ExQL parser (parseExQLQuery) to prove the PRE-FIX
 * queries compile to dead filters and the POST-FIX queries compile to live ones,
 * AND drives the REAL log parser (parseLogLine) + REAL correlation compiler
 * (compileRule/buildLowerCache) over the ExQL-derived filters to prove
 * fails-on-revert (pre-fix filters do NOT match the real parsed event),
 * fires-after-fix, and no over-broadening (benign log stays unmatched).
 *
 * Run:  DATABASE_URL="postgresql://exsiem:exsiem@localhost:5432/exsiem" \
 *       SESSION_SECRET="$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))")" \
 *       npx tsx tests/demo-seeder-rules-fire-on-real-logs.test.ts
 */
import { randomBytes } from "crypto";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:u@127.0.0.1:5432/none";

// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so with static imports the assignment ran too
// late and this gate died on its own import graph with "DATABASE_URL must be
// set" — which is why it was never wired into CI. Dynamic imports run in
// source order.
const { parseLogLine } = await import("../server/logParsers");
const { compileRule, buildLowerCache } = await import("../server/realtimePipeline");
const { parseExQLQuery } = await import("../server/exqlEngine");




let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// compileRule operators we accept when lowering an ExQL filter to a correlation
// condition. Anything else (or an aggregate `where count > N`) is skipped — it is
// a post-stats refinement, not a raw-log selector.
const SUPPORTED = new Set(["contains", "not_contains", "equals", "starts_with", "ends_with", "in", "not_in"]);
const RAW_LOG_FIELDS = new Set(["message", "category", "action", "source", "sourceIp", "destinationIp", "user", "level", "protocol", "port"]);

// Lower the REAL ExQL parse of a stored hunt query into the raw-log selector
// conditions compileRule evaluates: the base filters plus any pre-stats `search`/
// `where` pipe that targets the message body. Aggregate pipes (stats, where count)
// are intentionally dropped — they cannot be expressed as a per-row predicate.
function exqlToConditions(query: string): Array<{ field: string; operator: string; value: string }> {
  const p: any = parseExQLQuery(query);
  const conds: Array<{ field: string; operator: string; value: string }> = [];
  for (const f of (p.filters || [])) {
    if (RAW_LOG_FIELDS.has(f.field) && SUPPORTED.has(f.operator)) {
      conds.push({ field: f.field, operator: f.operator, value: String(f.value) });
    }
  }
  for (const pipe of (p.pipes || [])) {
    if ((pipe.type === "where" || pipe.type === "search") && pipe.args && pipe.args.field === "message"
        && SUPPORTED.has(pipe.args.operator)) {
      conds.push({ field: "message", operator: pipe.args.operator, value: String(pipe.args.value) });
    }
  }
  return conds;
}

function compile(conds: Array<{ field: string; operator: string; value: string }>) {
  return compileRule({
    id: "t", name: "t", tenantId: "t", severity: "high",
    conditions: conds.map(c => ({ field: c.field, operator: c.operator, value: c.value })),
    timeWindowMs: 1800000, threshold: 1, groupByField: null, enabled: true,
  } as any);
}
function matches(query: string, log: any): boolean {
  const conds = exqlToConditions(query);
  if (conds.length === 0) return false; // no raw-log selector → cannot match a real log row
  return compile(conds)(log, buildLowerCache(log));
}

// ── The four hunts: PRE-FIX (dead) and POST-FIX (live) query strings, each paired
//    with a REAL vendor log line the hunt is meant to catch. ──────────────────────
const hunts: Array<{
  name: string; pre: string; post: string; line: string;
  expectCat?: string; note: string;
}> = [
  {
    name: "Failed logins then success from same IP",
    pre: "authentication | stats count by sourceIp | where count > 10",
    post: 'category:authentication message:"Failed" | stats count by sourceIp | where count > 10',
    line: 'Nov 12 10:00:00 web01 sshd[1234]: Failed password for root from 192.0.2.45 port 40000 ssh2',
    expectCat: "authentication",
    note: "real sshd failed-auth event",
  },
  {
    name: "Rare outbound ports",
    pre: "network | where port not in (80,443,53) | stats count by destinationIp",
    post: "category:firewall | where port not in (80,443,53) | stats count by destinationIp",
    line: '<134>Nov 12 10:00:00 fw01 kernel: iptables DENY IN=eth0 OUT= SRC=192.0.2.5 DST=10.0.0.9 PROTO=TCP SPT=40000 DPT=3389',
    expectCat: "firewall",
    note: "real iptables firewall deny",
  },
  {
    name: "Encoded PowerShell",
    pre: 'process_execution | search message="powershell* -enc*"',
    post: 'search message contains "powershell" | search message contains "-enc"',
    line: '<13>Nov 12 10:00:00 win01 Microsoft-Windows-Sysmon: EventID=1 Image=powershell.exe CommandLine="powershell.exe -enc SQBFAFgA"',
    note: "real Sysmon encoded-PowerShell event",
  },
  {
    name: "Mass file rename (ransomware)",
    pre: 'file_system | search message="*.locked" | stats count by source',
    post: 'search message contains ".locked" | stats count by source',
    line: 'Nov 12 10:00:00 fs01 fim: File renamed /data/report.docx -> /data/report.docx.locked',
    note: "real FIM ransomware .locked rename",
  },
];

const benign = parseLogLine('<134>Nov 12 10:00:00 web01 nginx: 10.0.0.9 - - "GET /health HTTP/1.1" 200 12') as any;

for (const h of hunts) {
  const log = parseLogLine(h.line) as any;

  if (h.expectCat) {
    ok(String(log.category) === h.expectCat,
       `[${h.name}] ${h.note} parses to category "${h.expectCat}" (got "${log.category}")`);
  }

  // ── ExQL-parser reality: PRE query has no live raw-log selector. ──────────────
  const preP: any = parseExQLQuery(h.pre);
  const preConds = exqlToConditions(h.pre);
  const preIsDeadFilter = preConds.some(c =>
    c.field === "message" && ["authentication", "process_execution", "file_system"].includes(c.value.toLowerCase()));
  const preRoutesOffLogs = preP.source !== "logs";
  ok(preIsDeadFilter || preRoutesOffLogs,
     `[${h.name}] PRE query compiles to a dead selector (bareword→message-keyword, or off-logs source "${preP.source}")`);

  // ── compileRule fails-on-revert: PRE selector does NOT match the real event. ──
  ok(matches(h.pre, log) === false,
     `[${h.name}] PRE-FIX hunt does NOT match the real parsed event (fails-on-revert)`);

  // ── POST query parses onto the logs source with real selectors, and FIRES. ───
  const postP: any = parseExQLQuery(h.post);
  ok(postP.source === "logs", `[${h.name}] POST query targets the logs source`);
  ok(exqlToConditions(h.post).length > 0, `[${h.name}] POST query yields at least one real raw-log selector`);
  ok(matches(h.post, log) === true,
     `[${h.name}] POST-FIX hunt FIRES on the real parsed event`);

  // ── No over-broadening: POST selector stays quiet on a benign health check. ──
  ok(matches(h.post, benign) === false,
     `[${h.name}] POST-FIX hunt does NOT fire on a benign nginx health log`);
}

// ── Assert the shipped source-of-truth actually carries the fixed queries. ──────
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, "..", "server", "demoSeeder.ts"), "utf8");
const block = src.slice(src.indexOf("const huntDefs = ["), src.indexOf("const huntDefs = [") + 900);

// Dead leading-bareword queries are gone.
ok(!/"authentication \| stats/.test(block), "dead `authentication | stats` hunt removed");
ok(!/"network \| where/.test(block), "dead `network | where` (routes to assets) hunt removed");
ok(!/process_execution \| search/.test(block), "dead `process_execution | search` hunt removed");
ok(!/file_system \| search/.test(block), "dead `file_system | search` hunt removed");
// Live real-token queries are present.
ok(/category:authentication message:\\"Failed\\"/.test(block), "fixed auth hunt keys on category:authentication + message Failed");
ok(/category:firewall \| where port not in/.test(block), "fixed ports hunt keys on category:firewall");
ok(/search message contains \\"powershell\\" \| search message contains \\"-enc\\"/.test(block), "fixed PowerShell hunt keys on real message tokens");
ok(/search message contains \\".locked\\"/.test(block), "fixed ransomware hunt keys on the real .locked message token");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");

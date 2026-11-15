/** ExSIEM — release regression test. */
/**
 * "Is it working?" per source, and "what would ExSIEM make of this line?"
 *
 * WHERE THIS CAME FROM. Getting a source in meant assembling the answer from
 * four screens — the configured-source list, Parse Health, Stored & Dropped and
 * Log Search — and there was no way to test a format without sending it.
 *
 * WHAT IT HOLDS.
 *   1. One verdict per source, from what the server counted: working, not
 *      recognised (mostly catch-all parsers), all dropped (the gate kept
 *      nothing), or gone quiet — each with a sentence and, when there is
 *      something to do, the screen that does it. Worst first.
 *   2. `since` keeps only sources heard from at or after a moment — what the
 *      "has it arrived?" watch on the Add a source guide reads.
 *   3. Another tenant's sources are never listed.
 *   4. A pasted line is parsed exactly as ingest would: a real sshd line is
 *      recognised with its fields; an unknown format is said to be unknown;
 *      empty, multi-line and oversized input is refused. Trying a line records
 *      nothing — no gate verdict, no parse-health sample.
 *   5. Both routes are analyst-and-up and tenant-isolated; the page reads them
 *      and puts its tab in the address so "fix it" links land.
 *
 * Shown to fail: make judgeSource ignore `stored === 0` → the all-dropped
 * source reads "working"; make tryLine call recordParse → section 4's
 * "records nothing" fails.
 *
 * Run: npx tsx --env-file=.env tests/get-logs-in.test.ts
 */
import "../server/bootTimezone";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("base64");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));
const src = (rel: string) => readFileSync(join(here, "..", rel), "utf8");

const ob = await import("../server/logSourceOnboarding");
const gv = await import("../server/gateVerdicts");
const ph = await import("../server/parserHealth");

const none = { noise: 0, gate_rule: 0, low_score: 0, duplicate: 0, rate: 0, classifier: 0 };
const NOW = Date.UTC(2026, 10, 15, 12, 0, 0);

console.log("\n── 1. one verdict per source ──");
{
  const working = ob.judgeSource({ source: "web-01", lastSeen: NOW - 5_000, stored: 900, dropped: { ...none, noise: 100 }, parser: "sshd", fallbackPct: 2 }, NOW);
  ok(working.verdict === "working" && working.fix === null && /900 stored/.test(working.summary) && /read as sshd/.test(working.summary) && /10% dropped/.test(working.summary),
    `a source that is stored and parsed is working, and says how much was dropped  ["${working.summary}"]`);
  const unknown = ob.judgeSource({ source: "app-07", lastSeen: NOW - 5_000, stored: 500, dropped: none, parser: "kv-generic", fallbackPct: 88 }, NOW);
  ok(unknown.verdict === "not_recognised" && unknown.recognisedPct === 12 && /does not recognise the format/.test(unknown.summary) && unknown.fix?.href === "/log-sources?tab=custom-parsers",
    "a source read mostly by catch-all parsers is not recognised, and points at custom parsers");
  const dropped = ob.judgeSource({ source: "noisy-fw", lastSeen: NOW - 5_000, stored: 0, dropped: { ...none, low_score: 40, noise: 10 }, parser: "cef", fallbackPct: 0 }, NOW);
  ok(dropped.verdict === "all_dropped" && /every line was dropped/.test(dropped.summary) && /scored too low to keep/.test(dropped.summary) && dropped.fix?.href === "/log-sources?tab=gate",
    "a source the gate kept nothing from is all dropped, names the main reason and points at Stored & Dropped");
  const quiet = ob.judgeSource({ source: "old-db", lastSeen: NOW - 3 * 3_600_000, stored: 10, dropped: none }, NOW);
  ok(quiet.verdict === "quiet" && /Nothing has arrived for 3 hours/.test(quiet.summary) && quiet.recognisedPct === null,
    "a source that stopped is gone quiet, with how long — and an unmeasured parse share is null, not 100%");
  const unmeasured = ob.judgeSource({ source: "new-host", lastSeen: NOW - 1_000, stored: 3, dropped: none }, NOW);
  ok(unmeasured.verdict === "working" && unmeasured.parser === null, "a source with no parse-health sample yet is not accused of being unrecognised");
}

console.log("\n── 2 & 3. the list, `since`, and tenants ──");
{
  gv._resetGateVerdictsForTest(); ph._resetParserHealthForTest();
  const T = "tenant-a", OTHER = "tenant-b";
  const rec = (tenant: string, source: string, action: "store" | "drop", reason: string, parser: string, n: number) => {
    for (let i = 0; i < n; i++) { gv.recordGateVerdict(tenant, source, { action, reason, category: "auth", level: "info", parserUsed: parser }, `line ${i}`); ph.recordParse(tenant, source, parser); }
  };
  rec(T, "good-host", "store", "score=80", "sshd", 20);
  rec(T, "strange-app", "store", "score=60", "kv-generic", 20);
  rec(T, "dropped-fw", "drop", "noise:healthcheck", "cef", 20);
  rec(OTHER, "their-host", "store", "score=80", "sshd", 5);
  const before = Date.now() + 5;
  await new Promise((r) => setTimeout(r, 15));
  rec(T, "late-host", "store", "score=80", "sshd", 2);
  const all = ob.sourceStatus(T);
  const by = new Map(all.sources.map((s) => [s.source, s]));
  ok(all.sources.length === 4 && !by.has("their-host") && all.windowHours === 24, `the tenant's four sources are listed, and no one else's  [${all.sources.map((s) => s.source).join(", ")}]`);
  ok(by.get("good-host")?.verdict === "working" && by.get("strange-app")?.verdict === "not_recognised" && by.get("dropped-fw")?.verdict === "all_dropped",
    "each is judged from the gate's and the parse recorder's own counts");
  ok(all.sources[0].source === "dropped-fw" && all.sources[1].source === "strange-app", "what needs a person comes first");
  const late = ob.sourceStatus(T, { since: before });
  ok(late.sources.length === 1 && late.sources[0].source === "late-host", "`since` keeps only what was heard from after that moment — the arrival watch");
  ok(ob.sourceStatus("nobody").sources.length === 0, "a tenant that has sent nothing gets an empty list, not someone else's");

  console.log("\n── 4. try one line ──");
  const stored0 = gv.getGateVerdicts(T, 100).sources.reduce((n, s) => n + s.stored + s.droppedTotal, 0);
  const parsed0 = ph.getParserHealthStats(100).recorded;
  const ssh = ob.tryLine("Nov 15 09:14:02 web-01 sshd[2211]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2", T);
  ok(!("error" in ssh) && ssh.recognised && ssh.fields.some((f) => f.name === "sourceIp" && f.value === "203.0.113.9") && ssh.fields.some((f) => f.name === "user" && f.value === "admin"),
    `a real sshd line is recognised and its address and user are read  [${"error" in ssh ? ssh.error : `${ssh.parser}: ${ssh.fields.map((f) => `${f.name}=${f.value}`).join(" ")}`.slice(0, 140)}]`);
  ok(!("error" in ssh) && /ExSIEM reads this as/.test(ssh.summary) && ["none", "candidate", "match"].includes(ssh.ruleInterest), "…with a sentence saying what it was read as, and whether a rule looks at it");
  const odd = ob.tryLine("zzq~~17|||blorp|||4f", T);
  ok(!("error" in odd) && odd.recognised === false && /No parser recognises this format/.test(odd.summary), `an unknown format is said to be unknown, not dressed up  [${"error" in odd ? odd.error : odd.parser}]`);
  ok("error" in ob.tryLine("   ", T) && "error" in ob.tryLine("line one\nline two", T) && "error" in ob.tryLine("x".repeat(ob.TRY_LINE_MAX + 1), T), "empty, multi-line and oversized input is refused with the reason");
  const stored1 = gv.getGateVerdicts(T, 100).sources.reduce((n, s) => n + s.stored + s.droppedTotal, 0);
  ok(stored1 === stored0 && ph.getParserHealthStats(100).recorded === parsed0, "trying a line records nothing — no gate verdict, no parse-health sample");
}

console.log("\n── 5. routes and the page ──");
{
  const routes = src("server/routes/logSourceOnboardingRoutes.ts");
  ok(/app\.get\("\/api\/log-sources\/status", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation/.test(routes)
    && /app\.post\("\/api\/log-sources\/try-line", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation/.test(routes) && /registerLogSourceOnboardingRoutes\(app\)/.test(src("server/routes.ts")),
    "both routes are analyst-and-up, tenant-isolated and registered");
  const page = src("client/src/pages/log-sources.tsx"), ui = src("client/src/components/logsources/GetLogsIn.tsx");
  ok(/<SourceStatusCard \/>/.test(page) && /<AddSourceGuide \/>/.test(page) && /<TabsTrigger value="add"/.test(page), "the Log Sources screen shows the status and the Add a source guide");
  ok(/const tabParam = new URLSearchParams\(useSearch\(\)\)\.get\("tab"\);/.test(page) && /<Tabs value=\{activeTab\} onValueChange=\{setActiveTab\}/.test(page), "its tab is in the address, so a fix link lands on the tab it means");
  ok(/queryKey: \["\/api\/log-sources\/listeners"\]/.test(ui) && /\/api\/log-sources\/status\?since=\$\{since\}/.test(ui) && /"\/api\/log-sources\/try-line", "POST"/.test(ui),
    "the guide builds its commands from this server's listeners, watches for arrivals and tries a line");
  ok(/min-h-11/.test(ui) && /Nothing yet — watching for the first event/.test(ui) && /Still nothing after a minute/.test(ui), "it has phone-sized targets, and says what to check when nothing arrives");
  const ob2 = src("server/logSourceOnboarding.ts");
  ok(!/recordParse\(|recordGateVerdict\(|gateLog\(|db\./.test(ob2.replace(/\/\*[\s\S]*?\*\//g, "")), "the module reads counters and parses; it stores and records nothing");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} get-logs-in: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);

/**
 * B42 audit — the fourteen confirmed findings (and the verified extra
 * candidates) stay closed.
 *
 * P1-01  SIGTERM under sustained load lost 200 ACKNOWLEDGED events: flushAll's
 *        bounded drain expired and spillAllLanes was a no-op with the spool
 *        off. Production now defaults the durable spool ON, and a shutdown
 *        that would lose acked events exits UNCLEAN with the backlog named.
 * P1-02  watch_seclogs interpolated --top/--timeout/--interval into SQL and
 *        published the DB password in `ps` — now validated integers + libpq
 *        env-passed conninfo.
 * P2-01  aiclient transcript tail dropped a JSONL record split across the
 *        4MiB read boundary — offsets now commit only past complete lines.
 * P2-02  container risks were marked reported before cap admission —
 *        cap-dropped risks were permanently suppressed.
 * P2-03  a 429 logged the user out (grouped with 401) — now a retryable error.
 * P2-04  entrypoint defaulted PGHOST to `db`; the shipped Compose service is
 *        `postgres`.
 * P2-05  support-bundle interpolated unvalidated hours into /bin/sh strings.
 * P3-01  agent-collect --hours now actually windows the journald collection.
 * P3-02  investigation panel now classifies failures instead of blaming
 *        provider configuration for every error.
 * P3-03  stream classifier's gate and call path share one resolved Ollama URL.
 * P3-04  purple-team scoring is ordered-from-injection with a real bound.
 * P3-05  graph coordinates use ?? so position 0 is a position.
 * P3-06  collect-logs honors UTC markers and renames the gzip fallback output.
 * P4-01  menubar displayName typo.
 * Extras (verified from the unpromoted candidate list): agent-identity's
 * swapped apiRequest args (revocation never worked), copyText textarea leak,
 * loadgen -workers=0 division panic, ui-crud-smoke dead default port,
 * service-health-recorder unbounded first read.
 *
 * Run: npx tsx tests/b42-audit-findings.test.ts
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");

console.log("=== P1-01: acked events survive shutdown, or the exit is unclean ===");
{
  const w = read("server/batchLogWriter.ts");
  ok(/INGEST_SPOOL_ENABLED === "true"\s*\n?\s*\|\| \(process\.env\.INGEST_SPOOL_ENABLED === undefined && process\.env\.NODE_ENV === "production"\)/.test(w),
    "durable spool defaults ON in production (explicit false still opts out)");
  ok(/pendingBufferedCount\(\)/.test(w), "the writer exposes the shutdown backlog");
  const idx = read("server/index.ts");
  ok(/ackedEventsLost = batchLogWriter\.pendingBufferedCount\(\)/.test(idx) &&
     /SHUTDOWN LOSS/.test(idx) && /process\.exit\(1\)/.test(idx.slice(idx.indexOf("SHUTDOWN LOSS") - 200, idx.indexOf("SHUTDOWN LOSS") + 600)),
    "a shutdown that would lose acknowledged events names the backlog and exits UNCLEAN");
}

console.log("\n=== P1-02: watch_seclogs validates numbers and hides the DB URL ===");
{
  const w = read("watch_seclogs");
  ok(/require_int "--top"/.test(w) && /require_int "--timeout"/.test(w) && /require_int "--interval"/.test(w),
    "every numeric option is validated as a bounded integer before SQL is built");
  ok(/run_psql\(\) \{ PGDATABASE="\$DB_URL" psql "\$@"; \}/.test(w), "the conninfo travels via libpq env, not argv");
  ok(!/psql "\$DB_URL" -tAF/.test(w), "no call site still passes the URL as an argument");
}

console.log("\n=== P2-01: transcript offsets commit only past complete lines ===");
{
  const a = read("agent/exsiem-aiclient.js");
  ok(/lastIndexOf\(0x0a\)/.test(a) && /start \+ lastNl \+ 1/.test(a),
    "the committed offset stops at the last newline — a split record is re-read, not lost");
  ok(/len === READ_CHUNK/.test(a), "an over-window single line is skipped, not an infinite stall");
}

console.log("\n=== P2-02: container risks mark reported only after admission ===");
{
  const c = read("agent/exsiem-container.js");
  ok(/if \(pushEvent\(riskEvent\(r, risk\)\)\) \{\s*\n\s*reported\.add\(risk\.risk\);/.test(c),
    "reported.add happens INSIDE the successful pushEvent branch");
}

console.log("\n=== P2-03: 429 is a retryable condition, not a logout ===");
{
  const q = read("client/src/lib/queryClient.ts");
  ok(/res\.status === 401\) \{\s*\n\s*return null;/.test(q) && !/res\.status === 401 \|\| res\.status === 429/.test(q),
    "only 401 takes the null-session path");
  ok(/\^429\(:\|\\b\)/.test(q.replace(/\//g, "")) || /if \(\/\^429/.test(q),
    "queryRetry backs a 429 off instead of failing fast");
}

console.log("\n=== P2-04: entrypoint waits on the Compose service that exists ===");
{
  ok(/PGHOST:-postgres/.test(read("deploy/entrypoint.sh")), "default PGHOST is `postgres` (the shipped service name)");
}

console.log("\n=== P2-05: support-bundle hours is integer-coerced at the choke point ===");
{
  const s = read("tools/support-bundle.mjs");
  ok(/const hoursInt = Math\.max\(1, Math\.min\(8760, Math\.floor\(Number\(hours\)\) \|\| 24\)\)/.test(s) &&
     /\$\{hoursInt\} hours ago/.test(s),
    "no caller-supplied text can reach the /bin/sh command strings");
}

console.log("\n=== P3s and P4 ===");
{
  const ac = read("agent/exsiem-agent-collect.js");
  ok(/commandRegistry\(installDir, hours\)/.test(ac) && /--since '" \+ sinceH \+ " hours ago'/.test(ac),
    "P3-01: --hours windows the journald collection (bounded integer)");
  // The classification moved into a shared helper so AiInvestigationPanel.tsx
  // (offense/case pages) and siem-alerts.tsx's own AI call never carry two
  // copies of the same fallback — see client/src/lib/aiInvestigationFailure.ts.
  const panel = read("client/src/components/AiInvestigationPanel.tsx");
  const alerts = read("client/src/pages/siem-alerts.tsx");
  const classifier = read("client/src/lib/aiInvestigationFailure.ts");
  ok(/Not Permitted/.test(classifier) && /AI Timed Out/.test(classifier) && /Service Error/.test(classifier),
    "P3-02: investigation failures are classified, not all blamed on configuration");
  ok(/classifyAiInvestigationFailure/.test(panel) && /classifyAiInvestigationFailure/.test(alerts),
    "…and both AI-investigation call sites use the one shared classifier, not their own copy");
  const cls = read("server/aiStreamClassifier.ts");
  ok(/export function resolvedOllamaUrl/.test(cls) && /!!resolvedOllamaUrl\(\)/.test(cls) &&
     !/!!process\.env\.OLLAMA_BASE_URL/.test(cls),
    "P3-03: gate and call path share one resolved Ollama URL — the localhost default is live");
  const pt = read("server/purpleTeamEngine.ts");
  ok(/\.orderBy\(alerts\.createdAt\)\s*\n\s*\.limit\(500\)/.test(pt),
    "P3-04: scoring fetch is ordered from injection with a real bound");
  ok(/positionX \?\? idx/.test(read("client/src/components/AttackPathGraph.tsx")),
    "P3-05: coordinate 0 is a coordinate (nullish, not ||)");
  const cl = read("tools/collect-logs.mjs");
  ok(/Z\|\[\+-\]/.test(cl.replace(/\\/g, "")) && /Date\.parse\(str\)/.test(cl),
    "P3-06a: UTC-marked timestamps parse as UTC");
  ok(/\.tar\.gz$\|\\\.tgz\$/.test(cl) || /\+ "\.tar\.gz"/.test(cl),
    "P3-06b: the gzip fallback renames its output to .tar.gz");
  ok(/MenubarShortcut\.displayName = "MenubarShortcut"/.test(read("client/src/components/ui/menubar.tsx")),
    "P4-01: displayName is spelled like React expects");
}

console.log("\n=== verified extra candidates ===");
{
  ok(/await apiRequest\(path, "POST", body\)/.test(read("client/src/pages/agent-identity.tsx")),
    "agent-identity revocation calls apiRequest(url, method, data) in the right order");
  const ct = read("client/src/lib/copyText.ts");
  ok(/finally \{/.test(ct) && /parentNode\.removeChild\(ta\)/.test(ct),
    "copyText cleans its textarea up in finally — no DOM leak on a thrown copy");
  ok(/if \*workers < 1 \{\s*\n\s*\*workers = 1/.test(read("go-processor/cmd/loadgen/main.go")),
    "loadgen clamps -workers to ≥1 (no division-by-zero panic)");
  ok(/EXSIEM_BASE \?\? `http:\/\/localhost:\$\{process\.env\.PORT \|\| "5000"\}`/.test(read("tools/ui-crud-smoke.mjs")),
    "ui-crud-smoke defaults to the real app port");
  const shr = read("tools/service-health-recorder.mjs");
  ok(/MAX_READ = 16 \* 1024 \* 1024/.test(shr) && /skippedBytes/.test(shr),
    "service-health-recorder bounds its first read and counts what it skipped");
}

console.log(`\n=== b42-audit-findings: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);

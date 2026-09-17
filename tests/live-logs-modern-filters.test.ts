/**
 * Live Logs modern filters.
 *
 * The live tail's filter vocabulary was one exact-match level, one exact-match
 * category, and a search box that ignored the source IP — no way to say "only
 * the serious stuff", no way to suppress a noisy source, no threat dimension
 * at all. The bus now supports:
 *
 *   - multi-level:  level=error,warn   ("warning" normalizes to "warn")
 *   - threat floor: minScore=N over the ingest gate's security score, plumbed
 *     from the syslog worker through the batch writer into each live entry.
 *     An entry with NO score counts as 0 — paths that don't score (agents,
 *     OTLP, HEC) are hidden by any floor, and the UI's tooltip says so rather
 *     than inventing a number for them.
 *   - exclude terms: exclude=a,b suppresses matches on message/source/IP
 *   - search now also matches sourceIp
 *
 * Everything here is behavioral where it can be: subscribeLiveLogs is driven
 * with a mock Response and real publishLog calls, so the assertions are about
 * which frames actually reach the socket — not about spellings.
 *
 * Run: npx tsx tests/live-logs-modern-filters.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { subscribeLiveLogs, publishLog, type LiveLogEntry } from "../server/liveLogBus";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✓ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const TENANT = "live-filter-test-tenant";
let seq = 0;
function entry(over: Partial<LiveLogEntry>): LiveLogEntry {
  return {
    timestamp: new Date().toISOString(),
    level: "info", category: "network", source: `src-${seq++}`,
    message: "an ordinary event", tenantId: TENANT, ...over,
  };
}

/** Subscribe with the given opts, publish the entries, return delivered messages. */
function deliver(opts: Parameters<typeof subscribeLiveLogs>[2], entries: LiveLogEntry[]): string[] {
  const frames: string[] = [];
  const res: any = {
    setHeader() {}, flushHeaders() {},
    write(chunk: string) { frames.push(chunk); return true; },
    end() {}, once() {}, on() {},
    writableLength: 0,
  };
  const teardown = subscribeLiveLogs(TENANT, res, opts);
  for (const e of entries) publishLog(TENANT, e);
  teardown();
  return frames
    .filter((f) => f.startsWith("data: "))
    .map((f) => JSON.parse(f.slice(6)).message);
}

console.log("\n=== multi-level severity ===");
{
  const got = deliver({ levelFilter: "error,warn" }, [
    entry({ level: "error", message: "E" }),
    entry({ level: "warn", message: "W" }),
    entry({ level: "info", message: "I" }),
    entry({ level: "debug", message: "D" }),
  ]);
  ok(got.join("") === "EW", `level=error,warn passes exactly error+warn (got ${JSON.stringify(got)})`);
}
{
  const got = deliver({ levelFilter: "warning" }, [
    entry({ level: "warn", message: "W" }),
    entry({ level: "warning", message: "W2" }),
    entry({ level: "info", message: "I" }),
  ]);
  ok(got.join(",") === "W,W2", `"warning" and "warn" are one level to the filter (got ${JSON.stringify(got)})`);
}
{
  const got = deliver({ levelFilter: "error" }, [entry({ level: "error", message: "E" })]);
  ok(got.join("") === "E", "a single level still works (back-compat with the old param)");
}

console.log("\n=== threat-score floor ===");
{
  const got = deliver({ minScore: 8 }, [
    entry({ score: 9, message: "CRIT" }),
    entry({ score: 7, message: "HIGH" }),
    entry({ score: 0, message: "ZERO" }),
    entry({ message: "UNSCORED" }),
  ]);
  ok(got.join("") === "CRIT", `minScore=8 passes only scored entries at or above it (got ${JSON.stringify(got)})`);
}
{
  const got = deliver({ minScore: 3 }, [
    entry({ score: 3, message: "AT" }),
    entry({ score: 2.5, message: "UNDER" }),
  ]);
  ok(got.join("") === "AT", "the floor is inclusive");
}
{
  const got = deliver({}, [entry({ message: "UNSCORED" })]);
  ok(got.join("") === "UNSCORED", "no floor → unscored entries flow (the filter is opt-in)");
}

console.log("\n=== exclude terms ===");
{
  const got = deliver({ excludeFilter: "healthcheck, 10.9.9.9" }, [
    entry({ message: "GET /healthcheck 200" }),
    entry({ message: "login denied", sourceIp: "10.9.9.9" }),
    entry({ message: "login denied", source: "fw-1", sourceIp: "10.1.1.1" }),
  ]);
  ok(got.length === 1 && got[0] === "login denied",
    `exclude suppresses matches on message AND sourceIp (got ${JSON.stringify(got)})`);
}

console.log("\n=== search matches the source IP ===");
{
  const got = deliver({ searchFilter: "203.0.113.7" }, [
    entry({ message: "denied", sourceIp: "203.0.113.7" }),
    entry({ message: "denied", sourceIp: "10.0.0.1" }),
  ]);
  ok(got.length === 1, `an IP in the search box finds the sender (got ${got.length} frames)`);
}

console.log("\n=== log source type: filterable and delivered ===");
{
  const frames: string[] = [];
  const res: any = {
    setHeader() {}, flushHeaders() {},
    write(chunk: string) { frames.push(chunk); return true; },
    end() {}, once() {}, on() {}, writableLength: 0,
  };
  const teardown = subscribeLiveLogs(TENANT, res, { sourceTypeFilter: "iptables,dovecot" });
  publishLog(TENANT, entry({ sourceType: "iptables", message: "FW" }));
  publishLog(TENANT, entry({ sourceType: "Dovecot", message: "MAIL" }));   // case-insensitive
  publishLog(TENANT, entry({ sourceType: "veeam", message: "BK" }));
  publishLog(TENANT, entry({ message: "UNTYPED" }));
  teardown();
  const got = frames.filter((f) => f.startsWith("data: ")).map((f) => JSON.parse(f.slice(6)));
  ok(got.map((g) => g.message).join(",") === "FW,MAIL",
    `sourceType=iptables,dovecot passes exactly those types, case-insensitively (got ${JSON.stringify(got.map((g) => g.message))})`);
  ok(got.every((g) => typeof g.sourceType === "string"),
    "delivered frames carry the sourceType field");
}

console.log("\n=== unfiltered behavior is unchanged ===");
{
  const got = deliver({}, [
    entry({ level: "debug", message: "A" }),
    entry({ level: "error", message: "B", score: 9 }),
  ]);
  ok(got.join("") === "AB", "no filters → every entry flows");
}

console.log("\n=== the score reaches the live entry at all ===");
// The bus can only filter on a score the ingest path actually sends: the
// syslog batch carries the worker's gate score as _liveScore (never persisted
// — the writer's COPY/insert serialize explicit columns), and the writer
// forwards it into each published entry.
const writer = read("server/batchLogWriter.ts");
ok(/_liveScore\?: number;/.test(writer), "BatchLogEntry carries the internal _liveScore field");
ok(/score: typeof log\._liveScore === "number" \? log\._liveScore : undefined,/.test(writer),
  "publishBatchToLiveTail forwards it as the entry's score");
const syslog = read("server/syslogServer.ts");
ok((syslog.match(/_liveScore:\s+e\.score/g) ?? []).length >= 2,
  "both syslog gate paths (sync + cold) attach the worker's score");

console.log("\n=== the type reaches the live entry from storage truth ===");
// The writer forwards the vendor parser every ingest path already records in
// rawPayload (parserUsed), with the transport agent type as the fallback — the
// same value the stored row carries, so live and search agree on identity.
ok(/sourceType: \(log\.rawPayload as any\)\?\.parserUsed \|\| \(log as any\)\.sourceAgentType \|\| undefined,/.test(writer),
  "publishBatchToLiveTail derives sourceType from rawPayload.parserUsed, transport fallback");

console.log("\n=== the route exposes the new vocabulary ===");
const routes = readRouteSource();
const liveAt = routes.indexOf('app.get("/api/logs/live"');
const liveBody = routes.slice(liveAt, liveAt + 3400);
ok(/excludeFilter\s*=\s*\(req\.query\.exclude/.test(liveBody), "?exclude is parsed");
ok(/Number\(req\.query\.minScore\)/.test(liveBody), "?minScore is parsed (validated numeric)");
ok(/excludeFilter,\s*\n\s*minScore,\s*\n\s*sourceTypeFilter,/.test(liveBody),
  "…and exclude/minScore/sourceType all reach the subscription");

console.log("\n=== the page offers the filters ===");
const page = read("client/src/pages/live-logs.tsx");
ok(/data-testid="severity-chips"/.test(page) && /chip-level-\$\{level\}/.test(page),
  "multi-select severity chips replace the single-level dropdown");
ok(/data-testid="threat-filter"/.test(page) && /Critical 8\+/.test(page),
  "the threat quick filter offers a Critical band");
ok(/hidden by any floor/.test(page),
  "…and states that unscored paths are hidden by a floor, rather than inventing a score");
ok(/data-testid="input-live-exclude"/.test(page), "an exclude-terms input exists");
ok(/onFilterCategory/.test(page) && /onFilterSource\b/.test(page) && /onFilterSourceType/.test(page),
  "rows are click-to-filter (category, source, and source type)");
ok(/data-testid="select-source-type"/.test(page) && /seenTypes/.test(page),
  "a source-type dropdown exists, built from types seen in the stream (open vocabulary, no hardcoded list)");
const search = read("client/src/pages/log-search.tsx");
ok(/badge-source-type-\$\{log\.id\}/.test(search) && /parserUsed \?\? log\.sourceAgentType/.test(search),
  "the search page badges every result with its log source type");
ok(/if \(has && prev\.length === 1\) return prev;/.test(page),
  "the last severity chip cannot be toggled off (an empty set would read as a dead stream)");

console.log(`\n${passed} passed, ${failed} failed`);
if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
process.exit(failed > 0 ? 1 : 0);

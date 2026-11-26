/**
 * Regression: the Operations Dashboard's health panel could not report a fault.
 *
 * DEFECT (server/routes/productionSiem.ts, GET /api/siem/system-health):
 *
 *   const health = { status: 'healthy', ... }
 *
 * The aggregate status was the literal string, computed from nothing. The
 * handler DID probe the database (`SELECT 1`, setting dbHealthy) and reported
 * `components.database: 'degraded'` on failure — but the top-level `status`
 * ignored it, so the dashboard's headline indicator rendered a pulsing green dot
 * and "All Systems Operational" while the database was unreachable. That
 * indicator is the one thing an operator glances at.
 *
 * Three more components were constants that no condition could change:
 *   • log_ingestion: 'healthy' — even while the batch writer was shedding events
 *   • correlation_engine: 'healthy' — even with zero rules enabled
 *   • storage: { status: 'healthy', usagePercent: 0 } — nothing was ever checked
 *
 * And two "Performance Metrics" were literal zeros, so the card read
 * "0 requests/min" and "0ms latency" while serving that very request. Disk usage
 * was likewise a literal 0 carrying the comment "Would need os-level disk
 * check" — a full disk displayed as plenty of headroom. (Measured on a live
 * install after the fix: 89%.)
 *
 * FIX: the aggregate follows the components; ingestion degrades on dropped
 * events; correlation reports inactive with no enabled rules; storage is a real
 * statfs and is `unknown` rather than 0% when it cannot be measured; the two
 * fabricated performance figures are gone.
 *
 * Run:
 *   npx tsx tests/operations-system-health-derived.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const server = readFileSync(join(here, "..", "server", "routes", "productionSiem.ts"), "utf8");
const page = readFileSync(join(here, "..", "client", "src", "pages", "operations-dashboard.tsx"), "utf8");

const stripComments = (src: string) =>
  src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "").replace(/\{\/\*[\s\S]*?\*\/\}/g, "");
const serverCode = stripComments(server);
const pageCode = stripComments(page);

// ── 1. The aggregate is derived from the components ─────────────────────────
ok(!/const health = \{\s*status: 'healthy',/.test(serverCode),
  "the aggregate status is no longer the literal 'healthy'");
ok(/const componentStatuses = Object\.values\(components\)\.map/.test(serverCode),
  "the aggregate reads the component statuses");
ok(/const aggregateStatus = componentStatuses\.includes\('degraded'\)/.test(serverCode),
  "any degraded component degrades the aggregate");
ok(/status: aggregateStatus/.test(serverCode),
  "the response reports the derived aggregate");

// ── 2. Components that were constants now have conditions ───────────────────
ok(!/log_ingestion: \{ status: 'healthy'/.test(serverCode),
  "log_ingestion is no longer unconditionally healthy");
ok(/status: \(dropped > 0 \|\| spoolEvicted > 0 \|\| spoolBacklogBytes > 0( \|\| fleet\.[\w.]+ > 0)*\) \? 'degraded' : 'healthy'/.test(serverCode),
  "log_ingestion degrades on drops OR queue back-pressure (spool backlog / disk-full evictions)");
// A syslog listener that could not bind is retried; while it is closed the node
// accepts nothing on it, whatever the counters above say.
ok(/\|\| fleet\.syslogListenersDown > 0 \|\| fleet\.nodeHealth\.listenersDown\.length > 0\) \? 'degraded'/.test(serverCode) && /listenersDown: fleet\.nodeHealth\.listenersDown/.test(serverCode),
  "log_ingestion also degrades, and names them, while any ingest listener (syslog, Beats, NetFlow, IPFIX) is not open");
ok(/background_jobs: fleet\.nodeHealth\.backgroundJobs/.test(serverCode),
  "background_jobs is a component: degraded, with the job named, while a background job is stuck");
ok(!/correlation_engine: \{ status: 'healthy'/.test(serverCode),
  "correlation_engine is no longer unconditionally healthy");
ok(/status: correlationRuleCount > 0 \? 'healthy' : 'inactive'/.test(serverCode),
  "correlation_engine reports inactive with no enabled rules");
ok(!/storage: \{ status: 'healthy', usagePercent: 0 \}/.test(serverCode),
  "storage no longer reports healthy at a hardcoded 0%");
ok(/fsp\.statfs\(process\.cwd\(\)\)/.test(serverCode),
  "disk usage is a real statfs call");
ok(/diskUsagePercent === null \? 'unknown'/.test(serverCode),
  "storage is 'unknown' — not healthy — when disk usage cannot be measured");
ok(/diskUsagePercent >= 90 \? 'degraded'/.test(serverCode),
  "a nearly-full disk degrades storage");

// ── 2b. B48 EXSIEM-B48-UI-006: measured pressure feeds the aggregate ─────────
// The Build 48 audit page showed 96% memory beside a green "All Systems
// Operational" banner: memory (and queue back-pressure) were measured and
// rendered but excluded from the aggregate. Both must gate it now.
ok(/memory: \{\s*status: memoryUsagePercent >= 90 \? 'degraded' : 'healthy'/.test(serverCode),
  "memory pressure is a component with the production 90% degraded threshold");
ok(/usagePercent: memoryUsagePercent/.test(serverCode),
  "…and it carries the same measured value the metrics panel displays");
// Pin what these derive FROM, not one exact spelling: the counters are now
// read fleet-first (getClusterStats) because the spool lives in the ingest
// workers, with the process-local writer as the single-process fallback. What
// must hold is unchanged — the values come from the real spool counters and
// are not invented, and the local writer remains reachable as the fallback.
ok(/spoolBacklogBytes = [^\n;]*batchStats\?\.spoolBytes \|\| 0/.test(serverCode),
  "queue back-pressure reads the writer's durable-spool backlog");
ok(/spoolEvicted = [^\n;]*batchStats\?\.spoolDroppedDiskFull \|\| 0/.test(serverCode),
  "…and the spool's disk-full evictions (the one sanctioned loss)");
ok(/scope: "database"/.test(serverCode),
  "dashboard/summary labels its health as a database probe, not an all-systems claim");

// ── 3. Fabricated performance figures are gone ──────────────────────────────
ok(!/requestsPerMinute: 0/.test(serverCode), "the literal requestsPerMinute: 0 is gone");
ok(!/averageLatency: 0/.test(serverCode), "the literal averageLatency: 0 is gone");
ok(!/diskUsage: 0,/.test(serverCode), "the literal diskUsage: 0 metric is gone");
ok(/diskUsage: diskUsagePercent/.test(serverCode), "diskUsage carries the measured value (or null)");
ok(!/health\?\.metrics\?\.requestsPerMinute/.test(pageCode),
  "the page no longer renders the fabricated requests/min");
ok(!/health\?\.metrics\?\.averageLatency/.test(pageCode),
  "the page no longer renders the fabricated average latency");
ok(/diskUsage: number \| null/.test(page),
  "the client type admits an unmeasured disk usage");
ok(/health\?\.metrics\?\.diskUsage == null \? "Unknown"/.test(pageCode),
  "an unmeasured disk usage renders as Unknown rather than 0%");

// ── 4. The headline indicator can show all three states ─────────────────────
ok(/health\?\.status === 'degraded' \? 'System Issues Detected'/.test(pageCode),
  "a degraded aggregate reads as System Issues Detected");
ok(/'System Status Unknown'/.test(pageCode),
  "an undeterminable aggregate is distinct from healthy");
ok(/comp\.status === 'degraded' \? 'destructive'/.test(pageCode),
  "only a degraded component renders as a failure");
ok(/: 'secondary'/.test(pageCode),
  "'inactive' and 'unknown' components render neutrally rather than as failures");

// ── 5. Replicate the aggregate and check each outcome ───────────────────────
const aggregate = (statuses: string[]) =>
  statuses.includes("degraded") ? "degraded" : statuses.includes("unknown") ? "unknown" : "healthy";

ok(aggregate(["healthy", "healthy", "healthy"]) === "healthy",
  "all components healthy means the system is healthy");
ok(aggregate(["healthy", "degraded", "healthy"]) === "degraded",
  "a degraded DATABASE degrades the aggregate — the exact case the old literal hid");
ok(aggregate(["healthy", "unknown", "healthy"]) === "unknown",
  "an unmeasurable component makes the aggregate unknown, never healthy");
ok(aggregate(["degraded", "unknown"]) === "degraded",
  "degraded outranks unknown");
ok(aggregate(["healthy", "inactive"]) === "healthy",
  "'inactive' (no AI models, a legitimate configuration) does not degrade the system");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");

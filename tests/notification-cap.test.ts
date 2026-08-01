/**
 * The notification fan-out cap must bound what an operator actually pays for,
 * and must never suppress a page in silence.
 *
 * `NOTIFICATION_RATE_LIMIT_PER_MIN` exists because a grouped correlation rule
 * fires once per distinct group value with no global cooldown: an attacker
 * spraying from many source IPs produces N alerts → N × (connectors × channels)
 * outbound messages. PagerDuty pages, billed Twilio SMS, SendGrid quota. It is a
 * cost-amplification and availability control, and it had three defects.
 *
 * 1. IT COUNTED PER WORKER. `_notifyRateWindow` was a module-level Map, so each
 *    of up to CLUSTER_WORKERS (production default cap 8) workers enforced its
 *    own private copy of the budget. An operator who capped notifications at
 *    60/minute could still be billed for up to 480 — on the one control whose
 *    entire purpose is bounding third-party spend.
 *
 * 2. SUPPRESSION WAS ONLY REPORTED IF ANOTHER NOTIFICATION ARRIVED LATER. The
 *    log fired from inside the window-roll branch:
 *
 *        if (!w || now - w.windowStart >= 60_000) {
 *          if (w && w.suppressed > 0) plog.warn(`… ${w.suppressed} suppressed …`);
 *
 *    which only runs when the NEXT notification for that tenant shows up in a
 *    LATER window. A burst that suppressed 500 messages and then stopped — the
 *    normal shape of a spray, and exactly the case the cap exists for — was
 *    never reported at all. The operator's pages were dropped in silence, and
 *    the only record of it was waiting on a notification that never came.
 *    Reporting is now driven by a TIMER, so the end of a storm is when the
 *    report happens rather than what prevents it.
 *
 * 3. THE MAP NEVER EVICTED. Every tenant that ever fired a notification left a
 *    permanent entry, in a worker designed to run for months. The sibling
 *    limiters (apiKeyService, tenantQuotas) both grew explicit bounded maps
 *    after the same leak; this one was missed. The cluster limiter bounds its
 *    own key space, so it is fixed by construction here.
 *
 * And the suppression count is now a `/metrics` counter, node-wide. A control
 * that withholds pages must be observable as a number, not only as a log line
 * somebody has to already suspect and go looking for.
 *
 * CRITICAL severity still bypasses the cap entirely, and the whole feature is
 * still default-off (limit 0 ⇒ byte-for-byte previous behaviour).
 *
 * Pure/static: no cluster, no DB. Runs in the unit job.
 * Usage: npx tsx tests/notification-cap.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => { try { return readFileSync(join(ROOT, p), "utf8"); } catch { return ""; } };

const pipeline = read("server/realtimePipeline.ts");
// Strip comments: this file documents the removed code at length and matching
// that prose would pass while the bug was back.
const code = pipeline.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

console.log("\n=== 1. the budget is the fleet's, not each worker's ===");
{
  // Model the old behaviour to show the scale rather than assert it abstractly.
  const perWorker = (limit: number, workers: number, notifications: number) => {
    const counts = new Array(workers).fill(0);
    let sent = 0;
    for (let i = 0; i < notifications; i++) {
      const w = i % workers;
      if (counts[w] < limit) { counts[w]++; sent++; }
    }
    return sent;
  };
  ok(perWorker(60, 8, 2000) === 480,
    "a 60/min cap sent up to 480 messages across 8 workers — 8× the operator's spend ceiling");

  ok(/new ClusterRateLimiter\("notify", 60_000\)/.test(code),
    "counting now goes through the cluster limiter, so the fleet shares one budget");
  ok(!/_notifyRateWindow/.test(code),
    "…and the per-worker Map is gone entirely");
}

console.log("\n=== 2. a storm that ENDS is still reported ===");
{
  // The heart of it: the old report lived inside the window-roll branch, so it
  // could only fire if the tenant sent another notification later.
  ok(/export function flushNotificationSuppression/.test(code),
    "suppression is flushed by an explicit function…");
  ok(/setInterval\(flushNotificationSuppression, 60_000\)/.test(code),
    "…driven by a TIMER, not by the arrival of the next notification");
  ok(!/if \(w && w\.suppressed > 0\)/.test(code),
    "the old report-on-next-notification branch is gone");

  // The flush must be reachable from a test without waiting a minute, or nobody
  // will ever exercise it.
  ok(/export const _notifySuppressionTimer/.test(code) && /\.unref\(\)/.test(code),
    "the timer is exported and unref'd so it neither leaks nor pins the process");

  // Ordering matters: the pending map must be cleared AFTER logging, or a flush
  // would silently discard exactly what it was meant to report.
  const flushBody = code.slice(code.indexOf("export function flushNotificationSuppression"),
                               code.indexOf("export const _notifySuppressionTimer"));
  ok(flushBody.indexOf("plog.warn") < flushBody.indexOf("_pendingSuppression.clear()"),
    "…and it logs BEFORE clearing, so a flush cannot discard the thing it reports");
}

console.log("\n=== 3. the map cannot grow forever ===");
{
  ok(/_pendingSuppression\.clear\(\)/.test(code),
    "the pending-report map is emptied every flush, so it holds at most one window of tenants");
  // The counting map is the cluster limiter's, which bounds its own key space.
  const crl = read("server/clusterRateLimiter.ts");
  ok(/RATE_LIMIT_MAX_KEYS/.test(crl) && /private evict\(/.test(crl),
    "…and the counting keys live in the limiter, which evicts and hard-caps its key space");
}

console.log("\n=== suppressed pages are a NUMBER, not just a log line ===");
{
  const metrics = read("server/routes/metrics.ts");
  ok(/exsiem_notifications_suppressed_total/.test(metrics),
    "/metrics publishes the suppression counter");
  ok(/fleet\.available \? fleet\.notifySuppressed/.test(metrics),
    "…node-wide, so it cannot hide on a worker the scrape did not land on");
  ok(/pages\/SMS were withheld/.test(metrics),
    "…and the HELP text says plainly what a non-zero value means");

  const cl = read("server/cluster.ts");
  ok(/notifySuppressed:\s*sumAll\("notifySuppressed"\)/.test(cl),
    "cluster.ts sums it as a COUNTER (stale workers included — no phantom reset)");
  ok(/notifySuppressed: Number\(msg\.notifySuppressed\) \|\| 0/.test(cl),
    "…and coerces it off the wire, so an older worker mid-rolling-restart cannot make it NaN");
  ok(/notifySuppressed:\s*getNotificationsSuppressed\(\)/.test(read("server/index.ts")),
    "…and the worker actually reports it (an unreported counter would read as a constant 0)");
}

console.log("\n=== the safety properties are unchanged ===");
{
  ok(/String\(severity\)\.toLowerCase\(\) === "critical"\) return false/.test(code),
    "CRITICAL still bypasses the cap — a real page is never withheld for budget");
  ok(/NOTIFICATION_RATE_LIMIT_PER_MIN \|\| "0"/.test(code) && /limit <= 0\) return false/.test(code),
    "…and the feature is still default-off, so an operator who never set it sees no change");
  ok(/_notifySuppressedTotal\+\+/.test(code),
    "every suppression increments the durable counter, not only the per-window one");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
process.exit(0);

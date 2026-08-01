/**
 * Per-tenant notification rate cap (alerting/notification-routing audit F1).
 *
 * Grouped correlation rules fire once per distinct group value with no global
 * cooldown, so an attacker spraying from many source IPs produces N distinct
 * alerts → N × (connectors + channels) outbound messages (PagerDuty pages, billed
 * Twilio SMS, SendGrid quota) — a cost-amplification / availability vector that can
 * also drown a genuine alert in noise.
 *
 * `dispatchAlertNotifications` consults an opt-in per-tenant/minute cap
 * (NOTIFICATION_RATE_LIMIT_PER_MIN, default 0 = disabled). Above the budget,
 * non-critical notifications are suppressed and counted; CRITICAL severity ALWAYS
 * bypasses the cap so a real page is never dropped.
 *
 * Since 2.716.0 the budget is FLEET-WIDE (ClusterRateLimiter, 60s window) rather
 * than per worker, and suppression is reported on a timer so a burst that ends is
 * still reported. This test pins those invariants, not the old per-worker map.
 *
 * Source-invariant on realtimePipeline.ts.
 *
 * Usage: npx tsx tests/notification-rate-cap.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readFileSync(join(__dirname, "..", "server", "realtimePipeline.ts"), "utf8");

const fnStart = src.indexOf("function notificationRateExceeded");
ok(fnStart !== -1, "notificationRateExceeded gate present");
// Extract the function body by brace matching — the old slice hunted for a
// literal "return false;\n}" ending and silently grabbed the wrong range after
// the 2.716.0 rewrite, failing every assertion below for the wrong reason.
const braceStart = src.indexOf("{", fnStart);
let depth = 0, fnEnd = braceStart;
for (let i = braceStart; i < src.length; i++) {
  if (src[i] === "{") depth++;
  else if (src[i] === "}") { depth--; if (depth === 0) { fnEnd = i + 1; break; } }
}
const fnBody = src.slice(fnStart, fnEnd);

console.log("Rate cap behavior:");
ok(
  /NOTIFICATION_RATE_LIMIT_PER_MIN\s*\|\|\s*["']0["']/.test(fnBody),
  "reads NOTIFICATION_RATE_LIMIT_PER_MIN, default 0",
);
ok(
  /limit\s*<=\s*0\s*\)\s*return false/.test(fnBody),
  "disabled (limit<=0) → never caps (opt-in)",
);
// Critical always bypasses.
ok(
  /severity[\s\S]{0,60}?===\s*["']critical["'][\s\S]{0,30}?return false/.test(fnBody),
  "CRITICAL severity always bypasses the cap (never dropped)",
);
// The budget is enforced by the CLUSTER limiter (shared across workers), keyed by
// tenant, over a 60s window — a per-worker map multiplied the cap by CLUSTER_WORKERS.
ok(
  /_notifyLimiter\.tryConsume\(tenantId,\s*limit/.test(fnBody),
  "per-tenant budget consumed through the cluster limiter",
);
ok(
  /const _notifyLimiter = new ClusterRateLimiter\("notify", 60_000\)/.test(src),
  "the limiter is fleet-wide with a 60s window (not a per-worker map)",
);
ok(!/_notifyRateWindow/.test(src), "the old per-worker window map is gone");
// Over budget → counted (metrics + pending report) and signalled.
ok(
  /_notifySuppressedTotal\+\+;[\s\S]{0,120}?_pendingSuppression\.set\(tenantId[\s\S]{0,120}?return true/.test(fnBody),
  "beyond the budget → suppress (count) and signal exceeded",
);
// Suppression is reported on a TIMER — the old report-on-next-window-roll design
// stayed silent forever when a burst suppressed and then stopped.
ok(
  /setInterval\(flushNotificationSuppression, 60_000\)/.test(src),
  "suppression is reported on a timer, so a storm that ends is still reported",
);

console.log("\nWiring into dispatch:");
const dispIdx = src.indexOf("export async function dispatchAlertNotifications");
const dispHead = src.slice(dispIdx, dispIdx + 900);
ok(
  /notificationRateExceeded\(tenantId,\s*alert\?\.severity[\s\S]{0,40}?\)\)\s*return/.test(dispHead),
  "dispatchAlertNotifications returns early when the cap is exceeded",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

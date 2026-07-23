/**
 * Per-tenant notification rate cap (alerting/notification-routing audit F1).
 *
 * Grouped correlation rules fire once per distinct group value with no global
 * cooldown, so an attacker spraying from many source IPs produces N distinct
 * alerts → N × (connectors + channels) outbound messages (PagerDuty pages, billed
 * Twilio SMS, SendGrid quota) — a cost-amplification / availability vector that can
 * also drown a genuine alert in noise.
 *
 * `dispatchAlertNotifications` now consults an opt-in per-tenant/minute cap
 * (NOTIFICATION_RATE_LIMIT_PER_MIN, default 0 = disabled). Above the budget,
 * non-critical notifications are suppressed and counted; CRITICAL severity ALWAYS
 * bypasses the cap so a real page is never dropped.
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
const fnBody = src.slice(fnStart, src.indexOf("\n}", src.indexOf("return false;\n}", fnStart)) + 2);
ok(fnStart !== -1, "notificationRateExceeded gate present");

console.log("Rate cap behavior:");
// Default off: limit <= 0 → not exceeded (byte-for-byte current behavior).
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
// Per-tenant window keyed by tenantId, 60s.
ok(
  /_notifyRateWindow\.get\(tenantId\)/.test(fnBody) && /60_?000/.test(fnBody),
  "per-tenant sliding 60s window",
);
// Over budget → suppressed++ and returns true.
ok(
  /w\.count\s*>=\s*limit\s*\)\s*\{\s*w\.suppressed\+\+;\s*return true/.test(fnBody),
  "beyond the budget → suppress (count) and signal exceeded",
);
// Suppression is surfaced once per window.
ok(
  /suppressed[\s\S]{0,80}?plog\.warn/.test(fnBody),
  "a suppressed batch is logged once when the window rolls",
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

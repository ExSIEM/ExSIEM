/**
 * Notification dispatch correctness — on-call dedup identity, severity mapping,
 * and Slack header length (delivery-loss guards).
 *
 * Three real defects in the outbound notification layer (server/integrationService.ts):
 *
 *  1. OpsGenie carried NO dedup `alias`. OpsGenie collapses repeated CREATEs only
 *     while an OPEN alert with the same alias exists — without it, every correlation
 *     cycle for the SAME detection opened a brand-new OpsGenie alert and re-paged
 *     on-call. PagerDuty (dedup_key) and VictorOps (entity_id) already used
 *     stableAlertKey; OpsGenie was left out. The alias must be STABLE for the same
 *     alert identity (alertId/offenseId, else title+source) and DISTINCT for genuinely
 *     different alerts, and must ignore the volatile timestamp.
 *
 *  2. VictorOps severity map omitted `info` → an info alert fell to the 'WARNING'
 *     default, inverting the scale (info paged as more severe than low's INFO).
 *
 *  3. Slack `header` plain_text caps at 150 chars; over it the incoming webhook 400s
 *     (invalid_blocks) and the alert is dropped. Long correlation-rule titles must be
 *     clamped so the message still delivers.
 *
 * Behavioral (exported pure helpers) + source-invariant on the payload wiring.
 *
 * Run: npx tsx tests/notification-dedup-severity.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://exsiem:exsiem@localhost:5432/exsiem";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) { passed++; } else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

async function main() {
  const { stableAlertKey, slackHeaderText } = await import("../server/integrationService");

  const base = {
    title: "Brute force detected",
    message: "50 failed logins",
    severity: "high" as const,
    source: "correlation_engine",
    timestamp: new Date().toISOString(),
  };

  console.log("\n── OpsGenie/PagerDuty/VictorOps dedup identity (stableAlertKey) ──");
  // Same alertId at two different times (t1 != t2) → SAME key (collapses re-pages).
  const withId = (id: string, ts: string) => ({ ...base, timestamp: ts, metadata: { alertId: id } });
  const k1 = stableAlertKey(withId("alert-abc", "2026-01-01T00:00:00Z"));
  const k2 = stableAlertKey(withId("alert-abc", "2026-06-01T12:34:56Z"));
  ok(k1 === k2, "same alertId → same dedup key across correlation cycles (timestamp is ignored)");

  // Distinct alertIds → DISTINCT keys (genuinely separate incidents each page).
  const k3 = stableAlertKey(withId("alert-xyz", "2026-01-01T00:00:00Z"));
  ok(k1 !== k3, "different alertId → different dedup key (distinct incidents not suppressed)");

  // offenseId is honored when alertId is absent.
  const kOff1 = stableAlertKey({ ...base, metadata: { offenseId: "off-1" } });
  const kOff2 = stableAlertKey({ ...base, timestamp: "2027-01-01T00:00:00Z", metadata: { offenseId: "off-1" } });
  ok(kOff1 === kOff2, "same offenseId → same key");

  // No id → falls back to title+source (stable), NOT to Date.now() (would spam).
  const kNoId1 = stableAlertKey({ ...base });
  const kNoId2 = stableAlertKey({ ...base, timestamp: "2099-01-01T00:00:00Z" });
  ok(kNoId1 === kNoId2, "no id → title+source key is stable (not time-based)");
  const kOtherTitle = stableAlertKey({ ...base, title: "Different alert" });
  ok(kNoId1 !== kOtherTitle, "different title → different fallback key");
  ok(/^exsiem-[0-9a-f]{32}$/.test(k1), "key shape is exsiem-<32 hex> (well under OpsGenie's 512-char alias cap)");

  console.log("\n── Slack header is clamped to Slack's 150-char limit ──");
  ok(slackHeaderText("🚨 short title") === "🚨 short title", "short header passes through unchanged");
  const longTitle = "🚨 " + "A".repeat(400);
  const clamped = slackHeaderText(longTitle);
  ok(Array.from(clamped).length <= 150, `long header clamped to <=150 code points (got ${Array.from(clamped).length})`);
  ok(clamped.endsWith("…"), "clamped header ends with an ellipsis so truncation is visible");
  ok(slackHeaderText("x".repeat(150)).length === 150, "exactly-150 header is not truncated");

  console.log("\n── Source-invariants: the payloads are wired to the fixes ──");
  const svc = readFileSync(join(ROOT, "server", "integrationService.ts"), "utf8");

  // OpsGenie payload carries alias: stableAlertKey(payload)
  const ogIdx = svc.indexOf("opsGeniePayload = {");
  const ogBody = svc.slice(ogIdx, svc.indexOf("};", ogIdx));
  ok(/alias:\s*stableAlertKey\(payload\)/.test(ogBody), "OpsGenie payload includes alias: stableAlertKey(payload)");

  // VictorOps severity map now maps info → INFO
  ok(/severityMap:\s*Record<string,\s*string>\s*=\s*\{[^}]*info:\s*'INFO'[^}]*\}/.test(svc),
    "VictorOps severityMap maps info → 'INFO'");

  // Slack header uses the clamp helper
  ok(/text:\s*slackHeaderText\(`\$\{emoji\} \$\{payload\.title\}`\)/.test(svc),
    "Slack header text goes through slackHeaderText()");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Notification dedup/severity: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("Failures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ All notification dedup/severity tests passed!");
}

main().catch(e => { console.error("crash:", e); process.exit(2); });

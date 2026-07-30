/**
 * Regression: OCSF export must map the CANONICAL "warning" level to OCSF
 * severity Medium (severity_id 3), not Unknown (0).
 *
 * server/autoLogNormalizer.ts normalizeLevel() collapses every warning-class
 * event (WARN/WARNING, HTTP 4xx, blocked firewall hits, medium/high-severity
 * syslog, …) to the literal level string "warning" before it is stored in
 * security_logs. OCSF's LEVEL_SEVERITY map only keyed "warn", so toOcsf() looked
 * up "warning" → undefined → { id: 0, name: "Unknown" }. Result: the OCSF export
 * feed (AWS Security Lake / Splunk / Panther / Snowflake) received EVERY warning
 * log labelled severity Unknown, and fromOcsf() then downgraded it to "info" on
 * round-trip — a systematic, silent severity mislabel across an entire severity
 * class of the exported data.
 *
 * Pure (no DB). Run: npx tsx tests/ocsf-warning-severity.test.ts
 * Fails-on-revert: remove the `warning` key from LEVEL_SEVERITY and the first two
 * assertions flip (severity_id 0 / "Unknown").
 */
import { toOcsf, fromOcsf } from "../server/ocsf.ts";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== OCSF export: canonical \"warning\" level → Medium (severity_id 3) ===");
{
  // Exactly the shape a stored warning log has: level is the canonical "warning"
  // that normalizeLevel() emits (NOT "warn").
  const warnLog = {
    id: "22222222-2222-2222-2222-222222222222",
    timestamp: new Date("2024-06-01T12:00:00.000Z"),
    source: "fw01",
    level: "warning",
    message: "Blocked inbound connection from 198.51.100.7",
    category: "firewall",
    sourceIp: "198.51.100.7",
  };

  const ev = toOcsf(warnLog);
  // Core defect: pre-fix this was 0 / "Unknown".
  ok(ev.severity_id === 3, `"warning" → severity_id 3 (got ${ev.severity_id})`);
  ok(ev.severity === "Medium", `"warning" → severity "Medium" (got ${JSON.stringify(ev.severity)})`);

  // Round-trip must NOT downgrade a warning to info. Pre-fix: severity_id 0 →
  // SEVERITY_LEVEL[0] = "info". Post-fix: severity_id 3 → warning-class level.
  const back = fromOcsf(ev);
  ok(back.level !== "info", `warning round-trip is not silently downgraded to "info" (got ${JSON.stringify(back.level)})`);
  ok(back.level === "warn" || back.level === "warning", `warning round-trip stays a warning-class level (got ${JSON.stringify(back.level)})`);

  // Guard the untouched mappings so the additive fix didn't shift anything else.
  ok(toOcsf({ level: "warn" }).severity_id === 3, `legacy "warn" alias still maps to 3`);
  ok(toOcsf({ level: "error" }).severity_id === 4, `"error" still maps to 4 (High)`);
  ok(toOcsf({ level: "info" }).severity_id === 1, `"info" still maps to 1 (Informational)`);
  ok(toOcsf({ level: "weird" as any }).severity_id === 0, `genuinely-unknown level still maps to 0 (Unknown)`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

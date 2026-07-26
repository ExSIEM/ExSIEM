/**
 * Suppression suggestions must match the runtime suppression check's taxonomy.
 *
 * The runtime alert-level suppression (realtimePipeline shouldSuppress) matches against
 * the TRIGGER LOG's fields — it builds alertData.category from triggerLog.category. But a
 * correlation alert's own `category` column is the synthetic 'other' (createAlertFromRule
 * hard-codes it). The suppression suggesters (suggestSuppressionRule +
 * suggestSuppressionRulesFromHistory) used to key their proposed `category=` condition on
 * alerts.category, so for correlation alerts they proposed `category='other'` — a value the
 * runtime NEVER sees (it sees the log category). The suggested rule could never match: an
 * analyst applied it, believed the noisy FP pattern was suppressed, and alerts kept firing.
 *
 * The fix derives the suggested category from the alert's representative SOURCE LOG
 * (source_log_ids[1] → security_logs.category) — the same taxonomy the runtime evaluates —
 * so a suggested rule actually suppresses.
 *
 * Behavioral: buildCategorySuggestion + shouldSuppress are pure/exported (no DB). A
 * suggestion built from the LOG category matches a runtime alert; one built from the alert
 * enum 'other' does NOT (the old dead-rule bug). Source-invariant: both suggesters now join
 * security_logs and group/derive by the log category.
 *
 * Usage: npx tsx tests/suppression-suggestion-taxonomy.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));

const { buildCategorySuggestion, shouldSuppress } = await import("../server/suppressionEngine");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

function ruleFrom(suggestion: any) {
  return {
    id: "r1", name: "x", description: "", tenantId: "t",
    conditions: suggestion.conditions,
    suppressDurationMinutes: 1440, reason: "", createdBy: "", hitCount: 0,
    isActive: true, createdAt: new Date(),
  } as any;
}

console.log("A suggestion built from the LOG category matches the runtime check:");

// The runtime alertData shape (realtimePipeline): category = the TRIGGER LOG's category.
const runtimeAlert = { message: "failed login", sourceIp: "1.2.3.4", category: "authentication", source: "auth-svc", level: "warn" };

const logCatSuggestion = buildCategorySuggestion("authentication", 5);
ok(shouldSuppress(runtimeAlert, [ruleFrom(logCatSuggestion)]).suppressed === true,
  "a suggestion keyed on the LOG category ('authentication') suppresses the matching runtime alert");

// The OLD behavior: a suggestion keyed on the alert enum 'other' (what correlation alerts
// store) does NOT match the runtime log category — the dead-rule bug this fix removes.
const otherSuggestion = buildCategorySuggestion("other", 5);
ok(shouldSuppress(runtimeAlert, [ruleFrom(otherSuggestion)]).suppressed === false,
  "a suggestion keyed on the alert enum 'other' does NOT match the runtime log category (the old dead rule)");

console.log("\nBoth suggesters derive the category from the source LOG, not alerts.category:");
const src = readFileSync(join(__dirname, "..", "server", "suppressionEngine.ts"), "utf8");

// Per-alert suggester: joins security_logs via source_log_ids and reads the log category.
ok(/LEFT JOIN security_logs sl ON sl\.id = a\.source_log_ids\[1\]/.test(src),
  "suggestSuppressionRule joins the representative source log (source_log_ids[1])");
ok(/sl\.category AS log_category/.test(src),
  "suggestSuppressionRule reads the log category");
ok(/alert\.log_category\s*\|\|/.test(src),
  "suggestSuppressionRule prefers the log category over the alert's synthetic category");

// History suggester: groups by the log category, not alerts.category.
ok(/JOIN security_logs sl ON sl\.id = a\.source_log_ids\[1\][\s\S]{0,200}GROUP BY sl\.category/.test(src),
  "suggestSuppressionRulesFromHistory groups FP alerts by the source log's category");
ok(!/GROUP BY category\b/.test(src),
  "the old GROUP BY alerts.category (synthetic 'other') is gone");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);

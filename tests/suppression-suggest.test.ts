/**
 * Suppression-rule suggestion contract (FP-history-wide "Suggest Rules").
 *
 * The suppression-rules page's page-level "Suggest Rules" button POSTs
 * /api/siem/suppression-rules/suggest with no body and expects
 * {suggestions:[…]}, but the endpoint used to require a single alertId and
 * return {suggestion} — so the button was broken. The route now branches: an
 * alertId yields the single suggestion; no body yields FP-history-wide
 * suggestions. This pins the suggestion SHAPE (exactly what the client's
 * applySuggestion consumes) so the two can't drift again.
 *
 * Stub env lets the engine import without a DB.
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { buildCategorySuggestion } = await import("../server/suppressionEngine.ts");

  console.log("\n=== buildCategorySuggestion produces the shape the UI applies ===");
  const s: any = buildCategorySuggestion("authentication", 7);
  // client applySuggestion reads: name, description, suppressDurationMinutes, reason, conditions
  ok(s.name === "Suppress authentication (auto-suggested)", "name names the category");
  ok(typeof s.description === "string" && s.description.includes("7"), "description surfaces the FP count");
  ok(s.suppressDurationMinutes === 1440, "defaults to a 24h suppression window");
  ok(typeof s.reason === "string" && s.reason.includes("authentication"), "reason references the category");
  ok(Array.isArray(s.conditions) && s.conditions.length === 1, "carries exactly one condition");
  ok(s.conditions[0].field === "category" && s.conditions[0].operator === "equals" && s.conditions[0].value === "authentication",
    "condition matches on category = <the category>");

  console.log("\n=== every field the client reads is present (no undefined leak) ===");
  for (const k of ["name", "description", "suppressDurationMinutes", "reason", "conditions"]) {
    ok(s[k] !== undefined, `suggestion.${k} is defined`);
  }

  console.log("\n=== the route branches on alertId (source-invariant) ===");
  const routeSrc = readFileSync(join(__dirname, "..", "server", "routes", "productionSiem.ts"), "utf8");
  ok(/if \(alertId\)[\s\S]{0,120}res\.json\(\{ suggestion \}\)/.test(routeSrc), "with an alertId → single {suggestion}");
  ok(/suggestSuppressionRulesFromHistory\(tenantId\)[\s\S]{0,80}res\.json\(\{ suggestions \}\)/.test(routeSrc), "without one → {suggestions:[…]} from FP history");
  ok(!/if \(!alertId\) return res\.status\(400\)/.test(routeSrc), "the old 'alertId required' 400 that broke the button is gone");

  console.log("\n=== the client accepts the {suggestions} shape ===");
  const clientSrc = readFileSync(join(__dirname, "..", "client", "src", "pages", "suppression-rules.tsx"), "utf8");
  ok(/data\?\.suggestions/.test(clientSrc), "client reads data.suggestions");

  console.log(`\n=== suppression-suggest: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Page-level Suggest Rules returns FP-history-wide suggestions in the shape the UI applies.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

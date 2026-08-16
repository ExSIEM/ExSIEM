/**
 * EXQL-B36-01 — the DIRECT structured ExQL endpoints must enforce the same
 * fail-fast validation as /api/logs/ai-search.
 *
 * The B36 deep-dive audit demonstrated `logs last 1h | tabel source` executing
 * as HTTP 200 (with a warning the ExQL Explorer never rendered) and
 * `SELECT * FROM imaginary_source LIMIT 1` executing as a clean empty result
 * with no warning at all — a silent fallback that reads as "nothing found"
 * when the truth is "your query was malformed". ai-search rejected both with
 * machine-readable 400s (EXQL-001/002/005); the direct routes bypassed all of
 * it because they called executeExQL() with no preflight.
 *
 * This suite drives the shared preflight the fix factored out
 * (structuredExQLPreflight) with the audit's exact repro cases, and pins the
 * WIRING: both routes must run the preflight before executeExQL, and the ExQL
 * Explorer must render the warnings array the engine returns.
 *
 * Run: npx tsx tests/exql-direct-route-validation.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://placeholder@127.0.0.1:1/placeholder";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-" + "x".repeat(24);

import { readFileSync } from "fs";
// Dynamic import AFTER the env placeholders above: static imports hoist above
// the assignments, and exqlEngine transitively imports server/db, which throws
// at module load when DATABASE_URL is unset.
const { structuredExQLPreflight } = await import("../server/exqlEngine");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

console.log("\n=== the audit's repro cases are rejected with machine-readable 400s ===");
{
  const r = structuredExQLPreflight("logs last 1h | tabel source");
  ok(r?.status === 400, `"| tabel source" → 400 (got ${r?.status ?? "null"})`);
  ok(Array.isArray(r?.body.unknownCommands) && (r!.body.unknownCommands as string[]).includes("tabel"),
    "…naming the unknown command");
  ok(String(r?.body.suggestion ?? "").includes("table"), '…with the did-you-mean "table" suggestion');
}
{
  const r = structuredExQLPreflight("SELECT * FROM imaginary_source LIMIT 1");
  ok(r?.status === 400, `SELECT FROM imaginary_source → 400 (got ${r?.status ?? "null"}) — was a silent empty 200 with no warning`);
  ok(r?.body.unknownSource === "imaginary_source", "…naming the unknown source");
  ok(Array.isArray(r?.body.supportedSources) && (r!.body.supportedSources as string[]).includes("logs"),
    "…and listing the supported sources");
}
{
  const r = structuredExQLPreflight("logs last 1h | head -1");
  ok(r?.status === 400 && Array.isArray(r?.body.argErrors) && (r!.body.argErrors as string[]).length > 0,
    `"head -1" → 400 with argErrors (got ${r?.status ?? "null"})`);
}
{
  const r = structuredExQLPreflight("logs last 1h | top zero source");
  ok(r?.status === 400 && Array.isArray(r?.body.argErrors) && (r!.body.argErrors as string[]).length > 0,
    `"top zero source" → 400 with argErrors (got ${r?.status ?? "null"})`);
}

console.log("\n=== valid structured queries pass the preflight untouched ===");
for (const q of [
  "logs last 1h | head 5",
  "firewall action=block last 24h | count by sourceIp | sort count desc | head 10",
  "SELECT * FROM logs LIMIT 5",
  "rules | where isEnabled = true | count by ruleType | sort count desc",
  "blade:profiles | where riskScore >= 80 | sort riskScore desc | head 10",
  "auth last 7d | stats distinct(sourceIp) as ips by user | sort ips desc | head 20",
]) {
  ok(structuredExQLPreflight(q) === null, `passes: ${JSON.stringify(q.slice(0, 60))}`);
}

console.log("\n=== unknown where-fields stay fail-closed WARNINGS, not rejections ===");
{
  // The engine fails these closed and reports a warning the Explorer now
  // renders — rejecting them would break the documented stats-alias workflow
  // (`stats … as fails | where fails > 20`), which ai-search also allows.
  const r = structuredExQLPreflight("logs last 1h | where sourc = windows");
  ok(r === null, '"where sourc = windows" is NOT a 400 — it fails closed with a rendered warning (audit-prescribed)');
}

console.log("\n=== wiring: both direct routes preflight before executeExQL ===");
{
  const src = readFileSync(new URL("../server/routes/featureRoutes.ts", import.meta.url), "utf8");
  for (const route of ["/exql/execute", "/logs/exql"]) {
    const at = src.indexOf(`router.post("${route}"`);
    ok(at >= 0, `route ${route} exists`);
    const body = src.slice(at, at + 1600);
    const pre = body.indexOf("structuredExQLPreflight(");
    const exec = body.indexOf("executeExQL(");
    ok(pre >= 0 && exec >= 0 && pre < exec,
      `${route} runs structuredExQLPreflight BEFORE executeExQL (pre@${pre}, exec@${exec})`);
  }
}

console.log("\n=== wiring: the ExQL Explorer renders the warnings array ===");
{
  const ui = readFileSync(new URL("../client/src/pages/exql-explorer.tsx", import.meta.url), "utf8");
  ok(/warnings\?:\s*string\[\]/.test(ui), "ExQLResult declares warnings");
  ok(ui.includes('data-testid="exql-warnings"'), "a warnings banner exists in the results panel");
  ok(/result\.warnings\s*\?\?\s*\[\]/.test(ui) || /\(result\.warnings/.test(ui),
    "…and it maps result.warnings into visible rows");
}

console.log(`\n=== exql-direct-route-validation: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);

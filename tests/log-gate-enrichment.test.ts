/**
 * AI gate rich-parser enrichment — _enrichmentPatch rails
 *
 * The gate's second stage upgrades an auto-promoted skeleton parser with the
 * full generator's field rules. The upgrade is accepted only when the draft
 * re-validates against the live sample lines under the GATE's own detect
 * regex: compiles safely, matches, and extracts at least one real value.
 * These tests pin that acceptance logic without any AI or DB.
 *
 * Run:  npx tsx tests/log-gate-enrichment.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

async function main() {
  const { _enrichmentPatch } = await import("../server/logGate");

  const detectRegex = "^acmefw\\|";
  const samples = [
    "acmefw|2026-08-19 10:00:01|deny|src=203.0.113.7|sess=91f2|msg=telnet blocked",
    "acmefw|2026-08-19 10:00:09|allow|src=198.51.100.2|sess=91f9|msg=tls session",
  ];

  console.log("\n── a valid richer draft becomes a patch ──");
  const good = _enrichmentPatch(detectRegex, {
    fieldRules: [
      { field: "sourceIp", regex: "src=([\\d.]+)" },
      { field: "action", regex: "\\|(deny|allow)\\|" },
      { field: "sessionId", regex: "sess=(\\w+)" },
      { field: "message", regex: "msg=(.+)$" },
    ],
    detectContains: "acmefw|",
    defaultSource: "acmefw",
    defaultCategory: "firewall",
    defaultLevel: "info",
  }, samples);
  ok(good !== null, "valid draft accepted");
  ok(Array.isArray((good as any)?.fieldRules) && (good as any).fieldRules.length === 4, "patch carries the full rule set");
  ok((good as any)?.detectContains === "acmefw|", "detectContains adopted when present in every sample");
  ok((good as any)?.defaultCategory === "firewall", "defaults adopted");

  console.log("\n── detectContains missing from a sample is dropped, not adopted ──");
  const partialContains = _enrichmentPatch(detectRegex, {
    fieldRules: [{ field: "sourceIp", regex: "src=([\\d.]+)" }],
    detectContains: "telnet", // only in sample 1
  }, samples);
  ok(partialContains !== null, "draft still accepted without the narrow contains");
  ok((partialContains as any)?.detectContains === undefined, "narrowing detectContains rejected");

  console.log("\n── drafts that would regress the parser are rejected ──");
  ok(_enrichmentPatch(detectRegex, { fieldRules: [] }, samples) === null, "empty rule set rejected");
  ok(_enrichmentPatch(detectRegex, {
    fieldRules: [{ field: "sourceIp", regex: "nonexistent=([\\d.]+)" }],
  }, samples) === null, "draft extracting nothing rejected");
  ok(_enrichmentPatch(detectRegex, {
    fieldRules: [{ field: "message", regex: "((\\w+))+" }],
  }, samples) === null, "ReDoS-shaped field regex rejected via testParser errors");
  ok(_enrichmentPatch("^ciscoasa%", {
    fieldRules: [{ field: "sourceIp", regex: "src=([\\d.]+)" }],
  }, samples) === null, "gate regex matching no sample rejects the patch");
  ok(_enrichmentPatch(detectRegex, {
    fieldRules: [{ field: "sourceIp", regex: "src=([\\d.]+)" }],
    defaultLevel: "critical", // not a valid level
  }, samples)?.defaultLevel === undefined, "invalid defaultLevel not adopted");

  console.log("\n── custom fields in the draft land in the parsed fields map ──");
  const withCustom = _enrichmentPatch(detectRegex, {
    fieldRules: [{ field: "sessionId", regex: "sess=(\\w+)" }],
  }, samples);
  ok(withCustom !== null, "custom-field-only draft accepted (extraction verified via fields map)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Gate enrichment rails: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) process.exit(1);
  console.log("\n✅ All gate-enrichment tests passed!");
  process.exit(0); // logGate import may hold timers open
}

main().catch(e => { console.error("crash:", e); process.exit(2); });

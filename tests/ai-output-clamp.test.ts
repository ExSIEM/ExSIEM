/**
 * AI output validation on the flush path (Tier 5).
 *
 * `callAIForAnalysis` returns whatever the model emitted, and that output is
 * influenced by log content an attacker can write. saveAIInsights used the raw
 * fields directly: `severity` decided offense creation, `parseFloat(threatScore)`
 * decided offense creation, and title/description/tags were stored unbounded.
 * A hallucinated/injected `threatScore:"9999"` or `severity:"critical"` could
 * auto-spawn critical offenses at will and pollute the store. normalizeAiThreat
 * clamps every model-produced field to safe, in-range values first.
 *
 * Env must be set before the server module loads (top-level runs before the
 * dynamic import inside main()).
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { normalizeAiThreat } = await import("../server/realtimePipeline.ts");

  console.log("\n=== score + confidence are clamped to range ===");
  ok(normalizeAiThreat({ threatScore: "9999" }).threatScore === "10.0", "threatScore 9999 -> clamped to 10.0");
  ok(normalizeAiThreat({ threatScore: -5 }).threatScore === "0.0", "negative threatScore -> 0.0");
  ok(normalizeAiThreat({ threatScore: "not-a-number" }).threatScore === "5.0", "non-numeric threatScore -> default 5.0");
  ok(normalizeAiThreat({ threatScore: 1e10 }).threatScore === "10.0", "1e10 threatScore -> clamped to 10.0");
  ok(normalizeAiThreat({ confidence: "500" }).confidence === "100.0", "confidence 500 -> clamped to 100.0");
  ok(normalizeAiThreat({ confidence: -1 }).confidence === "0.0", "negative confidence -> 0.0");
  ok(normalizeAiThreat({}).confidence === "75.0", "missing confidence -> default 75.0");

  console.log("\n=== severity is restricted to the allowed enum ===");
  ok(normalizeAiThreat({ severity: "CRITICAL" }).severity === "critical", "severity case-normalized");
  ok(normalizeAiThreat({ severity: "apocalyptic" }).severity === "medium", "invalid severity -> medium");
  ok(normalizeAiThreat({ severity: { obj: 1 } }).severity === "medium", "non-string severity -> medium");
  ok(normalizeAiThreat({}).severity === "medium", "missing severity -> medium");
  for (const s of ["critical", "high", "medium", "low", "info"]) {
    ok(normalizeAiThreat({ severity: s }).severity === s, `valid severity "${s}" preserved`);
  }
  ok(normalizeAiThreat({ severity: "critical!!" }).severity === "medium", "a near-miss severity string is not treated as critical");
  ok(normalizeAiThreat({ severity: "critical\u0000" }).severity === "medium", "a severity with an embedded null byte is not critical");

  console.log("\n=== the auto-offense trigger cannot be forced by raw output ===");
  // The offense loop fires on severity==="critical" OR clamped score >= threshold.
  // A hallucinated huge score is capped at 10, so it can only cross a threshold
  // that a legitimate 0-10 score could also cross - no unbounded escalation.
  ok(parseFloat(normalizeAiThreat({ threatScore: "9999" }).threatScore) === 10, "injected 9999 caps at 10 (bounded escalation)");

  console.log("\n=== strings are sanitized + length-bounded, tags are string-only ===");
  const longTitle = "A".repeat(5000);
  ok(normalizeAiThreat({ title: longTitle }).title.length === 200, "title capped at 200 chars");
  ok(normalizeAiThreat({ description: longTitle }).description.length === 4000, "description capped at 4000 chars");
  ok(normalizeAiThreat({ title: "x\ty" }).title === "x y", "control chars in title replaced with a space");
  ok(normalizeAiThreat({ title: "   " }).title === "AI Threat Detection", "blank title -> default");
  ok(normalizeAiThreat({ category: "" }).category === "threat_detection", "blank category -> default");

  const tagged = normalizeAiThreat({ mispTags: ["ok", 123, null, { a: 1 }, "T1003"], mitreTacticId: "TA0006", mitreTechniqueId: "T1003.001" });
  ok(tagged.mispTags.every(t => typeof t === "string"), "non-string tags dropped");
  ok(tagged.mispTags.includes("ok") && tagged.mispTags.includes("TA0006") && tagged.mispTags.includes("T1003.001"), "valid tags + mitre ids retained");
  const manyTags = normalizeAiThreat({ mispTags: Array.from({ length: 100 }, (_, i) => `t${i}`) });
  ok(manyTags.mispTags.length === 32, "tag list capped at 32");

  console.log("\n=== iocCount ===");
  ok(normalizeAiThreat({ iocCount: 4 }).iocCount === 4, "positive model iocCount wins");
  ok(normalizeAiThreat({ iocCount: 0 }, 7).iocCount === 7, "zero model iocCount falls back to the log count");
  ok(normalizeAiThreat({ iocCount: -3 }, 2).iocCount === 2, "negative iocCount falls back");
  ok(normalizeAiThreat({}, 5).iocCount === 5, "missing iocCount uses the log fallback");

  console.log("\n=== a clean, legitimate threat passes through unchanged ===");
  const good = normalizeAiThreat({ title: "Reverse shell", description: "bash -i", category: "threat_detection", severity: "high", confidence: "88.0", threatScore: "7.5", mispTags: ["T1059"] });
  ok(good.title === "Reverse shell" && good.severity === "high" && good.threatScore === "7.5" && good.confidence === "88.0", "legit fields preserved");

  console.log(`\n=== ai-output-clamp: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("AI output is clamped before it can persist or drive offense creation.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

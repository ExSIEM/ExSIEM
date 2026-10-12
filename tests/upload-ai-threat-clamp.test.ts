/**
 * The file-upload AI-analysis paths must clamp raw model output through
 * normalizeAiThreat before persisting insights / deciding offense creation
 * (server/routes.ts × 3 consumers + server/realtimePipeline.ts normalizeAiThreat).
 *
 * The realtime pipeline runs model output through normalizeAiThreat (clamp severity to
 * the enum, threatScore to [0,10], strip control chars, cap title/description/tag
 * lengths) BEFORE it drives offense creation. The three upload/log consumers in
 * routes.ts fed the RAW model object straight to createAiInsight/createOffense. Because
 * model output is influenced by attacker-writable log content, a hallucinated/injected
 * `threatScore:"9999"` blew past ANY tenant autoOffenseThreshold (defeating a tenant's
 * offence-suppression setting), an out-of-enum severity and unbounded/control-char
 * title/description/tags were persisted verbatim into ai_insights/offenses and reached
 * the UI/email. This wires the same boundary into all three consumers.
 *
 * (1) behavioral on the pure normalizer; (2) source-invariant that the 3 sinks use it.
 * Run: npx tsx tests/upload-ai-threat-clamp.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";
// A repeated-character stub is now refused at import as low-entropy (securityHardening); a random one is not.
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(32).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

import { randomBytes } from "crypto";
import { readFileSync } from "fs";
import { join } from "path";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

async function main() {
  const { normalizeAiThreat } = await import("../server/realtimePipeline");

  // threatScore is clamped to [0,10] — the key gate-restoration property.
  const huge = normalizeAiThreat({ title: "t", severity: "critical", threatScore: "9999" });
  ok(parseFloat(huge.threatScore) === 10, `threatScore "9999" clamps to 10 (got ${huge.threatScore})`);
  ok(parseFloat(normalizeAiThreat({ title: "t", threatScore: "1e9" }).threatScore) === 10, "scientific-notation 1e9 clamps to 10");
  ok(parseFloat(normalizeAiThreat({ title: "t", threatScore: -5 }).threatScore) === 0, "negative threatScore clamps to 0");
  // With a high tenant threshold, a raw 9999 would pass (9999>=100) but the clamped 10 does not.
  ok(!(parseFloat(huge.threatScore) >= 100), "clamped score can no longer blow past a high autoOffenseThreshold (raw 9999 could)");

  // severity is enum-validated (garbage → medium), case-insensitively.
  ok(normalizeAiThreat({ title: "t", severity: "SUPER-CRITICAL-OMG" }).severity === "medium", "out-of-enum severity → medium");
  ok(normalizeAiThreat({ title: "t", severity: "CRITICAL" }).severity === "critical", "valid severity is normalized case-insensitively");

  // Field lengths + control chars are bounded.
  const big = normalizeAiThreat({ title: "T".repeat(9000), description: "D".repeat(20000), severity: "high", mispTags: Array.from({ length: 200 }, (_, i) => "tag" + i) });
  ok(big.title.length <= 200, `title capped (${big.title.length} <= 200)`);
  ok(big.description.length <= 4000, `description capped (${big.description.length} <= 4000)`);
  ok(big.mispTags.length <= 32, `mispTags capped (${big.mispTags.length} <= 32)`);
  ok(!/[\x00-\x1f]/.test(normalizeAiThreat({ title: "a\u0000b", severity: "low" }).title), "control chars stripped from title");

  // ── Source-invariant: all three upload/log AI consumers normalize before use ──
  const rt = readRouteSource();
  ok(/import\s*\{[^}]*normalizeAiThreat[^}]*\}\s*from\s*['"]\.\/realtimePipeline['"]/.test(rt),
    "routes.ts imports normalizeAiThreat from realtimePipeline");
  const normCalls = (rt.match(/normalizeAiThreat\(/g) || []).length;
  ok(normCalls >= 3, `all three AI consumers call normalizeAiThreat (found ${normCalls})`);
  // The raw-threat offense decision must be gone: no `aiAnalysis.threats[idx]` /
  // `result.value.threats[idx]` feeding the severity/score decision anymore.
  ok(!/const threat = aiAnalysis\.threats\[idx\]/.test(rt) && !/const threat = result\.value\.threats\[idx\]/.test(rt),
    "the offense decision reads the normalized threat, not the raw model array");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Upload AI threat clamp: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Upload/log AI paths clamp model output through the shared boundary before persisting/deciding.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });

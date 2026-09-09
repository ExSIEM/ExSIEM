/**
 * BLADE AI enhancement test — mock anomaly_detection model exercises:
 *   - triageAnomaly: threat/false-positive scoring + explanation + recs (JSON),
 *   - active learning: analyst verdicts persist and feed back as few-shot,
 *   - suggestDetectorTuning: per-detector FP-rate → AI threshold suggestions,
 *   - graceful no-model fallback + tenant isolation.
 *
 * Usage: DATABASE_URL=... npx tsx tests/blade-ai.test.ts
 */
import http from "http";
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { triageAnomaly, recordAnomalyFeedback, suggestDetectorTuning, ensureBladeAITable } from "../server/bladeAI";

const T1 = "aa11bb22-cc33-dd44-ee55-ff6600112233";
const T_NOMODEL = "00000000-aaaa-bbbb-cccc-000000000000";
// Assigned by startMock from the port the kernel actually handed out — a
// hard-coded number cannot run beside another copy of this test.
let AI_PORT = 0;
let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

// Mock model: returns triage JSON; if the prompt carries learned feedback that
// marked this type a false positive, it scores low threat (proving learning).
let lastSystemPrompt = "";
async function startMock(): Promise<http.Server> {
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", c => (b += c)); req.on("end", () => {
      let content = "{}";
      try {
        const body = JSON.parse(b);
        const sysMsg = (body.messages ?? []).find((m: any) => m.role === "system")?.content || "";
        lastSystemPrompt = sysMsg;
        if (/JSON array/i.test(sysMsg)) {
          // detector-tuning prompt
          content = '[{"detector":"connection_spike","suggestion":"raise z-score to 4.0","rationale":"high false-positive rate"}]';
        } else {
          const learnedFP = /→ false_positive/.test(sysMsg);
          content = "```json\n" + JSON.stringify({
            threatLikelihood: learnedFP ? 0.1 : 0.85,
            falsePositiveLikelihood: learnedFP ? 0.9 : 0.15,
            explanation: "The endpoint contacted far more ports than its baseline.",
            recommendations: ["Isolate the host", "Review firewall logs"],
          }) + "\n```";
        }
      } catch {}
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }], usage: {} }));
    });
  });
  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()));
  AI_PORT = (srv.address() as any).port;
  return srv;
}

async function seed() {
  for (const t of [T1, T_NOMODEL]) {
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${"blade-ai-" + t.slice(0, 8)}, 'x@test') ON CONFLICT (id) DO NOTHING`);
    await db.execute(sql`DELETE FROM blade_anomaly_feedback WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${t}`).catch(() => {});
  }
  await db.execute(sql`INSERT INTO ai_models (id, name, display_name, model_type, endpoint, is_enabled, priority, tenant_id)
    VALUES (${randomUUID()}, ${"mock-" + Date.now()}, 'Mock', 'vllm', ${`http://127.0.0.1:${AI_PORT}/v1`}, true, 1, ${T1})`);
}

const anomaly = (type = "port_scan", sev = "high") => ({
  id: randomUUID(), anomalyType: type, severity: sev,
  description: "10.0.0.5 contacted 25 distinct ports (baseline: 2 ± 1)",
  baselineDeviation: 4.8, evidenceData: { distinctPorts: 25 },
});

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";
  delete process.env.ANTHROPIC_API_KEY; delete process.env.OPENAI_API_KEY;
  const mock = await startMock();
  await ensureBladeAITable();
  await seed();

  // 1. triage — structured scoring + explanation + recommendations
  let tr = await triageAnomaly(anomaly(), T1);
  check(!!tr && tr.threatLikelihood === 0.85 && tr.falsePositiveLikelihood === 0.15, "triage: parses threat/FP scores from JSON", JSON.stringify(tr));
  check(!!tr && tr.verdict === "likely_threat", "triage: derives verdict likely_threat");
  check(!!tr && tr.explanation.length > 0 && tr.recommendations.length === 2, "triage: explanation + recommendations present");

  // 2. clamping — scores are bounded to [0,1] even if the model misbehaves (uses real reply here, just assert range)
  check(!!tr && tr.threatLikelihood >= 0 && tr.threatLikelihood <= 1, "triage: scores clamped to [0,1]");

  // 3. active learning — record false-positive verdicts, then triage adopts them
  for (let i = 0; i < 3; i++) await recordAnomalyFeedback(anomaly("connection_spike"), "false_positive", T1);
  const persisted: any = await db.execute(sql`SELECT count(*)::int AS n FROM blade_anomaly_feedback WHERE tenant_id = ${T1} AND verdict = 'false_positive'`);
  check((persisted.rows?.[0]?.n) === 3, "learning: feedback persisted", `n=${persisted.rows?.[0]?.n}`);
  const trLearned = await triageAnomaly(anomaly("connection_spike"), T1);
  check(!!trLearned && /→ false_positive/.test(lastSystemPrompt), "learning: prior verdicts injected as few-shot into the triage prompt");
  check(!!trLearned && trLearned.verdict === "likely_false_positive", "learning: triage now leans false-positive for this detector", JSON.stringify(trLearned?.verdict));

  // 4. detector tuning — FP rate → AI suggestion
  const tuning = await suggestDetectorTuning(T1);
  check(tuning.length >= 1 && tuning[0].detector === "connection_spike" && tuning[0].falsePositiveRate === 1, "tuning: surfaces noisy detector with FP rate", JSON.stringify(tuning));
  check(/raise z-score/i.test(tuning[0]?.suggestion ?? ""), "tuning: AI suggestion attached");

  // 5. graceful fallback — no model configured → null / empty, no throw
  check((await triageAnomaly(anomaly(), T_NOMODEL)) === null, "no model → triage returns null");
  check((await suggestDetectorTuning(T_NOMODEL)).length === 0, "no model / no feedback → tuning returns []");

  // 6. tenant isolation — T_NOMODEL sees none of T1's feedback
  await recordAnomalyFeedback(anomaly("port_scan"), "confirmed", T_NOMODEL).catch(() => {});
  const iso: any = await db.execute(sql`SELECT count(*)::int AS n FROM blade_anomaly_feedback WHERE tenant_id = ${T1}`);
  const isoOther: any = await db.execute(sql`SELECT count(*)::int AS n FROM blade_anomaly_feedback WHERE tenant_id = ${T_NOMODEL}`);
  check((iso.rows?.[0]?.n) === 3 && (isoOther.rows?.[0]?.n) === 1, "isolation: feedback is tenant-scoped", `t1=${iso.rows?.[0]?.n} other=${isoOther.rows?.[0]?.n}`);

  for (const t of [T1, T_NOMODEL]) await db.execute(sql`DELETE FROM blade_anomaly_feedback WHERE tenant_id = ${t}`).catch(() => {});
  try { mock.close(); } catch {}
  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  BLADE AI: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });

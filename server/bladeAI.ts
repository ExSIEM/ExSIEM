/**
 * BLADE AI enhancement layer. Uses the AI model an admin assigns to the
 * "anomaly_detection" task (via the AI Tasks settings page) to:
 *   1. triage each anomaly — score threat vs false-positive likelihood,
 *   2. explain it in plain English + recommend response actions,
 *   3. actively learn from analyst verdicts (confirmed / false_positive),
 *      feeding them back as few-shot examples so triage improves per-tenant,
 *   4. suggest per-detector threshold tuning from observed false-positive rates.
 *
 * Everything degrades gracefully: if no model is assigned, the functions return
 * null/empty and BLADE keeps working without AI. All state is tenant-scoped.
 *
 * #StumpIndustriesLLC;)
 */
import { aiModelProvider } from "./aiModelProvider";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("blade-ai");

let _ready = false;
export async function ensureBladeAITable(): Promise<void> {
  if (_ready) return;
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS blade_anomaly_feedback (
        id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     VARCHAR NOT NULL,
        anomaly_id    VARCHAR,
        anomaly_type  TEXT NOT NULL,
        severity      TEXT,
        description   TEXT,
        verdict       TEXT NOT NULL,          -- 'confirmed' | 'false_positive'
        baseline_deviation REAL,
        created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_blade_fb_tenant_type ON blade_anomaly_feedback(tenant_id, anomaly_type)`);
    _ready = true;
  } catch (e: any) { log.warn(`ensureBladeAITable failed: ${e?.message ?? String(e)}`); }
}

const clamp01 = (n: any): number => { const x = Number(n); return Number.isFinite(x) ? Math.max(0, Math.min(1, x)) : 0; };

// Robustly pull a JSON object out of an LLM reply (handles ```fences``` + prose).
function parseJsonish(s: string): any | null {
  if (!s) return null;
  const cleaned = s.replace(/```[a-z]*\s*|\s*```/gi, "");
  const start = cleaned.indexOf("{"), end = cleaned.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try { return JSON.parse(cleaned.slice(start, end + 1)); } catch { return null; }
}

export interface AnomalyInput {
  id?: string; anomalyType: string; severity?: string; description?: string;
  baselineDeviation?: number | null; evidenceData?: any;
}

export interface AnomalyTriage {
  threatLikelihood: number;        // 0..1
  falsePositiveLikelihood: number; // 0..1
  verdict: "likely_threat" | "likely_false_positive" | "uncertain";
  explanation: string;
  recommendations: string[];
  modelUsed?: string;
}

interface Feedback { anomaly_type: string; severity: string; description: string; verdict: string }

async function retrieveFeedback(anomalyType: string, tenantId: string, limit = 6): Promise<Feedback[]> {
  await ensureBladeAITable();
  try {
    const res: any = await db.execute(sql`
      SELECT anomaly_type, severity, description, verdict FROM blade_anomaly_feedback
      WHERE tenant_id = ${tenantId} AND anomaly_type = ${anomalyType}
      ORDER BY created_at DESC LIMIT ${limit}`);
    return res.rows ?? [];
  } catch (e: any) { log.warn(`retrieveFeedback failed: ${e?.message ?? String(e)}`); return []; }
}

function buildTriagePrompt(fb: Feedback[]): string {
  const learned = fb.length
    ? "\n\nThis tenant's analysts previously judged similar anomalies (learn from these):\n" +
      fb.map(f => `- ${f.anomaly_type} (${f.severity}): "${(f.description || "").slice(0, 120)}" → ${f.verdict}`).join("\n")
    : "";
  return `You are a senior SOC analyst triaging a behavioral anomaly from a UEBA engine (BLADE).
Given the anomaly, judge whether it is a real threat or a false positive, explain it plainly, and recommend response actions.

Respond with ONLY a JSON object, no prose, no markdown:
{
  "threatLikelihood": <0.0-1.0>,
  "falsePositiveLikelihood": <0.0-1.0>,
  "explanation": "<2-3 sentences, plain English>",
  "recommendations": ["<action>", "<action>"]
}${learned}`;
}

/** AI triage: threat vs false-positive scoring + explanation + recommendations. */
export async function triageAnomaly(anomaly: AnomalyInput, tenantId: string, userId?: string | null): Promise<AnomalyTriage | null> {
  if (!anomaly?.anomalyType || !tenantId) return null;
  const fb = await retrieveFeedback(anomaly.anomalyType, tenantId);
  const sys = buildTriagePrompt(fb);
  const userMsg = JSON.stringify({
    anomalyType: anomaly.anomalyType, severity: anomaly.severity,
    description: anomaly.description, baselineDeviation: anomaly.baselineDeviation,
    evidence: anomaly.evidenceData,
  });
  let resp;
  try {
    resp = await aiModelProvider.chat(
      [{ role: "system", content: sys }, { role: "user", content: userMsg }],
      { tenantId, userId, taskType: "anomaly_detection", temperature: 0.1, maxTokens: 400,
        // Per-anomaly, low-volume, high-value verdict: if the assigned model is
        // down/flaky, auto-escalate to the next enabled model rather than losing
        // the triage. Hot per-log paths intentionally leave selfHeal off.
        selfHeal: true });
  } catch (e: any) { log.warn(`triage chat failed: ${e?.message ?? String(e)}`); return null; }
  if (!resp?.content) return null;
  const p = parseJsonish(resp.content);
  if (!p) return null;
  const threat = clamp01(p.threatLikelihood);
  const fp = clamp01(p.falsePositiveLikelihood);
  const verdict: AnomalyTriage["verdict"] = threat >= 0.6 && threat > fp ? "likely_threat"
    : fp >= 0.6 && fp > threat ? "likely_false_positive" : "uncertain";
  return {
    threatLikelihood: threat, falsePositiveLikelihood: fp, verdict,
    explanation: typeof p.explanation === "string" ? p.explanation.slice(0, 1000) : "",
    recommendations: Array.isArray(p.recommendations) ? p.recommendations.map((r: any) => String(r).slice(0, 300)).slice(0, 8) : [],
    modelUsed: resp.modelUsed,
  };
}

/** Persist an analyst verdict so future triage prompts learn from it. */
export async function recordAnomalyFeedback(anomaly: AnomalyInput, verdict: "confirmed" | "false_positive", tenantId: string): Promise<void> {
  if (!anomaly?.anomalyType || !tenantId || !["confirmed", "false_positive"].includes(verdict)) return;
  try {
    await ensureBladeAITable();
    await db.execute(sql`
      INSERT INTO blade_anomaly_feedback (tenant_id, anomaly_id, anomaly_type, severity, description, verdict, baseline_deviation)
      VALUES (${tenantId}, ${anomaly.id ?? null}, ${anomaly.anomalyType}, ${anomaly.severity ?? null},
              ${(anomaly.description ?? "").slice(0, 500)}, ${verdict}, ${anomaly.baselineDeviation ?? null})`);
  } catch (e: any) { log.warn(`recordAnomalyFeedback failed: ${e?.message ?? String(e)}`); }
}

export interface DetectorTuningSuggestion {
  detector: string;
  falsePositiveRate: number;
  sampleSize: number;
  suggestion: string;
  rationale: string;
}

/**
 * Per-detector tuning suggestions. Computes the observed false-positive rate per
 * detector from analyst feedback, then asks the AI to recommend threshold
 * adjustments (e.g. raise the z-score) for the noisy ones. Returns [] with no
 * model or no feedback.
 */
export async function suggestDetectorTuning(tenantId: string): Promise<DetectorTuningSuggestion[]> {
  if (!tenantId) return [];
  await ensureBladeAITable();
  let stats: any;
  try {
    stats = await db.execute(sql`
      SELECT anomaly_type,
             count(*) FILTER (WHERE verdict = 'false_positive')::int AS fp,
             count(*)::int AS total
      FROM blade_anomaly_feedback WHERE tenant_id = ${tenantId}
      GROUP BY anomaly_type HAVING count(*) >= 3 ORDER BY 2 DESC`);
  } catch (e: any) { log.warn(`tuning stats failed: ${e?.message ?? String(e)}`); return []; }
  const rows = (stats.rows ?? []).map((r: any) => ({
    detector: r.anomaly_type, fp: Number(r.fp), total: Number(r.total),
    rate: Number(r.total) > 0 ? Number(r.fp) / Number(r.total) : 0,
  }));
  if (!rows.length) return [];

  const sys = `You tune a UEBA anomaly engine. For each detector with a high false-positive rate, suggest whether to RAISE its z-score threshold (default 2.5) or add a hard floor, to reduce noise without missing real threats.
Respond with ONLY a JSON array, no prose:
[{ "detector": "<name>", "suggestion": "<short action, e.g. raise z-score to 3.5>", "rationale": "<one sentence>" }]`;
  const userMsg = JSON.stringify(rows.map((r: any) => ({ detector: r.detector, falsePositiveRate: Math.round(r.rate * 100) / 100, sampleSize: r.total })));
  let resp;
  try {
    resp = await aiModelProvider.chat([{ role: "system", content: sys }, { role: "user", content: userMsg }],
      { tenantId, taskType: "anomaly_detection", temperature: 0, maxTokens: 500 });
  } catch (e: any) { log.warn(`tuning chat failed: ${e?.message ?? String(e)}`); return []; }
  if (!resp?.content) return [];
  const cleaned = resp.content.replace(/```[a-z]*\s*|\s*```/gi, "");
  const s = cleaned.indexOf("["), e = cleaned.lastIndexOf("]");
  let arr: any[] = [];
  if (s >= 0 && e > s) { try { arr = JSON.parse(cleaned.slice(s, e + 1)); } catch { arr = []; } }
  const byDet = new Map(rows.map((r: any) => [r.detector, r]));
  return arr.filter((a: any) => a && byDet.has(a.detector)).map((a: any) => {
    const r: any = byDet.get(a.detector);
    return {
      detector: a.detector, falsePositiveRate: Math.round(r.rate * 100) / 100, sampleSize: r.total,
      suggestion: String(a.suggestion ?? "").slice(0, 300), rationale: String(a.rationale ?? "").slice(0, 300),
    };
  });
}

/**
 * Records a completed AI investigation where the AI Analyst page's "Recent
 * analyses" reads: the ai_insights table behind GET /api/insights.
 *
 * Until this existed the page's history was built from uploaded-file
 * insights only, and its "run" mutation invalidated /api/insights with a
 * comment claiming the new analysis would appear — nothing had written it,
 * so it never did. Bounded module (server/routes.ts is at its module-size
 * baseline); best-effort: a failure to record never fails the investigation.
 *
 * Severity mirrors the page's own formula over the action results, so the
 * history row says what the analyst saw.
 *
 * #StumpIndustriesLLC;)
 */
import { storage } from "../storage";
import { createChildLogger } from "../logger";

const log = createChildLogger("investigation-insight");

export function severityFromActions(actions: any[]): "critical" | "high" | "medium" | "low" {
  const risks = actions.filter((a) => typeof a?.data?.riskScore === "number").map((a) => a.data.riskScore as number);
  const maxRisk = Math.max(0, ...risks);
  const totalAnomalies = actions.filter((a) => Array.isArray(a?.data?.anomalies)).reduce((s: number, a: any) => s + a.data.anomalies.length, 0);
  return maxRisk >= 80 || totalAnomalies >= 10 ? "critical"
    : maxRisk >= 60 || totalAnomalies >= 5 ? "high"
    : maxRisk >= 30 || totalAnomalies >= 2 ? "medium" : "low";
}

export async function recordInvestigationInsight(tenantId: string, query: string, result: any, modelId?: string | null): Promise<void> {
  try {
    const actions: any[] = Array.isArray(result?.actions) ? result.actions : [];
    const successful = actions.filter((a) => a && a.success !== false && !a.error).length;
    await storage.createAiInsight({
      title: String(query).slice(0, 200),
      description: String(result?.synthesizedReport || result?.summary || "Investigation complete").slice(0, 4000),
      category: "investigation",
      severity: severityFromActions(actions),
      confidence: String(actions.length ? Math.round((successful / actions.length) * 100) / 100 : 0.5),
      aiModel: String(result?.modelUsed || modelId || "ai-investigator"),
      tenantId,
      emailSent: false,
    } as any);
  } catch (e: any) {
    log.warn(`Could not record the investigation as an insight: ${e?.message ?? String(e)}`);
  }
}

/**
 * The deterministic offence summary — what the Analyst answers with when no AI
 * model is configured.
 *
 * Lifted out of server/routes.ts whole, behaviour unchanged. routes.ts was past
 * the module-size ratchet's baseline, and the ratchet only shrinks: a change
 * either takes at least as many lines out or lands in a bounded module. This is
 * a pure function of an offence row with no imports at all, so it is the
 * cheapest honest line to give back.
 */
// Helper: offense analysis template (used when no AI model is configured)
export function generateOffenseTemplate(offense: any, summaryType: string) {
  return {
    summary: `## ${summaryType.charAt(0).toUpperCase() + summaryType.slice(1)} Analysis: ${offense.title}

**Risk Assessment:**
- Severity: ${(offense.severity || "unknown").toUpperCase()}
- Risk Score: ${offense.riskScore || 0}/100
- Status: ${offense.status || "open"}

**Findings:**
- ${offense.iocCount || 0} IOCs identified
- ${offense.logCount || 0} associated security logs
- Category: ${offense.category || "unknown"}
${offense.mispTags?.length ? `- MISP Tags: ${offense.mispTags.join(", ")}` : ""}

**Recommended Actions:**
1. Isolate affected systems and preserve forensic evidence
2. Analyze all ${offense.logCount || 0} associated logs
3. Cross-reference IOCs with threat intelligence feeds
4. Block identified malicious IPs/domains at the firewall
5. Patch vulnerabilities and update security controls

*Note: Configure an AI model in Settings → AI Models for deeper analysis.*`,
    // This branch is a deterministic template — it interpolates offense fields and
    // appends a fixed action list. It is honestly labelled as such in the text
    // above and correctly reports zero tokens/cost, but it also claimed
    // `confidence: 0.7`, a number nothing produced. A fixed template has no
    // confidence; saying so is more useful than a plausible decimal.
    confidence: null,
    modelInvoked: false,
    // `as const` so the literal type survives: selectOffenseSummary's
    // OffenseSummary requires "model" | "template", and a widened `string`
    // would force a cast at the call site rather than being checked here.
    generatedBy: "template" as const,
    tokensUsed: 0,
    estimatedCost: 0,
  };
}

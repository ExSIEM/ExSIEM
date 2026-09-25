// Shared across AiInvestigationPanel.tsx (offense/case pages) and the
// SIEM Alerts page's per-row AI investigation button: both fall back to a
// deterministic summary when the AI call fails, and both need to name the
// REAL failure class rather than blaming every outage, timeout and
// permission error on "no AI provider configured" (B42-P3-02). Kept as one
// function so a fix to the classification never has to land twice — it
// already did once, when siem-alerts.tsx shipped its own unclassified copy
// of this fallback and missed the B42-P3-02 pass entirely.
export function classifyAiInvestigationFailure(errorMessage: string): string {
  const msg = String(errorMessage ?? "");
  if (/^40[13](:|\b)/.test(msg) || /permission|unauthorized|session has expired/i.test(msg)) {
    return `**Not Permitted**\nYour session or role does not allow AI investigation (${msg.slice(0, 120)}). Re-authenticate or ask an admin for access.`;
  }
  if (/timed out|timeout|AbortError/i.test(msg)) {
    return `**AI Timed Out**\nThe investigation request timed out — the provider may be overloaded. Try again in a moment.`;
  }
  if (/^5\d\d(:|\b)/.test(msg) || /network|fetch failed|unreachable/i.test(msg)) {
    return `**Service Error**\nThe investigation service returned an error (${msg.slice(0, 120)}). This is a server/network condition, not a configuration problem — retry, and check service health if it persists.`;
  }
  if (/no.*(model|provider)|not configured|unavailable/i.test(msg)) {
    return `**AI Unavailable**\nNo AI provider is currently configured for this tenant. Configure one in **AI Models** to enable automated analysis.`;
  }
  return `**Investigation Failed**\n${msg.slice(0, 160) || "The request failed for an unknown reason."} Retry, and check AI Models / service health if it persists.`;
}

/**
 * What a correlation alert hands to SOAR: the alert row, plus what playbook
 * triggers match on (playbookTriggerMatches) and what steps read (the source,
 * the destination, the user). Its own module so realtimePipeline.ts stays
 * under the module-size bar; createAlertFromRule is its one caller.
 */
export interface AlertSoarRule { name: string; outputCategory?: string | null; alertTitle?: string | null }
export interface AlertSoarTriggerLog { source?: string | null; sourceIp?: string | null; destinationIp?: string | null; user?: string | null }

export function alertSoarContext(alert: any, rule: AlertSoarRule, triggerLog: AlertSoarTriggerLog): Record<string, any> {
  return {
    ...alert,
    // The alert row's category is the synthetic "other" (hard-coded in the
    // INSERT in createAlertFromRule), so category-based playbook triggers
    // (alertCategory / alertCategories, e.g. the out-of-box "Brute Force" /
    // "C2 Communication" packs) matched NOTHING on correlation detections — the
    // primary auto-containment path silently never ran. Surface the rule's
    // DETECTION category (output_category, whose values are exactly those
    // playbook strings) so those triggers fire. Mirrors the suppression path,
    // which was already fixed to read the real category rather than "other".
    category: rule.outputCategory || (alert as any).category,
    // …and the alert's own category (malware, intrusion, dos …), which most
    // shipped bindings are written in, plus the rule's name and declared
    // title, which ruleNames bindings name. See playbookTriggerMatches.
    canonicalCategory: (alert as any).category,
    ruleName: rule.name,
    ruleAlertTitle: rule.alertTitle ?? null,
    sourceIp: triggerLog.sourceIp || triggerLog.source,
    hostname: triggerLog.source,
    user: (triggerLog as any).user,
    source_ip: triggerLog.sourceIp || triggerLog.source,
    network_destination: triggerLog.destinationIp,
  };
}

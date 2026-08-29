/**
 * Compliance control → detection-content coverage matrix.
 *
 * The existing /compliance/report attests posture from evidence COUNTS (are logs
 * flowing, are rules enabled). What buyers and auditors actually ask for on top
 * of that is the MAPPING: for each framework control that expects threat
 * detection, WHICH detection rules satisfy it, and what fraction of the control's
 * expected coverage the tenant actually has enabled.
 *
 * This module defines, per framework, the controls whose intent is "detect
 * technique X", the MITRE ATT&CK techniques/tactics that operationalize them,
 * and computes coverage against the tenant's ENABLED correlation rules. The
 * result is an auditor-ready matrix (JSON or CSV) — not a green/red checkbox,
 * but "control CC7.2 is 3/4 covered by rules A, B, C; T1110 has no enabled rule".
 *
 * Honesty: coverage here means "an enabled rule is tagged with the technique",
 * which is necessary but not sufficient for real detection — a rule can be
 * mistuned. The matrix says what content EXISTS, and names the gaps; it does not
 * claim the content is effective. That distinction is stated in the output.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { correlationRules } from "@shared/schema";
import { eq, and } from "drizzle-orm";
import { computeEndpointHardening, type EndpointHardeningPosture } from "./endpointHardeningPosture";

export interface ControlCoverageSpec {
  controlId: string;
  controlName: string;
  /** MITRE technique IDs whose detection satisfies this control. */
  techniques: string[];
  /** MITRE tactic names that also satisfy it (broader than a single technique). */
  tactics?: string[];
}

// Per-framework control → ATT&CK mapping. Deliberately focused on the
// detection-oriented controls of each framework (the ones a SIEM can actually
// evidence with rules), each tied to the techniques a SOC would expect content
// for. These are the standard technique↔control mappings SOC teams use.
const FRAMEWORK_CONTROLS: Record<string, ControlCoverageSpec[]> = {
  SOC2: [
    { controlId: "CC6.1", controlName: "Logical Access Controls", techniques: ["T1110", "T1078", "T1021"], tactics: ["Credential Access"] },
    { controlId: "CC6.6", controlName: "Boundary Protection", techniques: ["T1046", "T1190", "T1133"] },
    { controlId: "CC6.8", controlName: "Malicious Software Prevention", techniques: ["T1204", "T1059", "T1105"] },
    { controlId: "CC7.1", controlName: "Vulnerability & Config Monitoring", techniques: ["T1046", "T1518"] },
    { controlId: "CC7.2", controlName: "Security Event Detection", techniques: ["T1110", "T1059", "T1055", "T1003"], tactics: ["Command and Control", "Exfiltration"] },
    { controlId: "CC7.3", controlName: "Security Incident Evaluation", techniques: ["T1486", "T1490"], tactics: ["Impact"] },
  ],
  PCI_DSS: [
    { controlId: "10.2", controlName: "Audit Trails for Access", techniques: ["T1078", "T1098"] },
    { controlId: "10.6", controlName: "Log Review & Anomaly Detection", techniques: ["T1110", "T1078", "T1046"], tactics: ["Credential Access"] },
    { controlId: "11.4", controlName: "Intrusion Detection", techniques: ["T1190", "T1133", "T1021", "T1105"], tactics: ["Command and Control"] },
    { controlId: "11.5", controlName: "Change/Tamper Detection", techniques: ["T1070", "T1562", "T1485"] },
    { controlId: "5.1", controlName: "Anti-Malware Detection", techniques: ["T1204", "T1059", "T1486"] },
  ],
  HIPAA: [
    { controlId: "164.308(a)(1)(ii)(D)", controlName: "Information System Activity Review", techniques: ["T1078", "T1110"] },
    { controlId: "164.308(a)(5)(ii)(C)", controlName: "Log-in Monitoring", techniques: ["T1110", "T1078"], tactics: ["Credential Access"] },
    { controlId: "164.308(a)(6)(ii)", controlName: "Response and Reporting", techniques: ["T1486", "T1490", "T1567"], tactics: ["Exfiltration", "Impact"] },
    { controlId: "164.312(b)", controlName: "Audit Controls", techniques: ["T1070", "T1562"] },
  ],
  NIST_CSF: [
    { controlId: "DE.CM-1", controlName: "Network Monitoring", techniques: ["T1046", "T1071", "T1048"], tactics: ["Command and Control", "Exfiltration"] },
    { controlId: "DE.CM-3", controlName: "Personnel Activity Monitoring", techniques: ["T1078", "T1110"] },
    { controlId: "DE.CM-4", controlName: "Malicious Code Detection", techniques: ["T1204", "T1059", "T1105"] },
    { controlId: "DE.CM-7", controlName: "Unauthorized Activity Monitoring", techniques: ["T1021", "T1055", "T1003"], tactics: ["Lateral Movement", "Privilege Escalation"] },
    { controlId: "DE.AE-2", controlName: "Event Analysis", techniques: ["T1486", "T1490"], tactics: ["Impact"] },
    { controlId: "PR.AC-1", controlName: "Identity & Credential Management", techniques: ["T1110", "T1078", "T1098"] },
  ],
  ISO27001: [
    { controlId: "A.8.15", controlName: "Logging", techniques: ["T1070", "T1078"] },
    { controlId: "A.8.16", controlName: "Monitoring Activities", techniques: ["T1046", "T1071", "T1110", "T1021"], tactics: ["Command and Control"] },
    { controlId: "A.8.7", controlName: "Protection Against Malware", techniques: ["T1204", "T1059", "T1486"] },
    { controlId: "A.5.7", controlName: "Threat Intelligence", techniques: ["T1071", "T1105", "T1568"] },
    { controlId: "A.8.23", controlName: "Web Filtering / Boundary", techniques: ["T1190", "T1133", "T1048"] },
  ],
};

export function frameworkHasCoverage(framework: string): boolean {
  return framework in FRAMEWORK_CONTROLS;
}

export interface ControlCoverageResult {
  controlId: string;
  controlName: string;
  expectedTechniques: string[];
  coveredTechniques: string[];
  uncoveredTechniques: string[];
  coveringRules: { id: string; name: string; techniques: string[] }[];
  coveragePercent: number;
  status: "covered" | "partial" | "gap";
}

export interface CoverageMatrix {
  framework: string;
  generatedAt: string;
  enabledRuleCount: number;
  controls: ControlCoverageResult[];
  summary: { controls: number; covered: number; partial: number; gap: number; overallPercent: number };
  caveat: string;
  /**
   * Endpoint hardening evidence from agent configuration assessment — a SECOND,
   * independent axis. `controls` above says whether DETECTION CONTENT exists for
   * a control; this says whether the hosts themselves are configured for it.
   * They are reported side by side and never averaged together: a fleet with
   * perfect detection rules and unhardened endpoints is not 100% of anything.
   * Absent when the posture query fails — never silently zero.
   */
  endpointHardening?: EndpointHardeningPosture;
  endpointHardeningError?: string;
}

/**
 * Compute the control→rule coverage matrix for a tenant's ENABLED correlation
 * rules against the named framework.
 */
export async function computeCoverageMatrix(framework: string, tenantId: string): Promise<CoverageMatrix> {
  const specs = FRAMEWORK_CONTROLS[framework];
  if (!specs) throw new Error(`No coverage mapping for framework ${framework}`);

  // Load the tenant's enabled rules with their MITRE tags.
  const rules = await db.select({
    id: correlationRules.id,
    name: correlationRules.name,
    tactics: correlationRules.mitreTactics,
    techniques: correlationRules.mitreTechniqueIds,
  }).from(correlationRules)
    .where(and(eq(correlationRules.tenantId, tenantId), eq(correlationRules.isEnabled, true)));

  // Index rules by technique and by tactic for fast lookup.
  const byTechnique = new Map<string, { id: string; name: string; techniques: string[] }[]>();
  const byTactic = new Map<string, { id: string; name: string; techniques: string[] }[]>();
  for (const r of rules) {
    const techniques = (r.techniques ?? []).map((t: string) => String(t).toUpperCase());
    const entry = { id: r.id, name: r.name, techniques };
    for (const t of techniques) {
      if (!byTechnique.has(t)) byTechnique.set(t, []);
      byTechnique.get(t)!.push(entry);
    }
    for (const tac of (r.tactics ?? [])) {
      const key = String(tac).toLowerCase();
      if (!byTactic.has(key)) byTactic.set(key, []);
      byTactic.get(key)!.push(entry);
    }
  }

  const controls: ControlCoverageResult[] = specs.map((spec) => {
    const covered = new Set<string>();
    const coveringRules = new Map<string, { id: string; name: string; techniques: string[] }>();
    for (const tech of spec.techniques) {
      const T = tech.toUpperCase();
      const rulesForTech = byTechnique.get(T) ?? [];
      if (rulesForTech.length > 0) {
        covered.add(T);
        for (const r of rulesForTech) coveringRules.set(r.id, r);
      }
    }
    // A tactic-level rule counts as covering the control (broader net) but does
    // not mark a specific technique as covered — record it as a covering rule.
    for (const tac of (spec.tactics ?? [])) {
      for (const r of (byTactic.get(tac.toLowerCase()) ?? [])) coveringRules.set(r.id, r);
    }
    const uncovered = spec.techniques.filter((t) => !covered.has(t.toUpperCase()));
    const pct = spec.techniques.length === 0 ? 0 : Math.round((covered.size / spec.techniques.length) * 100);
    // If a tactic-level rule exists but no technique matched, still credit partial.
    const hasTacticRule = (spec.tactics ?? []).some((tac) => (byTactic.get(tac.toLowerCase()) ?? []).length > 0);
    const status: ControlCoverageResult["status"] =
      pct >= 100 ? "covered" : (covered.size > 0 || hasTacticRule) ? "partial" : "gap";
    return {
      controlId: spec.controlId,
      controlName: spec.controlName,
      expectedTechniques: spec.techniques,
      coveredTechniques: [...covered],
      uncoveredTechniques: uncovered,
      coveringRules: [...coveringRules.values()],
      coveragePercent: pct,
      status,
    };
  });

  const summary = {
    controls: controls.length,
    covered: controls.filter((c) => c.status === "covered").length,
    partial: controls.filter((c) => c.status === "partial").length,
    gap: controls.filter((c) => c.status === "gap").length,
    overallPercent: controls.length === 0 ? 0 : Math.round(controls.reduce((s, c) => s + c.coveragePercent, 0) / controls.length),
  };

  // Endpoint hardening is additive evidence: a failure to gather it must not
  // fail the whole matrix, and must not be reported as "nothing failing".
  let endpointHardening: EndpointHardeningPosture | undefined;
  let endpointHardeningError: string | undefined;
  try {
    endpointHardening = await computeEndpointHardening(framework, tenantId);
  } catch (e: any) {
    endpointHardeningError = e?.message ? String(e.message) : String(e);
  }

  return {
    framework,
    generatedAt: new Date().toISOString(),
    enabledRuleCount: rules.length,
    controls,
    summary,
    caveat: "Coverage means an ENABLED rule is tagged with the control's ATT&CK technique — necessary detection content exists. It does NOT assert the rule is tuned or effective; a covered control can still miss a real attack if its rule is misconfigured. The endpointHardening section is a SEPARATE axis — how the hosts are configured, from agent configuration assessment — and is deliberately not averaged into the coverage percentage above.",
    ...(endpointHardening ? { endpointHardening } : {}),
    ...(endpointHardeningError ? { endpointHardeningError } : {}),
  };
}

/** Render a coverage matrix as auditor-friendly CSV. */
export function coverageMatrixToCsv(m: CoverageMatrix): string {
  const esc = (v: string) => `"${String(v).replace(/"/g, '""')}"`;
  const lines = [
    `Framework,${esc(m.framework)}`,
    `Generated,${esc(m.generatedAt)}`,
    `Enabled rules,${m.enabledRuleCount}`,
    `Overall coverage,${m.summary.overallPercent}%`,
    "",
    "Control ID,Control Name,Status,Coverage %,Expected Techniques,Covered,Uncovered (gaps),Covering Rules",
  ];
  for (const c of m.controls) {
    lines.push([
      esc(c.controlId), esc(c.controlName), c.status, `${c.coveragePercent}%`,
      esc(c.expectedTechniques.join(" ")), esc(c.coveredTechniques.join(" ")),
      esc(c.uncoveredTechniques.join(" ")), esc(c.coveringRules.map((r) => r.name).join("; ")),
    ].join(","));
  }
  // Endpoint hardening as its own block, below the detection matrix and never
  // merged into it — the two answer different questions about the same control.
  if (m.endpointHardening) {
    const h = m.endpointHardening;
    lines.push("");
    lines.push("ENDPOINT HARDENING (agent configuration assessment)");
    lines.push(`Reporting hosts,${h.reportingHosts}`);
    lines.push(`Evidence window (days),${h.windowDays}`);
    lines.push(`Results,${h.totalResults}`);
    lines.push(`Passed,${h.outcomeTally.passed}`);
    lines.push(`Failed,${h.outcomeTally.failed}`);
    lines.push(`Unevaluated (could not be checked — NOT counted as passed),${h.outcomeTally.error + h.outcomeTally.not_applicable}`);
    lines.push("");
    lines.push("Control ID,Status,Pass rate,Hosts passing,Hosts failing,Hosts unevaluated,Failing checks");
    for (const c of h.controls) {
      lines.push([
        esc(c.controlId), c.status,
        c.passRate === null ? esc("n/a — no verdict") : `${c.passRate}%`,
        String(c.hostsPassing), String(c.hostsFailing), String(c.hostsUnevaluated),
        esc(c.failingChecks.map((f) => `${f.checkId} (${f.hosts})`).join("; ")),
      ].join(","));
    }
    lines.push("");
    lines.push(esc(h.caveat));
  } else if (m.endpointHardeningError) {
    lines.push("");
    lines.push(esc(`ENDPOINT HARDENING UNAVAILABLE: ${m.endpointHardeningError}. No hardening conclusion should be drawn from this report.`));
  }

  lines.push("");
  lines.push(esc(m.caveat));
  return lines.join("\n");
}

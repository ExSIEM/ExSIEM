/**
 * Endpoint hardening posture — agent SCA results as compliance evidence.
 *
 * The agent has always evaluated configuration-assessment policies on the
 * endpoint (agent/exsiem-sca.js) and shipped one event per check. Nothing ever
 * read them back. complianceCoverage.ts builds its framework matrix purely from
 * ENABLED CORRELATION RULES mapped to ATT&CK techniques, so "is SSH root login
 * disabled across the fleet" — a question the product already answers on every
 * host, every day — appeared in no report. The results sat in the log store as
 * `category: "compliance-sca"` rows and stopped there.
 *
 * This module reads them back and aggregates them per framework control, using
 * the `controls` mapping each policy check now declares.
 *
 * TWO HONESTY RULES, both load-bearing:
 *
 *  1. `error` is not `passed`. A check the agent could not evaluate — missing
 *     command, unreadable file, a policy aimed at another OS — is counted as
 *     UNEVALUATED and shown separately. It never contributes to a control's
 *     pass rate. This mirrors the tri-state in agent/exsiem-sca.js, and exists
 *     because the old boolean form turned "could not check" into "compliant".
 *
 *  2. A control with no evidence is NOT reported as failing, and not as
 *     passing either — it is `no-evidence`, because no policy shipped a check
 *     for it or no agent has reported one yet. Silence is not a verdict.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { securityLogs } from "@shared/schema";
import { and, eq, gte, desc } from "drizzle-orm";

/** How far back a check result stays usable as evidence. */
export const EVIDENCE_WINDOW_DAYS = 30;

export type CheckOutcome = "passed" | "failed" | "error" | "not_applicable";

export interface ControlHardeningResult {
  controlId: string;
  /** Distinct policy checks that map to this control. */
  checkIds: string[];
  /** Host+check results, de-duplicated to the most recent per pair. */
  hostsPassing: number;
  hostsFailing: number;
  hostsUnevaluated: number;
  /**
   * Passing share of the results that actually produced a verdict. Unevaluated
   * results are excluded from the denominator rather than counted either way —
   * a rate computed over checks nobody could run is not a measurement.
   */
  passRate: number | null;
  status: "compliant" | "partial" | "failing" | "unevaluated" | "no-evidence";
  /** The failing checks, so the report names what to fix. */
  failingChecks: { checkId: string; title: string; hosts: number }[];
  /** Why results could not be produced, when any could not. */
  unevaluatedReasons: string[];
}

export interface EndpointHardeningPosture {
  framework: string;
  generatedAt: string;
  windowDays: number;
  /** Distinct agents that reported at least one check in the window. */
  reportingHosts: number;
  totalResults: number;
  outcomeTally: Record<CheckOutcome, number>;
  controls: ControlHardeningResult[];
  caveat: string;
}

interface ScaRow {
  agentId: string | null;
  checkId: string;
  title: string;
  result: CheckOutcome;
  reason: string | null;
  controls: Record<string, string[]> | null;
}

const VALID_OUTCOMES: CheckOutcome[] = ["passed", "failed", "error", "not_applicable"];

function normalizeRow(raw: any, agentId: string | null): ScaRow | null {
  if (!raw || typeof raw !== "object") return null;
  const checkId = typeof raw.checkId === "string" ? raw.checkId : null;
  const result = typeof raw.result === "string" ? raw.result : null;
  if (!checkId || !result || !VALID_OUTCOMES.includes(result as CheckOutcome)) return null;
  return {
    agentId,
    checkId,
    title: typeof raw.title === "string" ? raw.title : checkId,
    result: result as CheckOutcome,
    reason: typeof raw.reason === "string" ? raw.reason : null,
    controls: raw.controls && typeof raw.controls === "object" && !Array.isArray(raw.controls)
      ? (raw.controls as Record<string, string[]>) : null,
  };
}

/**
 * Read this tenant's SCA results and aggregate them against `framework`.
 * Returns an empty-but-valid posture (not an error) when nothing has reported:
 * a tenant with no agents is a tenant with no evidence, not a broken query.
 */
export async function computeEndpointHardening(
  framework: string,
  tenantId: string,
  windowDays: number = EVIDENCE_WINDOW_DAYS,
): Promise<EndpointHardeningPosture> {
  const cutoff = new Date(Date.now() - windowDays * 24 * 60 * 60 * 1000);

  const rows = await db.select({
    agentId: securityLogs.sourceAgentId,
    payload: securityLogs.rawPayload,
    timestamp: securityLogs.timestamp,
  }).from(securityLogs)
    .where(and(
      eq(securityLogs.tenantId, tenantId),
      eq(securityLogs.category, "compliance-sca"),
      gte(securityLogs.timestamp, cutoff),
    ))
    .orderBy(desc(securityLogs.timestamp))
    .limit(20000);

  // Most recent result per (host, check). Rows arrive newest-first, so the
  // first sighting of a pair wins and later (older) ones are ignored — a host
  // that FIXED a failing check must not keep counting as failing.
  const latest = new Map<string, ScaRow>();
  const hosts = new Set<string>();
  for (const r of rows) {
    const row = normalizeRow(r.payload, r.agentId ?? null);
    if (!row) continue;
    const key = `${row.agentId ?? "unknown"}::${row.checkId}`;
    if (latest.has(key)) continue;
    latest.set(key, row);
    hosts.add(row.agentId ?? "unknown");
  }

  const outcomeTally: Record<CheckOutcome, number> = { passed: 0, failed: 0, error: 0, not_applicable: 0 };
  for (const row of latest.values()) outcomeTally[row.result]++;

  // Group by the control ids this framework's checks declare.
  interface Acc {
    checkIds: Set<string>;
    passed: number; failed: number; unevaluated: number;
    failingChecks: Map<string, { title: string; hosts: number }>;
    reasons: Set<string>;
  }
  const byControl = new Map<string, Acc>();
  for (const row of latest.values()) {
    const ids = row.controls?.[framework];
    if (!Array.isArray(ids) || ids.length === 0) continue;
    for (const controlId of ids) {
      if (typeof controlId !== "string" || !controlId) continue;
      if (!byControl.has(controlId)) {
        byControl.set(controlId, {
          checkIds: new Set(), passed: 0, failed: 0, unevaluated: 0,
          failingChecks: new Map(), reasons: new Set(),
        });
      }
      const acc = byControl.get(controlId)!;
      acc.checkIds.add(row.checkId);
      if (row.result === "passed") acc.passed++;
      else if (row.result === "failed") {
        acc.failed++;
        const f = acc.failingChecks.get(row.checkId) ?? { title: row.title, hosts: 0 };
        f.hosts++;
        acc.failingChecks.set(row.checkId, f);
      } else {
        // error and not_applicable alike: no verdict was produced.
        acc.unevaluated++;
        if (row.reason) acc.reasons.add(row.reason);
      }
    }
  }

  const controls: ControlHardeningResult[] = [...byControl.entries()]
    .map(([controlId, acc]) => {
      const decided = acc.passed + acc.failed;
      const passRate = decided === 0 ? null : Math.round((acc.passed / decided) * 100);
      let status: ControlHardeningResult["status"];
      if (decided === 0) status = acc.unevaluated > 0 ? "unevaluated" : "no-evidence";
      else if (passRate === 100) status = "compliant";
      else if (passRate === 0) status = "failing";
      else status = "partial";
      return {
        controlId,
        checkIds: [...acc.checkIds].sort(),
        hostsPassing: acc.passed,
        hostsFailing: acc.failed,
        hostsUnevaluated: acc.unevaluated,
        passRate,
        status,
        failingChecks: [...acc.failingChecks.entries()]
          .map(([checkId, v]) => ({ checkId, title: v.title, hosts: v.hosts }))
          .sort((a, b) => b.hosts - a.hosts),
        unevaluatedReasons: [...acc.reasons].slice(0, 5),
      };
    })
    .sort((a, b) => a.controlId.localeCompare(b.controlId, undefined, { numeric: true }));

  return {
    framework,
    generatedAt: new Date().toISOString(),
    windowDays,
    reportingHosts: hosts.size,
    totalResults: latest.size,
    outcomeTally,
    controls,
    caveat:
      "Endpoint hardening evidence comes from agent configuration-assessment policies, one result per host per check, " +
      "de-duplicated to the most recent in the window. A check the agent could not evaluate is counted as UNEVALUATED and " +
      "excluded from the pass rate — it is never treated as a pass. A control with no rows here has no shipped check or no " +
      "reporting host, which is an absence of evidence rather than a finding either way.",
  };
}

/** Frameworks the shipped policies actually carry control mappings for. */
export function hardeningFrameworks(policyControlMaps: Array<Record<string, string[]> | null | undefined>): string[] {
  const set = new Set<string>();
  for (const m of policyControlMaps) {
    if (!m || typeof m !== "object") continue;
    for (const k of Object.keys(m)) set.add(k);
  }
  return [...set].sort();
}

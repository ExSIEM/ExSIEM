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
import { sql } from "drizzle-orm";

/** How far back a check result stays usable as evidence. */
export const EVIDENCE_WINDOW_DAYS = 30;

/**
 * Safety bound on the DE-DUPLICATED evidence set — one row per (host, check),
 * not per raw report. Exceeding it sets `truncated` and withholds an
 * unqualified compliance status, because a bound that is crossed silently is
 * how a partial fleet came to read as a complete one.
 */
export const EVIDENCE_ROW_CAP = 20000;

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
  /**
   * The de-duplicated evidence set hit EVIDENCE_ROW_CAP, so these figures cover
   * only part of the fleet. Consumers must not present an unqualified posture.
   */
  truncated: boolean;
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

  // Most recent result per (host, check), chosen IN SQL.
  //
  // This used to take the newest 20,000 raw rows and only then de-duplicate in
  // JS. The cap therefore fell on the wrong side of the reduction: rows needed
  // to complete the (host, check) matrix could sit outside it, and the report
  // said nothing about the ones it never saw. A nine-check baseline crosses
  // 20,000 raw rows at roughly 2,223 hosts on a single cycle, and far fewer
  // once a fleet assesses repeatedly inside the 30-day window — so the silent
  // truncation arrived at ordinary fleet sizes, biasing host count, check
  // coverage, pass rate and control status all at once.
  //
  // DISTINCT ON does the reduction first, so the bound below applies to the
  // de-duplicated evidence set — one row per host and check — which is the set
  // the aggregate is actually about. A fleet large enough to exceed it is
  // reported as truncated rather than quietly cut (see `truncated` below).
  const deduped: any = await db.execute(sql`
    SELECT DISTINCT ON (source_agent_id, raw_payload->>'checkId')
           source_agent_id AS "agentId",
           raw_payload     AS "payload"
      FROM security_logs
     WHERE tenant_id = ${tenantId}
       AND category = 'compliance-sca'
       AND timestamp >= ${cutoff}
       AND raw_payload->>'checkId' IS NOT NULL
     ORDER BY source_agent_id, raw_payload->>'checkId', timestamp DESC
     LIMIT ${EVIDENCE_ROW_CAP + 1}
  `);
  const dedupedRows: Array<{ agentId: string | null; payload: any }> =
    (Array.isArray(deduped) ? deduped : deduped?.rows) ?? [];

  // Strictly more rows than the cap means the evidence set is incomplete. Report
  // it; never issue an unqualified status over data we know was cut.
  const truncated = dedupedRows.length > EVIDENCE_ROW_CAP;
  const usable = truncated ? dedupedRows.slice(0, EVIDENCE_ROW_CAP) : dedupedRows;

  const latest = new Map<string, ScaRow>();
  const hosts = new Set<string>();
  for (const r of usable) {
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
      // `compliant` requires a clean sweep AND complete evidence. The tri-state
      // work already kept error/not_applicable out of the pass RATE; what it did
      // not do was stop a 100% rate over the decided subset from being labelled
      // compliant while other mandatory checks on other hosts produced no verdict
      // at all. A control that passed on the hosts we could read and was never
      // evaluated on the rest is `partial` — the evidence supports "so far, so
      // good", not "compliant". hostsUnevaluated has always been reported beside
      // it; the label just disagreed with it.
      else if (passRate === 100) status = acc.unevaluated > 0 ? "partial" : "compliant";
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
    truncated,
    controls,
    caveat:
      "Endpoint hardening evidence comes from agent configuration-assessment policies, one result per host per check, " +
      "de-duplicated to the most recent in the window. A check the agent could not evaluate is counted as UNEVALUATED and " +
      "excluded from the pass rate — it is never treated as a pass. A control with no rows here has no shipped check or no " +
      "reporting host, which is an absence of evidence rather than a finding either way. A control is only " +
      "COMPLIANT when every mandatory result was evaluated — a clean sweep with unevaluated checks outstanding is " +
      "PARTIAL, because the evidence supports 'so far, so good' rather than 'compliant'." +
      (truncated
        ? ` EVIDENCE TRUNCATED: more than ${EVIDENCE_ROW_CAP} host/check results are in the window, so these figures ` +
          "cover only part of the fleet and no unqualified compliance statement can be made from them."
        : ""),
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

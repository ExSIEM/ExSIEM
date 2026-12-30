/**
 * Agent Hub — one row per enrolled agent: is it talking to us, is it reporting
 * inventory, and what does the scanner currently hold against its hostname.
 *
 * Wazuh's agents overview answers those three questions on one screen; ExSIEM
 * had them on four pages (Agents, Fleet Health, Assets, Vulnerabilities) keyed
 * three different ways. This module is the pure join — the route gathers the
 * inputs (agents, effective inventory flags, the asset inventory snapshots and
 * the per-host finding rollup) and this assembles the answer, so the shape is
 * unit-testable without a database and the route stays a fetch-and-forward.
 *
 * Honesty rules the rows follow:
 *   - "no findings" is only a clean bill of health when the agent has
 *     inventory enabled AND has reported one; otherwise the row says why it
 *     was not assessed (capability off, never reported, never connected).
 *   - findings are joined on hostname, the key the scanner writes; findings
 *     whose hostname has no enrolled agent are not dropped silently, they are
 *     counted and listed as unmatched hosts.
 *   - the fleet totals are always folded over EVERY agent passed in, never a
 *     display-capped slice of it — the caller's job is to hand this every
 *     enrolled agent, not a page of them. Only the per-agent ROW LIST
 *     returned for display is capped (worst posture first, after the fold);
 *     `truncated` says so, or says so when the caller itself under-fetched.
 *
 * #StumpIndustriesLLC;)
 */
import { agentConnectionState, type AgentConnLevel } from "@shared/agentConnection";
import { osvCoverage } from "./vulnScanner";
import type { WindowsPatchFacts } from "./windowsPatchFacts";
export type { WindowsPatchFacts } from "./windowsPatchFacts";

export interface HubAgentInput {
  id: string;
  name: string | null;
  hostname: string | null;
  operatingSystem: string | null;
  agentVersion: string | null;
  status: string | null;
  healthStatus: string | null;
  lastHeartbeatAt: Date | string | null;
  lastSeen: Date | string | null;
  groupId: string | null;
}

/** One network-asset row's inventory snapshot, as storage summarises it. */
export interface HostInventorySummary {
  hostname: string;
  assetId: string;
  collectedAt: Date | string | null;
  packages: number;
  dependencies: number;
  pendingUpdates: number;
  /** Did the Windows Update Agent scan actually run (null: not a Windows host / unknown). */
  pendingAvailable: boolean | null;
  /** The agent's packagesComplete as the route recorded it (null: an older agent or snapshot). */
  packagesComplete?: boolean | null;
  /** A Windows host's patch facts as its agent reported them (absent: not Windows, or an older agent). */
  windows?: WindowsPatchFacts | null;
}


/** The scanner's active findings for one hostname, rolled up by storage. */
export interface HostFindingSummary {
  hostname: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  withCve: number;
  withFix: number;
  maxCvss: number | null;
  lastScanAt: Date | string | null;
  newLast7d: number;
  osv: number;
  osvDep: number;
  windowsUpdate: number;
  nvd?: number;
}

export type AssessmentState =
  | "assessed"            // inventory enabled, reported, findings evaluated (possibly zero)
  | "inventory-off"       // the capability is off: nothing to assess
  | "not-reported"        // enabled but no inventory snapshot has arrived yet
  | "never-connected"     // the agent has never checked in at all
  | "os-unsupported"      // inventory arrived, but no feed covers this OS's packages
  | "no-software";        // inventory arrived listing no installed software: nothing was checked

export interface AgentVulnerabilityRow {
  id: string;
  name: string;
  hostname: string | null;
  operatingSystem: string | null;
  agentVersion: string | null;
  status: string | null;
  healthStatus: string | null;
  groupId: string | null;
  connection: AgentConnLevel;
  lastHeartbeatAt: string | null;
  lastSeen: string | null;
  inventoryEnabled: boolean;
  inventory: {
    assetId: string;
    collectedAt: string | null;
    packages: number;
    dependencies: number;
    pendingUpdates: number;
    pendingAvailable: boolean | null;
    /** false: the package list was partial (a listing cut off, over the cap) and resolved nothing. */
    packagesComplete: boolean | null;
    /** A Windows host's build, update source, and why its update search failed, if it did. */
    windows: WindowsPatchFacts | null;
  } | null;
  assessment: AssessmentState;
  /** Why the OS-package path cannot assess this host, when that is the reason. */
  assessmentReason: string | null;
  findings: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    unknown: number;
    withCve: number;
    withFix: number;
    maxCvss: number | null;
    lastScanAt: string | null;
    newLast7d: number;
    /** nvd: installed Windows and macOS software matched against NVD — a Mac's only source. */
    bySource: { osv: number; "osv-dep": number; "windows-update": number; nvd: number };
  };
}

export interface AgentVulnerabilityStatus {
  generatedAt: string;
  staleAfterSecs: number;
  /** The rows are capped; true when the tenant has more agents than were joined. */
  truncated: boolean;
  fleet: {
    total: number;
    online: number;
    stale: number;
    offline: number;
    never: number;
    inventoryEnabled: number;
    inventoryReported: number;
    assessed: number;
    osUnsupported: number;
    /** Inventories that listed no installed software, so nothing was checked. */
    noSoftware: number;
    withFindings: number;
    hostsCritical: number;
    findings: { total: number; critical: number; high: number; medium: number; low: number; unknown: number; withCve: number; withFix: number };
    lastScanAt: string | null;
  };
  agents: AgentVulnerabilityRow[];
  /** Active findings whose hostname matches no enrolled agent (renamed host, removed agent). */
  unmatchedHosts: { hostname: string; total: number; critical: number; high: number }[];
  unmatchedFindings: number;
}

const toIso = (v: Date | string | null | undefined): string | null => {
  if (v == null) return null;
  const d = v instanceof Date ? v : new Date(v);
  return isNaN(d.getTime()) ? null : d.toISOString();
};
const toMs = (v: Date | string | null | undefined): number | null => {
  const iso = toIso(v);
  return iso ? new Date(iso).getTime() : null;
};
const n = (v: unknown): number => { const x = Number(v); return Number.isFinite(x) ? x : 0; };
const key = (h: string | null | undefined) => String(h ?? "").trim().toLowerCase();

const SEV_ORDER: Record<AgentConnLevel, number> = { online: 0, stale: 1, offline: 2, never: 3 };

export function assembleAgentVulnerabilityStatus(input: {
  agents: HubAgentInput[];
  inventoryEnabled: Map<string, boolean>;
  inventoryByHost: HostInventorySummary[];
  findingsByHost: HostFindingSummary[];
  now: Date;
  staleAfterSecs: number;
  totalAgents: number;
  /** Cap on the per-agent ROWS returned for display. The fleet totals below
   *  are always folded over every agent in `input.agents`, never just the
   *  rows this leaves in the response. Defaults to 1000. */
  displayLimit?: number;
}): AgentVulnerabilityStatus {
  const nowMs = input.now.getTime();
  const staleAfterSecs = input.staleAfterSecs > 0 ? input.staleAfterSecs : 300;
  const displayLimit = input.displayLimit != null && input.displayLimit > 0 ? input.displayLimit : 1000;

  // Hostname is the join key the scanner writes. Exact first, then
  // case-insensitive — an agent that re-registered as "WEB-01" after reporting
  // as "web-01" still finds its findings.
  const inventoryExact = new Map<string, HostInventorySummary>();
  const inventoryFold = new Map<string, HostInventorySummary>();
  for (const inv of input.inventoryByHost) {
    if (!inv?.hostname) continue;
    if (!inventoryExact.has(inv.hostname)) inventoryExact.set(inv.hostname, inv);
    if (!inventoryFold.has(key(inv.hostname))) inventoryFold.set(key(inv.hostname), inv);
  }
  const findingsExact = new Map<string, HostFindingSummary>();
  const findingsFold = new Map<string, HostFindingSummary>();
  for (const f of input.findingsByHost) {
    if (!f?.hostname) continue;
    if (!findingsExact.has(f.hostname)) findingsExact.set(f.hostname, f);
    if (!findingsFold.has(key(f.hostname))) findingsFold.set(key(f.hostname), f);
  }
  const claimed = new Set<string>();

  const fleet: AgentVulnerabilityStatus["fleet"] = {
    total: Math.max(input.totalAgents, input.agents.length),
    online: 0, stale: 0, offline: 0, never: 0,
    inventoryEnabled: 0, inventoryReported: 0, assessed: 0, osUnsupported: 0, noSoftware: 0, withFindings: 0, hostsCritical: 0,
    findings: { total: 0, critical: 0, high: 0, medium: 0, low: 0, unknown: 0, withCve: 0, withFix: 0 },
    lastScanAt: null,
  };
  let fleetLastScanMs: number | null = null;

  const rows: AgentVulnerabilityRow[] = input.agents.map((a) => {
    const conn = agentConnectionState(toMs(a.lastHeartbeatAt), nowMs, staleAfterSecs).level;
    fleet[conn]++;
    const enabled = input.inventoryEnabled.get(a.id) === true;
    if (enabled) fleet.inventoryEnabled++;

    const inv = a.hostname ? (inventoryExact.get(a.hostname) ?? inventoryFold.get(key(a.hostname)) ?? null) : null;
    const f = a.hostname ? (findingsExact.get(a.hostname) ?? findingsFold.get(key(a.hostname)) ?? null) : null;
    if (f) claimed.add(f.hostname);
    if (inv) fleet.inventoryReported++;

    // Windows and macOS have no OSV package ecosystem but ARE assessed —
    // Windows through its missing security updates, both through their installed
    // software matched against NVD. Every other uncovered OS is genuinely
    // unassessed and must not read as a clean host.
    const isWindows = /\bwin(?:dows|32|64)/i.test(a.operatingSystem ?? "");
    const isMac = /\b(darwin|macos|mac os|osx)\b/i.test(a.operatingSystem ?? "");
    const coverage = osvCoverage(a.operatingSystem);
    let assessment: AssessmentState;
    let assessmentReason: string | null = null;
    if (conn === "never") assessment = "never-connected";
    else if (!enabled && !inv && !f) assessment = "inventory-off";
    else if (!inv && !f) assessment = "not-reported";
    else if (!f && !coverage.covered && !isWindows && !isMac) {
      assessment = "os-unsupported";
      assessmentReason = coverage.reason;
    } else if (!f && inv && n(inv.packages) === 0 && !(isWindows && inv.pendingAvailable === true)) {
      // An inventory listing no software — dpkg/rpm, Get-Package or
      // system_profiler returned nothing — checked nothing, and used to read
      // "Assessed" with zero findings: a clean host. A Windows host whose
      // Windows Update scan ran was assessed for its missing updates.
      assessment = "no-software";
    } else assessment = "assessed";
    if (assessment === "assessed") fleet.assessed++;
    if (assessment === "os-unsupported") fleet.osUnsupported++;
    if (assessment === "no-software") fleet.noSoftware++;

    const findings: AgentVulnerabilityRow["findings"] = {
      total: n(f?.total), critical: n(f?.critical), high: n(f?.high), medium: n(f?.medium), low: n(f?.low), unknown: n(f?.unknown),
      withCve: n(f?.withCve), withFix: n(f?.withFix),
      maxCvss: f?.maxCvss == null ? null : Number(f.maxCvss),
      lastScanAt: toIso(f?.lastScanAt),
      newLast7d: n(f?.newLast7d),
      bySource: { osv: n(f?.osv), "osv-dep": n(f?.osvDep), "windows-update": n(f?.windowsUpdate), nvd: n(f?.nvd) },
    };
    if (findings.total > 0) fleet.withFindings++;
    if (findings.critical > 0) fleet.hostsCritical++;
    for (const k of ["total", "critical", "high", "medium", "low", "unknown", "withCve", "withFix"] as const) fleet.findings[k] += findings[k];
    const scanMs = toMs(f?.lastScanAt);
    if (scanMs != null && (fleetLastScanMs == null || scanMs > fleetLastScanMs)) fleetLastScanMs = scanMs;

    return {
      id: a.id,
      name: a.name || a.hostname || a.id,
      hostname: a.hostname ?? null,
      operatingSystem: a.operatingSystem ?? null,
      agentVersion: a.agentVersion ?? null,
      status: a.status ?? null,
      healthStatus: a.healthStatus ?? null,
      groupId: a.groupId ?? null,
      connection: conn,
      lastHeartbeatAt: toIso(a.lastHeartbeatAt),
      lastSeen: toIso(a.lastSeen),
      inventoryEnabled: enabled,
      inventory: inv ? {
        assetId: inv.assetId,
        collectedAt: toIso(inv.collectedAt),
        packages: n(inv.packages),
        dependencies: n(inv.dependencies),
        pendingUpdates: n(inv.pendingUpdates),
        pendingAvailable: inv.pendingAvailable ?? null,
        packagesComplete: typeof inv.packagesComplete === "boolean" ? inv.packagesComplete : null,
        windows: inv.windows ?? null,
      } : null,
      assessment,
      assessmentReason,
      findings,
    };
  });

  // Worst posture first: critical, then high, then total, then connection, then name.
  rows.sort((x, y) =>
    y.findings.critical - x.findings.critical
    || y.findings.high - x.findings.high
    || y.findings.total - x.findings.total
    || SEV_ORDER[x.connection] - SEV_ORDER[y.connection]
    || x.name.localeCompare(y.name));

  const unmatched = input.findingsByHost
    .filter((f) => f?.hostname && !claimed.has(f.hostname))
    .sort((a, b) => n(b.critical) - n(a.critical) || n(b.total) - n(a.total) || a.hostname.localeCompare(b.hostname));
  const unmatchedFindings = unmatched.reduce((acc, f) => acc + n(f.total), 0);

  fleet.lastScanAt = fleetLastScanMs == null ? null : new Date(fleetLastScanMs).toISOString();

  // truncated is true when the ROW LIST is capped for display (the fleet
  // above already covers all of input.agents regardless), or when the caller
  // itself handed in fewer agents than the tenant actually has.
  const rowsCapped = rows.length > displayLimit;
  const inputIncomplete = input.totalAgents > input.agents.length;

  return {
    generatedAt: input.now.toISOString(),
    staleAfterSecs,
    truncated: rowsCapped || inputIncomplete,
    fleet,
    agents: rows.slice(0, displayLimit),
    unmatchedHosts: unmatched.slice(0, 50).map((f) => ({ hostname: f.hostname, total: n(f.total), critical: n(f.critical), high: n(f.high) })),
    unmatchedFindings,
  };
}

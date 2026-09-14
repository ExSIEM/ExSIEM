/**
 * MITRE ATT&CK Navigator layer built from ExSIEM's data-source-aware coverage.
 *
 * The heatmap, the gap list and the auditor CSV all carry the same verdict —
 * COVERED / BLIND / GAP / UNMONITORED, where BLIND is a rule whose telemetry is
 * not arriving, the state a rule-count heatmap paints green. This module puts
 * that verdict into the one file format the ATT&CK Navigator opens directly
 * (layer format 4.5, Navigator >= 4.9.0), so the picture that ends up in a slide
 * deck says what the CSV says.
 *
 * Deliberately import-free apart from a type: the gate in
 * tests/attack-navigator-layer.test.ts feeds it a synthetic report and checks
 * the layer shape without a database or a booted server. The route that calls
 * it lives beside the CSV export in server/mitreCoverageRoutes.ts.
 *
 * Score is the coverage RANK (3 COVERED … 0 UNMONITORED) — the same ordering
 * mitreCoverageRoutes uses for best-status-wins — not a percentage. Aggregate
 * scores are switched off in the layout so a tactic full of BLIND cells cannot
 * read as "two-thirds covered". UNVERIFIED (the telemetry inventory could not
 * be read) carries a colour but no score at all: an unscored cell is what "we
 * cannot say" looks like in the Navigator, and it is what the CSV's
 * `Status: UNVERIFIED` means.
 */
import type { CoverageStatus } from "./detectionCoverage";

export type NavigatorStatus = CoverageStatus | "UNVERIFIED";

/** Layer format this module emits; read by Navigator 4.9.0 and later. */
export const NAVIGATOR_LAYER_FORMAT = "4.5";
/** Oldest Navigator that understands layer format 4.5 (the spec's floor). */
export const NAVIGATOR_APP_VERSION = "4.9.1";
export const NAVIGATOR_DOMAIN = "enterprise-attack";

export interface NavigatorStatusStyle {
  /** Coverage rank used as the cell score; null = unscored. */
  score: number | null;
  /** Cell colour — explicit, so the verdict survives whatever gradient a viewer picks. */
  color: string;
  /** Legend text. Starts with the status name so a reader can map colour → CSV Status column. */
  label: string;
}

/**
 * One colour and one score per status. They MUST stay distinct: BLIND sharing
 * COVERED's colour would put the rule-exists-but-dark overstatement straight
 * back into the most shareable artefact this module produces.
 */
export const NAVIGATOR_STATUS_STYLE: Record<NavigatorStatus, NavigatorStatusStyle> = {
  COVERED:     { score: 3, color: "#43a047", label: "COVERED — an enabled rule can fire on telemetry that is arriving" },
  BLIND:       { score: 2, color: "#8e24aa", label: "BLIND — a rule exists but the telemetry it needs is not arriving" },
  GAP:         { score: 1, color: "#ffca28", label: "GAP — telemetry is arriving but no enabled rule looks for it" },
  UNMONITORED: { score: 0, color: "#e53935", label: "UNMONITORED — no enabled rule and no telemetry for this technique" },
  UNVERIFIED:  { score: null, color: "#9e9e9e", label: "UNVERIFIED — telemetry inventory could not be read; rule count only, no coverage claimed" },
};

export interface NavigatorLayerTechniqueInput {
  /** T#### or T####.### (case-insensitive; anything else is dropped). */
  id: string;
  name: string;
  status: NavigatorStatus;
  /** Enabled rules mapped to the technique. */
  ruleCount: number;
  /** Alerts for the technique in the heatmap's 30-day window, when known. */
  alertCount?: number;
  missingDataSources?: string[];
}

export interface NavigatorLayerInput {
  tenantId: string;
  tenantName?: string | null;
  techniques: NavigatorLayerTechniqueInput[];
  /** false = the telemetry inventory was unreadable (getTelemetryVerdict). Default true. */
  verified?: boolean;
  /** The verdict's warning text when `verified` is false. */
  warning?: string;
  computedAt?: Date | string;
}

export interface NavigatorLayerTechnique {
  techniqueID: string;
  score?: number;
  color: string;
  comment: string;
  enabled: boolean;
  showSubtechniques: boolean;
}

/** The subset of the layer format 4.5 schema this module emits. */
export interface NavigatorLayer {
  name: string;
  versions: { navigator: string; layer: string };
  domain: string;
  description: string;
  sorting: number;
  layout: {
    layout: "side" | "flat" | "mini";
    aggregateFunction: "average" | "min" | "max" | "sum";
    showID: boolean;
    showName: boolean;
    showAggregateScores: boolean;
    countUnscored: boolean;
    expandedSubtechniques: "none" | "all" | "annotated";
  };
  hideDisabled: boolean;
  techniques: NavigatorLayerTechnique[];
  gradient: { colors: string[]; minValue: number; maxValue: number };
  legendItems: Array<{ label: string; color: string }>;
  metadata: Array<{ name: string; value: string }>;
  showTacticRowBackground: boolean;
  tacticRowBackground: string;
  selectTechniquesAcrossTactics: boolean;
  selectSubtechniquesWithParent: boolean;
  selectVisibleTechniques: boolean;
}

const TECHNIQUE_ID_RE = /^T\d{4}(?:\.\d{3})?$/;
const CORE_STATUSES: CoverageStatus[] = ["COVERED", "BLIND", "GAP", "UNMONITORED"];

function rank(status: NavigatorStatus): number {
  return NAVIGATOR_STATUS_STYLE[status]?.score ?? -1;
}

/**
 * The status a technique's Navigator cell carries, from the same inputs the
 * heatmap decides `covered` with (computeCoverage stats + getTelemetryVerdict).
 */
export function navigatorStatusFor(
  stat: { ruleCount: number; alertCount: number },
  verified: boolean,
  dataSourceStatus: CoverageStatus | undefined,
): NavigatorStatus {
  // An alert that actually fired is proof of detection whatever the current
  // inventory says — the rule isTechniqueCovered applies for the heatmap.
  if (stat.alertCount > 0) return "COVERED";
  // No inventory, no verdict. The CSV prints Status: UNVERIFIED here and the
  // heatmap falls back to the naive count under a warning; a picture cannot
  // carry a footnote, so the cell is grey rather than green.
  if (!verified) return "UNVERIFIED";
  return dataSourceStatus ?? "UNMONITORED";
}

export function navigatorLayerFilename(computedAt: Date = new Date()): string {
  return `exsiem-attack-coverage-${computedAt.toISOString().slice(0, 10)}.json`;
}

function techniqueComment(t: NavigatorLayerTechniqueInput): string {
  const parts = [`${t.status}: ${t.ruleCount} enabled rule(s) mapped`];
  if (typeof t.alertCount === "number") parts.push(`${t.alertCount} alert(s) in the last 30 days`);
  const missing = (t.missingDataSources ?? []).filter(Boolean);
  if (missing.length && (t.status === "BLIND" || t.status === "UNMONITORED")) {
    parts.push(`missing telemetry: ${missing.join(", ")}`);
  }
  return `${t.name} — ${parts.join("; ")}`;
}

export function buildNavigatorLayer(input: NavigatorLayerInput): NavigatorLayer {
  const computedAt = input.computedAt ? new Date(input.computedAt) : new Date();
  if (Number.isNaN(computedAt.getTime())) throw new Error("buildNavigatorLayer: computedAt is not a date");
  const date = computedAt.toISOString().slice(0, 10);
  const tenantLabel = (input.tenantName ?? "").trim() || input.tenantId;
  const verified = input.verified !== false;

  // One entry per technique. The framework lists a technique under every tactic
  // it belongs to; the Navigator applies an entry without `tactic` to all of
  // them, so a duplicate here would only be noise. Best-status-wins on a clash,
  // the same generous direction the heatmap takes.
  const byId = new Map<string, NavigatorLayerTechniqueInput>();
  for (const t of input.techniques ?? []) {
    const id = String(t?.id ?? "").trim().toUpperCase();
    if (!TECHNIQUE_ID_RE.test(id)) continue;
    if (!(t.status in NAVIGATOR_STATUS_STYLE)) continue;
    const prev = byId.get(id);
    if (!prev || rank(t.status) > rank(prev.status)) byId.set(id, { ...t, id });
  }
  const rows = [...byId.values()].sort((a, b) => a.id.localeCompare(b.id));

  const counts: Record<NavigatorStatus, number> = { COVERED: 0, BLIND: 0, GAP: 0, UNMONITORED: 0, UNVERIFIED: 0 };
  const techniques: NavigatorLayerTechnique[] = rows.map((t) => {
    counts[t.status]++;
    const style = NAVIGATOR_STATUS_STYLE[t.status];
    return {
      techniqueID: t.id,
      ...(style.score === null ? {} : { score: style.score }),
      color: style.color,
      comment: techniqueComment(t),
      enabled: true,
      showSubtechniques: false,
    };
  });

  // The four verdicts are always explained; UNVERIFIED only when it is on the
  // picture, so a verified layer does not advertise a state it never used.
  const legendStatuses: NavigatorStatus[] = counts.UNVERIFIED > 0 ? [...CORE_STATUSES, "UNVERIFIED"] : [...CORE_STATUSES];
  const legendItems = legendStatuses.map((s) => ({ label: NAVIGATOR_STATUS_STYLE[s].label, color: NAVIGATOR_STATUS_STYLE[s].color }));

  // Gradient stops in score order, so a cell scored but not coloured (a viewer
  // clearing colours, say) lands on the same colour its status would have had.
  const byRank = [...CORE_STATUSES].sort((a, b) => rank(a) - rank(b));
  const gradient = {
    colors: byRank.map((s) => NAVIGATOR_STATUS_STYLE[s].color),
    minValue: rank(byRank[0]),
    maxValue: rank(byRank[byRank.length - 1]),
  };

  const summary = `${counts.COVERED} covered, ${counts.BLIND} blind, ${counts.GAP} gap, ${counts.UNMONITORED} unmonitored`
    + (counts.UNVERIFIED ? `, ${counts.UNVERIFIED} unverified` : "")
    + ` of ${rows.length} techniques`;
  const description = [
    `ExSIEM data-source-aware ATT&CK coverage for tenant ${tenantLabel}, computed ${computedAt.toISOString()}: ${summary}.`,
    "A technique is COVERED only when an enabled rule can fire on telemetry that is currently arriving, or an alert for it fired in the last 30 days; BLIND means a rule exists but its data source is dark.",
    "Score is the coverage rank (3 COVERED, 2 BLIND, 1 GAP, 0 UNMONITORED), not a percentage; UNVERIFIED cells are unscored.",
    ...(verified ? [] : [`WARNING: ${input.warning ?? "Telemetry could not be verified, so no coverage is claimed for rule-only techniques."}`]),
  ].join(" ");

  return {
    name: `ExSIEM ATT&CK coverage — ${tenantLabel} — ${date}`,
    versions: { navigator: NAVIGATOR_APP_VERSION, layer: NAVIGATOR_LAYER_FORMAT },
    domain: NAVIGATOR_DOMAIN,
    description,
    sorting: 0,
    layout: {
      layout: "side",
      aggregateFunction: "average",
      showID: true,
      showName: true,
      showAggregateScores: false,
      countUnscored: false,
      expandedSubtechniques: "annotated",
    },
    hideDisabled: false,
    techniques,
    gradient,
    legendItems,
    metadata: [
      { name: "tenant", value: tenantLabel },
      { name: "tenantId", value: input.tenantId },
      { name: "computedAt", value: computedAt.toISOString() },
      { name: "telemetryVerified", value: String(verified) },
      { name: "source", value: "ExSIEM GET /api/mitre-coverage/navigator-layer" },
    ],
    showTacticRowBackground: false,
    tacticRowBackground: "#dddddd",
    selectTechniquesAcrossTactics: true,
    selectSubtechniquesWithParent: false,
    selectVisibleTechniques: false,
  };
}

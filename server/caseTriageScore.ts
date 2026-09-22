/**
 * Case triage score — the one number that answers "what do I work on next?"
 *
 * WHY. The case queue was ordered `created_at DESC`. That is the opposite of
 * triage order: it puts the newest case on top whether it is a critical with
 * twenty minutes of SLA left and nobody assigned, or a low-severity duplicate
 * someone filed a minute ago. An analyst opening Cases had no way to see which
 * row deserved the next hour except by reading every row. Severity alone does
 * not fix it either — severity is a property of the THREAT, and the thing that
 * makes a case urgent is often the clock: a medium 20 minutes from breaching
 * its SLA with no owner outranks a high that nobody has to touch today.
 *
 * So the score is deliberately two halves, and the split is the whole point:
 *
 *   THREAT (0-60)    how bad it looks   — severity, the linked offense's own
 *                                         risk score, evidence volume, IOCs
 *   WORKFLOW (0-40)  how urgent it is   — SLA runway, breach, no owner, stale,
 *                                         age
 *
 * A case cannot reach the top of the queue on threat alone, and cannot reach it
 * on urgency alone. That is intended: both are real, and a queue sorted by
 * either one by itself is a queue somebody learns to ignore.
 *
 * EVERY SCORE CARRIES ITS REASONS. `factors` is not decoration — an analyst who
 * cannot ask "why is this 87?" will not trust the number, and a number nobody
 * trusts is worse than no number because it still reorders their work. The
 * factors sum EXACTLY to the score (tests/case-triage-score.test.ts pins that),
 * so the breakdown is the arithmetic and not a story told beside it.
 *
 * A HUMAN STILL WINS. Setting `priority` by hand pins the case into that
 * priority's band (see PRIORITY_BANDS): the computed score is clamped into
 * [lo, hi] and the clamp is recorded as its own factor carrying the delta. So
 * marking something low genuinely quiets it and marking something critical
 * genuinely raises it, in both directions — a floor alone could only ever push
 * a case UP, which would leave an analyst no way to say "stop showing me this".
 *
 * PURE. No database, no clock of its own — `now` is an argument. That is what
 * lets the gate exercise every band and every boundary without infrastructure,
 * and what lets the sweeper rescore a page of cases without a query per case.
 *
 * #StumpIndustriesLLC;)
 */

export type CaseSeverity = "critical" | "high" | "medium" | "low";
export type CasePriority = "critical" | "high" | "medium" | "low";
export type CaseStatus = "open" | "in_progress" | "pending" | "resolved" | "closed";

/** Statuses that are no longer work. Urgency is meaningless for these. */
const TERMINAL: ReadonlySet<string> = new Set(["resolved", "closed"]);

/**
 * Where a manually-set priority puts a case. Contiguous and exhaustive over
 * 0-100 so every clamp lands somewhere and no score is unreachable.
 */
export const PRIORITY_BANDS: Readonly<Record<CasePriority, readonly [number, number]>> = {
  critical: [75, 100],
  high: [50, 74],
  medium: [25, 49],
  low: [0, 24],
};

/** Threat half: 30 + 15 + 9 + 6. */
const SEVERITY_POINTS: Readonly<Record<CaseSeverity, number>> = {
  critical: 30, high: 21, medium: 12, low: 5,
};
const MAX_OFFENSE_RISK = 15;
const MAX_EVIDENCE = 9;
const MAX_IOC = 6;
/** Workflow half: 22 + 8 + 6 + 4. */
const SLA_BREACHED_POINTS = 22;
const MAX_UNASSIGNED = 8;
const MAX_STALE = 6;
const MAX_AGE = 4;

export const MAX_THREAT_POINTS = 30 + MAX_OFFENSE_RISK + MAX_EVIDENCE + MAX_IOC;   // 60
export const MAX_WORKFLOW_POINTS = SLA_BREACHED_POINTS + MAX_UNASSIGNED + MAX_STALE + MAX_AGE; // 40

export interface CaseTriageInput {
  severity: CaseSeverity;
  status: CaseStatus;
  /** The priority column. Only read when `priorityPinned` is true. */
  priority: CasePriority;
  /** True once a human has set the priority by hand. */
  priorityPinned: boolean;
  assignedTo: string | null | undefined;
  slaDeadline: Date | null | undefined;
  createdAt: Date;
  /** Newest timeline entry, or null when nothing has happened since creation. */
  lastActivityAt: Date | null | undefined;
  /** The linked offense, when the case has one. */
  offense?: { riskScore?: number | null; iocCount?: number | null; logCount?: number | null } | null;
  /** Evidence attached to the case itself (notes, artefacts, files). */
  attachedEvidence?: number | null;
  now: Date;
}

export interface TriageFactor {
  /** Stable machine key — the UI groups on this, so it is API surface. */
  key: string;
  label: string;
  /** Signed. The factors sum to the score exactly. */
  points: number;
  /** One line an analyst can read without opening the code. */
  detail: string;
}

export interface CaseTriageResult {
  score: number;
  factors: TriageFactor[];
}

const clampInt = (n: number, lo: number, hi: number) =>
  Math.max(lo, Math.min(hi, Math.round(Number.isFinite(n) ? n : 0)));
const hoursBetween = (a: Date, b: Date) => (a.getTime() - b.getTime()) / 3_600_000;

/**
 * Score one case. Deterministic: the same input and the same `now` always
 * produce the same score and the same factor list, in the same order.
 */
export function scoreCase(input: CaseTriageInput): CaseTriageResult {
  const factors: TriageFactor[] = [];
  const push = (key: string, label: string, points: number, detail: string) => {
    if (points !== 0) factors.push({ key, label, points, detail });
  };

  // ── Threat: how bad it looks ──────────────────────────────────────────────
  const sev = SEVERITY_POINTS[input.severity] ?? SEVERITY_POINTS.medium;
  push("severity", "Severity", sev, `${input.severity} severity`);

  const risk = clampInt(input.offense?.riskScore ?? 0, 0, 100);
  if (risk > 0) {
    push("offense_risk", "Linked offense risk", Math.round((risk / 100) * MAX_OFFENSE_RISK),
      `the linked offense scores ${risk}/100`);
  }

  // Log scale, not linear: the difference between 1 and 10 alerts says far more
  // than the difference between 200 and 210, and a linear count would let one
  // noisy source dominate the whole queue.
  const evidence = Math.max(0, (input.attachedEvidence ?? 0)) + Math.max(0, (input.offense?.logCount ?? 0));
  if (evidence > 0) {
    push("evidence_volume", "Evidence volume", clampInt(Math.log2(evidence + 1) * 2, 0, MAX_EVIDENCE),
      `${evidence} attached item(s) and correlated log(s)`);
  }

  const iocs = Math.max(0, input.offense?.iocCount ?? 0);
  if (iocs > 0) {
    push("ioc_count", "Indicators of compromise", clampInt(iocs * 1.5, 0, MAX_IOC),
      `${iocs} IOC(s) on the linked offense`);
  }

  // ── Workflow: how urgent it is ────────────────────────────────────────────
  // A resolved or closed case is not work, so it carries no urgency at all. It
  // keeps its threat score, which is what makes a reopened case land back in
  // roughly the right place instead of at zero.
  const terminal = TERMINAL.has(input.status);
  if (terminal) {
    push("closed", "Closed", 0, `${input.status} — urgency does not apply`);
  } else {
    if (input.slaDeadline) {
      const runway = hoursBetween(input.slaDeadline, input.now);
      if (runway < 0) {
        push("sla", "SLA breached", SLA_BREACHED_POINTS,
          `past its deadline by ${Math.abs(Math.round(runway))}h`);
      } else if (runway < 1) {
        push("sla", "SLA due", 18, "less than an hour of runway");
      } else if (runway < 4) {
        push("sla", "SLA due", 12, `${Math.round(runway)}h of runway`);
      } else if (runway < 24) {
        push("sla", "SLA due", 6, `${Math.round(runway)}h of runway`);
      }
    }

    if (!input.assignedTo) {
      push("unassigned", "Unassigned", MAX_UNASSIGNED, "nobody is working this");
    }

    // Silence is a signal: an open case nothing has happened on is the one most
    // likely to have been forgotten, which is exactly what a queue should surface.
    const lastTouch = input.lastActivityAt ?? input.createdAt;
    const quietHours = hoursBetween(input.now, lastTouch);
    if (quietHours > 72) push("stale", "No activity", MAX_STALE, "untouched for over 3 days");
    else if (quietHours > 24) push("stale", "No activity", 4, "untouched for over a day");
    else if (quietHours > 8) push("stale", "No activity", 2, "untouched for over 8 hours");

    const ageDays = hoursBetween(input.now, input.createdAt) / 24;
    if (ageDays > 7) push("age", "Age", MAX_AGE, "open for over a week");
    else if (ageDays > 3) push("age", "Age", 2, "open for over 3 days");
    else if (ageDays > 1) push("age", "Age", 1, "open for over a day");
  }

  const computed = clampInt(factors.reduce((n, f) => n + f.points, 0), 0, 100);

  // ── A human still wins ────────────────────────────────────────────────────
  if (input.priorityPinned) {
    const band = PRIORITY_BANDS[input.priority];
    if (band) {
      const [lo, hi] = band;
      const final = clampInt(computed, lo, hi);
      if (final !== computed) {
        push("priority_override", "Manual priority", final - computed,
          `set to ${input.priority} by hand — held to ${lo}-${hi} (computed ${computed})`);
      }
      return { score: final, factors };
    }
  }

  return { score: computed, factors };
}

/**
 * Bands in order, lowest first. Escalation compares POSITIONS in this list
 * rather than raw scores: "climbed a band" is a statement an analyst can act
 * on, where "went from 61 to 63" is not.
 */
export const BAND_ORDER: readonly CasePriority[] = ["low", "medium", "high", "critical"];

/** How far up BAND_ORDER a score sits. */
export function bandRank(score: number): number {
  return BAND_ORDER.indexOf(bandForScore(score));
}

/**
 * The band a score falls in, for a case nobody has prioritised by hand. Used
 * for the queue badge so the colour an analyst sees and the number agree.
 */
export function bandForScore(score: number): CasePriority {
  if (score >= PRIORITY_BANDS.critical[0]) return "critical";
  if (score >= PRIORITY_BANDS.high[0]) return "high";
  if (score >= PRIORITY_BANDS.medium[0]) return "medium";
  return "low";
}

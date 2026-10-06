/**
 * The four numbers that say whether this case is being worked well.
 *
 * A case page that shows status and severity says what the case IS; it says
 * nothing about how it is being HANDLED, which is what a SOC lead is judged on
 * and what an analyst picking the case up cold needs first. Every figure here is
 * derived from data the page already holds — the activity timeline, the
 * automation runs, the SLA deadline — so it costs no extra request.
 *
 * Each states the honest absence rather than a zero: "not acted on yet" is a
 * different fact from "acted on in 0 minutes", and a dash that means "no
 * containment has run" must never be mistaken for "contained instantly".
 */
import { Clock, UserCheck, ShieldCheck, MessageSquareQuote } from "lucide-react";

interface Activity { activityType: string; createdAt?: string; performedBy?: string | null; newValue?: string | null }

/**
 * The first moment the case was contained: a playbook run, or a manual
 * containment from the Artifacts panel that an effector carried out (its
 * row's newValue is the dispatch status). A containment that no effector
 * could carry out is attempted, not achieved, and does not stop the clock.
 * Exported for the gate.
 */
export function firstContainmentOf(ordered: Activity[]): Activity | undefined {
  return ordered.find((a) => a.activityType === "playbook_run" || (a.activityType === "containment" && a.newValue === "success"));
}

function minutesBetween(a?: string | null, b?: string | null): number | null {
  if (!a || !b) return null;
  const t1 = new Date(a).getTime(), t2 = new Date(b).getTime();
  if (!isFinite(t1) || !isFinite(t2)) return null;
  const m = Math.round((t2 - t1) / 60000);
  return m >= 0 ? m : null;
}

/** "1h 12m" / "8m" / "3d 4h" — a duration a human reads without converting. */
export function humanDuration(mins: number | null): string {
  if (mins == null) return "—";
  if (mins < 60) return `${mins}m`;
  const h = Math.floor(mins / 60), m = mins % 60;
  if (h < 24) return m ? `${h}h ${m}m` : `${h}h`;
  const d = Math.floor(h / 24), rh = h % 24;
  return rh ? `${d}d ${rh}h` : `${d}d`;
}

export function CaseMetricsStrip({
  createdAt, activities = [], playbookRuns = 0, openQuestions = 0,
}: {
  createdAt?: string | null;
  activities?: Activity[];
  playbookRuns?: number;
  openQuestions?: number;
}) {
  // Oldest-first, so "first" really is first however the API ordered them.
  const ordered = [...activities]
    .filter((a) => !!a.createdAt)
    .sort((x, y) => new Date(x.createdAt!).getTime() - new Date(y.createdAt!).getTime());

  // A HUMAN touching the case: the birth record and engine-written rows are not
  // an analyst doing something, and counting them would flatter the number.
  const ENGINE_TYPES = new Set(["linked_offense", "playbook_run", "ai_summary", "sla_breach"]);
  const firstHuman = ordered.find((a) => !ENGINE_TYPES.has(a.activityType));
  const firstContainment = firstContainmentOf(ordered);
  const containmentAttempted = ordered.some((a) => a.activityType === "containment");

  const age = minutesBetween(createdAt, new Date().toISOString());
  const toFirstAction = firstHuman ? minutesBetween(createdAt, firstHuman.createdAt) : null;
  const toContainment = firstContainment ? minutesBetween(createdAt, firstContainment.createdAt) : null;

  const tiles = [
    { key: "age", Icon: Clock, label: "Open for", value: humanDuration(age), sub: null as string | null },
    {
      key: "first", Icon: UserCheck, label: "To first action",
      value: humanDuration(toFirstAction),
      sub: toFirstAction == null ? "not acted on yet" : null,
    },
    {
      key: "contained", Icon: ShieldCheck, label: "To containment",
      value: humanDuration(toContainment),
      sub: toContainment == null
        ? (containmentAttempted ? "attempted, none carried out" : playbookRuns > 0 ? "automation ran, none contained" : "no containment run")
        : null,
    },
    {
      key: "questions", Icon: MessageSquareQuote, label: "Open questions",
      value: String(openQuestions),
      sub: openQuestions > 0 ? "awaiting a reply" : null,
    },
  ];

  return (
    <div
      data-testid="case-metrics-strip"
      className="mb-4 grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-border bg-border lg:grid-cols-4"
    >
      {tiles.map((t) => (
        <div key={t.key} className="bg-card px-3 py-2.5">
          <div className="flex items-center gap-1.5">
            <t.Icon className="h-3.5 w-3.5 text-muted-foreground" />
            <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">{t.label}</span>
          </div>
          <p className="mt-0.5 text-lg font-semibold tabular-nums leading-none text-foreground">{t.value}</p>
          {t.sub && <p className="mt-1 truncate text-[11px] text-muted-foreground">{t.sub}</p>}
        </div>
      ))}
    </div>
  );
}

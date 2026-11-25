/**
 * ExSIEM — "this account just did a day's work in ten minutes."
 *
 * ── THE OBSERVATION ───────────────────────────────────────────────────
 * A person's account has a pace. Across everything that logs it — the cloud
 * console, a SaaS admin panel, a VPN, an endpoint — a person does a few dozen
 * different things in a working day, a handful at a time. Stolen sessions and
 * tokens driven by an agent do not keep that pace: the same account lists
 * users, reads mailboxes, enumerates buckets and creates a key within minutes,
 * usually on more than one system, because nothing is waiting for a human to
 * click.
 *
 * agentPace.ts sees that at a shell. This sees it where there is no shell to
 * watch: it needs only that the account appears in logs with something that
 * distinguishes one kind of action from another.
 *
 * ── WHAT IS MEASURED ───────────────────────────────────────────────────
 * From the account's own history (never the window being judged):
 *   - how many DIFFERENT actions it performs on a typical active day, and
 *   - the busiest ten minutes it has ever had.
 * In the window:
 *   - how many different actions it performed, how many events, on how many
 *     systems.
 * It is reported when the window holds at least a typical day's variety AND
 * is several times busier than the account's busiest ten minutes ever.
 *
 * Both conditions are relative to the account itself, so an automation
 * account that always runs hot has a high bar and stays silent, and so does a
 * busy administrator. An account with too little history is not judged at all
 * (MIN_ACTIVE_DAYS) — "never did this before" means nothing on day one.
 *
 * ── WHAT IT IS NOT ─────────────────────────────────────────────────────
 * Not proof of compromise: a person running a new script under their own
 * account, or a bulk admin task, looks the same and should — it is worth a
 * look for the same reason. Not sensitive to a slow operator who stays inside
 * the account's usual pace. And an "action" is only as fine as the logs make
 * it: sources that put everything in free text are told apart by the shape of
 * the message, which is coarse.
 */

/** The fields this needs from a log. */
export interface TempoLog {
  timestamp: Date | string | number;
  source?: string | null;
  category?: string | null;
  action?: string | null;
  message?: string | null;
  id?: string;
}

export interface TempoHistory {
  /** Days on which the account did anything. */
  activeDays: number;
  /** Median number of different actions on an active day. */
  typicalDailyActions: number;
  /** Most events it ever produced in one window. */
  peakWindowEvents: number;
  events: number;
}

export interface TempoVerdict {
  actions: number;
  events: number;
  systems: string[];
  /** Window variety ÷ a typical day's. */
  daysWorth: number;
  /** Window events ÷ the busiest window in history. */
  timesBusiest: number;
  severity: "medium" | "high";
  sampleActions: string[];
}

// ── Thresholds ────────────────────────────────────────────────────────────────
/** Fewer active days than this is not a history. */
export const MIN_ACTIVE_DAYS = 5;
/** …nor fewer events. */
export const MIN_HISTORY_EVENTS = 100;
/** A day's variety, and never fewer than this many different actions — a quiet account's "day" can be three. */
export const MIN_WINDOW_ACTIONS = 20;
/** The window must hold at least this multiple of a typical day's variety. */
export const DAYS_WORTH = 1;
/** …and be at least this many times busier than the account's busiest window ever. */
export const TIMES_BUSIEST = 3;
/** On this many systems or more it is high rather than medium. */
export const SYSTEMS_FOR_HIGH = 2;

/**
 * What kind of thing a log records, coarse enough that two of the same kind
 * agree and fine enough that listing users and creating a key differ. The
 * system, the category, and the action when the source gives one; otherwise
 * the opening of the message with everything that varies per event removed.
 */
export function actionKey(l: TempoLog): string {
  const sys = (l.source ?? "").toString().toLowerCase();
  const cat = (l.category ?? "").toString().toLowerCase();
  const action = (l.action ?? "").toString().trim().toLowerCase();
  if (action && action !== "unknown" && action !== "none") return `${sys}|${cat}|${action}`;
  const shape = (l.message ?? "").toString().slice(0, 200).toLowerCase()
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g, "#")
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, "#")
    .replace(/\b[0-9a-f]{12,}\b/g, "#")
    .replace(/\d+/g, "#")
    .replace(/["'][^"']{0,80}["']/g, "#")
    .replace(/[^a-z#]+/g, " ")
    .trim().split(" ").slice(0, 5).join(" ");
  return `${sys}|${cat}|~${shape}`;
}

/** An account's own pace, from its history. `windowMs` is the size of the window that will be judged. */
export function summariseTempoHistory(logs: TempoLog[], windowMs: number): TempoHistory {
  const byDay = new Map<number, Set<string>>();
  const byWindow = new Map<number, number>();
  for (const l of logs) {
    const t = new Date(l.timestamp).getTime();
    if (!Number.isFinite(t)) continue;
    const day = Math.floor(t / 86_400_000);
    let set = byDay.get(day);
    if (!set) { set = new Set(); byDay.set(day, set); }
    set.add(actionKey(l));
    const w = Math.floor(t / windowMs);
    byWindow.set(w, (byWindow.get(w) ?? 0) + 1);
  }
  const daily = [...byDay.values()].map((s) => s.size).sort((a, b) => a - b);
  let peak = 0;
  for (const n of byWindow.values()) if (n > peak) peak = n;
  // History is counted in fixed windows and the judged window slides, so a past
  // busy spell split by a boundary can read as half its size — at most half.
  // TIMES_BUSIEST is above 2 for that reason: the split alone can never make
  // an account's usual busiest spell look like a shift.
  return {
    activeDays: daily.length,
    typicalDailyActions: daily.length ? daily[Math.floor(daily.length / 2)] : 0,
    peakWindowEvents: peak,
    events: logs.length,
  };
}

/** Is this window out of the account's pace? null when it is not, or when there is too little history to say. */
export function assessTempo(windowLogs: TempoLog[], hist: TempoHistory | undefined): TempoVerdict | null {
  if (!hist || hist.activeDays < MIN_ACTIVE_DAYS || hist.events < MIN_HISTORY_EVENTS) return null;
  const actions = new Set<string>();
  const systems = new Set<string>();
  for (const l of windowLogs) {
    actions.add(actionKey(l));
    if (l.source) systems.add(String(l.source));
  }
  if (actions.size < MIN_WINDOW_ACTIONS) return null;
  if (actions.size < DAYS_WORTH * Math.max(1, hist.typicalDailyActions)) return null;
  if (windowLogs.length < TIMES_BUSIEST * Math.max(1, hist.peakWindowEvents)) return null;
  return {
    actions: actions.size,
    events: windowLogs.length,
    systems: [...systems].sort(),
    daysWorth: Math.round((actions.size / Math.max(1, hist.typicalDailyActions)) * 10) / 10,
    timesBusiest: Math.round((windowLogs.length / Math.max(1, hist.peakWindowEvents)) * 10) / 10,
    severity: systems.size >= SYSTEMS_FOR_HIGH ? "high" : "medium",
    sampleActions: [...actions].slice(0, 8).map((a) => a.replace(/\|~?/g, " · ")),
  };
}

/** What the alert says. */
export function describeTempo(user: string, v: TempoVerdict, hist: TempoHistory, windowMinutes: number): string {
  const where = v.systems.length >= 2 ? `across ${v.systems.length} systems (${v.systems.slice(0, 4).join(", ")})` : `on ${v.systems[0] ?? "one system"}`;
  return `"${user}" performed ${v.actions} different actions in ${windowMinutes} min ${where} — ${v.daysWorth}× the variety of one of its typical days `
    + `(${hist.typicalDailyActions} different actions, over ${hist.activeDays} active days) and ${v.timesBusiest}× its busiest ${windowMinutes} minutes on record `
    + `(${v.events} events against ${hist.peakWindowEvents}). A person does not change pace like that; a script run under the account, a bulk task, `
    + `or a stolen session driven by an agent does. The actions are what tell them apart.`;
}

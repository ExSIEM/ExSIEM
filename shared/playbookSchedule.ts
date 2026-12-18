/**
 * A scheduled playbook's schedule — said in words, picked without typing cron,
 * and checked the same way wherever it is saved.
 *
 * A playbook could be marked "Scheduled" with nothing saying when. The form
 * had a trigger type and no field for the time; the AI generator was told how
 * to write alert and offense triggers and nothing about schedules; and the API
 * accepted `triggerConditions` of any shape. Three shipped playbooks, and any
 * a user made this way, were skipped by the scheduler forever, silently.
 *
 * The stored form is unchanged — `triggerConditions.schedule` is a five-field
 * cron expression and `triggerConditions.timezone` an IANA zone — because that
 * is what the scheduler runs (server/soarScheduler.ts). This file is the layer
 * a person works in: every day / weekdays / one day a week / one day a month,
 * at a time, in a zone. Anything else is "custom" and shown as its expression.
 *
 * Shared by the playbook form, the playbook list, the routes that save a
 * playbook and the AI generator, so they cannot disagree about what a valid
 * schedule is. No dependencies: it runs in the browser and on the server.
 */

export type ScheduleKind = "daily" | "weekdays" | "weekly" | "monthly" | "custom";
export interface ScheduleSpec {
  kind: ScheduleKind;
  hour: number;          // 0–23
  minute: number;        // 0–59
  /** weekly: 0 = Sunday … 6 = Saturday */
  dayOfWeek: number;
  /** monthly: 1–28 (29–31 do not exist in every month, so are not offered) */
  dayOfMonth: number;
  /** custom: the expression as typed */
  cron: string;
}

export const DAY_NAMES = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"] as const;
export const DEFAULT_SCHEDULE: ScheduleSpec = { kind: "daily", hour: 8, minute: 0, dayOfWeek: 1, dayOfMonth: 1, cron: "0 8 * * *" };
/** The scheduler refuses anything that fires more often than this many times an hour. */
export const MAX_FIRES_PER_HOUR = 12;

const int = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, Math.trunc(Number.isFinite(v) ? v : lo)));

/** The cron expression a spec stands for. */
export function specToCron(s: ScheduleSpec): string {
  const m = int(s.minute, 0, 59), h = int(s.hour, 0, 23);
  switch (s.kind) {
    case "daily": return `${m} ${h} * * *`;
    case "weekdays": return `${m} ${h} * * 1-5`;
    case "weekly": return `${m} ${h} * * ${int(s.dayOfWeek, 0, 6)}`;
    case "monthly": return `${m} ${h} ${int(s.dayOfMonth, 1, 28)} * *`;
    default: return (s.cron ?? "").trim();
  }
}

/** Read an expression back into the plain choices where it is one of them; otherwise "custom". */
export function cronToSpec(expression: string | null | undefined): ScheduleSpec {
  const cron = (expression ?? "").trim().replace(/\s+/g, " ");
  const f = cron.split(" ");
  const num = (x: string, lo: number, hi: number) => (/^\d{1,2}$/.test(x) && Number(x) >= lo && Number(x) <= hi ? Number(x) : null);
  if (f.length === 5) {
    const minute = num(f[0], 0, 59), hour = num(f[1], 0, 23);
    if (minute !== null && hour !== null && f[3] === "*") {
      const base = { ...DEFAULT_SCHEDULE, hour, minute, cron };
      if (f[2] === "*" && f[4] === "*") return { ...base, kind: "daily" };
      if (f[2] === "*" && f[4] === "1-5") return { ...base, kind: "weekdays" };
      const dow = f[4] === "7" ? 0 : num(f[4], 0, 6);
      if (f[2] === "*" && dow !== null) return { ...base, kind: "weekly", dayOfWeek: dow };
      const dom = num(f[2], 1, 28);
      if (dom !== null && f[4] === "*") return { ...base, kind: "monthly", dayOfMonth: dom };
    }
  }
  return { ...DEFAULT_SCHEDULE, kind: "custom", cron };
}

// ── Reading a five-field expression ──────────────────────────────────────────
const FIELD_RANGES: ReadonlyArray<readonly [number, number]> = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];
const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const DAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

function fieldSet(field: string, index: number): Set<number> | null {
  const [lo, hi] = FIELD_RANGES[index];
  const out = new Set<number>();
  const value = (x: string): number | null => {
    const t = x.toLowerCase();
    if (/^\d{1,2}$/.test(t)) return Number(t);
    if (index === 3 && MONTHS.includes(t)) return MONTHS.indexOf(t) + 1;
    if (index === 4 && DAYS.includes(t)) return DAYS.indexOf(t);
    return null;
  };
  for (const part of field.split(",")) {
    const m = /^(\*|[a-z0-9]+(?:-[a-z0-9]+)?)(?:\/(\d{1,2}))?$/i.exec(part);
    if (!m) return null;
    const step = m[2] === undefined ? 1 : Number(m[2]);
    if (!(step >= 1)) return null;
    let a = lo, b = hi;
    if (m[1] !== "*") {
      const [x, y] = m[1].split("-");
      // A step needs a range or "*": the scheduler does not read "0/15".
      if (y === undefined && m[2] !== undefined) return null;
      const from = value(x), to = y === undefined ? from : value(y);
      if (from === null || to === null) return null;
      a = from; b = to;
    } else if (index === 4) b = 6;
    if (a < lo || b > hi || a > b) return null;
    for (let v = a; v <= b; v += step) out.add(index === 4 && v === 7 ? 0 : v);
  }
  return out.size ? out : null;
}

interface Parsed { minutes: number[]; hours: number[]; dom: Set<number>; months: Set<number>; dow: Set<number>; domAny: boolean; dowAny: boolean }
function parse(expression: string): Parsed | null {
  const f = (expression ?? "").trim().split(/\s+/);
  if (f.length !== 5) return null;
  const sets = f.map((x, i) => fieldSet(x, i));
  if (sets.some((s) => s === null)) return null;
  const sorted = (s: Set<number>) => [...s].sort((a, b) => a - b);
  return { minutes: sorted(sets[0]!), hours: sorted(sets[1]!), dom: sets[2]!, months: sets[3]!, dow: sets[4]!, domAny: f[2] === "*", dowAny: f[4] === "*" };
}

/** Is this an IANA time zone this runtime knows? */
export function isTimeZone(zone: unknown): zone is string {
  if (typeof zone !== "string" || !zone.trim() || zone.length > 64) return false;
  try { new Intl.DateTimeFormat("en-US", { timeZone: zone }); return true; } catch { return false; }
}

/**
 * Why a schedule cannot be used, in words — or null when it can.
 * The same answer for the form, the routes and the AI generator.
 */
export function scheduleProblem(expression: unknown, timezone?: unknown): string | null {
  if (typeof expression !== "string" || !expression.trim()) return "A scheduled playbook needs a schedule: when it runs.";
  const fields = expression.trim().split(/\s+/);
  if (fields.length !== 5) return `A schedule has five fields (minute, hour, day of month, month, day of week); "${expression.trim().slice(0, 60)}" has ${fields.length}.`;
  const p = parse(expression);
  if (!p) return `"${expression.trim().slice(0, 60)}" is not a schedule this server can read.`;
  if (p.minutes.length > MAX_FIRES_PER_HOUR) return `That schedule runs ${p.minutes.length} times an hour; the most a playbook may run is ${MAX_FIRES_PER_HOUR} (every five minutes).`;
  if (timezone !== undefined && timezone !== null && timezone !== "" && !isTimeZone(timezone)) return `"${String(timezone).slice(0, 60)}" is not a time zone this server knows (use a name like America/New_York, or UTC).`;
  return null;
}

/**
 * What a playbook's trigger conditions must hold for its trigger type, or null.
 * Only "scheduled" has a requirement; every other type passes untouched.
 */
export function triggerProblem(triggerType: unknown, triggerConditions: unknown): string | null {
  if (triggerType !== "scheduled") return null;
  const c = triggerConditions && typeof triggerConditions === "object" && !Array.isArray(triggerConditions) ? (triggerConditions as Record<string, unknown>) : {};
  return scheduleProblem(c.schedule, c.timezone);
}

const pad = (n: number) => String(n).padStart(2, "0");
const ordinal = (n: number) => `${n}${n % 100 >= 11 && n % 100 <= 13 ? "th" : ["th", "st", "nd", "rd"][n % 10] ?? "th"}`;

/** The schedule in words: "Mondays at 08:00 UTC". An expression outside the plain choices is shown as itself. */
export function describeSchedule(expression: string | null | undefined, timezone?: string | null): string {
  if (scheduleProblem(expression)) return "No schedule set";
  const s = cronToSpec(expression);
  const at = `at ${pad(s.hour)}:${pad(s.minute)}`;
  const zone = timezone && isTimeZone(timezone) ? timezone : "UTC";
  switch (s.kind) {
    case "daily": return `Every day ${at} ${zone}`;
    case "weekdays": return `Weekdays ${at} ${zone}`;
    case "weekly": return `${DAY_NAMES[s.dayOfWeek]}s ${at} ${zone}`;
    case "monthly": return `The ${ordinal(s.dayOfMonth)} of each month ${at} ${zone}`;
    default: return `Custom schedule (${s.cron}) ${zone}`;
  }
}

// ── When it next runs ────────────────────────────────────────────────────────
function zoneParts(at: Date, zone: string): { y: number; mo: number; d: number; h: number; mi: number } {
  const parts = new Intl.DateTimeFormat("en-US", { timeZone: zone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).formatToParts(at);
  const n = (t: string) => Number(parts.find((p) => p.type === t)?.value ?? 0);
  return { y: n("year"), mo: n("month"), d: n("day"), h: n("hour"), mi: n("minute") };
}

/** The instant at which the wall clock in `zone` reads the given time, or null where that time does not exist (a spring-forward gap). */
function instantOf(y: number, mo: number, d: number, h: number, mi: number, zone: string): Date | null {
  const wall = Date.UTC(y, mo - 1, d, h, mi);
  // The zone's offset is not known until the instant is; two passes settle it
  // everywhere except inside a gap, which the final check rejects.
  let guess = wall;
  for (let i = 0; i < 3; i++) {
    const p = zoneParts(new Date(guess), zone);
    guess += wall - Date.UTC(p.y, p.mo - 1, p.d, p.h, p.mi);
  }
  const p = zoneParts(new Date(guess), zone);
  return p.y === y && p.mo === mo && p.d === d && p.h === h && p.mi === mi ? new Date(guess) : null;
}

/**
 * The next `count` times a schedule fires after `from`, as instants. Empty when
 * the schedule cannot be used. Looks at most four years ahead (a schedule for
 * 29 February is the furthest a valid one can be).
 */
export function nextRuns(expression: string | null | undefined, timezone: string | null | undefined, count = 3, from: Date = new Date()): Date[] {
  const p = typeof expression === "string" && !scheduleProblem(expression) ? parse(expression) : null;
  if (!p) return [];
  const zone = timezone && isTimeZone(timezone) ? timezone : "UTC";
  const out: Date[] = [];
  const start = zoneParts(from, zone);
  // Walk calendar days in the zone, by noon UTC of each date (never ambiguous).
  const day0 = Date.UTC(start.y, start.mo - 1, start.d, 12);
  for (let i = 0; i < 366 * 4 + 2 && out.length < count; i++) {
    const cal = new Date(day0 + i * 86_400_000);
    const y = cal.getUTCFullYear(), mo = cal.getUTCMonth() + 1, d = cal.getUTCDate(), dow = cal.getUTCDay();
    if (!p.months.has(mo)) continue;
    // Cron's rule: when both day fields are restricted, either may match.
    const dayOk = p.domAny && p.dowAny ? true : p.domAny ? p.dow.has(dow) : p.dowAny ? p.dom.has(d) : p.dom.has(d) || p.dow.has(dow);
    if (!dayOk) continue;
    for (const h of p.hours) for (const mi of p.minutes) {
      if (out.length >= count) break;
      const at = instantOf(y, mo, d, h, mi, zone);
      if (at && at.getTime() > from.getTime()) out.push(at);
    }
  }
  return out;
}

/** The trigger conditions to store for a schedule, keeping whatever else was there. */
export function withSchedule(existing: unknown, expression: string, timezone: string): Record<string, unknown> {
  const base = existing && typeof existing === "object" && !Array.isArray(existing) ? { ...(existing as Record<string, unknown>) } : {};
  return { ...base, schedule: expression.trim(), timezone: isTimeZone(timezone) ? timezone : "UTC" };
}

/** An instant as the wall clock in `zone` reads it: "Mon 21 Dec 2026, 08:00". The schedule's zone, not the viewer's. */
export function formatInZone(at: Date, timezone: string | null | undefined): string {
  const zone = timezone && isTimeZone(timezone) ? timezone : "UTC";
  const parts = new Intl.DateTimeFormat("en-GB", { timeZone: zone, hourCycle: "h23", weekday: "short", day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }).formatToParts(at);
  const g = (t: string) => parts.find((p) => p.type === t)?.value ?? "";
  return `${g("weekday")} ${g("day")} ${g("month")} ${g("year")}, ${g("hour")}:${g("minute")}`;
}

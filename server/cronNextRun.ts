/**
 * The next time a 5-field cron expression fires, in UTC.
 *
 * WHY. scheduled_reports.next_run_at existed in the DDL and was written by
 * nothing but the demo seeder, so the page could not say when a report would
 * next go out. node-cron (which runs the schedules, timezone UTC) exposes a
 * next-run only on a started task; this is the same arithmetic as a pure
 * function, so it can be computed on save and after each run, and tested.
 *
 * Semantics are vixie-cron's: minute, hour, day-of-month, month, day-of-week;
 * `*`, lists, ranges, steps and month/weekday names; when BOTH day fields are
 * restricted a day matches if EITHER does. Sunday is 0 (7 folds to 0).
 *
 * #StumpIndustriesLLC;)
 */

const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const DAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

/** Expand one cron field into the set of allowed values, or null when it is malformed. */
export function expandCronField(field: string, min: number, max: number, names: string[] = []): Set<number> | null {
  const out = new Set<number>();
  const norm = (tok: string): number | null => {
    const t = tok.trim().toLowerCase();
    if (/^\d+$/.test(t)) return Number(t);
    const i = names.indexOf(t);
    return i >= 0 ? min + i : null;
  };
  for (const part of field.split(",")) {
    const [rangeRaw, stepRaw] = part.split("/");
    const step = stepRaw === undefined ? 1 : Number(stepRaw);
    if (!Number.isInteger(step) || step < 1) return null;
    let lo: number, hi: number;
    if (rangeRaw === "*" || rangeRaw === "?") { lo = min; hi = max; }
    else if (rangeRaw.includes("-")) {
      const [a, b] = rangeRaw.split("-");
      const na = norm(a), nb = norm(b);
      if (na === null || nb === null) return null;
      lo = na; hi = nb;
    } else {
      const n = norm(rangeRaw);
      if (n === null) return null;
      lo = n; hi = stepRaw === undefined ? n : max;
    }
    if (lo < min || hi > max || lo > hi) {
      // day-of-week 7 is Sunday in most crons; fold it rather than refuse.
      if (names === DAYS && lo <= 7 && hi <= 7) { if (lo === 7) lo = 0; if (hi === 7) hi = 0; if (lo > hi) return null; }
      else return null;
    }
    for (let v = lo; v <= hi; v += step) out.add(v);
  }
  return out.size > 0 ? out : null;
}

export interface ParsedCron {
  minutes: Set<number>; hours: Set<number>; dom: Set<number>; months: Set<number>; dow: Set<number>;
  domRestricted: boolean; dowRestricted: boolean;
}

export function parseCron(expr: unknown): ParsedCron | null {
  const fields = String(expr ?? "").trim().split(/\s+/);
  if (fields.length !== 5) return null;
  const [m, h, d, mo, w] = fields;
  const minutes = expandCronField(m, 0, 59);
  const hours = expandCronField(h, 0, 23);
  const dom = expandCronField(d, 1, 31);
  const months = expandCronField(mo, 1, 12, MONTHS);
  const dow = expandCronField(w, 0, 7, DAYS);
  if (!minutes || !hours || !dom || !months || !dow) return null;
  if (dow.has(7)) { dow.delete(7); dow.add(0); }
  return { minutes, hours, dom, months, dow, domRestricted: d !== "*" && d !== "?", dowRestricted: w !== "*" && w !== "?" };
}

/**
 * The first firing strictly after `from` (UTC), or null for a malformed
 * expression or one that never fires within the next ~5 years (Feb 30).
 */
export function nextCronRun(expr: unknown, from: Date = new Date()): Date | null {
  const c = parseCron(expr);
  if (!c) return null;
  const minutes = [...c.minutes].sort((a, b) => a - b);
  const hours = [...c.hours].sort((a, b) => a - b);
  const start = new Date(from.getTime());
  start.setUTCSeconds(0, 0);
  start.setUTCMinutes(start.getUTCMinutes() + 1);
  const dayMatches = (d: Date) => {
    const inDom = c.dom.has(d.getUTCDate());
    const inDow = c.dow.has(d.getUTCDay());
    if (c.domRestricted && c.dowRestricted) return inDom || inDow;
    if (c.domRestricted) return inDom;
    if (c.dowRestricted) return inDow;
    return true;
  };
  const limit = start.getTime() + 5 * 366 * 86_400_000;
  for (let day = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate())); day.getTime() < limit; day = new Date(day.getTime() + 86_400_000)) {
    if (!c.months.has(day.getUTCMonth() + 1) || !dayMatches(day)) continue;
    for (const h of hours) {
      for (const mi of minutes) {
        const t = new Date(Date.UTC(day.getUTCFullYear(), day.getUTCMonth(), day.getUTCDate(), h, mi));
        if (t.getTime() >= start.getTime()) return t;
      }
    }
  }
  return null;
}

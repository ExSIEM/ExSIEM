/**
 * Time of day and day of week in a search: `hour:` `day:` `tz:`.
 *
 * "Logins outside business hours" is one of the first things an analyst asks,
 * and ExQL could only bound a search by a span of time ("last 7d"), never by
 * the clock. The plain-English translator dropped the phrase without a word.
 *
 *   hour:9-17         09:00 up to (not including) 17:00
 *   hour:22-6         wraps midnight: 22:00 up to 06:00
 *   hour:9:30-17:45   minutes are allowed
 *   hour:14           the hour from 14:00
 *   hour:business     the tenant's business hours ON its business days
 *   hour:off          every other moment (the complement of hour:business)
 *   day:mon-fri  day:sat,sun  day:weekend  day:weekday  day:business
 *   tz:America/New_York   the clock these are read on
 *   NOT hour:9-17  NOT day:weekend   are the complements
 *
 * The clock: `tz:` when the query names one, else the tenant's SLA time zone,
 * else UTC — and business hours and days come from the same SLA settings
 * (09:00–17:00, Monday to Friday when there are none). Which zone was used is
 * said on the result whenever the query did not name it, because "18:00" means
 * nothing without it.
 *
 * One definition, three tiers: the hot tier asks PostgreSQL (whenSql), the
 * historical tiers and every in-memory path ask whenMatches — the same minute
 * of the same local day either way, daylight saving included, since both
 * convert the stored UTC instant with the zone's own rules.
 */
import { sql, type SQL } from "drizzle-orm";

export const WHEN_HOUR = "_when_hour";
export const WHEN_DAY = "_when_day";
export const WHEN_TZ = "_when_tz";
export const WHEN_FIELDS: readonly string[] = [WHEN_HOUR, WHEN_DAY, WHEN_TZ];
export const isWhenField = (field: string): boolean => field === WHEN_HOUR || field === WHEN_DAY || field === WHEN_TZ;

/** A tenant's clock and working week. Days are ISO: 1 = Monday … 7 = Sunday. */
export interface WhenSettings { timezone: string; businessStart: number; businessEnd: number; businessDays: number[]; source: "query" | "sla" | "default" }
export const DEFAULT_WHEN: WhenSettings = { timezone: "UTC", businessStart: 9 * 60, businessEnd: 17 * 60, businessDays: [1, 2, 3, 4, 5], source: "default" };

export class ExQLTimeOfDayError extends Error {
  readonly code = "EXQL_TIME_OF_DAY";
  constructor(message: string) { super(message); this.name = "ExQLTimeOfDayError"; }
}

export type HourTest = { kind: "range"; from: number; to: number } | { kind: "business" } | { kind: "off" };
export type DayTest = { kind: "days"; days: number[] } | { kind: "business" };

const clock = (s: string): number | null => {
  const m = /^(\d{1,2})(?::(\d{2}))?$/.exec(s);
  if (!m) return null;
  const h = Number(m[1]), mi = Number(m[2] ?? 0);
  return h <= 24 && mi <= 59 && (h < 24 || mi === 0) ? h * 60 + mi : null;
};

/** One `hour:` value, or why it cannot be read. */
export function parseHour(value: string): HourTest {
  const v = value.trim().toLowerCase();
  if (v === "business" || v === "work" || v === "working") return { kind: "business" };
  if (v === "off" || v === "afterhours" || v === "after-hours" || v === "offhours" || v === "off-hours") return { kind: "off" };
  const parts = v.split("-");
  if (parts.length === 1) {
    const at = clock(parts[0]);
    // `hour:14` is the hour from 14:00; `hour:14:30` the hour from 14:30.
    if (at !== null && at < 24 * 60) return { kind: "range", from: at, to: (at + 60) % (24 * 60) };
  } else if (parts.length === 2) {
    const from = clock(parts[0]), to = clock(parts[1]);
    if (from !== null && to !== null && from !== to) return { kind: "range", from: from % (24 * 60), to: to % (24 * 60) };
    if (from !== null && to !== null) throw new ExQLTimeOfDayError(`hour:${value} starts and ends at the same time. Give a span such as hour:9-17, or one hour such as hour:14.`);
  }
  throw new ExQLTimeOfDayError(`hour:${value} is not a time of day. Use a span such as hour:9-17 or hour:22-6 (24-hour clock, minutes allowed: hour:9:30-17:45), one hour such as hour:14, or hour:business / hour:off.`);
}

const DAY_INDEX: Record<string, number> = { mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6, sun: 7 };
const dayIndex = (s: string): number | null => DAY_INDEX[s.slice(0, 3)] !== undefined && /^(mon(day)?|tue(s|sday)?|wed(nesday)?|thu(r|rs|rsday)?|fri(day)?|sat(urday)?|sun(day)?)s?$/.test(s) ? DAY_INDEX[s.slice(0, 3)] : null;

/** One `day:` value (a day, a span, or a comma list of either), or why it cannot be read. */
export function parseDay(value: string): DayTest {
  const v = value.trim().toLowerCase();
  if (v === "business" || v === "work" || v === "working") return { kind: "business" };
  const days = new Set<number>();
  for (const part of v.split(",")) {
    if (part === "weekend" || part === "weekends") { days.add(6); days.add(7); continue; }
    if (part === "weekday" || part === "weekdays") { for (let d = 1; d <= 5; d++) days.add(d); continue; }
    const [a, b, extra] = part.split("-");
    const from = dayIndex(a ?? ""), to = b === undefined ? from : dayIndex(b);
    if (from === null || to === null || extra !== undefined) {
      throw new ExQLTimeOfDayError(`day:${value} is not a day of the week. Use names such as day:mon-fri or day:sat,sun, or day:weekend / day:weekday / day:business.`);
    }
    // A span may wrap the week: fri-mon is Friday, Saturday, Sunday, Monday.
    for (let d = from; ; d = (d % 7) + 1) { days.add(d); if (d === to) break; }
  }
  return { kind: "days", days: [...days].sort((x, y) => x - y) };
}

/** Is this an IANA time zone this runtime knows? */
export function isTimeZone(zone: unknown): zone is string {
  if (typeof zone !== "string" || !zone.trim() || zone.length > 64) return false;
  try { new Intl.DateTimeFormat("en-US", { timeZone: zone }); return true; } catch { return false; }
}

interface WhenFilter { field: string; operator: string; value: unknown }
const negated = (op: string) => op === "!=" || op.startsWith("not_");
const values = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : [String(v ?? "")]).filter(Boolean);

/** One filter, fully read: its tests are alternatives (a comma list or merged tokens), the whole negated or not. */
export interface ResolvedWhenTest { negated: boolean; hours: HourTest[]; days: DayTest[] }
export interface ResolvedWhen { settings: WhenSettings; tests: ResolvedWhenTest[] }

/**
 * Read every time-of-day filter of a query against a tenant's settings.
 * Returns null when the query has none. Throws ExQLTimeOfDayError for a value
 * that cannot be read — a clock filter that silently matched everything would
 * be the "outside business hours" search returning the whole day.
 */
export function resolveWhen(filters: readonly WhenFilter[], tenant: WhenSettings = DEFAULT_WHEN): ResolvedWhen | null {
  const mine = filters.filter((f) => isWhenField(f.field));
  if (!mine.some((f) => f.field !== WHEN_TZ)) {
    if (mine.length) throw new ExQLTimeOfDayError("tz: sets the clock for hour: and day:, and this search has neither. Add one, or remove tz:.");
    return null;
  }
  let settings = tenant;
  const zones = mine.filter((f) => f.field === WHEN_TZ);
  if (zones.length) {
    const named = [...new Set(zones.flatMap((f) => values(f.value)))];
    if (zones.some((f) => negated(f.operator))) throw new ExQLTimeOfDayError("tz: names the clock to read hour: and day: on; it has no NOT form.");
    if (named.length !== 1) throw new ExQLTimeOfDayError(`A search is read on one clock, and this one names ${named.length} (${named.join(", ")}).`);
    const zone = named[0] === "utc" || named[0] === "UTC" ? "UTC" : named[0];
    if (!isTimeZone(zone)) throw new ExQLTimeOfDayError(`tz:${zone} is not a time zone this server knows. Use a name such as tz:America/New_York or tz:UTC.`);
    settings = { ...tenant, timezone: zone, source: "query" };
  }
  const tests: ResolvedWhenTest[] = mine.filter((f) => f.field !== WHEN_TZ).map((f) => ({
    negated: negated(f.operator),
    // Several spans reach here as an array or as one comma-joined value (how the parser merges same-polarity tokens).
    hours: f.field === WHEN_HOUR ? values(f.value).flatMap((v) => v.split(",")).filter(Boolean).map(parseHour) : [],
    days: f.field === WHEN_DAY ? values(f.value).map(parseDay) : [],
  }));
  return { settings, tests };
}

// ── In memory ────────────────────────────────────────────────────────────────
const partsCache = new Map<string, Intl.DateTimeFormat>();
/** Minute of the day and ISO day of the week of an instant, on a zone's clock. */
export function localClock(at: Date, zone: string): { minute: number; day: number } {
  let f = partsCache.get(zone);
  if (!f) { f = new Intl.DateTimeFormat("en-US", { timeZone: zone, hourCycle: "h23", weekday: "short", hour: "2-digit", minute: "2-digit" }); partsCache.set(zone, f); }
  let h = 0, mi = 0, wd = "Mon";
  for (const p of f.formatToParts(at)) { if (p.type === "hour") h = Number(p.value); else if (p.type === "minute") mi = Number(p.value); else if (p.type === "weekday") wd = p.value; }
  return { minute: (h % 24) * 60 + mi, day: DAY_INDEX[wd.toLowerCase().slice(0, 3)] ?? 1 };
}
const inSpan = (minute: number, from: number, to: number) => (from < to ? minute >= from && minute < to : minute >= from || minute < to);
const inBusiness = (c: { minute: number; day: number }, s: WhenSettings) => s.businessDays.includes(c.day) && inSpan(c.minute, s.businessStart, s.businessEnd);

/** Does this instant pass every time-of-day filter? An unreadable timestamp passes none. */
export function whenMatches(resolved: ResolvedWhen, timestamp: unknown): boolean {
  const at = timestamp instanceof Date ? timestamp : new Date(String(timestamp ?? ""));
  if (Number.isNaN(at.getTime())) return false;
  const c = localClock(at, resolved.settings.timezone), s = resolved.settings;
  for (const t of resolved.tests) {
    const hit =
      t.hours.some((h) => (h.kind === "business" ? inBusiness(c, s) : h.kind === "off" ? !inBusiness(c, s) : inSpan(c.minute, h.from, h.to))) ||
      t.days.some((d) => (d.kind === "business" ? s.businessDays.includes(c.day) : d.days.includes(c.day)));
    if (hit === t.negated) return false;
  }
  return true;
}

// ── In PostgreSQL ────────────────────────────────────────────────────────────
/**
 * The same tests as SQL over a `timestamp without time zone` column holding
 * UTC (security_logs.timestamp). One condition per filter, to be ANDed.
 */
export function whenSql(resolved: ResolvedWhen, column: unknown): SQL[] {
  const s = resolved.settings;
  const local = sql`((${column} AT TIME ZONE 'UTC') AT TIME ZONE ${s.timezone})`;
  const minute = sql`(EXTRACT(HOUR FROM ${local})::int * 60 + EXTRACT(MINUTE FROM ${local})::int)`;
  const day = sql`EXTRACT(ISODOW FROM ${local})::int`;
  const span = (from: number, to: number) => (from < to ? sql`(${minute} >= ${from} AND ${minute} < ${to})` : sql`(${minute} >= ${from} OR ${minute} < ${to})`);
  const dayIn = (days: number[]) => (days.length ? sql`${day} IN (${sql.join(days.map((d) => sql`${d}`), sql`, `)})` : sql`FALSE`);
  const business = sql`(${dayIn(s.businessDays)} AND ${span(s.businessStart, s.businessEnd)})`;
  return resolved.tests.map((t) => {
    const alts: SQL[] = [
      ...t.hours.map((h) => (h.kind === "business" ? business : h.kind === "off" ? sql`NOT ${business}` : span(h.from, h.to))),
      ...t.days.map((d) => (d.kind === "business" ? dayIn(s.businessDays) : dayIn(d.days))),
    ];
    const any = alts.length === 1 ? alts[0] : sql`(${sql.join(alts, sql` OR `)})`;
    return t.negated ? sql`NOT ${any}` : any;
  });
}

// ── The tenant's clock ───────────────────────────────────────────────────────
const hhmm = (v: unknown, fallback: number): number => { const c = clock(String(v ?? "")); return c === null ? fallback : c; };

/** A tenant's SLA clock and working week, or the defaults when it has set none (or they cannot be read). */
export async function loadWhenSettings(tenantId: string | null | undefined): Promise<WhenSettings> {
  if (!tenantId) return DEFAULT_WHEN;
  try {
    const { db } = await import("./db");
    const r: any = await db.execute(sql`SELECT timezone, business_hours_start, business_hours_end, business_days FROM sla_configurations WHERE tenant_id = ${tenantId} ORDER BY is_default DESC NULLS LAST, created_at LIMIT 1`);
    const row = (Array.isArray(r) ? r : r?.rows ?? [])[0];
    if (!row) return DEFAULT_WHEN;
    const start = hhmm(row.business_hours_start, DEFAULT_WHEN.businessStart), end = hhmm(row.business_hours_end, DEFAULT_WHEN.businessEnd);
    // The SLA form stores Sunday as 0 or 7; ISO has it as 7.
    const days = [...new Set((Array.isArray(row.business_days) ? row.business_days : []).map((d: unknown) => (Number(d) === 0 ? 7 : Number(d))).filter((d: number) => d >= 1 && d <= 7))] as number[];
    return {
      timezone: isTimeZone(row.timezone) ? row.timezone : "UTC",
      businessStart: start === end ? DEFAULT_WHEN.businessStart : start % (24 * 60),
      businessEnd: start === end ? DEFAULT_WHEN.businessEnd : end % (24 * 60),
      businessDays: days.length ? days.sort((a, b) => a - b) : DEFAULT_WHEN.businessDays,
      source: "sla",
    };
  } catch { return DEFAULT_WHEN; }
}

const DAY_FULL = ["", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
/**
 * "RDP on weekends" asked on a Wednesday over the last 24 hours finds nothing —
 * correctly, and without a word it reads as "there were none". When a day
 * filter names only days the search's own date range does not contain, say so.
 */
export function daysMissingFromRange(resolved: ResolvedWhen, range?: { start?: Date; end?: Date }): string | null {
  const start = range?.start, end = range?.end ?? new Date();
  if (!start || !(end.getTime() > start.getTime()) || end.getTime() - start.getTime() >= 7 * 86_400_000) return null;
  const present = new Set<number>();
  for (let t = start.getTime(); t < end.getTime(); t += 3_600_000) present.add(localClock(new Date(t), resolved.settings.timezone).day);
  present.add(localClock(new Date(end.getTime() - 1), resolved.settings.timezone).day);
  for (const test of resolved.tests) {
    if (test.negated || !test.days.length) continue;
    const wanted = [...new Set(test.days.flatMap((d) => (d.kind === "business" ? resolved.settings.businessDays : d.days)))];
    if (wanted.length && !wanted.some((d) => present.has(d))) {
      const names = wanted.map((d) => DAY_FULL[d]);
      const list = names.length === 1 ? names[0] : `${names.slice(0, -1).join(", ")} or ${names[names.length - 1]}`;
      return `this search's date range has no ${list} in it (${resolved.settings.timezone} time), so nothing can match. Widen the range — for example "last 7d".`;
    }
  }
  return null;
}

const t2 = (m: number) => `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
const DAY_NAME = ["", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/** What the reader needs to know about how the clock filters were read, or null when nothing needs saying. */
export function whenNote(resolved: ResolvedWhen | null, range?: { start?: Date; end?: Date }): string | null {
  if (!resolved) return null;
  const empty = daysMissingFromRange(resolved, range);
  if (empty) return `Time of day: ${empty}`;
  const s = resolved.settings;
  const usesBusiness = resolved.tests.some((t) => t.hours.some((h) => h.kind !== "range") || t.days.some((d) => d.kind === "business"));
  const parts: string[] = [];
  if (s.source !== "query") parts.push(`hour: and day: were read on ${s.timezone} time (${s.source === "sla" ? "this tenant's SLA time zone" : "no SLA time zone is set for this tenant"}); add tz:<zone> to use another clock`);
  if (usesBusiness) parts.push(`business hours are ${t2(s.businessStart)}–${t2(s.businessEnd)} on ${s.businessDays.map((d) => DAY_NAME[d]).join(", ")}${s.source === "default" || (s.source === "query" && s.businessStart === DEFAULT_WHEN.businessStart) ? "" : " (from this tenant's SLA settings)"}`);
  return parts.length ? `Time of day: ${parts.join("; ")}.` : null;
}

// ── The engine's three touch points ──────────────────────────────────────────
const RESOLVED = Symbol("resolvedWhen");

/**
 * Called once per execution, after the parse: reads the query's clock filters
 * against the tenant's settings and returns a copy of the parse that carries
 * the result for the in-memory tiers. `error` is set for a value that cannot be read, and for a
 * source other than logs — where the filter would otherwise be ignored and the
 * search would answer for the whole day.
 */
export async function whenForQuery<P extends { source: string; filters: WhenFilter[] }>(parsed: P, tenantId: string | null): Promise<{ parsed: P; when: ResolvedWhen | null; error?: string }> {
  if (!parsed.filters.some((f) => isWhenField(f.field))) return { parsed, when: null };
  if (parsed.source !== "logs") return { parsed, when: null, error: `hour:, day: and tz: filter log searches by the clock; this search reads "${parsed.source}". Remove them, or search logs.` };
  try {
    const when = resolveWhen(parsed.filters, await loadWhenSettings(tenantId));
    // A COPY carries the result. The parse is cached and shared by every
    // tenant; writing one tenant's clock onto it would hand it to the next.
    return { parsed: { ...parsed, filters: parsed.filters.map((f) => (isWhenField(f.field) ? { ...f, [RESOLVED]: when } : f)) }, when };
  } catch (e: any) {
    if (e instanceof ExQLTimeOfDayError) return { parsed, when: null, error: e.message };
    throw e;
  }
}

/** The clock filters of a filter list as resolved for this execution (or, reached another way, on the defaults — never ignored). */
export function whenOf(filters: readonly WhenFilter[]): ResolvedWhen | null {
  const f = filters.find((x) => isWhenField(x.field));
  if (!f) return null;
  return ((f as any)[RESOLVED] as ResolvedWhen | undefined) ?? resolveWhen(filters);
}

/** For the tiers filtered in memory: the rows that pass the clock filters, and the filters that remain. */
export function applyWhen<R extends { timestamp?: unknown }, F extends WhenFilter>(rows: R[], filters: F[]): [R[], F[]] {
  const when = whenOf(filters);
  if (!when) return [rows, filters];
  return [rows.filter((r) => whenMatches(when, r.timestamp)), filters.filter((f) => !isWhenField(f.field))];
}

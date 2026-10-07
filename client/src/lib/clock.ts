/**
 * One clock for the whole UI.
 *
 * Every timestamp the client renders goes through here, so an analyst reads one
 * layout everywhere — `2026-10-07 14:05:09 UTC` — with the zone named on every
 * value, in the zone and hour cycle they chose. Before this, ~225 call sites
 * rendered `toLocaleString()`: browser-local time, no zone label, and a
 * day/month order that depended on the browser's locale. A row could not be
 * compared with a UTC log line, or with a colleague's screen in another zone,
 * because nothing said which zone it was in.
 *
 * The preference (`{ zone: "local" | "utc", hour12 }`) lives in localStorage —
 * per browser, not per account — is read once and cached, and changes reach
 * mounted components through `subscribeClockPreference` (the
 * `useClockPreference` hook) and the `storage` event (other tabs).
 *
 * Unparseable input never renders "Invalid Date": `new Date(garbage)` is an
 * Invalid Date whose `toLocaleString()` is that literal string, which an analyst
 * reads as data rather than as a missing value. Every formatter here collapses
 * null/empty/garbage to one placeholder.
 */

export type ClockZone = "local" | "utc";

export interface ClockPreference {
  readonly zone: ClockZone;
  readonly hour12: boolean;
}

export const DEFAULT_CLOCK: ClockPreference = Object.freeze({ zone: "local", hour12: false });

/** localStorage key. Versioned in the value, not the key: unknown shapes fall back to the default. */
export const CLOCK_STORAGE_KEY = "exsiem-clock";

export const DATE_PLACEHOLDER = "—";
export const NUMBER_PLACEHOLDER = "—";

/* ── Parsing ─────────────────────────────────────────────────────────────── */

/** Parse anything into a Date, or null when the result would be invalid. */
export function parseDate(value: unknown): Date | null {
  if (value === null || value === undefined || value === "") return null;
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value : null;
  if (typeof value === "number") return Number.isFinite(value) ? new Date(value) : null;
  if (typeof value !== "string") return null;
  const d = new Date(value);
  return Number.isFinite(d.getTime()) ? d : null;
}

/* ── The preference store ────────────────────────────────────────────────── */

function storage(): Storage | null {
  // `localStorage` can be absent (tests, SSR) or throw on access (storage
  // blocked, sandboxed embeds, some private modes). Either way the default wins.
  try { return typeof localStorage === "undefined" ? null : localStorage; } catch { return null; }
}

function coerce(raw: unknown): ClockPreference | null {
  if (!raw || typeof raw !== "object") return null;
  const { zone, hour12 } = raw as Record<string, unknown>;
  if (zone !== "local" && zone !== "utc") return null;
  if (typeof hour12 !== "boolean") return null;
  return { zone, hour12 };
}

/** Read the stored preference, or the default when nothing valid is stored. */
export function readClockPreference(): ClockPreference {
  try {
    const raw = storage()?.getItem(CLOCK_STORAGE_KEY);
    if (raw) {
      const parsed = coerce(JSON.parse(raw));
      if (parsed) return parsed;
    }
  } catch { /* unreadable or malformed → default */ }
  return DEFAULT_CLOCK;
}

let current: ClockPreference | null = null;
const listeners = new Set<() => void>();

function same(a: ClockPreference, b: ClockPreference): boolean {
  return a.zone === b.zone && a.hour12 === b.hour12;
}

/** The preference in force. Stable identity until it changes (useSyncExternalStore-safe). */
export function getClockPreference(): ClockPreference {
  if (current === null) current = readClockPreference();
  return current;
}

/** Change part of the preference; persists it and notifies subscribers. */
export function setClockPreference(next: Partial<ClockPreference>): ClockPreference {
  const prev = getClockPreference();
  const merged: ClockPreference = { zone: next.zone ?? prev.zone, hour12: next.hour12 ?? prev.hour12 };
  if (same(merged, prev)) return prev;
  current = merged;
  try { storage()?.setItem(CLOCK_STORAGE_KEY, JSON.stringify(merged)); } catch { /* the choice still holds for this page load */ }
  for (const notify of listeners) notify();
  return merged;
}

let crossTabInstalled = false;
function installCrossTabSync(): void {
  if (crossTabInstalled || typeof window === "undefined") return;
  crossTabInstalled = true;
  window.addEventListener("storage", (e: StorageEvent) => {
    if (e.key !== null && e.key !== CLOCK_STORAGE_KEY) return;
    const next = readClockPreference();
    if (same(next, getClockPreference())) return;
    current = next;
    for (const notify of listeners) notify();
  });
}

/** Subscribe to changes (this tab and others). Returns the unsubscribe. */
export function subscribeClockPreference(listener: () => void): () => void {
  installCrossTabSync();
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

/* ── Date formatting ─────────────────────────────────────────────────────── */

export interface FormatOptions {
  /** Rendered for null/empty/unparseable input. Default "—". */
  placeholder?: string;
  /** Override the stored preference (memoised components pass the hook's value). */
  clock?: ClockPreference;
  /** formatDateTime / formatTime: include seconds. Default true. */
  seconds?: boolean;
  /** formatDate: "Tuesday, October 7, 2026" instead of "2026-10-07". */
  long?: boolean;
}

interface Resolved { placeholder: string; clock: ClockPreference; seconds: boolean; long: boolean }

function resolve(opts: string | FormatOptions | undefined): Resolved {
  // A bare string is the placeholder: `formatDateTime(x, "Never")`.
  const o: FormatOptions = typeof opts === "string" ? { placeholder: opts } : opts ?? {};
  return {
    placeholder: o.placeholder ?? DATE_PLACEHOLDER,
    clock: o.clock ?? getClockPreference(),
    seconds: o.seconds ?? true,
    long: o.long ?? false,
  };
}

// Intl.DateTimeFormat construction is the expensive part (milliseconds, not
// microseconds); a 500-row table formats thousands of cells per render.
const formatterCache = new Map<string, Intl.DateTimeFormat>();
function cached(key: string, make: () => Intl.DateTimeFormat): Intl.DateTimeFormat {
  let f = formatterCache.get(key);
  if (!f) { f = make(); formatterCache.set(key, f); }
  return f;
}

function timeZoneOf(zone: ClockZone): string | undefined {
  return zone === "utc" ? "UTC" : undefined;
}

type PartMap = Partial<Record<Intl.DateTimeFormatPartTypes, string>>;

// en-US is deliberate: the parts are reassembled into a fixed layout below, so
// the locale only decides the zone abbreviation ("EDT" / "GMT+2") and the
// AM/PM token. Day-month order never depends on the browser again.
function partsOf(d: Date, zone: ClockZone, hour12: boolean): PartMap {
  const f = cached(`parts:${zone}:${hour12}`, () => new Intl.DateTimeFormat("en-US", {
    timeZone: timeZoneOf(zone),
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
    hourCycle: hour12 ? "h12" : "h23",
    timeZoneName: "short",
  }));
  const out: PartMap = {};
  for (const p of f.formatToParts(d)) if (p.type !== "literal") out[p.type] = p.value;
  return out;
}

function dayOf(p: PartMap): string {
  return `${p.year}-${p.month}-${p.day}`;
}

function clockOf(p: PartMap, seconds: boolean): string {
  const hm = seconds ? `${p.hour}:${p.minute}:${p.second}` : `${p.hour}:${p.minute}`;
  return p.dayPeriod ? `${hm} ${p.dayPeriod}` : hm;
}

function labelOf(p: PartMap, zone: ClockZone): string {
  return p.timeZoneName ?? (zone === "utc" ? "UTC" : "local");
}

/**
 * The zone label the formatters append: "UTC", or the browser zone's short name
 * at that instant ("EDT", "GMT+2" — it moves with daylight saving, so pass the
 * instant being labelled when it matters).
 */
export function zoneLabel(value?: unknown, clock: ClockPreference = getClockPreference()): string {
  const d = (value === undefined ? new Date() : parseDate(value)) ?? new Date();
  return labelOf(partsOf(d, clock.zone, clock.hour12), clock.zone);
}

/** `2026-10-07 14:05:09 UTC` (or `… 02:05:09 PM EDT`), or the placeholder. */
export function formatDateTime(value: unknown, opts?: string | FormatOptions): string {
  const o = resolve(opts);
  const d = parseDate(value);
  if (!d) return o.placeholder;
  const p = partsOf(d, o.clock.zone, o.clock.hour12);
  return `${dayOf(p)} ${clockOf(p, o.seconds)} ${labelOf(p, o.clock.zone)}`;
}

/** `2026-10-07 UTC` — or with `long`, `Tuesday, October 7, 2026 UTC` — or the placeholder. */
export function formatDate(value: unknown, opts?: string | FormatOptions): string {
  const o = resolve(opts);
  const d = parseDate(value);
  if (!d) return o.placeholder;
  const p = partsOf(d, o.clock.zone, o.clock.hour12);
  if (!o.long) return `${dayOf(p)} ${labelOf(p, o.clock.zone)}`;
  const long = cached(`long:${o.clock.zone}`, () => new Intl.DateTimeFormat("en-US", {
    timeZone: timeZoneOf(o.clock.zone), weekday: "long", month: "long", day: "numeric", year: "numeric",
  }));
  return `${long.format(d)} ${labelOf(p, o.clock.zone)}`;
}

/** `14:05:09 UTC` (or `02:05:09 PM EDT`), or the placeholder. */
export function formatTime(value: unknown, opts?: string | FormatOptions): string {
  const o = resolve(opts);
  const d = parseDate(value);
  if (!d) return o.placeholder;
  const p = partsOf(d, o.clock.zone, o.clock.hour12);
  return `${clockOf(p, o.seconds)} ${labelOf(p, o.clock.zone)}`;
}

export type TickUnit = "day" | "hour" | "minute" | "second";

/**
 * Axis-tick and bucket label in the chosen zone: "Oct 7", "14:00" / "2 PM",
 * "14:05", "14:05:09". This is the one formatter without the zone label — an axis carries
 * a dozen of these and the chart's full timestamps (tooltips, rows) carry the
 * zone; caption the axis with zoneLabel() where nothing else does.
 */
export function formatTick(value: unknown, unit: TickUnit, opts?: string | FormatOptions): string {
  const o = resolve(opts);
  const d = parseDate(value);
  if (!d) return o.placeholder;
  if (unit === "day") {
    const f = cached(`tick-day:${o.clock.zone}`, () => new Intl.DateTimeFormat("en-US", {
      timeZone: timeZoneOf(o.clock.zone), month: "short", day: "numeric",
    }));
    return f.format(d);
  }
  const p = partsOf(d, o.clock.zone, o.clock.hour12);
  if (unit === "hour") return p.dayPeriod ? `${Number(p.hour)} ${p.dayPeriod}` : `${p.hour}:00`;
  return clockOf(p, unit === "second");
}

export interface CalendarParts { year: number; month: number; day: number; hour: number }

/**
 * Calendar fields of an instant in the chosen zone (month 1–12, hour 0–23), for
 * bucketing by day or hour so the buckets agree with the labels on them.
 */
export function calendarParts(value: unknown, clock: ClockPreference = getClockPreference()): CalendarParts | null {
  const d = parseDate(value);
  if (!d) return null;
  const p = partsOf(d, clock.zone, false);
  return { year: Number(p.year), month: Number(p.month), day: Number(p.day), hour: Number(p.hour) };
}

/* ── Number formatting ───────────────────────────────────────────────────── */

let numberFormat: Intl.NumberFormat | null = null;

/**
 * Thousands separators in the browser's locale ("1,234,567"), or the
 * placeholder for null/empty/NaN — `(NaN).toLocaleString()` is "NaN", and a
 * count that reads "NaN" looks like data.
 */
export function formatNumber(value: unknown, placeholder = NUMBER_PLACEHOLDER): string {
  if (value === null || value === undefined || value === "") return placeholder;
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(n)) return placeholder;
  if (!numberFormat) numberFormat = new Intl.NumberFormat();
  return numberFormat.format(n);
}

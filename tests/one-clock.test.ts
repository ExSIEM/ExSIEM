/**
 * One clock (round-8 analyst-experience survey, item 41).
 *
 * 225 raw `toLocaleString()` calls across 73 client files, plus 49
 * `toLocaleDateString` and 22 `toLocaleTimeString`, rendered browser-local
 * time with no zone label, no UTC option and no hour-cycle choice; three pages
 * re-implemented the NaN guard that lib/safeDate already owned. A SOC comparing
 * a row with a UTC log line, or with a colleague's screen in another zone,
 * could not tell which zone it was reading.
 *
 * Now every timestamp goes through client/src/lib/clock.ts, which renders one
 * layout in the analyst's chosen zone and hour cycle and names the zone on the
 * value; the preference lives in localStorage behind useClockPreference() and
 * is offered in the top-bar user menu. This gate pins three things:
 *
 *   (a) the formatter: UTC vs local for a fixed instant, the zone label on both,
 *       24h vs 12h, placeholder for garbage, formatNumber;
 *   (b) the sweep: no raw toLocale{String,DateString,TimeString}( anywhere in
 *       client/src outside client/src/lib (offenders listed on failure);
 *   (c) the wiring: AppShell offers the control, the hook reads and writes the
 *       stored key, and the Router subscribes so mounted pages re-render.
 *
 * Run:  npx tsx tests/one-clock.test.ts
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { join, relative } from "path";

const ROOT = join(import.meta.dirname, "..");
const read = (rel: string) => readFileSync(join(ROOT, rel), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) passed++;
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

// ── A fake localStorage, installed BEFORE the module loads, so the store's
//    reads and writes are observable; and a pinned zone so "local" is known.
const stored = new Map<string, string>();
(globalThis as { localStorage?: unknown }).localStorage = {
  getItem: (k: string) => stored.get(k) ?? null,
  setItem: (k: string, v: string) => { stored.set(k, String(v)); },
  removeItem: (k: string) => { stored.delete(k); },
  clear: () => stored.clear(),
  key: () => null,
  length: 0,
};
process.env.TZ = "America/New_York";

const clock = await import("../client/src/lib/clock");
const {
  CLOCK_STORAGE_KEY, DEFAULT_CLOCK, calendarParts, formatDate, formatDateTime, formatNumber,
  formatTick, formatTime, getClockPreference, readClockPreference, setClockPreference,
  subscribeClockPreference, zoneLabel,
} = clock;

const T = "2026-07-16T12:00:00.000Z";          // summer: New York is EDT (UTC-4)
const W = "2026-01-16T12:00:00.000Z";          // winter: EST (UTC-5)
const UTC24 = { zone: "utc", hour12: false } as const;
const UTC12 = { zone: "utc", hour12: true } as const;
const LOC24 = { zone: "local", hour12: false } as const;
const LOC12 = { zone: "local", hour12: true } as const;

// Node honours a runtime TZ change; if this host does not, say so rather than
// let the "local" assertions below fail for an unrelated reason.
const hostIsNewYork = new Date(T).getTimezoneOffset() === 240;
ok(hostIsNewYork, `process.env.TZ pins the local zone for this run (offset ${new Date(T).getTimezoneOffset()}, expected 240)`);

console.log("\n(a) the formatter");
ok(formatDateTime(T, { clock: UTC24 }) === "2026-07-16 12:00:00 UTC", `UTC 24h: ${formatDateTime(T, { clock: UTC24 })}`);
ok(formatDateTime(T, { clock: LOC24 }) === "2026-07-16 08:00:00 EDT", `local 24h: ${formatDateTime(T, { clock: LOC24 })}`);
ok(formatDateTime(T, { clock: UTC12 }) === "2026-07-16 12:00:00 PM UTC", `UTC 12h: ${formatDateTime(T, { clock: UTC12 })}`);
ok(formatDateTime(T, { clock: LOC12 }) === "2026-07-16 08:00:00 AM EDT", `local 12h: ${formatDateTime(T, { clock: LOC12 })}`);
ok(formatDateTime(W, { clock: LOC24 }) === "2026-01-16 07:00:00 EST", `the label follows daylight saving: ${formatDateTime(W, { clock: LOC24 })}`);
ok(formatDateTime(T, { clock: UTC24, seconds: false }) === "2026-07-16 12:00 UTC", "seconds can be dropped");
for (const c of [UTC24, UTC12, LOC24, LOC12]) {
  for (const f of [formatDateTime, formatDate, formatTime]) {
    const out = f(T, { clock: c });
    ok(/ (UTC|E[DS]T)$/.test(out), `${f.name} ends with the zone label under ${c.zone}/${c.hour12 ? "12h" : "24h"}: ${out}`);
  }
}
ok(formatDate(T, { clock: UTC24 }) === "2026-07-16 UTC", `formatDate: ${formatDate(T, { clock: UTC24 })}`);
ok(formatDate(T, { clock: LOC24, long: true }) === "Thursday, July 16, 2026 EDT", `formatDate long: ${formatDate(T, { clock: LOC24, long: true })}`);
ok(formatTime(T, { clock: UTC24 }) === "12:00:00 UTC", `formatTime: ${formatTime(T, { clock: UTC24 })}`);
ok(formatTime(T, { clock: LOC12, seconds: false }) === "08:00 AM EDT", `formatTime 12h no seconds: ${formatTime(T, { clock: LOC12, seconds: false })}`);
ok(formatDateTime(new Date(T), { clock: UTC24 }) === formatDateTime(Date.parse(T), { clock: UTC24 }), "Date, epoch-ms and ISO input agree");
ok(zoneLabel(T, UTC24) === "UTC" && zoneLabel(T, LOC24) === "EDT" && zoneLabel(W, LOC24) === "EST", "zoneLabel names the zone at that instant");

// Invalid input → one placeholder, never "Invalid Date" or "NaN".
for (const bad of [null, undefined, "", "garbage", "2026-13-99", new Date(NaN), NaN, {}, []]) {
  const outs = [formatDateTime(bad), formatDate(bad), formatTime(bad), formatTick(bad, "day")];
  ok(outs.every((o) => o === "—"), `${JSON.stringify(bad)} renders the placeholder: ${outs.join(" | ")}`);
}
ok(formatDateTime(null, "Never") === "Never" && formatDateTime(null, { placeholder: "n/a" }) === "n/a", "the placeholder is configurable");
ok(formatDateTime(undefined, { placeholder: "Never" }).includes("Invalid") === false, "no Invalid Date leaks");

// Axis ticks: the one formatter without the suffix, still in the chosen zone.
ok(formatTick(T, "day", { clock: UTC24 }) === "Jul 16", `tick day: ${formatTick(T, "day", { clock: UTC24 })}`);
ok(formatTick("2026-07-16T03:00:00Z", "day", { clock: LOC24 }) === "Jul 15", "tick day moves with the zone (03:00Z is still Jul 15 in New York)");
ok(formatTick(T, "hour", { clock: UTC24 }) === "12:00" && formatTick(T, "hour", { clock: UTC12 }) === "12 PM", "tick hour in both cycles");
ok(formatTick(T, "hour", { clock: LOC24 }) === "08:00" && formatTick(T, "hour", { clock: LOC12 }) === "8 AM", "tick hour in local");
ok(formatTick("2026-07-16T12:05:09Z", "minute", { clock: LOC24 }) === "08:05", "tick minute");
ok(formatTick("2026-07-16T12:05:09Z", "second", { clock: UTC24 }) === "12:05:09", "tick second");
const cpU = calendarParts(T, UTC24), cpL = calendarParts(T, LOC24);
ok(cpU?.year === 2026 && cpU.month === 7 && cpU.day === 16 && cpU.hour === 12, `calendarParts UTC: ${JSON.stringify(cpU)}`);
ok(cpL?.hour === 8 && calendarParts("2026-07-16T03:00:00Z", LOC24)?.day === 15, `calendarParts local: ${JSON.stringify(cpL)}`);
ok(calendarParts("garbage") === null, "calendarParts of garbage is null");

// formatNumber: thousands separators, never "NaN".
const grouped = new Intl.NumberFormat().format(1234567);
ok(formatNumber(1234567) === grouped && grouped !== "1234567", `formatNumber groups thousands: ${formatNumber(1234567)}`);
ok(formatNumber("1234567") === grouped, "numeric strings are formatted");
ok(formatNumber(0) === "0" && formatNumber(42) === "42", "small numbers unchanged");
ok([NaN, null, undefined, "", "abc", Infinity].every((v) => formatNumber(v) === "—"), "NaN/null/empty/garbage → placeholder");
ok(formatNumber(null, "none") === "none", "formatNumber placeholder is configurable");

console.log("\n(c) the preference store (localStorage, per browser)");
ok(DEFAULT_CLOCK.zone === "local" && DEFAULT_CLOCK.hour12 === false, "default is local, 24-hour");
ok(stored.size === 0 && getClockPreference().zone === "local" && !getClockPreference().hour12, "nothing stored → the default is in force");
ok(formatDateTime(T) === "2026-07-16 08:00:00 EDT", `with no explicit clock the formatter reads the preference: ${formatDateTime(T)}`);
let notified = 0;
const unsubscribe = subscribeClockPreference(() => { notified++; });
setClockPreference({ zone: "utc" });
ok(stored.get(CLOCK_STORAGE_KEY) !== undefined && JSON.parse(stored.get(CLOCK_STORAGE_KEY)!).zone === "utc", `setClockPreference writes ${CLOCK_STORAGE_KEY}: ${stored.get(CLOCK_STORAGE_KEY)}`);
ok(notified === 1, "subscribers are notified once per change");
ok(formatDateTime(T) === "2026-07-16 12:00:00 UTC", `…and the formatter follows without being told: ${formatDateTime(T)}`);
setClockPreference({ hour12: true });
ok(formatDateTime(T) === "2026-07-16 12:00:00 PM UTC" && JSON.parse(stored.get(CLOCK_STORAGE_KEY)!).hour12 === true, "a partial update keeps the other half");
setClockPreference({ hour12: true });
ok(notified === 2, "an unchanged write does not notify");
unsubscribe();
setClockPreference({ zone: "local", hour12: false });
ok(notified === 2, "an unsubscribed listener is not called");
stored.set(CLOCK_STORAGE_KEY, '{"zone":"mars","hour12":"yes"}');
ok(readClockPreference().zone === "local" && readClockPreference().hour12 === false, "a malformed stored value falls back to the default");
stored.set(CLOCK_STORAGE_KEY, "{not json");
ok(readClockPreference() === DEFAULT_CLOCK, "unparseable storage falls back to the default");
stored.set(CLOCK_STORAGE_KEY, JSON.stringify({ zone: "utc", hour12: true }));
ok(readClockPreference().zone === "utc" && readClockPreference().hour12 === true, "a valid stored value is read back");

console.log("\n(b) the sweep: no raw toLocale* outside client/src/lib");
const RAW = /\.toLocale(String|DateString|TimeString)\(/;
const offenders: string[] = [];
const libOffenders: string[] = [];
function walk(dir: string) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { walk(p); continue; }
    if (!/\.(ts|tsx)$/.test(name)) continue;
    const rel = relative(ROOT, p);
    const inLib = rel.startsWith(join("client", "src", "lib") + "/");
    readFileSync(p, "utf8").split("\n").forEach((line, i) => {
      if (!RAW.test(line)) return;
      // Inside the lib the formatter's own doc comment may name the call it replaces.
      if (inLib && /^\s*(\*|\/\/|\/\*)/.test(line)) return;
      (inLib ? libOffenders : offenders).push(`${rel}:${i + 1}: ${line.trim()}`);
    });
  }
}
walk(join(ROOT, "client", "src"));
ok(offenders.length === 0, `no raw toLocaleString/toLocaleDateString/toLocaleTimeString in client/src outside lib — ${offenders.length} found:\n      ${offenders.join("\n      ")}`);
ok(libOffenders.length === 0, `the lib itself formats through Intl, not toLocale*: ${libOffenders.join("; ")}`);
ok(/^\s*export \{[\s\S]*?formatDateTime,[\s\S]*?\} from "\.\/clock";/m.test(read("client/src/lib/safeDate.ts")), "lib/safeDate re-exports the clock formatters (the older import path keeps working)");

// The page-local NaN guards the formatter now owns are gone from the pages the survey named.
for (const page of ["client/src/pages/log-search.tsx", "client/src/pages/offenses.tsx", "client/src/pages/case-detail.tsx"]) {
  const src = read(page);
  ok(!/isNaN\(d\.getTime\(\)\) \? "—" : d\.toLocale/.test(src) && !/isNaN\(new Date\([^)]*\)\.getTime\(\)\) \? new Date\([^)]*\)\.toLocale/.test(src),
    `${page} no longer re-implements the NaN guard`);
}

console.log("\n(c) the wiring: AppShell offers the control, the hook reads/writes the stored key, the Router subscribes");
const shell = read("client/src/components/AppShell.tsx");
ok(/import \{ useClockPreference \} from "@\/hooks\/useClockPreference";/.test(shell) && /const \{ clock, setClock \} = useClockPreference\(\);/.test(shell),
  "AppShell reads the preference through the hook");
ok(/data-testid="clock-zone-item"/.test(shell) && /setClock\(\{ zone: clock\.zone === "utc" \? "local" : "utc" \}\)/.test(shell),
  "the user menu offers local/UTC (clock-zone-item) and the item switches the zone");
ok(/data-testid="clock-hour-cycle-item"/.test(shell) && /setClock\(\{ hour12: !clock\.hour12 \}\)/.test(shell),
  "the user menu offers 24h/12h (clock-hour-cycle-item) and the item switches the hour cycle");
const menuStart = shell.indexOf('aria-label="User menu"');
const menuEnd = shell.indexOf("</DropdownMenuContent>", menuStart);
ok(menuStart > 0 && menuEnd > menuStart && shell.slice(menuStart, menuEnd).includes('data-testid="clock-zone-item"') && shell.slice(menuStart, menuEnd).includes('data-testid="clock-hour-cycle-item"'),
  "both items sit inside the top-bar user menu");

const hook = read("client/src/hooks/useClockPreference.ts");
ok(/useSyncExternalStore\(subscribeClockPreference, getClockPreference/.test(hook) && /setClock: setClockPreference/.test(hook),
  "the hook subscribes to the store and exposes the setter");
const lib = read("client/src/lib/clock.ts");
ok(/export const CLOCK_STORAGE_KEY = "exsiem-clock";/.test(lib) && /getItem\(CLOCK_STORAGE_KEY\)/.test(lib) && /setItem\(CLOCK_STORAGE_KEY, JSON\.stringify\(merged\)\)/.test(lib),
  "the store reads and writes localStorage under exsiem-clock");
ok(/addEventListener\("storage"/.test(lib), "a change in another tab reaches this one (storage event)");

const app = read("client/src/App.tsx");
const routerBody = app.slice(app.indexOf("function Router()"), app.indexOf("function App()"));
ok(/import \{ useClockPreference \} from "@\/hooks\/useClockPreference";/.test(app) && /^\s*useClockPreference\(\);/m.test(routerBody),
  "the Router subscribes, so a change re-renders every mounted page");

const readme = read("README.md");
ok(/### 14\. One clock, and it says which one/.test(readme) && /\*\*local or UTC\*\*, and \*\*24-hour or 12-hour\*\*/.test(readme) && /2026-10-07 14:05:09 UTC/.test(readme),
  "README describes the preference and the zone label");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  one clock: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("✅ one clock: every timestamp names its zone and follows the preference.");

/** ExSIEM — release regression test. */
/**
 * A search can ask about the clock: `hour:` `day:` `tz:`, and "outside
 * business hours" in plain English.
 *
 * ExQL could bound a search by a span of time and never by the time of day.
 * "Logins outside business hours" — among the first things an analyst asks —
 * had no spelling, and the plain-English translator dropped the phrase and
 * searched the whole day without saying so.
 *
 *   1. the values: spans, wrapping midnight, minutes, single hours, days and
 *      spans of days, business/off — and what is refused, in words.
 *   2. one definition on every tier: for 20 searches over a fortnight of logs
 *      that crosses a daylight-saving change, the hot tier (PostgreSQL) and the
 *      in-memory tiers return exactly the events an independent calculation
 *      picks, in UTC and in America/New_York.
 *   3. the tenant's clock: business hours, days and time zone from its SLA
 *      settings; the result says which clock was used; one tenant's settings
 *      never reach another tenant's search (the parse is cached and shared).
 *   4. what is refused at run time: an unreadable value, an unknown zone, a
 *      source other than logs — an error, never the whole day.
 *   5. plain English: the phrases the translator reads, and the ones it must
 *      leave alone.
 *
 *   DATABASE_URL=… npx tsx tests/a-search-can-ask-about-the-clock.test.ts
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const read = (p: string) => readFileSync(join(import.meta.dirname, "..", p), "utf8");
const P = "clock-gate";
const T = { a: `${P}-a`, b: `${P}-b` };

async function main(): Promise<void> {
  const live = requireLiveDb("time-of-day search");
  if (!live) process.env.DATABASE_URL = "postgres://unused:unused@127.0.0.1:1/unused";
  const W = await import("../server/exqlTimeOfDay");
  const throws = (f: () => unknown, re: RegExp) => { try { f(); return false; } catch (e: any) { return e instanceof W.ExQLTimeOfDayError && re.test(e.message); } };

  console.log("\n── 1. the values ──");
  const h = (v: string) => { const t = W.parseHour(v); return t.kind === "range" ? `${t.from}-${t.to}` : t.kind; };
  ok(h("9-17") === "540-1020" && h("22-6") === "1320-360" && h("9:30-17:45") === "570-1065" && h("14") === "840-900" && h("23") === "1380-0" && h("0-24") === "0-0", "a span, a span across midnight, minutes, and a single hour");
  ok(h("business") === "business" && h("off") === "off" && h("afterhours") === "off" && h("Business") === "business", "business and off");
  ok(throws(() => W.parseHour("25-3"), /not a time of day/) && throws(() => W.parseHour("9-9"), /same time/) && throws(() => W.parseHour("9-17-20"), /not a time of day/) && throws(() => W.parseHour("morning"), /not a time of day/) && throws(() => W.parseHour("9:75-10"), /not a time of day/), "an hour that is not one is refused, and the message shows the spellings that work");
  const d = (v: string) => { const t = W.parseDay(v); return t.kind === "days" ? t.days.join("") : t.kind; };
  ok(d("mon-fri") === "12345" && d("sat,sun") === "67" && d("weekend") === "67" && d("weekdays") === "12345" && d("Tuesday") === "2" && d("thurs") === "4" && d("fri-mon") === "1567" && d("mon,wed-thu,sun") === "1347" && d("business") === "business", "days, lists, spans — a span may wrap the week");
  ok(throws(() => W.parseDay("funday"), /not a day of the week/) && throws(() => W.parseDay("mon-"), /not a day of the week/) && throws(() => W.parseDay("mon-tue-wed"), /not a day of the week/), "a day that is not one is refused");
  const at = (iso: string, filters: any[], s = W.DEFAULT_WHEN) => W.whenMatches(W.resolveWhen(filters, s)!, new Date(iso));
  const F = (field: string, value: any, operator = "=") => ({ field, operator, value });
  ok(at("2026-12-16T09:00:00Z", [F("_when_hour", "9-17")]) && at("2026-12-16T16:59:59Z", [F("_when_hour", "9-17")]) && !at("2026-12-16T17:00:00Z", [F("_when_hour", "9-17")]) && !at("2026-12-16T08:59:59Z", [F("_when_hour", "9-17")]), "a span includes its start and stops before its end");
  ok(at("2026-12-16T23:30:00Z", [F("_when_hour", "22-6")]) && at("2026-12-16T05:59:00Z", [F("_when_hour", "22-6")]) && !at("2026-12-16T06:00:00Z", [F("_when_hour", "22-6")]) && !at("2026-12-16T12:00:00Z", [F("_when_hour", "22-6")]), "a span across midnight is both sides of it");
  ok(at("2026-12-16T12:00:00Z", [F("_when_hour", "9-17", "!=")]) === false && at("2026-12-16T20:00:00Z", [F("_when_hour", "9-17", "!=")]) && at("2026-12-16T10:00:00Z", [F("_when_hour", ["8-9", "10-11"], "in")]) && !at("2026-12-16T09:30:00Z", [F("_when_hour", ["8-9", "10-11"], "in")]) && at("2026-12-16T09:30:00Z", [F("_when_hour", ["8-9", "10-11"], "not_in")]), "NOT is the complement; several spans are alternatives, and their NOT excludes them all");
  // Wed 16 Dec 2026 12:00 UTC is business; Sat 19 Dec 12:00 is not (the day); Wed 20:00 is not (the hour).
  ok(at("2026-12-16T12:00:00Z", [F("_when_hour", "business")]) && !at("2026-12-19T12:00:00Z", [F("_when_hour", "business")]) && !at("2026-12-16T20:00:00Z", [F("_when_hour", "business")]), "business hours are the hours ON the business days");
  ok(!at("2026-12-16T12:00:00Z", [F("_when_hour", "off")]) && at("2026-12-19T12:00:00Z", [F("_when_hour", "off")]) && at("2026-12-16T20:00:00Z", [F("_when_hour", "off")]), "off is every other moment — a Saturday at noon is off");
  ok(at("2026-12-19T03:00:00Z", [F("_when_day", "weekend"), F("_when_hour", "0-6")]) && !at("2026-12-19T07:00:00Z", [F("_when_day", "weekend"), F("_when_hour", "0-6")]) && !at("2026-12-18T03:00:00Z", [F("_when_day", "weekend"), F("_when_hour", "0-6")]), "hour: and day: together are both required");
  // 02:00 UTC Saturday is 21:00 Friday in New York.
  ok(at("2026-12-19T02:00:00Z", [F("_when_day", "sat")]) && !at("2026-12-19T02:00:00Z", [F("_when_day", "sat"), F("_when_tz", "America/New_York")]) && at("2026-12-19T02:00:00Z", [F("_when_hour", "21"), F("_when_day", "fri"), F("_when_tz", "America/New_York")]), "tz: moves the clock: the same instant is Saturday in UTC and Friday evening in New York");
  ok(throws(() => W.resolveWhen([F("_when_hour", "9-17"), F("_when_tz", "Mars/Phobos")]), /not a time zone/) && throws(() => W.resolveWhen([F("_when_tz", "UTC")]), /this search has neither/) && throws(() => W.resolveWhen([F("_when_hour", "9-17"), F("_when_tz", ["UTC", "Asia/Tokyo"], "in")]), /one clock/), "an unknown zone, a zone with nothing to apply to, and two zones are refused");
  // Wed 16 Dec 2026, the day before and the day after.
  const wed = { start: new Date("2026-12-15T12:00:00Z"), end: new Date("2026-12-16T12:00:00Z") };
  const note = (filters: any[], range: any) => W.whenNote(W.resolveWhen(filters), range) ?? "";
  ok(/date range has no Saturday or Sunday in it \(UTC time\), so nothing can match\. Widen the range/.test(note([F("_when_day", "weekend")], wed)), `a day filter the date range cannot contain is said, not answered with silence  [${note([F("_when_day", "weekend")], wed).slice(0, 110)}]`);
  ok(!/nothing can match/.test(note([F("_when_day", "tue")], wed)) && !/nothing can match/.test(note([F("_when_day", "weekend", "!=")], wed)) && !/nothing can match/.test(note([F("_when_day", "weekend")], { start: new Date("2026-12-10T00:00:00Z"), end: new Date("2026-12-17T00:00:00Z") })) && !/nothing can match/.test(note([F("_when_day", "weekend")], undefined)), "…but not when the range contains such a day, the filter is negated, the range is a week or more, or there is no range");
  ok(/no Saturday in it \(America\/New_York time\)/.test(note([F("_when_day", "sat"), F("_when_tz", "America/New_York")], { start: new Date("2026-12-19T01:00:00Z"), end: new Date("2026-12-19T04:00:00Z") })), "the days are counted on the search's own clock: 01:00–04:00 UTC on Saturday is still Friday in New York");
  ok(W.resolveWhen([F("level", "error")]) === null && !W.whenMatches(W.resolveWhen([F("_when_hour", "9-17")])!, "not a date"), "a search with no clock filter has none; a row with no readable time passes none");

  if (!live) { await finish(); return; }
  const { pool } = await import("../server/db");
  const { executeExQL, filterTierRows, parseExQLQuery: parseExQL, parseExQLCached, stripDeclaredShortcuts } = await import("../server/exqlEngine");
  const wipe = async () => { await pool.query(`DELETE FROM security_logs WHERE tenant_id = ANY($1)`, [Object.values(T)]); await pool.query(`DELETE FROM tenants WHERE id = ANY($1)`, [Object.values(T)]); };
  try {
    await wipe();
    for (const id of Object.values(T)) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`, [id, id, `${id}@local.test`]);
    // A fortnight ending now, every 47 minutes (so every hour and minute band is hit), plus the
    // hours around the US autumn change of 1 Nov 2026 and spring change of 8 Mar 2026 if in range.
    const now = Date.now();
    const events: Array<{ id: string; at: Date }> = [];
    for (let t = now - 14 * 86_400_000; t < now - 60_000; t += 47 * 60_000) events.push({ id: randomUUID(), at: new Date(t) });
    for (const iso of ["2026-11-01T05:30:00Z", "2026-11-01T06:30:00Z", "2026-11-01T07:30:00Z", "2026-03-08T06:30:00Z", "2026-03-08T07:30:00Z"]) events.push({ id: randomUUID(), at: new Date(iso) });
    for (let i = 0; i < events.length; i += 200) {
      const chunk = events.slice(i, i + 200);
      await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
        SELECT * FROM unnest($1::text[], $2::text[], $3::timestamp[], $4::text[], $5::text[], $6::text[], $7::text[])`,
        [chunk.map((e) => e.id), chunk.map(() => T.a), chunk.map((e) => e.at.toISOString().replace("T", " ").replace("Z", "")), chunk.map(() => "clockgate"), chunk.map(() => "info"), chunk.map(() => "application"), chunk.map((e, k) => `clockgate event ${i + k}`)]);
    }

    console.log(`\n── 2. one definition on every tier  (${events.length} events) ──`);
    // Independent of the module under test: the wall clock via toLocaleString.
    const wall = (dt: Date, zone: string) => {
      const [wd, hm] = dt.toLocaleString("en-GB", { timeZone: zone, weekday: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).split(/,?\s+/);
      const [hh, mm] = hm.split(":").map(Number);
      return { day: ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].indexOf(wd) + 1, minute: hh * 60 + mm };
    };
    const span = (m: number, a: number, b: number) => (a < b ? m >= a && m < b : m >= a || m < b);
    const biz = (c: { day: number; minute: number }) => c.day <= 5 && span(c.minute, 540, 1020);
    type Want = (c: { day: number; minute: number }) => boolean;
    const cases: Array<[string, string, Want]> = [
      ["hour:9-17", "UTC", (c) => span(c.minute, 540, 1020)],
      ["hour:22-6", "UTC", (c) => span(c.minute, 1320, 360)],
      ["hour:9:30-17:45", "UTC", (c) => span(c.minute, 570, 1065)],
      ["hour:14", "UTC", (c) => span(c.minute, 840, 900)],
      ["NOT hour:9-17", "UTC", (c) => !span(c.minute, 540, 1020)],
      ["hour:0-6,18-24", "UTC", (c) => span(c.minute, 0, 360) || c.minute >= 1080],
      ["hour:business", "UTC", biz],
      ["hour:off", "UTC", (c) => !biz(c)],
      ["NOT hour:off", "UTC", biz],
      ["day:weekend", "UTC", (c) => c.day >= 6],
      ["day:mon-fri", "UTC", (c) => c.day <= 5],
      ["NOT day:sat,sun", "UTC", (c) => c.day <= 5],
      ["day:fri-mon", "UTC", (c) => c.day === 1 || c.day >= 5],
      ["day:weekend hour:0-6", "UTC", (c) => c.day >= 6 && c.minute < 360],
      ["day:business NOT hour:12-13", "UTC", (c) => c.day <= 5 && !span(c.minute, 720, 780)],
      ["hour:9-17 tz:America/New_York", "America/New_York", (c) => span(c.minute, 540, 1020)],
      ["hour:22-6 tz:America/New_York", "America/New_York", (c) => span(c.minute, 1320, 360)],
      ["day:weekend tz:America/New_York", "America/New_York", (c) => c.day >= 6],
      ["hour:off tz:America/New_York", "America/New_York", (c) => !biz(c)],
      ["hour:1-2 tz:America/New_York", "America/New_York", (c) => span(c.minute, 60, 120)],
    ];
    let hotOk = 0, memOk = 0; const wrong: string[] = [];
    const memRows = events.map((e) => ({ id: e.id, timestamp: e.at, source: "clockgate", message: "clockgate event" }));
    for (const [q, zone, want] of cases) {
      const expect = new Set(events.filter((e) => want(wall(e.at, zone))).map((e) => e.id));
      const r = await executeExQL(`logs source:clockgate ${q} last 400d | fields id | limit 5000`, T.a);
      const got = new Set((r.rows ?? []).map((x: any) => x.id));
      const same = r.success && got.size === expect.size && [...expect].every((id) => got.has(id));
      if (same) hotOk++; else wrong.push(`hot "${q}": ${r.success ? `${got.size} rows, expected ${expect.size}` : r.error}`);
      const mem = new Set(filterTierRows(memRows, parseExQL(`logs ${q}`).filters).map((x: any) => x.id));
      const memSame = mem.size === expect.size && [...expect].every((id) => mem.has(id));
      if (memSame) memOk++; else wrong.push(`memory "${q}": ${mem.size} rows, expected ${expect.size}`);
      if (expect.size === 0 || expect.size === events.length) wrong.push(`"${q}" does not divide the events (${expect.size})`);
    }
    ok(hotOk === cases.length, `the hot tier returns exactly the right events for ${hotOk} of ${cases.length} searches${wrong.length ? `  [${wrong.slice(0, 3).join(" | ")}]` : ""}`);
    ok(memOk === cases.length, `the in-memory tiers do too: ${memOk} of ${cases.length}`);
    ok(wrong.length === 0, "…and every search divides the events (none matches all or none)");
    // The autumn change: 05:30Z and 06:30Z on 1 Nov 2026 are both 01:30 in New York (EDT then EST).
    const twice = await executeExQL(`logs source:clockgate hour:1-2 tz:America/New_York between 2026-11-01 and 2026-11-01 | fields id | limit 50`, T.a);
    const fall = events.filter((e) => ["2026-11-01T05:30:00.000Z", "2026-11-01T06:30:00.000Z"].includes(e.at.toISOString())).map((e) => e.id);
    ok(twice.success && fall.every((id) => (twice.rows ?? []).some((x: any) => x.id === id)) && !(twice.rows ?? []).some((x: any) => x.id === events.find((e) => e.at.toISOString() === "2026-11-01T07:30:00.000Z")!.id), "the hour that happens twice when the clocks go back is matched both times, and the hour after it is not");
    const count = await executeExQL(`logs source:clockgate hour:off last 400d | stats count`, T.a);
    const offN = events.filter((e) => !biz(wall(e.at, "UTC"))).length;
    ok(count.success && Number(Object.values(count.rows?.[0] ?? {})[0]) === offN, `a count is filtered like a listing  [${JSON.stringify(count.rows?.[0])} vs ${offN}]`);
    const kw = parseExQL("logs hour:22-6 day:weekend tz:UTC failed");
    ok(!/hour|day:|tz:/.test(stripDeclaredShortcuts("hour:22-6 day:weekend tz:UTC failed")) && !kw.filters.some((f: any) => /22-6|weekend/.test(String(f.value)) && f.field === "message"), "the clock tokens are not also searched for as words in the event");

    console.log("\n── 3. the tenant's clock ──");
    const plain = await executeExQL(`logs source:clockgate hour:business last 400d | fields id | limit 5000`, T.a);
    ok(plain.success && (plain.warnings ?? []).some((w: string) => /read on UTC time \(no SLA time zone is set/.test(w) && /business hours are 09:00–17:00 on Mon, Tue, Wed, Thu, Fri/.test(w)), `with no SLA settings the defaults are used, and the result says so  [${(plain.warnings ?? []).join(" ").slice(0, 150)}]`);
    await pool.query(`INSERT INTO sla_configurations (tenant_id, name, is_default, business_hours_start, business_hours_end, business_days, timezone) VALUES ($1, 'gate', true, '08:00', '18:30', ARRAY[0,1,2,3,4], 'America/New_York')`, [T.a]);
    const nyBiz: Want = (c) => (c.day === 7 || c.day <= 4) && span(c.minute, 480, 1110);
    const expectSla = new Set(events.filter((e) => nyBiz(wall(e.at, "America/New_York"))).map((e) => e.id));
    const sla = await executeExQL(`logs source:clockgate hour:business last 400d | fields id | limit 5000`, T.a);
    const gotSla = new Set((sla.rows ?? []).map((x: any) => x.id));
    ok(sla.success && gotSla.size === expectSla.size && [...expectSla].every((id) => gotSla.has(id)) && gotSla.size !== (plain.rows ?? []).length, `business hours, days (Sunday to Thursday) and time zone come from the tenant's SLA settings  [${gotSla.size} rows, expected ${expectSla.size}]`);
    ok((sla.warnings ?? []).some((w: string) => /read on America\/New_York time \(this tenant's SLA time zone\)/.test(w) && /08:00–18:30 on Mon, Tue, Wed, Thu, Sun \(from this tenant's SLA settings\)/.test(w)), `…and the result says which clock and which hours  [${(sla.warnings ?? []).find((w: string) => /Time of day/.test(w)) ?? "no note"}]`);
    const named = await executeExQL(`logs source:clockgate hour:9-17 tz:UTC last 400d | fields id | limit 5000`, T.a);
    ok(named.success && !(named.warnings ?? []).some((w: string) => /Time of day/.test(w)) && (named.rows ?? []).length === events.filter((e) => span(wall(e.at, "UTC").minute, 540, 1020)).length, "a search that names its zone and no business hours needs no note, and tz: overrides the tenant's zone");
    // Tenant B: same query text, straight after tenant A. The parse is cached; A's clock must not ride on it.
    await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message) VALUES ($1, $2, $3, 'clockgate', 'info', 'application', 'b one'), ($4, $2, $5, 'clockgate', 'info', 'application', 'b two')`,
      [randomUUID(), T.b, "2026-12-16 21:00:00", randomUUID(), "2026-12-16 12:00:00"]); // Wed 21:00 UTC = 16:00 New York: business for A's clock, not for B's (UTC default)
    const bRes = await executeExQL(`logs source:clockgate hour:business last 400d | fields id, message | limit 5000`, T.b);
    ok(bRes.success && (bRes.rows ?? []).length === 1 && bRes.rows![0].message === "b two" && (bRes.warnings ?? []).some((w: string) => /read on UTC time/.test(w)), `another tenant running the same search gets its own clock, not the last tenant's  [${JSON.stringify((bRes.rows ?? []).map((x: any) => x.message))}]`);
    const shared = `logs source:clockgate hour:business last 400d | fields id, message | limit 5000`;
    const cachedFilter = parseExQLCached(shared).filters.find((f: any) => f.field === "_when_hour");
    ok(!!cachedFilter && Object.getOwnPropertySymbols(cachedFilter).length === 0 && parseExQLCached(shared).filters.find((f: any) => f.field === "_when_hour") === cachedFilter, "nothing tenant-specific is left on the cached parse (the one object every tenant's run of this text shares)");
    // And at the same moment: 15 runs for each tenant, interleaved.
    const both = await Promise.all(Array.from({ length: 30 }, (_, i) => executeExQL(shared, i % 2 ? T.b : T.a)));
    const aRows = both.filter((_, i) => i % 2 === 0).map((r) => (r.rows ?? []).length), bRows = both.filter((_, i) => i % 2 === 1).map((r) => (r.rows ?? []).map((x: any) => x.message).join());
    ok(aRows.every((n) => n === expectSla.size) && bRows.every((m) => m === "b two"), `run for both tenants at once, each still gets its own clock  [A: ${[...new Set(aRows)].join("/")} rows, B: ${[...new Set(bRows)].join("/")}]`);

    const far = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"][(new Date().getUTCDay() + 6 + 3) % 7]; // three days from today
    const none = await executeExQL(`logs source:clockgate day:${far} tz:UTC last 1h | fields id | limit 10`, T.b);
    ok(none.success && (none.rows ?? []).length === 0 && (none.warnings ?? []).some((w: string) => /date range has no \w+day in it \(UTC time\), so nothing can match/.test(w)), `a day the search's range cannot contain: no rows, and the result says why  [${(none.warnings ?? []).find((w: string) => /Time of day/.test(w)) ?? "no note"}]`);

    console.log("\n── 4. refused at run time ──");
    for (const [q, re] of [["logs hour:25-3 last 1d", /not a time of day/], ["logs hour:9-17 tz:Mars/Phobos last 1d", /not a time zone/], ["logs tz:UTC last 1d", /this search has neither/], ["logs day:funday last 1d", /not a day of the week/], ["alerts hour:9-17 last 1d", /filter log searches by the clock; this search reads "alerts"/]] as Array<[string, RegExp]>) {
      const r = await executeExQL(q, T.a);
      ok(r.success === false && re.test(String(r.error)) && (r.rows ?? []).length === 0, `"${q}" is an error, not the whole day  [${String(r.error).slice(0, 90)}]`);
    }
  } finally {
    await wipe().catch(() => {});
  }
  await finish();
}

async function finish(): Promise<void> {
  console.log("\n── 5. plain English ──");
  const { translateNaturalLanguageToExQL: t } = await import("../server/nlHeuristicTranslator");
  const tr = (q: string) => t(q, { timeRange: "24h" } as any);
  const has = (q: string, ...tokens: string[]) => { const out = ` ${tr(q)} `; return tokens.every((k) => out.includes(` ${k} `)); };
  ok(has("logins outside business hours", "hour:off") && has("failed logins after hours last 7 days", "hour:off", "last 7d") && has("failed logins outside of normal working hours from 10.0.0.5", "hour:off", "ip:10.0.0.5") && has("logins not during office hours", "hour:off"), "outside business hours, after hours, not during office hours → hour:off");
  ok(has("admin logins during business hours", "hour:business") && !tr("admin logins during business hours").includes("hour:off"), "during business hours → hour:business");
  ok(has("rdp sessions on weekends", "day:weekend") && has("logins not on weekends", "NOT day:weekend") && has("ssh logins on weekdays", "day:weekday") && has("logins on saturdays and sundays", "day:sat,sun"), "on weekends, not on weekends, on weekdays, on Saturdays and Sundays");
  ok(has("vpn connections between 10pm and 6am", "hour:22-6") && has("failed logins from 22:00 to 06:30 this week", "hour:22-6:30") && has("uploads between midnight and 5 am", "hour:0-5") && has("ssh logins on weekdays except between noon and 1pm", "NOT hour:12-13", "day:weekday"), "a span of hours, with am/pm, a 24-hour clock, midnight and noon, and its exclusion");
  ok(!/hour:|day:/.test(tr("what happened over the weekend")) && /between \d{4}-\d{2}-\d{2} and/.test(tr("what happened over the weekend")), "\"over the weekend\" stays a span of dates");
  ok(!/hour:|day:/.test(tr("between 10 and 20 failed logins")) && !/hour:|day:/.test(tr("logins after 6pm")) && !/hour:|day:/.test(tr("failed logins in the last 6 hours")), "a count, \"after 6pm\" and \"the last 6 hours\" are left alone");
  for (const q of ["logins outside business hours", "vpn connections between 10pm and 6am", "rdp sessions on weekends"]) ok(!/"(business|hours|weekends|between|outside)"|message:(business|hours)/i.test(tr(q)), `"${q}" leaves no clock word behind as a keyword  [${tr(q)}]`);
  const engine = read("server/exqlEngine.ts");
  ok(/hour:9-17/.test(read("README.md")) && /hour:/.test(engine.slice(0, engine.indexOf("*/", engine.indexOf("SHORTCUTS:")))), "README and the engine's shortcut list describe it");
  console.log(`\n${failed === 0 ? "✅" : "❌"} a-search-can-ask-about-the-clock: ${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });

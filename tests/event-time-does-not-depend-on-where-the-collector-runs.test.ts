/**
 * The same line, parsed on two machines, must be the same instant.
 *
 * `extractTimestamp` is the funnel every parser reaches — directly, or through
 * the dispatcher's timestamp backfill and its two salvage paths. Its ISO branch
 * called `new Date(matched)` and stopped there. A stamp carrying `Z` or an
 * offset is fine; one carrying NEITHER is implementation-local, so the event
 * time became a property of the box the collector happened to run on.
 *
 * Measured by parsing the whole corpus three times under TZ=UTC,
 * TZ=America/Denver and TZ=Asia/Tokyo and diffing, with the 878 ingest-stamped
 * records excluded by running UTC against itself first:
 *
 *     at the start                       1,440 records moved with the zone
 *     after extractTimestamp was fixed       185
 *     after 749 parser call sites too         15
 *     after the named-month shapes             1
 *
 * Every other branch of that same function already went through
 * `_syslogOffsetMin()`. The ISO branch — the most common format there is — was
 * the one that did not. `_zonelessWallClockUtc` applies the same rule, so an
 * operator who sets SYSLOG_TZ_OFFSET_MINUTES is now obeyed on ISO stamps too,
 * and `_matchedTimestampUtc` was moved onto it so there is one rule rather than
 * two spellings of it.
 *
 * Under TZ=UTC nothing changes at all — the default offset is 0, so a local
 * reading and a UTC reading are the same instant. The blast radius measured the
 * usual way is 0, and that is the point: this defect is invisible to a UTC CI
 * runner and shows only on a collector that runs anywhere else.
 *
 * ONE RECORD REMAINS, AND IT IS MEANT TO. Microsoft DHCP writes `08/08/26`: a
 * two-digit year whose day/month order is ambiguous. Reading it means picking
 * an order, and picking one invents an event time rather than reporting one.
 * Section 5 pins the ceiling at 1 so it can only fall — and if someone does
 * find DHCP's documented order, lowering it is a one-line change.
 *
 * Usage: npx tsx tests/event-time-does-not-depend-on-where-the-collector-runs.test.ts
 */

// Re-entrant probe mode. Section 4 spawns this same file with
// SYSLOG_TZ_OFFSET_MINUTES set, because that variable is read once at module
// load and cannot be changed in-process.
if (process.env.__COLLECTOR_TZ_PROBE) {
  const { extractTimestamp } = await import("../server/parsers/common");
  console.log(extractTimestamp("2026-08-10 14:22:31 a message"));
  process.exit(0);
}

// Re-entrant corpus mode. Section 5 spawns this file under TZ=UTC to get the
// same records' times from a differently-zoned collector; the timezone cannot
// be changed after the first Date is built, so it has to be another process.
if (process.env.__COLLECTOR_CORPUS_DUMP) {
  process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
  process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
  process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";
  const { readFileSync: rf, readdirSync: rd } = await import("fs");
  const { fileURLToPath: f2u } = await import("url");
  const { dirname: dn, join: jn } = await import("path");
  const root = jn(dn(f2u(import.meta.url)), "..");
  const { parseLogLine: parse } = await import("../server/logParsers");
  const dir = jn(root, "tests/fixtures/parser-corpus");
  const out: (string | null)[] = [];
  for (const f of rd(dir).filter((x) => x.endsWith(".json")).sort()) {
    let j: any; try { j = JSON.parse(rf(jn(dir, f), "utf8")); } catch { continue; }
    const recs = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(recs)) continue;
    for (const r of recs) {
      const line = typeof r === "string" ? r : (r.line ?? r.raw ?? r.input);
      if (typeof line !== "string") continue;
      let p: any = null; try { p = parse(line); } catch { /* null */ }
      const d = p?.timestamp instanceof Date ? p.timestamp : (p?.timestamp ? new Date(p.timestamp) : null);
      out.push(d && !isNaN(d.getTime()) ? d.toISOString() : null);
    }
  }
  process.stdout.write(JSON.stringify(out));
  process.exit(0);
}

// Set deliberately, and load-bearing. A stamp read as local and a stamp read
// with a zero offset are the SAME INSTANT under UTC, which is what this
// container and most CI runners use — so under the ambient zone this entire
// file would pass with the fix reverted. Verified, not assumed: see the
// sabotage record in the commit. Node applies this because it is set before
// the first Date is constructed.
process.env.TZ = "Asia/Tokyo";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { execFileSync } from "child_process";
import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __file = fileURLToPath(import.meta.url);
const ROOT = join(dirname(__file), "..");

const { extractTimestamp, _zonelessWallClockUtc, _matchedTimestampUtc, vendorTime,
        _namedMonthWallClockUtc } =
  await import("../server/parsers/common");
const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const iso = (v: unknown) => {
  const d = v instanceof Date ? v : new Date(v as any);
  return isNaN(d.getTime()) ? "Invalid" : d.toISOString();
};

console.log("\nevent time does not depend on where the collector runs\n");
console.log(`  (running under TZ=${process.env.TZ}; a UTC-only run cannot see this defect)\n`);

// ── 1. A zoneless stamp is the wall clock the device wrote ───────────────────
//
// Asserted as an absolute instant. Under Asia/Tokyo the unfixed helper returned
// 05:22:31Z for the first of these — nine hours out.
const ZONELESS: Array<[string, string, string]> = [
  ["a space-separated stamp", "2026-08-10 14:22:31 a message", "2026-08-10T14:22:31.000Z"],
  ["a T-separated stamp", "2026-08-10T14:22:31 a message", "2026-08-10T14:22:31.000Z"],
  ["…with a fraction", "2026-08-10T14:22:31.456 a message", "2026-08-10T14:22:31.456Z"],
  ["one embedded mid-line", "host-a app: 2026-08-10 14:22:31 done", "2026-08-10T14:22:31.000Z"],
];
for (const [what, line, want] of ZONELESS) {
  ok(extractTimestamp(line) === want,
    `1: ${what} — extractTimestamp = ${extractTimestamp(line)}, want ${want}`);
}

// ── 2. A stamp that STATES a zone is never second-guessed ────────────────────
const ZONED: Array<[string, string, string]> = [
  ["Z means Z", "2026-08-10T14:22:31Z x", "2026-08-10T14:22:31.000Z"],
  ["a positive offset is honoured", "2026-08-10T14:22:31+02:00 x", "2026-08-10T12:22:31.000Z"],
  ["a negative offset is honoured", "2026-08-10T14:22:31-07:00 x", "2026-08-10T21:22:31.000Z"],
  ["a compact offset is honoured", "2026-08-10T14:22:31+0530 x", "2026-08-10T08:52:31.000Z"],
];
for (const [what, line, want] of ZONED) {
  ok(extractTimestamp(line) === want,
    `2: ${what} — extractTimestamp = ${extractTimestamp(line)}, want ${want}`);
}

// ── 3. An impossible date still declines, rather than rolling forward ────────
//
// The regex feeding this matches structurally-valid-but-out-of-range values.
// `new Date()` rejects them; `Date.UTC` does NOT — it rolls, so month 13 day 45
// would become a confident 2027. Range-checking is what keeps the new path from
// being a regression wearing a fix's clothes.
{
  ok(_zonelessWallClockUtc("2026-13-45T25:99:99") === null,
    `3: an impossible date declines (got ${String(_zonelessWallClockUtc("2026-13-45T25:99:99"))})`);
  ok(_zonelessWallClockUtc("2026-00-10T14:22:31") === null, `3: month 0 declines`);
  ok(_zonelessWallClockUtc("2026-08-00T14:22:31") === null, `3: day 0 declines`);
  ok(_zonelessWallClockUtc("2026-08-10T24:00:00") === null, `3: hour 24 declines`);
  const rolled = extractTimestamp("2026-13-45T25:99:99 x");
  // Date.UTC would roll month 13 day 45 25:99:99 to 2027-02-15T02:40:39. The
  // extractor's fallback is the time of reading, so "not 2027" failed once the
  // calendar reached 2027; the rolled value itself is what must not appear.
  ok(!rolled.startsWith("2027-02-15T02:40:39"),
    `3: …and the whole extractor does not roll it into 2027-02-15 (got ${rolled})`);
  for (const junk of ["", "no date here", "2026-08-10", 42 as any, null as any]) {
    ok(_zonelessWallClockUtc(junk) === null,
      `3: ${JSON.stringify(junk)} declines (got ${String(_zonelessWallClockUtc(junk))})`);
  }
}

// ── 3b. vendorTime: the other 749 doors, and what it must NOT touch ──────────
//
// `extractTimestamp` is not the only way a time is built. 749 call sites across
// thirteen parser packs construct their own Date from a vendor field, and after
// the extractor was fixed those still accounted for 170 of the 185 records that
// moved with the collector. `vendorTime` is deliberately a no-op on everything
// except the case that is unambiguously wrong, so most of this section asserts
// what did NOT change.
{
  const vt = (v: unknown) => iso(vendorTime(v));

  // Changed: a zoneless wall clock, in either spelling vendors use.
  ok(vt("2026-06-30T09:00:00") === "2026-06-30T09:00:00.000Z",
    `3b: Office 365 CreationTime — ${vt("2026-06-30T09:00:00")}`);
  ok(vt("2026-08-09 14:22:31") === "2026-08-09T14:22:31.000Z",
    `3b: the Windows/nxlog JSON EventTime shape — ${vt("2026-08-09 14:22:31")}`);
  ok(vt("2026/07/02 10:15:42") === "2026-07-02T10:15:42.000Z",
    `3b: PAN-OS writes the date with slashes — ${vt("2026/07/02 10:15:42")}`);
  ok(vt("2026/08/06 09:33:12") === "2026-08-06T09:33:12.000Z",
    `3b: …and so does Panorama's receive_time — ${vt("2026/08/06 09:33:12")}`);

  // A fractional second is a FRACTION. Reading the digits verbatim divided a
  // sub-second stamp by ten or a hundred; SQL Server writes exactly two, and
  // two mssql records moved from .450 to .045 before this was caught.
  ok(vt("2023-10-15 14:22:31.45") === "2023-10-15T14:22:31.450Z",
    `3b: .45 is 450ms, not 45ms — ${vt("2023-10-15 14:22:31.45")}`);
  ok(vt("2023-10-15 14:22:31.4") === "2023-10-15T14:22:31.400Z",
    `3b: .4 is 400ms — ${vt("2023-10-15 14:22:31.4")}`);
  ok(vt("2023-10-15 14:22:31.456") === "2023-10-15T14:22:31.456Z",
    `3b: .456 is 456ms — ${vt("2023-10-15 14:22:31.456")}`);

  // Unchanged: anything that already says what it means.
  ok(vt("2026-06-30T09:00:00Z") === "2026-06-30T09:00:00.000Z", `3b: a Z stamp is untouched`);
  ok(vt("2026-06-30T09:00:00+02:00") === "2026-06-30T07:00:00.000Z", `3b: an offset is honoured`);
  const epochMs = Date.UTC(2026, 6, 2, 10, 15, 42);   // computed, not a literal I can mistype
  ok(vt(epochMs) === "2026-07-02T10:15:42.000Z", `3b: an epoch number still works — ${vt(epochMs)}`);
  const asDate = new Date("2026-07-02T10:15:42Z");
  ok(vt(asDate) === "2026-07-02T10:15:42.000Z", `3b: a Date passes through`);
  ok(iso(vendorTime("not a date")) === "Invalid",
    `3b: junk still yields Invalid Date for the dispatcher to salvage, rather than a guess`);

  // Deliberately NOT read: a two-digit year with an ambiguous day/month order.
  // Microsoft DHCP writes `08/08/26`. Guessing it would invent an event time,
  // so it stays in the 15 rather than being "fixed" by picking an order.
  ok(_zonelessWallClockUtc("08/08/26 14:22:31") === null,
    `3b: an ambiguous two-digit-year date is declined, not guessed`);
}

// ── 3c. The four invariants that a rename was able to break ──────────────────
//
// Routing 749 call sites through `vendorTime` turned four security-regression
// invariants red. Not one of them was a behaviour change: all four assert the
// SOURCE TEXT `new Date(…)`, and the renamed constructor no longer matched
// while the logic inside the call — the CLF-bracket normalisation, the
// nanosecond divide, the seconds-vs-milliseconds branch — was untouched.
// Verified against a control worktree before the invariants were adjusted: the
// five records below parse to byte-identical instants before and after.
//
// Those invariants now accept either constructor, which leaves them exactly as
// strong as they were and no stronger. These assertions are the behavioural
// half, and they are what a future rename cannot quietly satisfy: an S3 CLF
// bracket date that is not normalised, a Cloudflare nanosecond field divided
// into NaN, or a Check Point `time` multiplied when it was already
// milliseconds, all land on ingest time — which is `Date.now()`, and therefore
// nowhere near these stated instants.
{
  const CASES: Array<[string, string, string]> = [
    ["an S3 access log's CLF bracket date is normalised, not left Invalid",
     `79a59df9 mybucket [06/Feb/2019:00:00:38 +0000] 192.0.2.3 arn:aws:iam::123:user/x 3E57427F33A59F07 REST.PUT.OBJECT file.txt "PUT /file.txt HTTP/1.1" 200 - 310 310 3 2 "-" "S3Console" -`,
     "2019-02-06T00:00:38.000Z"],
    ["Cloudflare's RFC3339 EdgeStartTimestamp is read as a date",
     `{"EdgeStartTimestamp":"2026-03-15T12:34:56Z","ClientIP":"203.0.113.9","EdgeResponseStatus":200,"ClientRequestHost":"a.example"}`,
     "2026-03-15T12:34:56.000Z"],
    ["…and its nanosecond form divides to the same instant",
     `{"EdgeStartTimestamp":1773578096000000000,"ClientIP":"203.0.113.9","EdgeResponseStatus":200,"ClientRequestHost":"a.example"}`,
     "2026-03-15T12:34:56.000Z"],
    ["Check Point Infinity's ISO `time` is read, not multiplied",
     `{"time":"2026-03-15T12:34:56Z","product":"Check Point Infinity","action":"Block","src":"10.0.0.1"}`,
     "2026-03-15T12:34:56.000Z"],
    ["…and a 13-digit `time` is milliseconds, not seconds",
     `{"time":1773578096000,"product":"Check Point Infinity","action":"Block","src":"10.0.0.1"}`,
     "2026-03-15T12:34:56.000Z"],
  ];
  for (const [what, line, want] of CASES) {
    const rec: any = parseLogLine(line);
    ok(iso(rec?.timestamp) === want,
      `3c: ${what} — got ${iso(rec?.timestamp)}, want ${want} (parser ${JSON.stringify(rec?.parserUsed)})`);
  }
}

// ── 3d. The named-month shapes, the last family to still move ───────────────
//
// Four vendor spellings of a wall clock, each stating a four-digit year and a
// month by name, so nothing has to be inferred. They were the last 14 corpus
// records whose event time followed the collector.
{
  const vt = (v: unknown) => iso(vendorTime(v));
  const NAMED: Array<[string, string, string]> = [
    ["CEF `rt=` / LEEF `devTime=`", "Jun 30 2026 14:30:00", "2026-06-30T14:30:00.000Z"],
    ["…with a zero-padded day", "Jul 02 2026 10:15:42", "2026-07-02T10:15:42.000Z"],
    ["redis, day first", "15 Aug 2026 14:22:31.456", "2026-08-15T14:22:31.456Z"],
    ["Tomcat / Catalina, hyphenated", "28-Jul-2023 14:32:11.123", "2023-07-28T14:32:11.123Z"],
    ["Apache error_log, weekday first and year last", "Wed Oct 11 14:32:52.123456 2023", "2023-10-11T14:32:52.123Z"],
    ["…and the bracketed form the log actually writes", "[Fri Oct 13 10:22:41.998877 2023]", "2023-10-13T10:22:41.998Z"],
    ["MySQL's two spaces and single-digit hour", "2023-10-15  3:22:41", "2023-10-15T03:22:41.000Z"],
  ];
  for (const [what, input, want] of NAMED) {
    ok(vt(input) === want, `3d: ${what} — vendorTime(${JSON.stringify(input)}) = ${vt(input)}, want ${want}`);
  }

  // Apache writes microseconds. The first three digits are milliseconds and the
  // rest are dropped, which is what `new Date` does with an ISO stamp — not a
  // value divided by a thousand.
  ok(vt("Wed Oct 11 14:32:52.5 2023") === "2023-10-11T14:32:52.500Z",
    `3d: a one-digit fraction is 500ms — ${vt("Wed Oct 11 14:32:52.5 2023")}`);

  // `_matchedTimestampUtc` and `vendorTime` are two doors onto the same
  // question and must answer it the same way. They drifted the moment vsftpd
  // arrived: the ctime stamp `Fri Aug 10 14:22:31 2026`, which vsftpd and
  // OpenVPN both write, was read by one and not the other, and the ceiling
  // below caught it at 4. Asserted as agreement rather than as two lists.
  for (const shape of [
    "Fri Aug 10 14:22:31 2026", "Jun 30 2026 14:30:00", "15 Aug 2026 14:22:31.456",
    "28-Jul-2023 14:32:11.123", "2023-10-15  3:22:41", "2026/07/02 10:15:42",
    "2026-08-10T14:22:31", "2026-08-10T14:22:31Z", "2026-08-10T14:22:31+02:00",
  ]) {
    ok(iso(_matchedTimestampUtc(shape)) === iso(vendorTime(shape)),
      `3d: the two timestamp doors agree on ${JSON.stringify(shape)} ` +
      `(_matchedTimestampUtc ${iso(_matchedTimestampUtc(shape))} vs vendorTime ${iso(vendorTime(shape))})`);
  }

  // And the shape that is still NOT read, on purpose.
  ok(_namedMonthWallClockUtc("08/08/26 14:22:31") === null,
    `3d: Microsoft DHCP's ambiguous two-digit date is declined, not guessed`);
  ok(_namedMonthWallClockUtc("Zzz 30 2026 14:30:00") === null,
    `3d: a month that is not a month is declined`);
  ok(_namedMonthWallClockUtc("Jun 32 2026 14:30:00") === null, `3d: day 32 is declined`);
  ok(_namedMonthWallClockUtc("Jun 30 2026 25:30:00") === null, `3d: hour 25 is declined`);
  for (const junk of ["", "   ", "not a date", 42 as any, null as any]) {
    ok(_namedMonthWallClockUtc(junk) === null, `3d: ${JSON.stringify(junk)} declines`);
  }
}

// ── 4. The operator's configured offset reaches ISO stamps too ───────────────
//
// SYSLOG_TZ_OFFSET_MINUTES is read once at module load, so this spawns the file
// again rather than pretending it can be changed in-process. Before the fix the
// setting governed every format in this function EXCEPT the most common one.
{
  const probe = (offsetMinutes: string, tz: string) =>
    execFileSync("npx", ["tsx", __file], {
      encoding: "utf8",
      env: { ...process.env, __COLLECTOR_TZ_PROBE: "1", SYSLOG_TZ_OFFSET_MINUTES: offsetMinutes, TZ: tz },
    }).trim();

  const utcDefault = probe("0", "Asia/Tokyo");
  ok(utcDefault === "2026-08-10T14:22:31.000Z",
    `4: with no offset configured a zoneless stamp is UTC, whatever the server's zone (got ${utcDefault})`);

  // Devices that send local time in UTC-7: the stated 14:22 is 21:22 UTC.
  const minus7 = probe("-420", "Asia/Tokyo");
  ok(minus7 === "2026-08-10T21:22:31.000Z",
    `4: a configured -420 offset is applied to an ISO stamp (got ${minus7})`);

  // And the answer must not move when only the SERVER's zone changes.
  const minus7Utc = probe("-420", "UTC");
  ok(minus7Utc === minus7,
    `4: …and the same configuration gives the same instant on a UTC box ` +
    `(${minus7Utc} vs ${minus7})`);

  const plus530 = probe("330", "UTC");
  ok(plus530 === "2026-08-10T08:52:31.000Z",
    `4: a configured +330 offset likewise (got ${plus530})`);
}

// ── 5. The corpus, parsed here, against the corpus parsed under UTC ──────────
//
// The claim of this round is a COUNT, so the gate measures it rather than
// restating it. Every corpus record is parsed under this file's Asia/Tokyo and
// compared to the same record's UTC reading, skipping the ingest-stamped ones
// (their time is `new Date()` and legitimately differs). 185 parsers still read
// a vendor-specific zoneless format with their own `new Date()`; that number is
// a ceiling, so fixing any of them keeps this green and regressing raises it.
{
  const REMAINING_CEILING = 1;
  const dir = join(ROOT, "tests/fixtures/parser-corpus");
  const lines: string[] = [];
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
    let j: any; try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const recs = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(recs)) continue;
    for (const r of recs) {
      const line = typeof r === "string" ? r : (r.line ?? r.raw ?? r.input);
      if (typeof line === "string") lines.push(line);
    }
  }
  ok(lines.length > 2000, `5: the corpus loaded (${lines.length} lines)`);

  // Two readings in THIS process, one second apart in wall-clock terms only:
  // a record whose time is ingest time differs between them and is excluded.
  const read = () => lines.map((l) => {
    let p: any = null; try { p = parseLogLine(l); } catch { /* counted as null */ }
    return p?.timestamp ? iso(p.timestamp) : null;
  });
  const a = read(), b = read();
  const ingestStamped = new Set<number>();
  a.forEach((v, i) => { if (v !== b[i]) ingestStamped.add(i); });

  const utcRun: string[] = JSON.parse(execFileSync("npx", ["tsx", __file], {
    encoding: "utf8", maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, __COLLECTOR_TZ_PROBE: "", __COLLECTOR_CORPUS_DUMP: "1", TZ: "UTC" },
  }) || "[]");

  if (utcRun.length !== a.length) {
    ok(false, `5: the UTC comparison run returned ${utcRun.length} records, expected ${a.length}`);
  } else {
    let moved = 0;
    for (let i = 0; i < a.length; i++) {
      if (ingestStamped.has(i)) continue;
      if (a[i] !== utcRun[i]) moved++;
    }
    ok(moved <= REMAINING_CEILING,
      `5: records whose event time moves with the collector's timezone: ${moved} <= ${REMAINING_CEILING} ` +
      `(1440 -> 185 when extractTimestamp stopped calling new Date() on a zoneless stamp, ` +
      `-> 15 when 749 parser call sites were routed through vendorTime, ` +
      `-> 1 when the named-month shapes were added. The 1 is Microsoft DHCP's ` +
      `ambiguous 08/08/26 and is meant to stay.)`);
    if (moved < REMAINING_CEILING) {
      fails.push(`5: LOWER THE CEILING — only ${moved} records move, ceiling still ${REMAINING_CEILING}`);
      failed++;
    }
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the same line is the same instant, wherever it is parsed");

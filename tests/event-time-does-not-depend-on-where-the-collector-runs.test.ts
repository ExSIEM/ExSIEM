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
 *     before   1,440 records moved with the collector's timezone
 *     after      185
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
 * THE 185 THAT REMAIN ARE NOT FIXED. They are parsers that call `new Date()`
 * on a vendor-specific zoneless format themselves and never reach this helper:
 * Palo Alto `2026/07/02 10:15:42`, Office 365 `CreationTime`, FortiGate's split
 * `date=`/`time=`, Sysmon's XML SystemTime, CEF/LEEF `devTime`, nginx-error,
 * redis, shibboleth's comma-millis, and the Windows JSON `EventTime` shape.
 * Section 5 pins that number so it can only fall.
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

const { extractTimestamp, _zonelessWallClockUtc, _matchedTimestampUtc } =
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
  ok(!rolled.startsWith("2027-"),
    `3: …and the whole extractor does not roll it into 2027 (got ${rolled})`);
  for (const junk of ["", "no date here", "2026-08-10", 42 as any, null as any]) {
    ok(_zonelessWallClockUtc(junk) === null,
      `3: ${JSON.stringify(junk)} declines (got ${String(_zonelessWallClockUtc(junk))})`);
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
  const REMAINING_CEILING = 185;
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
      `(it was 1440 before extractTimestamp stopped calling new Date() on a zoneless stamp)`);
    if (moved < REMAINING_CEILING) {
      fails.push(`5: LOWER THE CEILING — only ${moved} records move, ceiling still ${REMAINING_CEILING}`);
      failed++;
    }
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the same line is the same instant, wherever it is parsed");

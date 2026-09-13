/**
 * An event's time is a property of the event, not of the machine that collected it.
 *
 * Parsers across three packs shared one copy-pasted idiom:
 *
 *     const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/)?.[0]
 *                ?? new Date().toISOString();
 *
 * The pattern has no zone in it, so `2026-07-20T15:00:00Z` was captured as
 * `2026-07-20T15:00:00` — and an ISO string carrying no zone is the LOCAL time
 * of whatever machine runs the collector. The same expression's fallback,
 * `new Date().toISOString()`, is UTC, so one expression produced two different
 * zone conventions depending on whether the line had a timestamp at all.
 *
 * The firewall family had its own version: SFOS splits the event across `date=`
 * and `time=` and states the zone in a THIRD field, `timezone="UTC"`, which the
 * parsers reading the first two never looked at. FortiOS spells the same thing
 * `tz=+0000`.
 *
 * What that cost: a Sophos drop logged at 14:22 UTC filed itself at 18:22 UTC on
 * a New York collector — four hours into the future, in a product whose whole
 * job is ordering events on a timeline. Every window-based correlation rule sees
 * a different window, and an analyst reading the timeline sees an event that has
 * not happened yet.
 *
 * Why it survived: the defect is completely invisible wherever the collector
 * runs in UTC, because local and UTC agree there — and this container does. The
 * corpus diff under TZ=UTC is ZERO records. The gate therefore has to move the
 * clock itself; a check that only ever ran in UTC could not fail.
 *
 * Usage: npx tsx tests/event-time-survives-the-collectors-timezone.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { parseLogLine } = await import("../server/logParsers");
const { _kvZoneSuffix } = await import("../server/parsers/common");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nevent time survives the collector's timezone\n");

// Node re-reads process.env.TZ for each Date operation, so the clock can be
// moved in-process. Verified before it is relied on: if this ever stops being
// true every assertion below would pass vacuously.
function underTZ<T>(tz: string, fn: () => T): T {
  const prev = process.env.TZ;
  process.env.TZ = tz;
  try { return fn(); } finally { process.env.TZ = prev; }
}
{
  const a = underTZ("UTC", () => new Date("2026-08-08T14:22:31").toISOString());
  const b = underTZ("America/New_York", () => new Date("2026-08-08T14:22:31").toISOString());
  ok(a !== b, `0: the harness can actually move the clock (UTC=${a} NY=${b}); ` +
    `if these are equal every check in this file is vacuous`);
}

const parseTs = (line: string): string | null => {
  try {
    const r: any = parseLogLine(line);
    return r?.timestamp instanceof Date ? r.timestamp.toISOString()
         : r?.timestamp != null ? new Date(r.timestamp).toISOString() : null;
  } catch { return null; }
};

// ── 1. Across the whole corpus: a stated zone is honoured ────────────────────
//
// Ground truth is read from the corpus rather than pinned as a list of parser
// names, so a parser added tomorrow is covered the day its sample lands.
{
  const dir = join(ROOT, "tests/fixtures/parser-corpus");
  const lines: string[] = [];
  for (const f of readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l === "string" && l.trim()) lines.push(l);
    }
  }

  // A line "states a zone" only if it is unambiguous: a Z/offset suffix on an
  // ISO time, or one of the two key=value zone fields the firewall family uses.
  const STATES_ZONE =
    /\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})|\btimezone="?(?:UTC|GMT)\b|\btz="?[+-]\d{4}/;

  // Some parsers legitimately stamp ingest time because the line carries no
  // event time at all. Those differ between ANY two runs, so they are found by
  // running the same code twice rather than by guessing which parsers they are —
  // otherwise they read as timezone failures and the real signal is buried. (In
  // the run that found this defect they were 892 of 3,211 records, and they hid
  // a genuine 12-record blast radius inside a 904-record diff.)
  const utcA = lines.map((l) => underTZ("UTC", () => parseTs(l)));
  const utcB = lines.map((l) => underTZ("UTC", () => parseTs(l)));
  const nyc = lines.map((l) => underTZ("America/New_York", () => parseTs(l)));
  const kol = lines.map((l) => underTZ("Asia/Kolkata", () => parseTs(l)));  // +05:30, catches half-hour bugs

  let probed = 0;
  const offenders = new Map<string, string>();
  for (let i = 0; i < lines.length; i++) {
    if (!STATES_ZONE.test(lines[i])) continue;
    if (utcA[i] == null) continue;
    if (utcA[i] !== utcB[i]) continue;            // nondeterministic: ingest-stamped
    probed++;
    for (const [tz, got] of [["America/New_York", nyc[i]], ["Asia/Kolkata", kol[i]]] as const) {
      if (got === utcA[i]) continue;
      const pu = String((() => { try { return (parseLogLine(lines[i]) as any)?.parserUsed; } catch { return "?"; } })());
      if (!offenders.has(pu)) offenders.set(pu, `${tz}: ${utcA[i]} -> ${got}  ${lines[i].slice(0, 110)}`);
    }
  }

  // Vacuity guard: a scan that probed nothing must fail, not pass quietly.
  ok(probed >= 400,
    `1: the scan actually ran (probed ${probed} corpus records whose line states a zone)`);
  ok(offenders.size === 0,
    `1: no parser lets the collector's timezone move a stated event time ` +
    `(${[...offenders.entries()].slice(0, 6).map(([k, v]) => `${k} — ${v}`).join(" | ")})`);
  console.log(`  zoned event times: ${probed} probed, ${offenders.size} parsers timezone-sensitive`);
}

// ── 2. The exact instants, for the shapes that were wrong ────────────────────
//
// The sweep above would still pass if a parser became consistently wrong in
// every zone. These pin the instant itself.
const INSTANTS: Array<[string, string, string]> = [
  ["aws-bedrock: leading Z",
   `2026-07-20T15:00:00Z aws-bedrock-gateway account_id=BDR-9981 user=analyst@corp.com model_id=anthropic.claude-3-sonnet input_tokens=1200 output_tokens=340 latency_ms=880 status=200`,
   "2026-07-20T15:00:00.000Z"],
  ["ibm-verify: leading Z",
   `2026-07-21T12:25:11Z verify-gw ibm-verify-proxy: user=ISV-user001@example.com tenant=example-tenant src_ip=10.3.4.5 event=login_success mfa_type=totp`,
   "2026-07-21T12:25:11.000Z"],
  ["mcafee ePO: a field literally named DetectedUTC",
   `<134>2026 Aug 24 09:05:00 epo01 EPOEvents: ThreatName="EICAR test file" ThreatType="Virus" ThreatSeverity="2" ThreatActionTaken="Deleted" SourceHostName="WKS-14" SourceIPV4="10.4.9.14" TargetUserName="CORP\\jdoe" AnalyzerName="Trellix Endpoint Security" DetectedUTC="2026-08-24T09:04:58Z"`,
   "2026-08-24T09:04:58.000Z"],
  ["nsx-t: RFC 5424 with a Z",
   `2023-07-28T14:32:11Z nsxmgr NSX 12345 FIREWALL [nsx@6876 comp="nsx-edge"] src=10.0.0.5 dst=10.0.0.9 protocol=TCP action=DROP`,
   "2023-07-28T14:32:11.000Z"],
  ["sophos-xg: the zone is its own field",
   `device="SFW" date=2026-08-08 time=14:22:31 timezone="UTC" device_name="XG310" device_id=X310000000000 log_id=010101600001 log_type="Firewall" log_component="Firewall Rule" log_subtype="Denied" status="Deny" src_ip=198.51.100.5 dst_ip=10.0.0.8 protocol="TCP"`,
   "2026-08-08T14:22:31.000Z"],
  ["fortiproxy: a numeric offset in tz=, which is NOT UTC",
   `date=2026-08-12 time=09:14:02 tz="-0700" devname="FortiProxy-01" devid="FPX1KFT000000000" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.20.30.40 dstip=93.184.216.34 action="accept" user="mrivera" service="HTTPS"`,
   "2026-08-12T16:14:02.000Z"],
];
for (const [what, line, want] of INSTANTS) {
  for (const tz of ["UTC", "America/New_York", "Asia/Kolkata"]) {
    const got = underTZ(tz, () => parseTs(line));
    ok(got === want, `2: ${what} — under TZ=${tz} expected ${want}, got ${JSON.stringify(got)}`);
  }
}

// ── 3. The zone field reader, directly ───────────────────────────────────────
{
  ok(_kvZoneSuffix(`device="SFW" date=2026-08-08 time=14:22:31 timezone="UTC"`) === "Z",
    `3: timezone="UTC" reads as Z`);
  ok(_kvZoneSuffix(`date=2026-08-12 time=09:14:02 tz="-0700" devname="FortiProxy-01"`) === "-07:00",
    `3: tz="-0700" reads as -07:00 (got ${JSON.stringify(_kvZoneSuffix(`tz="-0700"`))})`);
  ok(_kvZoneSuffix(`date=2026-08-12 time=09:14:02 tz=+0530`) === "+05:30",
    `3: an unquoted half-hour offset is read`);
  // An abbreviation naming more than one offset is deliberately NOT guessed:
  // IST is +05:30 in India and +02:00 in Israel. Returning "" keeps the caller's
  // existing behaviour instead of inventing a wrong instant that looks right.
  ok(_kvZoneSuffix(`date=2026-08-12 time=09:14:02 timezone="IST"`) === "",
    `3: an ambiguous abbreviation is left alone rather than guessed`);
  ok(_kvZoneSuffix(`srcip=10.0.0.1 action=accept`) === "",
    `3: a line stating no zone yields no suffix`);
  // Guard the offset pattern against swallowing a longer number.
  ok(_kvZoneSuffix(`tz=+12345678`) === "",
    `3: a longer digit run is not mistaken for an offset`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ an event's time belongs to the event, not to the collector");

/**
 * An event stamped with INGEST time is not merely imprecise — it is unusable.
 *
 * Every time-windowed rule ("5 failures in 60 seconds"), every ordering in the
 * investigation timeline, and every retro-hunt over a date range reads
 * `NormalizedLog.timestamp`. When a parser silently falls back to `new Date()`
 * the record still looks perfect: it has a plausible, recent, well-formed time.
 * It is simply the wrong one, and nothing downstream can tell.
 *
 * These were found by a general invariant sweep over the whole corpus rather
 * than by reading parsers: run every line through `parseLogLine`, and flag any
 * result whose timestamp lands within five seconds of the wall clock while the
 * raw record demonstrably carried a time of its own. That check does not know
 * or care what any vendor's schema looks like, which is exactly why it found
 * cases no gate-shaped fixture ever would.
 *
 * Two root causes, one shared and one per-vendor:
 *
 *   • `extractTimestamp` had no branch for `Mon DD YYYY HH:MM:SS` — RFC3164
 *     WITH the year. Cisco ASA emits this whenever `logging timestamp` is
 *     configured, which it usually is, and ESET Endpoint does too. It also
 *     anchored the yearless RFC3164 branch to `^`, so a PRI prefix
 *     (`<133>Jun 30 …`) defeated it. And Fortinet splits the halves across
 *     `date=` and `time=`, which no single-token pattern can see.
 *
 *   • Three parsers each had a different version of "the vendor's own time
 *     field, in a unit or shape nobody handled": Tracee in NANOSECONDS,
 *     Akamai as a STRING of epoch seconds (which `new Date(str)` reads as a
 *     date-string and rejects), Salesforce in the compact `yyyyMMddHHmmss.SSS`
 *     form. One shared coercion now disambiguates numeric epochs by MAGNITUDE
 *     rather than trusting the vendor.
 *
 * Run:  npx tsx tests/event-time-fidelity.test.ts
 *
 * Stump Industries, LLC
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));

async function main() {
  const { parseLogLine } = await import("../server/logParsers.ts");
  const iso = (p: any) =>
    p?.timestamp instanceof Date ? p.timestamp.toISOString() : new Date(p?.timestamp).toISOString();

  console.log("\n=== the time in the record is the time on the event ===");
  const CASES: Array<{ name: string; line: string; want: string; why: string }> = [
    {
      name: "cisco-asa",
      line: "Jul 02 2026 10:15:42 asa-fw : %ASA-6-302013: Built inbound TCP connection 148293 "
        + "for outside:198.51.100.30/49233 to inside:10.10.1.50/443",
      want: "2026-07-02T10:15:42.000Z",
      why: "Cisco ASA with `logging timestamp` emits RFC3164 WITH the year, which matched neither the ISO branch nor the yearless one and carries no epoch digits — so one of the highest-volume sources any SIEM carries had every event stamped at ingest, destroying ordering on a firewall feed",
    },
    {
      name: "eset",
      line: '<133>Jun 30 2026 15:22:10 ESET-EP-03 ESET: event_type="Threat_Event" hostname="ESET-EP-03" '
        + 'ipv4="10.14.2.88" threat_name="Win32/Kryptik.HXYZ" action_taken="cleaned by deleting"',
      want: "2026-06-30T15:22:10.000Z",
      why: "the same shape behind a PRI prefix — the yearless branch was anchored to ^, so `<133>` alone was enough to defeat it",
    },
    {
      name: "fortinet",
      line: 'date=2026-07-02 time=14:23:11 device_id=FV-1KD3R16800012 type=attack severity_level=High '
        + 'proto=tcp action=Alert_Deny src=203.0.113.44 src_port=51022 dst=10.0.0.80 dst_port=443',
      want: "2026-07-02T14:23:11.000Z",
      why: "Fortinet splits the two halves across separate KV fields, which no single-token pattern can see — FortiGate, FortiWeb and FortiAnalyzer all emit this",
    },
    {
      name: "salesforce",
      line: '{"EVENT_TYPE":"Login","TIMESTAMP":"20260630180000.000","ORGANIZATION_ID":"00D0",'
        + '"USER_ID":"005xyz","SESSION_KEY":"s1","USER_NAME":"jsmith@example.com",'
        + '"LOGIN_STATUS":"LOGIN_NO_ERROR","CLIENT_IP":"203.0.113.140"}',
      want: "2026-06-30T18:00:00.000Z",
      why: "an EventLogFile export carries either TIMESTAMP_DERIVED (ISO) or the compact TIMESTAMP, and only the first was read",
    },
    {
      name: "tracee",
      line: '{"timestamp": 1754216400000000000, "processId": 4242, "hostName": "node-1", '
        + '"processName": "curl", "containerId": "c1", "containerName": "api", "eventId": "257", '
        + '"eventName": "security_file_open", "argsNum": 4, "returnValue": 0}',
      want: "2025-08-03T10:20:00.000Z",
      why: "Tracee stamps in NANOSECONDS; passing that through raw put every syscall event around the year 57,000, which sorts after everything else forever",
    },
    {
      name: "akamai",
      line: '{"type":"akamai_siem","attackData":{"clientIP":"203.0.113.66","ruleActions":"deny",'
        + '"ruleMessages":"SQL Injection Attack"},"httpMessage":{"start":"1751465000","method":"POST",'
        + '"host":"www.example.com","path":"/login","status":"403","port":"443"}}',
      want: "2025-07-02T14:03:20.000Z",
      why: "Akamai sends epoch seconds as a STRING, and `new Date(\"1751465000\")` parses that as a date-string and returns Invalid Date — so a Kona WAF block carried no usable time at all",
    },
  ];
  for (const c of CASES) {
    let p: any = null;
    try { p = (parseLogLine as any)(c.line); } catch { /* fall through */ }
    if (!p) { ok(false, `${c.name} still parses`); continue; }
    ok(iso(p) === c.want, `${c.name}: ${c.why}  [got ${iso(p)}]`);
  }

  console.log("\n=== numeric epochs are read by MAGNITUDE, not by trusting the vendor ===");
  {
    // The same instant in four units. Each must land on the same second.
    const want = "2025-08-03T10:20:00.000Z";
    const units: Array<[string, number]> = [
      ["seconds", 1754216400], ["milliseconds", 1754216400000],
      ["microseconds", 1754216400000000], ["nanoseconds", 1754216400000000000],
    ];
    for (const [unit, v] of units) {
      const p: any = (parseLogLine as any)(JSON.stringify({
        timestamp: v, processId: 4242, hostName: "node-1", processName: "curl",
        eventId: "257", eventName: "security_file_open", argsNum: 4, returnValue: 0,
      }));
      ok(p && iso(p) === want,
        `an epoch in ${unit} resolves to the same instant — 10, 13, 16 and 19 digits are disambiguated by length rather than by a per-vendor guess  [got ${p ? iso(p) : "unparsed"}]`);
    }
  }

  console.log("\n=== a value that is not a time does not become one ===");
  {
    // A small integer is an id, not an epoch. Note this is belt-and-braces:
    // parseLogLine already clamps anything more than 50 years in the past, so
    // a 1970 date would be caught there too. The coercion helper declines it
    // FIRST, which is the better place — declining returns undefined and lets
    // the caller's own fallback run, rather than manufacturing a bogus Date and
    // relying on a downstream guard to notice.
    const p: any = (parseLogLine as any)(JSON.stringify({
      timestamp: 257, processId: 4242, hostName: "node-1", processName: "curl",
      eventId: "257", eventName: "security_file_open", argsNum: 4, returnValue: 0,
    }));
    const y = p ? new Date(iso(p)).getUTCFullYear() : 0;
    ok(p && y >= 2000,
      `a two-digit "timestamp" never becomes the event time  [year ${y}]`);
  }

  console.log("\n=== a date inside a MESSAGE is not the event time ===");
  {
    // Both halves matter. With a real header present the header must win …
    const withHeader: any = (parseLogLine as any)(
      "Jul 02 2026 10:15:42 asa-fw : %ASA-6-302013: Built connection; policy last edited Jan 01 1999 00:00:00");
    ok(iso(withHeader) === "2026-07-02T10:15:42.000Z",
      "the header wins over a date written later in the line");

    // … and with NO header, prose must not supply one. This is the case the
    // 48-character bound actually exists for: 1999 sits comfortably inside
    // parseLogLine's 50-year clamp, so nothing downstream would catch it and
    // the event would simply be backdated by 27 years.
    const noHeader: any = (parseLogLine as any)(
      "%ASA-6-302013: Built inbound TCP connection 148293 for outside:198.51.100.30/49233 "
      + "to inside:10.10.1.50/443, policy last edited Jan 01 1999 00:00:00");
    const y = new Date(iso(noHeader)).getUTCFullYear();
    ok(y !== 1999,
      `a date quoted in prose does not become the event time when the line has no header — the branch is confined to the first 48 characters, and 1999 would clear the 50-year clamp unnoticed  [year ${y}]`);
  }

  console.log("\n=== corpus-wide: no parser silently falls back to the wall clock ===");
  {
    const dir = join(here, "fixtures", "parser-corpus");
    const lines: Array<{ label: string; line: string }> = [];
    for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
      let entries: any[];
      try { entries = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
      if (!Array.isArray(entries)) continue;
      for (const e of entries) if (e?.line) lines.push({ label: e.label ?? "?", line: e.line });
    }
    // A record "carries a time" only if a timestamp-shaped VALUE is present.
    // Testing for the word "time" alone reports "real-time" and "Response time
    // degradation" — the first version of this sweep did exactly that, and two
    // of its seven findings were its own false positives.
    const carriesTime = (l: string) =>
      /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(l)
      || /"(?:TIMESTAMP|timestamp|time|start|ts|eventTime|_time)"\s*:\s*"?\d{9,}/i.test(l)
      || /\b(?:date|time)\s*=\s*[\d"]/i.test(l)
      || /\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\b/.test(l);
    const now = Date.now();
    const offenders: string[] = [];
    for (const { label, line } of lines) {
      let p: any; try { p = (parseLogLine as any)(line); } catch { continue; }
      if (!p || !carriesTime(line)) continue;
      const t = p.timestamp instanceof Date ? p.timestamp.getTime() : Date.parse(String(p.timestamp));
      if (Number.isFinite(t) && Math.abs(t - now) < 5000) offenders.push(`${p.parserUsed} (${label})`);
    }
    ok(offenders.length === 0,
      `every corpus line that carries a time yields that time, not the wall clock (${lines.length} lines checked)`
      + (offenders.length ? ` — ${[...new Set(offenders)].slice(0, 8).join(", ")}` : ""));
  }

  console.log(`\nevent-time-fidelity: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("Event times come from the events.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });

/**
 * Round 277 — per-source config enforcement + multi-line joining + header-CSV.
 *
 *   1. sourceConfigCache: exact-IP and CIDR device matching, config clamping
 *   2. per-source RFC3164 timezone override (parserConfig.timezoneOffsetMinutes)
 *   3. agent multi-line joiner: stack traces fold into one event, custom start
 *      pattern, flush semantics, bounds
 *   4. parseLogFile header-CSV binding: header row's column names map every
 *      data row; non-CSV and positional-CSV files are untouched
 *
 * Run: npx tsx tests/source-config-and-multiline.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://postgres@127.0.0.1:5433/exsiem_test_unused";
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { createRequire } from "module";
import { _parseRfc3164Utc, parseLogFile, parseLogLine } from "../server/logParsers";

const require2 = createRequire(import.meta.url);
let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅ " + m); } else { failed++; console.log("  ❌ " + m); } };
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

async function main() {
  console.log("\n── 1. Source-config cache: IP + CIDR matching, clamping ──");
  {
    const { _setSourceConfigsForTest, lookupSourceConfig } = await import("../server/sourceConfigCache");
    _setSourceConfigsForTest([
      { id: "s1", tenantId: "t1", name: "edge-fw", sourceIp: "10.1.1.1", parserType: "cef",
        parserConfig: { timezoneOffsetMinutes: -420, multiline: { enabled: true, maxLines: 9999, flushMs: 5 } },
        maxEventsPerSecond: 500, burstLimit: 800 },
      { id: "s2", tenantId: "t1", name: "branch-net", sourceIp: "192.168.50.0/24", parserType: "syslog_rfc3164",
        parserConfig: {}, maxEventsPerSecond: 1000, burstLimit: 5000 },
    ]);
    const exact = lookupSourceConfig("10.1.1.1")!;
    ok(exact?.name === "edge-fw" && exact.parserType === "cef", "exact device IP resolves its Log Sources row");
    ok(exact.tzOffsetMinutes === -420, "per-source timezone offset read from parserConfig");
    ok(exact.multiline?.enabled === true && exact.multiline.maxLines === 500 && exact.multiline.flushMs === 100,
      "multiline bounds clamped (maxLines 9999→500, flushMs 5→100)");
    ok(exact.maxEventsPerSecond === 500 && exact.burstLimit === 800, "per-source rate ceiling carried");
    const cidr = lookupSourceConfig("192.168.50.77")!;
    ok(cidr?.name === "branch-net", "CIDR /24 matches a device inside the range");
    ok(lookupSourceConfig("192.168.51.1") === undefined, "IP outside the CIDR resolves nothing (fail-open)");
    ok(lookupSourceConfig("8.8.8.8") === undefined, "unconfigured device has no overrides");
  }

  console.log("\n── 2. Per-source RFC3164 timezone override ──");
  {
    // The most recent 21 July: before that day comes round, the parser reads
    // a yearless "Jul 21" as last year's (this check failed 1 Jan – 20 Jul).
    const thisYear = new Date().getUTCFullYear();
    const year = Date.UTC(thisYear, 6, 21) - Date.now() > 24 * 3600 * 1000 ? thisYear - 1 : thisYear;
    const utc = _parseRfc3164Utc("Jul 21 14:30:00");
    const pacific = _parseRfc3164Utc("Jul 21 14:30:00", -420);
    ok(utc?.toISOString() === `${year}-07-21T14:30:00.000Z`, "no override → UTC default");
    ok(pacific?.toISOString() === `${year}-07-21T21:30:00.000Z`, "-420 per-source override → device-local +7h");
    const bogus = _parseRfc3164Utc("Jul 21 14:30:00", 99_999);
    ok(bogus?.toISOString() === `${year}-07-21T14:30:00.000Z`, "out-of-range override ignored (falls back to default)");
  }

  console.log("\n── 3. Agent multi-line joiner ──");
  {
    const { createMultilineJoiner } = require2("../agent/exsiem-multiline.js");
    const events: string[] = [];
    const j = createMultilineJoiner((e: string) => events.push(e), null, { flushMs: 40 });
    j.push("2026-07-21T14:00:00Z ERROR Unhandled exception in worker");
    j.push("java.lang.NullPointerException: boom");
    j.push("    at com.acme.Worker.run(Worker.java:42)");
    j.push("    at java.base/java.lang.Thread.run(Thread.java:833)");
    j.push("Caused by: java.lang.IllegalStateException");
    j.push("2026-07-21T14:00:01Z INFO next event");
    ok(events.length === 1, "stack trace folded — first event emitted when the next event starts");
    ok(events[0].split("\n").length === 5 && events[0].includes("Worker.java:42"), "joined event carries all 5 lines");
    await sleep(80);
    ok(events.length === 2 && events[1].startsWith("2026-07-21T14:00:01Z"), "trailing event flushed by timer (never stranded)");

    // Custom start pattern
    const ev2: string[] = [];
    const j2 = createMultilineJoiner((e: string) => ev2.push(e), "^EVENT:", { flushMs: 40 });
    j2.push("EVENT: one"); j2.push("detail a"); j2.push("EVENT: two");
    ok(ev2.length === 1 && ev2[0] === "EVENT: one\ndetail a", "custom start pattern honored");
    j2.flush();
    ok(ev2.length === 2 && ev2[1] === "EVENT: two", "explicit flush completes the open event");

    // Bounds: maxLines force-completes
    const ev3: string[] = [];
    const j3 = createMultilineJoiner((e: string) => ev3.push(e), "^START", { flushMs: 1000, maxLines: 3 });
    j3.push("START big"); j3.push("c1"); j3.push("c2"); j3.push("c3"); j3.push("c4");
    ok(ev3.length >= 1 && ev3[0].split("\n").length === 3, "maxLines bound force-completes the event");

    // Continuation with no open event passes through
    const ev4: string[] = [];
    const j4 = createMultilineJoiner((e: string) => ev4.push(e), null, { flushMs: 40 });
    j4.push("    orphan continuation line");
    ok(ev4.length === 1, "continuation with no open event emits as-is (stream started mid-event)");
  }

  console.log("\n── 4. Header-CSV context in parseLogFile ──");
  {
    const csv = [
      "timestamp,src_ip,dst_ip,username,action,port,message",
      "2026-07-21T10:00:00Z,10.0.0.5,8.8.8.8,alice,deny,443,blocked outbound",
      "2026-07-21T10:00:01Z,10.0.0.6,1.1.1.1,bob,allow,53,dns lookup",
    ].join("\n");
    const rows = parseLogFile(csv);
    ok(rows.length === 2, "header row consumed as schema, not parsed as an event");
    ok(rows[0].parserUsed === "csv-header", "data rows bound to the header (parserUsed=csv-header)");
    ok(rows[0].sourceIp === "10.0.0.5" && rows[0].destinationIp === "8.8.8.8", "column names mapped to canonical fields");
    ok(rows[0].user === "alice" && rows[0].action === "deny" && rows[0].port === 443, "user/action/port bound by header");
    ok(rows[0].category === "firewall", "deny action classifies as firewall");
    ok((rows[0].timestamp as Date).toISOString() === "2026-07-21T10:00:00.000Z", "timestamp column parsed");
    ok(rows[1].user === "bob" && rows[1].sourceIp === "10.0.0.6", "second row bound independently");

    // Non-CSV content untouched
    const fortinet = 'date=2026-07-21 time=14:01:02 devname="FGT-EDGE" logid="0000000013" type="traffic" level="notice" srcip=10.1.1.50 dstip=8.8.8.8 dstport=443 action="deny" policyid=42';
    const plain = parseLogFile(fortinet + "\n" + fortinet);
    ok(plain.length === 2 && plain[0].parserUsed === "fortinet-fortigate", "non-CSV files keep normal per-line dispatch");

    // Positional (headerless) vendor CSV must NOT false-positive as a header
    const pa = "1,2026/07/21 14:01:02,001901000000,TRAFFIC,end,2049,2026/07/21 14:01:02,10.1.1.1,8.8.8.8,0.0.0.0,0.0.0.0";
    const paRows = parseLogFile(pa + "\n" + pa);
    ok(paRows.length === 2 && paRows[0].parserUsed !== "csv-header", "positional vendor CSV rows are not mistaken for a header");

    // The synonym lookup answers OWN keys only. A plain-object lookup answered
    // `constructor` and `__proto__` with a prototype member, which counted as
    // two "known fields" and let a data row of member names pass for a header.
    const { _detectCsvHeader } = await import("../server/parsers/csvHeaderRows");
    ok(_detectCsvHeader("constructor,__proto__,ok", "1,2,3") === null, "prototype member names are not known fields, so this line is not a header");
    ok(_detectCsvHeader("time,src_ip,ok", "1,2,3") !== null, "…while two real synonyms still make one (control)");
    const protoRows = parseLogFile(["constructor,__proto__,ok", "1,2,3", "4,5,6"].join("\n"));
    ok(protoRows.length === 3 && protoRows.every((r) => r.parserUsed !== "csv-header"), "…and through parseLogFile all three lines parse as lines");
  }

  console.log("\n═══════════════════════════════════════════");
  console.log(`  source-config-and-multiline: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════");
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });

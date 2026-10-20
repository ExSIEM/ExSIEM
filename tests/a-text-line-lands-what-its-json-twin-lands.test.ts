/** ExSIEM — release regression test. */
/**
 * A text line lands what its JSON twin lands.
 *
 * The 2026-10-14 ledger (docs/EXNORM.md) recorded that the JSON spellings of
 * Zeek's conn fields, Sysmon 3's SourcePort, a 4624's IpPort and a PAN-OS
 * record's source port, byte counters and rule all land in the document —
 * and that the TEXT parsers for the same products emitted none of them, so
 * `where source.port = …` or `destination.bytes > …` held on one shape of the
 * same event and not the other. Worse, the one port the Windows text parser
 * did emit, IpPort, is the CLIENT's port and the normalizer filed every
 * parser's port as destination.port.
 *
 * Now a parser that knows which end its port is says so (NormalizedLog.portIs,
 * read by normalizeParsedLine), the Windows logon parsers say "source", and
 * the Zeek, Sysmon and Palo Alto text parsers emit the fields under ExNorm
 * ingest spellings. Each case below runs the real parser chain and the real
 * normalizer on a text line and reads the document back.
 *
 * Run: npx tsx tests/a-text-line-lands-what-its-json-twin-lands.test.ts   (no database)
 */
process.env.DATABASE_URL ??= "postgresql://test:test@localhost:5432/test";
process.env.SESSION_SECRET ??= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
import { readFileSync } from "node:fs";
import { join } from "node:path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
}

async function main(): Promise<void> {
  const { parseLogLine } = await import("../server/logParsers");
  const { normalizeParsedLine } = await import("../server/logNormalizer");
  const land = (line: string) => {
    const parsed: any = parseLogLine(line, "10.0.0.1");
    const np: any = normalizeParsedLine(parsed, line) ?? {};
    return { parsed, np };
  };

  console.log("\n── Zeek conn.log (TSV): source port, both byte counters, duration ──");
  {
    const line = ["conn", "1700000000.123456", "CxyzAb1", "10.0.0.5", "51515", "203.0.113.9", "443", "tcp", "ssl", "12.5", "2048", "8192", "SF", "F", "F", "0", "ShADadFf", "10", "2600", "12", "8800", "-"].join("\t");
    const { parsed, np } = land(line);
    ok(parsed?.parserUsed === "zeek-conn", `the Zeek parser took the line  [${parsed?.parserUsed}]`);
    ok(np.source?.port === 51515 && np.destination?.port === 443, `source.port 51515 / destination.port 443  [${np.source?.port} / ${np.destination?.port}]`);
    ok(np.source?.bytes === 2048 && np.destination?.bytes === 8192, `source.bytes 2048 / destination.bytes 8192  [${np.source?.bytes} / ${np.destination?.bytes}]`);
    ok(np.event?.duration === 12.5, `event.duration 12.5  [${np.event?.duration}]`);
    ok(parsed?.port === 443, "the typed port column is still the destination port");
    const dash = land(["conn", "1700000000.5", "Cq1", "10.0.0.5", "40000", "203.0.113.9", "53", "udp", "dns", "-", "-", "-", "S0", "F", "F", "0", "D", "1", "60", "0", "0", "-"].join("\t")).np;
    ok(dash.source?.port === 40000 && dash.source?.bytes === undefined && dash.event?.duration === undefined, "Zeek's `-` is no value: no bytes, no duration, the port still lands");
    const dns = land(["dns", "1700000000.7", "Cd1", "10.0.0.5", "40001", "10.0.0.2", "53", "udp", "4521", "0.001", "example.test", "1", "C_INTERNET", "1", "A"].join("\t")).np;
    ok(dns.source?.port === 40001 && dns.source?.bytes === undefined, "a dns.log line lands its source port and reads no byte counters (those columns are not bytes there)");
  }

  console.log("\n── Sysmon event 3 (XML): SourcePort and DestinationHostname ──");
  {
    const line = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>3</EventID><Computer>SRV-SYSMON-04</Computer></System><EventData><Data Name='UtcTime'>2026-06-30 13:12:44.500</Data><Data Name='ProcessId'>4120</Data><Data Name='Image'>C:\\Windows\\System32\\powershell.exe</Data><Data Name='User'>CORP\\svc_task</Data><Data Name='Protocol'>tcp</Data><Data Name='SourceIp'>10.0.0.5</Data><Data Name='SourcePort'>51515</Data><Data Name='DestinationIp'>203.0.113.9</Data><Data Name='DestinationPort'>4444</Data><Data Name='DestinationHostname'>Evil.Example</Data></EventData></Event>`;
    const { parsed, np } = land(line);
    ok(/sysmon/i.test(parsed?.parserUsed ?? ""), `a Sysmon parser took the line  [${parsed?.parserUsed}]`);
    ok(np.source?.port === 51515, `source.port 51515  [${np.source?.port}]`);
    ok(np.destination?.port === 4444, `destination.port 4444  [${np.destination?.port}]`);
    ok(np.destination?.domain === "evil.example", `destination.domain is the peer's name, folded  [${np.destination?.domain}]`);
    ok(np.process?.name === "powershell.exe", "…and the process fields the line always landed are untouched");
  }

  console.log("\n── Windows 4624 (text): IpPort is the SOURCE port, and only that ──");
  {
    const line = "EventID=4624 Computer=WS01 TimeCreated=2026-08-12T09:15:44Z TargetUserName=jdoe TargetDomainName=CORP SubjectUserName=WS01$ LogonType=3 IpAddress=10.0.0.5 IpPort=51515";
    const { parsed, np } = land(line);
    ok(parsed?.parserUsed === "windows" || /windows/i.test(parsed?.parserUsed ?? ""), `the Windows parser took the line  [${parsed?.parserUsed}]`);
    ok(parsed?.port === 51515 && parsed?.portIs === "source", `the parser emits the port AND says it is the source's  [port ${parsed?.port}, portIs ${parsed?.portIs}]`);
    ok(np.source?.port === 51515, `source.port 51515  [${np.source?.port}]`);
    ok(np.destination?.port === undefined, `destination.port is NOT set (it was 51515, a port nothing listened on)  [${np.destination?.port}]`);
    ok(np.source?.ip === "10.0.0.5", "source.ip still lands beside it");
    const zero = land("EventID=4624 Computer=WS01 TimeCreated=2026-08-12T09:15:44Z TargetUserName=svc LogonType=5 IpAddress=- IpPort=0");
    ok(zero.parsed?.port === undefined && zero.parsed?.portIs === undefined && zero.np.source?.port === undefined, "IpPort=0 (no network source) is no port and no side");
  }

  console.log("\n── PAN-OS TRAFFIC and THREAT (CSV): rule, source port, bytes, elapsed ──");
  {
    const traffic = "PANORAMA-01 1,2026/07/22 10:38:01,001801011111,TRAFFIC,end,2561,2026/07/22 10:38:01,10.0.5.20,203.0.113.88,10.0.5.20,203.0.113.88,AllowWeb,jdoe,,web-browsing,vsys1,trust,untrust,ethernet1/2,ethernet1/1,default,2026/07/22 10:38:01,12345,1,51515,443,0,0,0x0,tcp,allow,98304,65536,32768,120,2026/07/22 10:36:01,120,any,0,0,0x0,0,,";
    const t = land(traffic);
    ok(t.parsed?.parserUsed === "paloalto", `the Palo Alto parser took the TRAFFIC line  [${t.parsed?.parserUsed}]`);
    ok(t.np.rule?.name === "AllowWeb", `rule.name AllowWeb  [${t.np.rule?.name}]`);
    ok(t.np.source?.port === 51515 && t.np.destination?.port === 443, `source.port 51515 / destination.port 443  [${t.np.source?.port} / ${t.np.destination?.port}]`);
    ok(t.np.network?.bytes === 98304 && t.np.source?.bytes === 65536 && t.np.destination?.bytes === 32768, `network.bytes 98304, source.bytes 65536, destination.bytes 32768  [${t.np.network?.bytes} / ${t.np.source?.bytes} / ${t.np.destination?.bytes}]`);
    ok(t.np.event?.duration === 120, `event.duration 120 (elapsed)  [${t.np.event?.duration}]`);
    ok(t.parsed?.port === 443, "the typed port column is still the destination port");
    const threat = "PANORAMA-02 1,2026/07/22 10:39:11,001801011112,THREAT,vulnerability,2562,2026/07/22 10:39:11,198.51.100.7,10.0.5.30,198.51.100.7,10.0.5.30,BlockThreat,,,web-browsing,vsys1,untrust,trust,ethernet1/1,ethernet1/2,default,2026/07/22 10:39:11,12346,1,40000,80,0,0,0x0,tcp,drop,\"/index.action\",Apache Struts OGNL Injection(12345),any,critical,client-to-server,0,0x0,,";
    const th = land(threat);
    ok(th.np.rule?.name === "BlockThreat" && th.np.source?.port === 40000 && th.np.destination?.port === 80, `THREAT: rule.name BlockThreat, source.port 40000, destination.port 80  [${th.np.rule?.name} / ${th.np.source?.port} / ${th.np.destination?.port}]`);
    ok(th.np.network?.bytes === undefined && th.np.source?.bytes === undefined, "THREAT: column 31 is `misc`, not bytes — no byte counter is invented");
  }

  console.log("\n── the mechanism, pinned ──");
  const norm = readFileSync(join(process.cwd(), "server/logNormalizer.ts"), "utf8");
  ok(/flat\[parsed\.portIs === "source" \? "src_port" : "dst_port"\] = parsed\.port;/.test(norm), "normalizeParsedLine files a parser's port on the side the parser names, destination by default");
  ok(/portIs\?: "source" \| "destination";/.test(readFileSync(join(process.cwd(), "server/parsers/common.ts"), "utf8")), "NormalizedLog declares portIs");
  ok(readFileSync(join(process.cwd(), ".github/workflows/ci.yml"), "utf8").includes("tests/a-text-line-lands-what-its-json-twin-lands.test.ts"), "wired into ci.yml");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  A text line lands what its JSON twin lands: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { for (const f of fails) console.log("  - " + f); process.exit(1); }
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });

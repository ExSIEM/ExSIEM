/** ExSIEM — release regression test. */
/**
 * A connection is a five-tuple and the house stored four of it.
 *
 * The flat parser result carries ONE port column and it is the destination —
 * pack01-cef records that choice outright ("`spt`/`sourcePort` is deliberately
 * still absent: the schema carries ONE port and it is the destination") — so a
 * parser that reads the source port has nowhere to put it and drops it.
 *
 * The STORED schema has both. `source.port` is a first-class ExNorm field
 * (`src_port`, integer, network_traffic) with a full ingest list that already
 * names every spelling vendors use. Measured over the 3,255-line corpus:
 *
 *     61 records NAME a source port in their own line, across 23 parsers
 *      9 records reached storage with source.port populated
 *    253 records reached storage with destination.port populated
 *
 * The nine are the ones whose parser happens to emit `fields.sourcePort`, which
 * the normalizer's field passthrough already routes to the column for free. So
 * the column worked and nobody filled it: the ephemeral port that says which
 * process owned a connection, and the half of a NAT pivot that says which
 * inside host a translation belonged to, were searchable only as raw text.
 *
 * One record was worse than empty. Route53 Resolver names `srcport` and no
 * destination port at all — the resolver IS the destination — and the parser
 * wrote that source port into the destination column. The stored event claimed
 * a DNS query to port 52341, which never happened: a filter for
 * `destination.port = 53` missed the record, and a filter for an ephemeral
 * destination port matched a destination that does not exist.
 *
 * This gate reads the corpus rather than a copy of it: for every record, the
 * source port the LINE names is compared against the column, both ways.
 *
 * Usage: npx tsx tests/both-ends-of-a-connection-reach-their-own-column.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine } = await import("../server/logNormalizer");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nboth ends of a connection reach their own column\n");

// The probe is written INDEPENDENTLY of _RAW_SOURCE_PORT: a gate that imports
// the regex it is checking only proves the regex equals itself. These are the
// spellings the ExNorm ingest list for `source.port` declares, read off that
// list, plus iptables' uppercase form.
const SRC_PORT_PROBE =
  /(?:^|[\s\t,{"])(?:spt|SPT|src_port|srcport|srcPort|SrcPort|source_port|sourcePort|SourcePort|s_port|sport|client_port|port_src)"?\s*[=:]\s*"?(\d{1,5})\b/g;
const DST_PORT_PROBE =
  /(?:^|[\s,{"])(?:dpt|DPT|dst_port|dstport|destination_port|destinationPort|dest_port|destport|d_port|dport|server_port|port)"?\s*[=:]\s*"?(\d{1,5})\b/;

type Rec = { file: string; line: string; p: any; np: any };
const records: Rec[] = [];
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let p: any;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      let np: any;
      try { np = normalizeParsedLine(p, undefined, line); } catch { np = undefined; }
      records.push({ file: f, line, p, np });
    }
  }
}
ok(records.length > 3000, `0: the corpus parsed (${records.length} records)`);

// ── 1. A source port the record names reaches the source-port column ───────
{
  let named = 0, reached = 0;
  const missing: string[] = [];
  for (const r of records) {
    const raw = String(r.p.rawLine ?? r.line);
    SRC_PORT_PROBE.lastIndex = 0;
    const m = SRC_PORT_PROBE.exec(raw);
    if (!m) continue;
    const want = parseInt(m[1], 10);
    if (want < 1 || want > 65535) continue; // safePort refuses these; see section 3
    named++;
    if (r.np?.source?.port === want) reached++;
    else if (missing.length < 8) missing.push(`${r.p.parserUsed}: line says ${want}, column has ${JSON.stringify(r.np?.source?.port)}`);
  }
  ok(named >= 60, `1: ${named} corpus records name a source port`);
  ok(reached === named, `1: every one of them reaches source.port (${reached} of ${named})\n      ${missing.join("\n      ")}`);
}

// ── 2. …and the column is populated across the corpus, not on nine records ─
//
// A floor, not a pin: a new parser or fixture that names a source port should
// push this UP. It may only be raised, for the reason the parser-universe
// ratchets exist — a number that can fall is not protection.
{
  const withSrc = records.filter((r) => typeof r.np?.source?.port === "number").length;
  const withDst = records.filter((r) => typeof r.np?.destination?.port === "number").length;
  ok(withSrc >= 85, `2: source.port populated on ${withSrc} records (floor 85, was 9)`);
  // 249, not the 250 this was first set at: three Windows records — two 4624
  // logons and a 4771 Kerberos pre-authentication failure — stored the logon's
  // IpPort, the CLIENT's port, as destination.port, a connection to an
  // ephemeral port that never happened. 2f561b9 ("a parser says which end its
  // port is") files it as source.port — the correction section 5 makes for
  // Route53 — and the count fell by exactly those three, from 252. The floor is
  // the corrected count; 2b pins that those records are source ports, so it is
  // never lowered again for a destination port that was really lost.
  ok(withDst >= 249, `2: destination.port still populated on ${withDst} records (floor 249)`);
}

// ── 2b. A Windows logon's IpPort is the source port, never the destination ─
{
  const ipPortOf = (line: string) => Number(line.match(/<Data\s+Name=["']IpPort["']>(\d+)<\/Data>/i)?.[1] ?? line.match(/\bIpPort[=:\s]+(\d+)/i)?.[1] ?? 0);
  const logons = records.filter((r) => r.p?.parserUsed === "windows" && ipPortOf(r.line) > 0);
  const wrong = logons.filter((r) => r.np?.source?.port !== ipPortOf(r.line) || r.np?.destination?.port === ipPortOf(r.line));
  ok(logons.length >= 3 && wrong.length === 0,
    `2b: a Windows logon's IpPort (the client's port) is source.port and never destination.port (${logons.length} records, ${wrong.length} wrong${wrong.length ? `: ${wrong.slice(0, 3).map((r) => `${r.file} src=${r.np?.source?.port} dst=${r.np?.destination?.port}`).join("; ")}` : ""})`);
}

// ── 3. The guard is the one the destination column uses ────────────────────
//
// safePort refuses 0 (reserved, written by exporters for a flow with no port),
// anything above 65535, and anything non-numeric. A source port must not get a
// weaker guard than the destination port it sits beside.
{
  const probe = (ext: string) =>
    parseLogLine(`2026-07-02T14:23:11Z fw-edge-01 kernel: IN=eth0 OUT=eth1 SRC=10.0.0.5 DST=8.8.8.8 PROTO=TCP ${ext} DPT=443`);
  for (const bad of ["SPT=0", "SPT=99999", "SPT=70000"]) {
    const p: any = probe(bad);
    ok(p?.fields?.sourcePort === undefined, `3: ${bad} is not a port (got ${JSON.stringify(p?.fields?.sourcePort)})`);
  }
  const good: any = probe("SPT=51844");
  ok(good?.fields?.sourcePort === 51844, `3: SPT=51844 is (got ${JSON.stringify(good?.fields?.sourcePort)})`);
}

// ── 4. The key boundary: a word ENDING in a source-port spelling is not one ─
//
// `transport=tcp` ends in `sport`, and `dsport=443` ends in `sport` — both are
// preceded by a letter, and an unanchored harvest would read the DESTINATION
// port of the second as the source port of the connection.
{
  const line = "2026-07-02T14:23:11Z gw-01 flowd: src_ip=10.0.0.5 dst_ip=8.8.8.8 transport=tcp dsport=443";
  const p: any = parseLogLine(line);
  ok(p?.fields?.sourcePort === undefined,
    `4: a trailing match is not a source port (got ${JSON.stringify(p?.fields?.sourcePort)})`);
}

// ── 5. A source port is never stored as the destination port ───────────────
//
// The Route53 Resolver record, by name: it states `srcport` and no destination
// port, so the destination column must be EMPTY rather than holding the
// source's value.
{
  const r53 = '{"version":"1.100000","account_id":"123456789012","region":"us-east-1","vpc_id":"vpc-0abc123",'
    + '"query_timestamp":"2026-07-01T00:30:00Z","query_name":"suspicious-domain.example.com.","query_type":"A",'
    + '"query_class":"IN","rcode":"NOERROR","answers":[{"Rdata":"203.0.113.250","Type":"A","Class":"IN"}],'
    + '"srcaddr":"10.0.1.99","srcport":"52341","transport":"UDP","srcids":{"instance":"i-0e1f2a3b4c5d6e7f8"}}';
  const p: any = parseLogLine(r53);
  ok(String(p?.parserUsed) === "parseAWSRoute53ResolverJson", `5: the probe reaches the Route53 parser (${p?.parserUsed})`);
  ok(p?.port === undefined, `5: the parser states no destination port (got ${JSON.stringify(p?.port)})`);
  const np: any = normalizeParsedLine(p, undefined, r53);
  ok(np?.destination?.port === undefined, `5: …so the destination column is empty (got ${JSON.stringify(np?.destination?.port)})`);
  ok(np?.source?.port === 52341, `5: …and the source column has the port (got ${JSON.stringify(np?.source?.port)})`);

  // And the same, swept over the corpus: no record may store a destination port
  // equal to the source port its line names while naming no destination port of
  // its own.
  let wrongColumn = 0;
  const examples: string[] = [];
  for (const r of records) {
    const raw = String(r.p.rawLine ?? r.line);
    SRC_PORT_PROBE.lastIndex = 0;
    const s = SRC_PORT_PROBE.exec(raw)?.[1];
    if (!s) continue;
    if (DST_PORT_PROBE.test(raw)) continue; // the line names one; nothing to infer
    if (r.np?.destination?.port !== undefined && String(r.np.destination.port) === s) {
      wrongColumn++;
      if (examples.length < 5) examples.push(`${r.p.parserUsed} (${r.file}): destination.port=${s}`);
    }
  }
  ok(wrongColumn === 0, `5: no source port is stored as a destination port (${wrongColumn})\n      ${examples.join("\n      ")}`);
}

// ── 6. The destination port is not disturbed ───────────────────────────────
//
// The fix adds a column; it must not move the one that already worked. Three
// records whose destination port the corpus states, read through the parser.
{
  const cef = "CEF:0|McAfee|Endpoint Security|10.7.0|34060|Firewall traffic blocked|5|"
    + "dvchost=DESK-ENS-08 src=10.4.5.6 dst=8.8.8.8 spt=52001 dpt=53 proto=UDP app=chrome.exe act=blocked";
  const p: any = parseLogLine(cef);
  ok(p?.port === 53, `6: the CEF destination port is still dpt (got ${JSON.stringify(p?.port)})`);
  const np: any = normalizeParsedLine(p, undefined, cef);
  ok(np?.destination?.port === 53, `6: …and reaches destination.port (got ${JSON.stringify(np?.destination?.port)})`);
  ok(np?.source?.port === 52001, `6: …beside the source port (got ${JSON.stringify(np?.source?.port)})`);
  ok(np?.source?.ip === "10.4.5.6" && np?.destination?.ip === "8.8.8.8",
    `6: …and both addresses are unchanged (${np?.source?.ip} -> ${np?.destination?.ip})`);
}

// ── 7. The cased spellings of the same keys ───────────────────────────────
//
// The first version of the harvest listed the lowercase forms and iptables'
// uppercase `SPT` and nothing else, so sixteen records naming the SAME keys in
// camelCase went on missing the column. Each probe below is a spelling a real
// corpus record uses.
{
  const probe = (kv: string) =>
    parseLogLine(`2026-07-20T09:00:00Z fw-edge-01 vendorfw: SourceIP=10.1.2.3 DestinationIP=8.8.8.8 ${kv} DestinationPort=443 Protocol=TCP Action=Allow`);
  for (const [kv, want] of [["SourcePort=51234", 51234], ["srcPort=51235", 51235], ["SrcPort=51236", 51236],
                            ["Src_Port=51237", 51237], ["sourcePort=51238", 51238]] as [string, number][]) {
    const p: any = probe(kv);
    ok(p?.fields?.sourcePort === want, `7: ${kv} is a source port (got ${JSON.stringify(p?.fields?.sourcePort)})`);
  }
  // AND THE ONE THAT MUST NOT FOLD. In the W3C/IIS field convention `s-` means
  // SERVER and `c-` means client, so Azure App Service's
  // `"SPort":"443","CIp":"203.0.113.88"` names the DESTINATION port. A
  // case-folded `sport` matched it and stored 443 as the source port of a
  // request whose source the same record names one field over — one record
  // affirmatively wrong, which is worse than the fifteen that were empty.
  const iis = '{"time":"2026-08-07T13:12:44.5510000Z","ResourceId":"/SUBSCRIPTIONS/8F3A1C22-4B5D-4E7F-9012-3456789ABCDE/RESOURCEGROUPS/RG-PROD-WEB/PROVIDERS/MICROSOFT.WEB/SITES/CONTOSO-PORTAL","Category":"AppServiceHTTPLogs","OperationName":"AppServiceHTTPLogs","properties":{"CsHost":"contoso-portal.azurewebsites.net","CsMethod":"POST","CsUriStem":"/api/v2/account/login","SPort":"443","CIp":"203.0.113.88","ScStatus":200}}';
  const ip: any = parseLogLine(iis);
  ok(ip?.fields?.sourcePort === undefined,
    `7: the W3C server port is not a source port (got ${JSON.stringify(ip?.fields?.sourcePort)})`);
  const inp: any = normalizeParsedLine(ip, undefined, iis);
  ok(inp?.source?.port === undefined, `7: …and the column stays empty (got ${JSON.stringify(inp?.source?.port)})`);
  // …while the lowercase netfilter spelling still resolves.
  const nf: any = parseLogLine("2026-07-02T14:23:11Z gw-01 flowd: proto=tcp sport=51844 dport=443 src=10.0.0.5 dst=8.8.8.8");
  ok(nf?.fields?.sourcePort === 51844, `7: lowercase sport is a source port (got ${JSON.stringify(nf?.fields?.sourcePort)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ both ends of a connection reach their own column");

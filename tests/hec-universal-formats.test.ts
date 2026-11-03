/**
 * The HTTP/HEC collector's contract is "point anything at it and it runs":
 * Splunk HEC envelopes, bare JSON webhooks, and line-oriented vendor text —
 * specifically PAN-OS CSV straight from a firewall or Panorama HTTP server
 * profile, with no forwarder in between.
 *
 * Two layers are pinned here:
 *
 *   1. server/hecFormats.ts — the pure body-classification / event-
 *      materialization / credential-extraction layer the receiver routes
 *      every request through. Tested directly, no DB, no Express.
 *   2. server/logParsers.ts parseLogLine — that a PAN-OS record of EVERY
 *      forwarded type (not just TRAFFIC/THREAT/SYSTEM) is claimed by the
 *      paloalto parser with real columns extracted, including the
 *      quoted-comma CSV shape the naive split used to shift, and that the
 *      types owned by DEDICATED parsers (GLOBALPROTECT, USERID) stay with
 *      them.
 *
 * Run: npx tsx tests/hec-universal-formats.test.ts
 *
 * Stump Industries, LLC
 */

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const {
    classifyBody, eventToLog, extractHecToken, parseHecEventBody, rawLineToLog, sniffLineSource, lineEventTime,
  } = await import("../server/hecFormats.ts");
  const { parseLogLine } = await import("../server/logParsers.ts");
  const { parsePaloAlto, _panCsvSplit } = await import("../server/parsers/pack01-cef.ts");

  const PAN_TRAFFIC = "1,2026/07/02 10:15:42,013201001234,TRAFFIC,end,2561,2026/07/02 10:15:42,192.168.10.55,203.0.113.20,10.0.0.1,203.0.113.20,Allow-Web,,,ssl,vsys1,Trust,Untrust,ae1.10,ae2,Log-Forwarding,2026/07/02 10:15:42,105432,1,52344,443,45231,443,0x400000,tcp,allow,8452,4123,4329,42,2026/07/02 10:14:20,15,computer-and-internet-info,0,7233992456,0x0,192.168.0.0-192.168.255.255,United States,0,21,21,tcp-fin,0,0,0,0,,PA-3220,from-policy";

  console.log("\n=== body classification (the universal-ingest routing decision) ===");
  {
    const env = classifyBody('{"event":"hello","sourcetype":"app"}');
    ok(env.kind === "json" && (env as any).events.length === 1, "a single HEC envelope takes the JSON lane");

    const multi = classifyBody('{"event":"a"}\n{"event":"b"} {"event":"c"}');
    ok(multi.kind === "json" && (multi as any).events.length === 3,
      "Splunk's concatenated-objects stream (invalid as one JSON doc) yields every event");

    const arr = classifyBody('[{"event":"a"},{"event":"b"}]');
    ok(arr.kind === "json" && (arr as any).events.length === 2, "a JSON array body yields every element");

    const csv = classifyBody(`${PAN_TRAFFIC}\n${PAN_TRAFFIC}`);
    ok(csv.kind === "lines" && (csv as any).lines.length === 2,
      "a PAN-OS CSV body (no JSON anywhere) takes the line lane, one event per line");

    const prose = classifyBody("Aug 18 09:00:01 host app: something happened {with: braces} in prose");
    ok(prose.kind === "lines",
      "a text line merely CONTAINING braces stays in the line lane — the brace fragment must not become the whole event");

    ok(parseHecEventBody("").length === 0, "an empty body parses to zero events");
  }

  console.log("\n=== event materialization (HEC envelope vs bare JSON vs scalar) ===");
  {
    const env = eventToLog({ event: "PAN-OS THREAT: something", time: 1735689600, sourcetype: "pan:threat", host: "10.0.0.9" }, "198.51.100.1")!;
    ok(env.message === "PAN-OS THREAT: something" && env.source === "pan:threat",
      "a HEC envelope keeps its Splunk semantics (event → message, sourcetype → source)");
    ok(env.timestamp.getTime() === 1735689600 * 1000, "HEC epoch-seconds time is honoured");
    // Audit 110 ING-06: the envelope `host` is the EMITTER, not the event's
    // network peer — it is host identity in the document, never sourceIp.
    ok(env.sourceIp === undefined && (env.normalizedPayload as any)?.host?.ip?.[0] === "10.0.0.9",
      "an IP-shaped HEC host is the emitter's host.ip, not the event's sourceIp");

    // The case the old receiver answered 400 "Invalid data format" for: a
    // Panorama HTTP server profile's JSON payload has no `event` wrapper.
    const bare = eventToLog({ receive_time: "2026/08/18 09:12:44", type: "CONFIG", admin: "jsmith", src_ip: "10.0.9.14", severity: "critical" }, "198.51.100.1")!;
    ok(bare != null, "a bare JSON object (no `event` field) is ingested, not rejected");
    ok(bare.message.includes('"admin":"jsmith"'), "…the whole object is the event message");
    ok(bare.sourceIp === "10.0.9.14", "…src_ip is lifted from the object");
    ok(bare.level === "error", "…severity maps into the level");
    ok(Math.abs(bare.timestamp.getTime() - new Date("2026/08/18 09:12:44").getTime()) < 1000,
      "…and receive_time (PAN-OS's own key) is the event time, not ingest time");

    const scalar = eventToLog("plain text line", undefined)!;
    ok(scalar.message === "plain text line", "a bare JSON string body is a plain-text event");
    ok(eventToLog(null, undefined) === null && eventToLog({ event: null }, undefined) === null,
      "null and {event:null} entries are skipped");
  }

  console.log("\n=== line lane: sniffed source labels + event time ===");
  {
    ok(sniffLineSource(PAN_TRAFFIC).source === "paloalto", "a PAN-OS CSV line is labeled source=paloalto");
    ok(sniffLineSource("1,2026/08/18 09:00:00,0123,GLOBALPROTECT,portal-auth,...").source === "paloalto",
      "…including GLOBALPROTECT/USERID records whose extraction lives with dedicated parsers");
    ok(sniffLineSource("CEF:0|PaloAlto|PAN-OS|11.0|end|TRAFFIC|1|src=1.2.3.4").source === "cef", "CEF is labeled cef");
    ok(sniffLineSource("<134>Aug 18 02:14:33 fw01 app: hello").source === "syslog", "PRI-framed lines are labeled syslog");
    ok(sniffLineSource("just some text").source === "http-raw", "unrecognized text keeps the generic http-raw label");

    const t = lineEventTime(PAN_TRAFFIC);
    ok(Math.abs(t.getTime() - new Date("2026/07/02 10:15:42").getTime()) < 1000,
      "a PAN-OS line's receive_time (YYYY/MM/DD — a shape extractTimestamp does not know) becomes the event time");

    const viaQuery = rawLineToLog(PAN_TRAFFIC, { sourcetype: "pan:traffic" }, "1.2.3.4");
    ok(viaQuery.source === "pan:traffic", "an explicit ?sourcetype= wins over the sniff (Splunk /raw convention)");
    const sniffed = rawLineToLog(PAN_TRAFFIC, {}, "1.2.3.4");
    ok(sniffed.source === "paloalto" && sniffed.message === PAN_TRAFFIC,
      "without query metadata the sniffed label is used and the line is passed through verbatim");
  }

  console.log("\n=== credential extraction (everything a shipper can present) ===");
  {
    const q = {};
    ok(extractHecToken({ authorization: "Splunk tok-1" }, q) === "tok-1", "Authorization: Splunk <token>");
    ok(extractHecToken({ authorization: "Bearer tok-2" }, q) === "tok-2", "Authorization: Bearer <token>");
    ok(extractHecToken({ authorization: `Basic ${Buffer.from("any:tok-3").toString("base64")}` }, q) === "tok-3",
      "Authorization: Basic — token as the password, any username");
    ok(extractHecToken({ "x-api-key": "tok-4" }, q) === "tok-4", "X-Api-Key header");
    ok(extractHecToken({}, { token: "tok-5" }) === "tok-5", "?token= query for header-less devices");
    ok(extractHecToken({}, {}) === undefined, "no credential presented → undefined (401 upstream)");
  }

  console.log("\n=== PAN-OS record types beyond TRAFFIC/THREAT/SYSTEM parse with real columns ===");
  {
    const cases: Array<{ name: string; line: string; want: Partial<Record<string, unknown>> }> = [
      {
        name: "CONFIG (audit trail: host, command, admin)",
        line: "1,2026/08/18 09:12:44,013201001234,CONFIG,0,0,2026/08/18 09:12:44,10.0.9.14,vsys1,edit,jsmith,Web,Succeeded,/config/devices/entry/vsys/rulebase,,,12345,0x0",
        want: { parserUsed: "paloalto", category: "audit", sourceIp: "10.0.9.14", user: "jsmith", action: "edit" },
      },
      {
        name: "AUTHENTICATION failure (ip, user, warn level)",
        line: "1,2026/08/18 09:14:02,013201001234,AUTHENTICATION,auth-fail,0,2026/08/18 09:14:02,vsys1,203.0.113.55,bwayne,bwayne,GP-Auth,corp-auth-policy,1,failure,LDAP,0x0",
        want: { parserUsed: "paloalto", category: "authentication", sourceIp: "203.0.113.55", user: "bwayne", level: "warn" },
      },
      {
        name: "HIP-MATCH (GlobalProtect posture: user, endpoint ip)",
        line: "1,2026/08/18 09:20:00,013201001234,HIP-MATCH,windows-compliance,0,2026/08/18 09:20:00,tgreen,vsys1,LAPTOP-77,Microsoft Windows 11,10.60.2.19,profile-corp,1,0x0",
        want: { parserUsed: "paloalto", category: "endpoint", sourceIp: "10.60.2.19", user: "tgreen" },
      },
      {
        name: "DECRYPTION (traffic-shaped: src, dst, proto)",
        line: "1,2026/08/18 09:25:12,013201001234,DECRYPTION,start,0,2026/08/18 09:25:12,10.2.3.4,151.101.1.69,10.2.3.4,151.101.1.69,Decrypt-All,jdoe,,ssl,vsys1,Trust,Untrust,ae1,ae2,fwd,2026/08/18 09:25:12,55211,1,52000,443,0,0,0x0,tcp,allow,TLSv1.3,ECDHE",
        want: { parserUsed: "paloalto", category: "encrypted_traffic", sourceIp: "10.2.3.4", destinationIp: "151.101.1.69", protocol: "tcp" },
      },
      {
        name: "CORRELATION (firewall's own correlated-threat verdict → error/threat)",
        line: "1,2026/08/18 09:31:40,013201001234,CORRELATION,compromised-host,0,2026/08/18 09:31:40,10.1.5.77,rlee,vsys1,compromised-host,critical,beacon-detected,,object1",
        want: { parserUsed: "paloalto", category: "threat", level: "error", sourceIp: "10.1.5.77", user: "rlee" },
      },
      {
        name: "TUNNEL (network telemetry)",
        line: "1,2026/08/18 09:40:00,013201001234,TUNNEL,start,0,2026/08/18 09:40:00,10.9.9.9,172.16.4.4,10.9.9.9,172.16.4.4,Tunnel-Rule,,,gre,vsys1,Trust,Untrust,ae1,ae2,fwd,2026/08/18 09:40:00,1,1,0,0,0,0,0x0,gre,allow",
        want: { parserUsed: "paloalto", category: "network", sourceIp: "10.9.9.9", destinationIp: "172.16.4.4" },
      },
      {
        name: "IPTAG (identity: tagged source ip)",
        line: "1,2026/08/18 09:45:00,013201001234,IPTAG,register,0,2026/08/18 09:45:00,vsys1,10.77.1.20,quarantine-tag,1,0x0",
        want: { parserUsed: "paloalto", category: "identity", sourceIp: "10.77.1.20" },
      },
    ];
    for (const c of cases) {
      const p = parseLogLine(c.line);
      const bad = Object.entries(c.want).filter(([k, v]) => (p as any)?.[k] !== v);
      ok(bad.length === 0, `${c.name}${bad.length ? ` — mismatches: ${bad.map(([k, v]) => `${k}=${JSON.stringify((p as any)?.[k])}≠${JSON.stringify(v)}`).join(", ")}` : ""}`);
    }

    // Syslog-relayed (RFC-3164 header, no PRI) — indices must hold because the
    // comma-free header folds into column 0.
    const relayed = parseLogLine(`Aug 18 09:12:44 pa-fw01 ${cases[0].line}`);
    ok(relayed.parserUsed === "paloalto" && relayed.user === "jsmith",
      "a syslog-relayed CONFIG record keeps its columns (header folds into col 0)");
  }

  console.log("\n=== quoted-comma CSV: the naive split used to shift every later column ===");
  {
    ok(JSON.stringify(_panCsvSplit('a,"b,c",d')) === '["a","b,c","d"]', "quote-aware split honours PAN-OS quoting");
    ok(JSON.stringify(_panCsvSplit("a,b,c")) === '["a","b","c"]', "…and is byte-identical to split(',') without quotes");
    const quoted = '1,2026/08/01 10:00:00,007200001056,THREAT,vulnerability,1,2026/08/01 10:00:00,203.0.113.9,10.2.2.2,0.0.0.0,0.0.0.0,rule1,,,web-browsing,vsys1,Untrust,Trust,ae2,ae1,fwd,2026/08/01 10:00:00,1,1,443,52890,0,0,0x2000,tcp,reset-both,"malicious,file.php",Apache Log4j RCE(91991),any,critical,client-to-server,7233992501,0x0,US,10.0.0.0-10.255.255.255,0,,0,,,4,code-execution,AppThreat-8790,0x0';
    const p = parsePaloAlto(quoted)!;
    ok(p.action === "reset-both" && p.protocol === "tcp" && p.port === 52890,
      "a THREAT record with a quoted comma keeps action/protocol/port in their true columns");
  }

  console.log("\n=== dedicated-parser ownership is not stolen ===");
  {
    // GLOBALPROTECT CSV has its own text parser (parseGlobalProtect) — the
    // extended paloalto claim must not intercept it.
    const gp = parseLogLine("Jul  2 14:13:44 pa-fw01 1,2026/07/02 14:13:44,001801000000,GLOBALPROTECT,gateway-auth,2560,2026/07/02 14:13:44,vsys1,gateway-connect,gp-gw-ext,GP-Portal,gateway-authentication,rvasquez,,203.0.113.221,10.50.10.44,,,,,,,,success,,,,,,,");
    ok(gp.parserUsed !== "paloalto" && !!gp.user,
      `GLOBALPROTECT stays with its dedicated parser (got ${gp.parserUsed}, user ${gp.user})`);

    // Panorama-relayed CONFIG belongs to parsePanorama.
    const pano = parseLogLine("Aug 18 09:12:44 PANORAMA-01 1,2026/08/18 09:12:44,0123,CONFIG,0,0,2026/08/18 09:12:44,10.0.9.14,shared,edit,admin,Web,Succeeded,/config");
    ok(pano.parserUsed !== "paloalto", `Panorama CONFIG stays with parsePanorama (got ${pano.parserUsed})`);

    // A random CSV whose 4th column happens to read CONFIG must not be claimed.
    ok(parsePaloAlto("a,b,c,CONFIG,x,y,z,1,2,3") === null,
      "a non-PAN CSV with CONFIG in column 3 (no PAN-OS timestamp) is declined");
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failures.length) {
    for (const f of failures) console.log(`  ✗ ${f}`);
    process.exit(1);
  }
}

main().catch((e) => { console.error(e); process.exit(1); });

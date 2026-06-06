#!/usr/bin/env node
/**
 * Parser performance benchmark — measures parseLogLine throughput across
 * representative inputs from each parser family.
 *
 * Usage:
 *   1. Build a standalone parser bundle (esbuild does it in ~1s):
 *        npx esbuild server/logParsers.ts --bundle --platform=node \
 *          --format=esm --outfile=/tmp/parsers-standalone.mjs
 *
 *   2. Run this script:
 *        node tools/bench-parsers.mjs
 *
 * Output: per-input latency + summary stats.
 *
 * Notes:
 *   - Iterations default to 500; bump for more stable numbers.
 *   - Inputs that JIT-warm later (e.g. generic JSON) benefit from a longer
 *     warmup; we run 500 warm iterations across the first few inputs.
 *   - Latencies are wall-clock; the parser is single-threaded so EPS / core
 *     == 1_000_000 / per_call_us.
 */
import { parseLogLine } from '/tmp/parsers-standalone.mjs';

const inputs = [
  // === Empty / raw / fallback ===
  { label: "empty",                line: "" },
  { label: "raw-1-line",           line: "some unstructured log line" },
  { label: "raw-with-ip",          line: "connection from 10.0.0.1 to 8.8.8.8" },

  // === Generic JSON shapes (worst case — fall through full vendor chain) ===
  { label: "json-minimal",         line: '{"message":"x","level":"info"}' },
  { label: "json-with-ts",         line: '{"timestamp":"2026-06-06T12:00:00Z","message":"x"}' },
  { label: "json-deeply-nested",   line: '{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":"deep"}}}}}}}}' },
  { label: "kv-format",            line: 'date=2026-06-06 time=12:00:00 srcip=1.2.3.4 dstip=5.6.7.8 action=accept' },

  // === Vendor JSON (varied position in dispatch order) ===
  { label: "cloudtrail",           line: '{"eventTime":"2026-06-06T12:00:00Z","eventName":"ConsoleLogin","sourceIPAddress":"1.2.3.4","userIdentity":{"userName":"alice","arn":"arn:aws:iam::123:user/alice"}}' },
  { label: "guardduty",            line: '{"schemaVersion":"2.0","detectorId":"x","arn":"arn:aws:guardduty:...","severity":7.5,"type":"Recon:EC2/Portscan","resource":{"resourceType":"Instance","instanceDetails":{"instanceId":"i-x"}}}' },
  { label: "okta",                 line: '{"eventType":"user.session.start","actor":{"alternateId":"alice@example.com","ipAddress":"1.2.3.4"},"outcome":{"result":"SUCCESS"},"client":{"ipAddress":"1.2.3.4"}}' },
  { label: "azure-signin",         line: '{"properties":{"signInIdentifier":"alice@x.com","appDisplayName":"App","clientAppUsed":"Browser","status":{"errorCode":0}}}' },
  { label: "cloudwatch-alarm",     line: '{"AlarmName":"x","NewStateValue":"ALARM","Region":"us-east-1"}' },
  { label: "lambda",               line: '{"functionName":"x","requestId":"r","duration_ms":100,"status":200}' },
  { label: "elastic-ecs",          line: '{"@timestamp":"2026-06-06T12:00:00Z","event":{"category":"authentication","outcome":"failure"},"source":{"ip":"1.2.3.4"},"user":{"name":"alice"},"message":"failed"}' },
  { label: "k8s-audit",            line: '{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","verb":"create","user":{"username":"system:serviceaccount:default:test"},"objectRef":{"resource":"pods"},"sourceIPs":["10.0.0.1"]}' },
  { label: "gelf",                 line: '{"version":"1.1","host":"web01","short_message":"login","timestamp":1717459200,"level":1}' },
  { label: "mongodb",              line: '{"t":{"$date":"2026-06-06T12:00:00Z"},"s":"I","c":"NETWORK","msg":"connection","attr":{"client":"1.2.3.4:54321"}}' },
  { label: "wazuh",                line: '{"rule":{"id":"5710","level":5,"description":"Failed login"},"agent":{"name":"web01","ip":"1.2.3.4"},"data":{"srcip":"1.2.3.4"}}' },
  { label: "tanium",               line: '{"intelId":"intel-42","threatName":"Mimikatz","computerName":"WIN-01","severity":"high"}' },

  // === Syslog / text shapes ===
  { label: "rfc3164-sshd",         line: 'Jun  6 12:00:00 host1 sshd[1234]: Accepted password for alice from 1.2.3.4' },
  { label: "rfc5424",              line: '<134>1 2026-06-06T12:00:00Z host1 sshd 1234 - - User login from 1.2.3.4' },
  { label: "rfc3164-postfix",      line: 'Jun  6 12:00:00 mail1 postfix/smtpd[1234]: connect from unknown[1.2.3.4]' },
  { label: "rfc3164-sudo",         line: 'Jun  6 12:00:00 host1 sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls' },
  { label: "auditd-execve",        line: 'type=EXECVE msg=audit(1717459200.123:456): argc=1 a0="cat"' },
  { label: "cisco-asa",            line: '%ASA-6-302013: Built outbound TCP connection 1234 for outside:1.2.3.4/80 to inside:5.6.7.8/12345' },
  { label: "cisco-ios",            line: '%LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to up' },
  { label: "fortinet-kv",          line: 'date=2026-06-06 time=12:00:00 devname="FW01" devid="FGT1" srcip=10.1.1.1 dstip=8.8.8.8 srcport=12345 dstport=53 action=accept' },
  { label: "cef-strict",           line: 'CEF:0|Acme|EDR|1.0|100|Malware Detected|7|src=10.0.0.1 dst=8.8.8.8 spt=12345 dpt=443 act=blocked suser=alice' },
  { label: "leef",                 line: 'LEEF:1.0|McAfee|VirusScan|1.0.0|7654|src=1.2.3.4\tdst=5.6.7.8\tusrName=alice\tsrcPort=12345' },
  { label: "haproxy-http",         line: 'Jun  6 12:00:00 lb1 haproxy[1234]: 10.0.0.1:54321 [06/Jun/2026:12:00:00.123] frontend backend/server1 0/0/0/15/15 200 1234 - - ---- 10/5/3/2/0 0/0 "GET /h HTTP/1.1"' },
  { label: "apache-combined",      line: '10.0.0.1 - alice [06/Jun/2026:12:00:00 +0000] "POST /login HTTP/1.1" 401 567 "https://example.com" "Mozilla/5.0"' },
  { label: "iptables",             line: 'Jun  6 12:00:00 fw1 kernel: [12345.67] iptables: IN=eth0 SRC=10.0.0.1 DST=8.8.8.8 PROTO=TCP SPT=12345 DPT=443' },
  { label: "snort",                line: 'Jun  6 12:00:00 ids1 snort[1234]: [1:1000001:1] Test alert {TCP} 10.0.0.1:54321 -> 8.8.8.8:443' },
];

// Warm up — JIT compile the hottest paths
for (let i = 0; i < 500; i++) {
  for (const inp of inputs.slice(0, 5)) parseLogLine(inp.line);
}

const iters = parseInt(process.env.BENCH_ITERS ?? "500", 10);
const results = [];
for (const inp of inputs) {
  const t0 = process.hrtime.bigint();
  for (let i = 0; i < iters; i++) parseLogLine(inp.line);
  const ns = Number(process.hrtime.bigint() - t0);
  const perCallUs = ns / iters / 1000;
  results.push({ label: inp.label, perCallUs, lineLen: inp.line.length });
  process.stderr.write(`  ${inp.label.padEnd(25)} ${perCallUs.toFixed(2).padStart(8)}us\n`);
}

results.sort((a, b) => b.perCallUs - a.perCallUs);
console.log("\n=== Parser benchmark — slowest first ===");
console.log(`(iters: ${iters}, in-process)\n`);
console.log("rank    per-call         eps/core       line-len   label");
console.log("----    ----------       -----------    --------   -----");
for (let i = 0; i < results.length; i++) {
  const r = results[i];
  const eps = Math.floor(1_000_000 / r.perCallUs);
  console.log(
    `${String(i + 1).padStart(4)}    ` +
    `${r.perCallUs.toFixed(2).padStart(8)} us    ` +
    `${eps.toLocaleString().padStart(13)}  ` +
    `${String(r.lineLen).padStart(8)}    ` +
    `${r.label}`
  );
}

const sorted = [...results].sort((a, b) => a.perCallUs - b.perCallUs);
const median = sorted[Math.floor(sorted.length / 2)].perCallUs;
const avg = sorted.reduce((s, r) => s + r.perCallUs, 0) / sorted.length;
const p95 = sorted[Math.floor(sorted.length * 0.95)].perCallUs;
console.log(`\n=== Summary ===`);
console.log(`median:  ${median.toFixed(2)} us/call  (~${Math.floor(1e6 / median).toLocaleString()} eps/core)`);
console.log(`avg:     ${avg.toFixed(2)} us/call  (~${Math.floor(1e6 / avg).toLocaleString()} eps/core)`);
console.log(`p95:     ${p95.toFixed(2)} us/call  (~${Math.floor(1e6 / p95).toLocaleString()} eps/core)`);
console.log(`slowest: ${results[0].perCallUs.toFixed(2)} us/call  (${results[0].label})`);

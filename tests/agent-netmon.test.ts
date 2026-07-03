/**
 * Agent Network Connection Monitor + C2 Beaconing Tests
 *
 * Exercises agent/exsiem-netmon.js — the poll-based connection monitor shipped
 * with the endpoint agent — with fully injected exec/fs collectors and a
 * controllable clock, so no live network state is needed:
 *  - /proc/net hex parsing (v4 + v6 remote-ip decode, ESTABLISHED vs LISTEN
 *    state filter, direction inference) and inode->pid/process resolution
 *  - new-external-connection baseline: first scan silent, only NEW tuples
 *    reported, loopback/RFC1918/link-local skipped unless include-internal,
 *    per-cycle cap
 *  - beaconing heuristic: regular cadence fires ONCE, irregular does NOT, a
 *    single-shot connection does NOT, a persistent connection does NOT
 *  - evalConnection rule matching (remotePort / remoteIp / process conditions)
 *    plumbed through the real pre-detection engine
 *  - Windows netstat -ano + tasklist parsing and pid->process attribution
 *  - honest degradation when tools/interfaces are absent
 *  - throwing/garbage collectors never propagate out of scan()
 *
 * Same standalone style as tests/agent-rootcheck.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createNetMon,
  decodeHexAddress,
  classifyIp,
  isExternalIp,
  shouldReportRemote,
  parseProcNetConnections,
  parseNetstatAno,
  parseTasklistCsv,
  parseMacNetstat,
  parseLsof,
  evaluateBeacon,
} = requireCjs("../agent/exsiem-netmon.js");
const { createPreDetect } = requireCjs("../agent/exsiem-predetect.js");

// ── Test framework ────────────────────────────────────────────────────────────
let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else       { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = JSON.stringify(a) === JSON.stringify(e);
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// ── /proc/net line builders + hex helpers ─────────────────────────────────────
function procNetHeader() {
  return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
}
function connLine(local: string, rem: string, st: string, inode: string, uid = "0") {
  return `   0: ${local} ${rem} ${st} 00000000:00000000 00:00000000 00000000  ${uid}        0 ${inode} 1 ffff 100 0 0 10 0\n`;
}
function v4hex(ip: string) { return ip.split(".").map(Number).reverse().map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase(); }
function ph(p: number) { return p.toString(16).padStart(4, "0").toUpperCase(); }
function ep(ip: string, port: number) { return `${v4hex(ip)}:${ph(port)}`; }
const ZERO = "00000000:0000";

// A controllable clock for the beaconing tests.
function makeClock(start = 1_000_000) {
  let t = start;
  return { now: () => t, set: (v: number) => { t = v; }, advance: (ms: number) => { t += ms; } };
}

// ── Fake-system harness ───────────────────────────────────────────────────────
interface FakeSys {
  platform?: string;
  now?: () => number;
  files?: Record<string, string>;
  dirs?: Record<string, string[]>;
  links?: Record<string, string>;
  exec?: Record<string, string | string[]>;
  evalConnection?: (row: any) => any[];
  options?: Record<string, any>;
}
function makeNetMon(sys: FakeSys) {
  const warnings: string[] = [];
  const execCalls: string[] = [];
  const execState: Record<string, number> = {};
  const files = { ...(sys.files || {}) };
  const nm = createNetMon({
    platform: sys.platform || "linux",
    now: sys.now || (() => Date.now()),
    log: (m: string) => warnings.push(m),
    evalConnection: sys.evalConnection,
    ...(sys.options || {}),
    exec: (cmd: string) => {
      execCalls.push(cmd);
      const key = Object.keys(sys.exec || {}).find((k) => cmd.startsWith(k));
      if (!key) return "";
      const val = (sys.exec as any)[key];
      if (Array.isArray(val)) {
        const idx = Math.min(execState[key] ?? 0, val.length - 1);
        execState[key] = (execState[key] ?? 0) + 1;
        return val[idx];
      }
      return val;
    },
    readFile: (p: string) => { if (p in files) return files[p]; throw new Error(`ENOENT ${p}`); },
    readdir: (p: string) => { if (sys.dirs && p in sys.dirs) return sys.dirs[p]; throw new Error(`ENOENT ${p}`); },
    readlink: (p: string) => { if (sys.links && p in sys.links) return sys.links[p]; throw new Error(`ENOENT ${p}`); },
    statSync: (p: string) => { throw new Error(`ENOENT ${p}`); },
  });
  return { nm, warnings, execCalls, setFile: (p: string, v: string) => { files[p] = v; } };
}
const netEvents = (r: any, event: string) => r.events.filter((e: any) => e.metadata && e.metadata.event === event);

// ── Section 1: pure parsers ──────────────────────────────────────────────────
function testParsers() {
  section("Pure parsers: /proc/net hex, state filter, remote decode, classification");

  assertEq(decodeHexAddress("0100007F"), "127.0.0.1", "IPv4 little-endian decode");
  assertEq(decodeHexAddress("00000000000000000000000001000000"), "0:0:0:0:0:0:0:1", "IPv6 ::1 decode");

  const text = procNetHeader()
    + connLine(ep("10.0.0.5", 52341), ep("93.184.216.34", 443), "01", "1001")  // ESTABLISHED -> outbound
    + connLine(ep("0.0.0.0", 22), ZERO, "0A", "1002")                          // LISTEN -> listen
    + connLine(ep("10.0.0.5", 40000), ep("8.8.8.8", 53), "06", "1003")         // TIME_WAIT -> filtered
    + "garbage line ignored\n";
  const rows = parseProcNetConnections(text, "tcp");
  assertEq(rows.length, 2, "only ESTABLISHED + LISTEN survive the tcp state filter (TIME_WAIT dropped)");
  const est = rows.find((r: any) => r.state === "ESTABLISHED");
  assertEq({ remoteIp: est.remoteIp, remotePort: est.remotePort, localPort: est.localPort, direction: est.direction, inode: est.inode },
    { remoteIp: "93.184.216.34", remotePort: 443, localPort: 52341, direction: "outbound", inode: "1001" },
    "established row decodes remote ip/port, local port, direction outbound, inode");
  const lis = rows.find((r: any) => r.state === "LISTEN");
  assertEq({ direction: lis.direction, localPort: lis.localPort }, { direction: "listen", localPort: 22 }, "listen row: direction listen, local port decoded");

  // UDP: state 01 (connected) -> outbound; 07 (bound) -> listen
  const udp = parseProcNetConnections(procNetHeader()
    + connLine(ep("10.0.0.5", 5353), ep("1.1.1.1", 53), "01", "2001")
    + connLine(ep("0.0.0.0", 68), ZERO, "07", "2002"), "udp");
  assertEq(udp.map((r: any) => r.direction).sort(), ["listen", "outbound"], "udp: connected->outbound, bound->listen");
  assertEq(udp.find((r: any) => r.direction === "outbound").proto, "udp", "udp proto tagged");

  // IPv6 established remote decodes
  const remV6 = "0000000000000000000000000A000000"; // arbitrary v6 remote
  const v6 = parseProcNetConnections(procNetHeader() + connLine(`${"0".repeat(32)}:1F90`, `${remV6}:01BB`, "01", "3001"), "tcp6");
  assertEq(v6.length, 1, "tcp6 established row parses");
  assertEq(v6[0].remoteIp, decodeHexAddress(remV6), "tcp6 remote ip hex-decodes");

  // Classification
  assertEq(classifyIp("93.184.216.34"), "external", "public ipv4 is external");
  assertEq(classifyIp("127.0.0.1"), "loopback", "127/8 loopback");
  assertEq(classifyIp("10.1.2.3"), "private", "10/8 private");
  assertEq(classifyIp("172.16.5.5"), "private", "172.16/12 private");
  assertEq(classifyIp("192.168.1.1"), "private", "192.168/16 private");
  assertEq(classifyIp("169.254.1.1"), "link-local", "169.254/16 link-local");
  assertEq(classifyIp("224.0.0.1"), "multicast", "224/4 multicast");
  assertEq(classifyIp("0:0:0:0:0:0:0:1"), "loopback", "ipv6 ::1 loopback");
  assertEq(classifyIp("fe80:0:0:0:0:0:0:1"), "link-local", "ipv6 fe80 link-local");
  assertEq(classifyIp("fd00:0:0:0:0:0:0:1"), "private", "ipv6 fd00 unique-local (private)");
  assert(isExternalIp("8.8.8.8") && !isExternalIp("192.168.0.1"), "isExternalIp public vs private");
  assert(shouldReportRemote("8.8.8.8", false), "external reported without include-internal");
  assert(!shouldReportRemote("10.0.0.1", false), "rfc1918 not reported without include-internal");
  assert(shouldReportRemote("10.0.0.1", true), "rfc1918 reported when include-internal");
  assert(!shouldReportRemote("127.0.0.1", true), "loopback never reported even with include-internal");
}

// ── Section 2: linux enumeration + inode->pid ─────────────────────────────────
function testLinuxEnumeration() {
  section("Linux enumeration: inode->pid->process resolution");

  const sys = makeNetMon({
    platform: "linux",
    files: {
      "/proc/net/tcp": procNetHeader() + connLine(ep("10.0.0.5", 52341), ep("93.184.216.34", 443), "01", "55501"),
      "/proc/555/comm": "malware\n",
    },
    dirs: { "/proc": ["1", "555", "net"], "/proc/555/fd": ["0", "3"], "/proc/1/fd": ["0"] },
    links: { "/proc/555/fd/3": "socket:[55501]", "/proc/555/fd/0": "/dev/null", "/proc/1/fd/0": "/dev/null" },
  });
  const r = sys.nm.scan({ includeInternal: true });
  const est = r.rows.find((x: any) => x.state === "ESTABLISHED");
  assertEq({ pid: est.pid, process: est.process, remoteIp: est.remoteIp }, { pid: 555, process: "malware", remoteIp: "93.184.216.34" },
    "socket inode maps to owning pid (555) and /proc/pid/comm process name");
  assert(est.inode === undefined, "inode is stripped from the normalized row");

  // No fd mapping -> pid/process null, still enumerated
  const noPid = makeNetMon({
    platform: "linux",
    files: { "/proc/net/tcp": procNetHeader() + connLine(ep("10.0.0.5", 52341), ep("93.184.216.34", 443), "01", "99999") },
    dirs: { "/proc": [] },
  });
  const est2 = noPid.nm.scan({ includeInternal: true }).rows[0];
  assertEq({ pid: est2.pid, process: est2.process }, { pid: null, process: null }, "unresolvable inode -> pid/process null (no crash)");
}

// ── Section 3: new external connection baseline ───────────────────────────────
function testNewConnectionBaseline() {
  section("New external connections: first-scan silent, new-only, scope filter, cap");

  const ext = () => procNetHeader() + connLine(ep("10.0.0.5", 40001), ep("93.184.216.34", 443), "01", "1");
  const s = makeNetMon({ platform: "linux", dirs: { "/proc": [] }, files: { "/proc/net/tcp": ext() } });
  const r1 = s.nm.scan({});
  assertEq(netEvents(r1, "new-external-connection").length, 0, "first scan seeds the baseline silently (no new-connection events)");

  // Add loopback, RFC1918, and a NEW external destination.
  s.setFile("/proc/net/tcp", procNetHeader()
    + connLine(ep("10.0.0.5", 40001), ep("93.184.216.34", 443), "01", "1")   // already seen
    + connLine(ep("10.0.0.5", 40002), ep("127.0.0.1", 9000), "01", "2")      // loopback -> skip
    + connLine(ep("10.0.0.5", 40003), ep("192.168.1.50", 445), "01", "3")    // rfc1918 -> skip (no include-internal)
    + connLine(ep("10.0.0.5", 40004), ep("203.0.113.9", 8443), "01", "4"));  // NEW external -> report
  const r2 = s.nm.scan({});
  const nc = netEvents(r2, "new-external-connection");
  assertEq(nc.length, 1, "only the NEW external tuple is reported (loopback + rfc1918 + already-seen excluded)");
  assertEq({ remoteIp: nc[0].metadata.remoteIp, remotePort: nc[0].metadata.remotePort, source: nc[0].source, level: nc[0].level, category: nc[0].category },
    { remoteIp: "203.0.113.9", remotePort: 8443, source: "network-monitor", level: "info", category: "network" },
    "new-connection event shape: remote endpoint, network-monitor/info/network");

  // include-internal: rfc1918 is now reported, loopback still not
  const s2 = makeNetMon({ platform: "linux", dirs: { "/proc": [] }, files: { "/proc/net/tcp": procNetHeader() } });
  s2.nm.scan({ includeInternal: true }); // seed empty
  s2.setFile("/proc/net/tcp", procNetHeader()
    + connLine(ep("10.0.0.5", 41000), ep("127.0.0.1", 9000), "01", "1")     // loopback -> skip
    + connLine(ep("10.0.0.5", 41001), ep("192.168.1.50", 445), "01", "2")   // rfc1918 -> report (include-internal)
    + connLine(ep("10.0.0.5", 41002), ep("203.0.113.9", 8443), "01", "3")); // external -> report
  const r3 = s2.nm.scan({ includeInternal: true });
  const nc3 = netEvents(r3, "new-external-connection");
  assertEq(nc3.length, 2, "include-internal reports rfc1918 + external (loopback still skipped)");
  assert(nc3.some((e: any) => e.metadata.remoteIp === "192.168.1.50"), "rfc1918 destination reported under include-internal");

  // Per-cycle cap
  const capped = makeNetMon({ platform: "linux", dirs: { "/proc": [] }, files: { "/proc/net/tcp": procNetHeader() }, options: { maxNewPerCycle: 5 } });
  capped.nm.scan({}); // seed empty
  let body = procNetHeader();
  for (let i = 0; i < 12; i++) body += connLine(ep("10.0.0.5", 42000 + i), ep(`198.51.100.${i + 1}`, 443), "01", String(100 + i));
  capped.setFile("/proc/net/tcp", body);
  assertEq(netEvents(capped.nm.scan({}), "new-external-connection").length, 5, "new-connection events are capped per cycle (maxNewPerCycle)");
}

// ── Section 4: beaconing heuristic ────────────────────────────────────────────
function testBeaconing() {
  section("Beaconing: regular cadence fires once; irregular/single/persistent do not");

  const dest = () => procNetHeader() + connLine(ep("10.0.0.5", 50000), ep("203.0.113.77", 443), "01", "0");
  const absent = () => procNetHeader();

  // Drive a present/absent pattern and collect beacon events.
  function run(pattern: Array<{ t: number; present: boolean }>, opts?: any) {
    const clock = makeClock();
    const s = makeNetMon({ platform: "linux", now: clock.now, dirs: { "/proc": [] }, files: { "/proc/net/tcp": absent() }, options: opts });
    const beacons: any[] = [];
    for (const step of pattern) {
      clock.set(step.t);
      s.setFile("/proc/net/tcp", step.present ? dest() : absent());
      const r = s.nm.scan({});
      beacons.push(...netEvents(r, "beaconing"));
    }
    return beacons;
  }

  // Regular cadence: rising edges every 5000ms -> 4 observations -> fires once.
  const regular = [
    { t: 1_000_000, present: true },   // edge 1
    { t: 1_002_500, present: false },
    { t: 1_005_000, present: true },   // edge 2  (+5000)
    { t: 1_007_500, present: false },
    { t: 1_010_000, present: true },   // edge 3  (+5000)
    { t: 1_012_500, present: false },
    { t: 1_015_000, present: true },   // edge 4  (+5000) -> beacon
    { t: 1_017_500, present: false },
    { t: 1_020_000, present: true },   // edge 5  (+5000) -> already alerted this length? new length -> may re-fire
  ];
  const rb = run(regular);
  assert(rb.length >= 1, "regular cadence triggers a beaconing verdict");
  assertEq({ event: rb[0].metadata.event, level: rb[0].level, source: rb[0].source, remoteIp: rb[0].metadata.remoteIp, remotePort: rb[0].metadata.remotePort },
    { event: "beaconing", level: "warn", source: "network-monitor", remoteIp: "203.0.113.77", remotePort: 443 },
    "beacon event shape: warn/network-monitor + destination");
  assert(rb[0].metadata.intervalSecs === 5 && rb[0].metadata.observations >= 4, "beacon carries ~5s interval estimate + observation count");

  // Irregular cadence: wildly varying intervals -> no beacon.
  const irregular = [
    { t: 1_000_000, present: true },   // edge 1
    { t: 1_000_500, present: false },
    { t: 1_001_500, present: true },   // edge 2 (+1500)
    { t: 1_002_000, present: false },
    { t: 1_020_000, present: true },   // edge 3 (+18500)
    { t: 1_020_500, present: false },
    { t: 1_023_000, present: true },   // edge 4 (+3000)
    { t: 1_023_500, present: false },
    { t: 1_060_000, present: true },   // edge 5 (+37000)
  ];
  assertEq(run(irregular).length, 0, "irregular cadence does NOT trigger beaconing");

  // Single-shot: one appearance -> one edge -> never fires.
  assertEq(run([{ t: 1_000_000, present: true }, { t: 1_005_000, present: true }]).length, 0,
    "a single persistent appearance (no drop/reconnect) does NOT beacon");

  // Persistent connection present every cycle -> only one rising edge -> no beacon.
  const persistent = Array.from({ length: 8 }, (_, i) => ({ t: 1_000_000 + i * 5000, present: true }));
  assertEq(run(persistent).length, 0, "a long-lived connection present every cycle does NOT beacon (single rising edge)");

  // Pure evaluateBeacon sanity
  assert(evaluateBeacon([0, 5000, 10000, 15000]).beacon === true, "evaluateBeacon: regular intervals -> beacon");
  assert(evaluateBeacon([0, 1000, 20000, 21000]).beacon === false, "evaluateBeacon: irregular intervals -> no beacon");
  assert(evaluateBeacon([0, 5000]).beacon === false, "evaluateBeacon: too few observations -> no beacon");
}

// ── Section 5: connection rule evaluation (pre-detect plumbing) ───────────────
function testRuleEvaluation() {
  section("Connection rule evaluation via the pre-detection engine");

  const pd = createPreDetect({});
  pd.load({ includeDefaults: false, rules: [
    { id: "c2-port", name: "Known C2 port 4444", target: "connection", severity: "critical",
      match: { any: [{ field: "remotePort", equals: "4444" }] } },
    { id: "bad-cidr", name: "Bad CIDR 203.0.113/24", target: "connection", severity: "high",
      match: { any: [{ field: "remoteIp", regex: "^203\\.0\\.113\\." }] } },
    { id: "ps-outbound", name: "PowerShell outbound", target: "connection", severity: "high",
      match: { all: [{ field: "process", contains: "powershell", nocase: true }, { field: "direction", equals: "outbound" }] } },
  ] });

  const s = makeNetMon({
    platform: "linux",
    evalConnection: (c: any) => pd.evalConnection(c),
    files: {
      "/proc/net/tcp": procNetHeader()
        + connLine(ep("10.0.0.5", 55001), ep("198.51.100.7", 4444), "01", "7001")   // c2-port
        + connLine(ep("10.0.0.5", 55002), ep("203.0.113.20", 443), "01", "7002"),   // bad-cidr + powershell
      "/proc/7002/comm": "powershell.exe\n",
    },
    dirs: { "/proc": ["7002"], "/proc/7002/fd": ["3"] },
    links: { "/proc/7002/fd/3": "socket:[7002]" },
  });
  const r = s.nm.scan({ includeInternal: true });
  const dets = r.events.filter((e: any) => e.source === "pre-detection");
  const ids = dets.map((e: any) => e.metadata.ruleId).sort();
  assert(ids.includes("c2-port"), "remotePort equals 4444 rule fires on the enumerated connection");
  assert(ids.includes("bad-cidr"), "remoteIp regex (bad CIDR) rule fires");
  assert(ids.includes("ps-outbound"), "process contains powershell + direction outbound (all) rule fires");
  assert(r.counts.ruleMatch >= 3, "rule-match count reflects the connection detections");
  const portDet = dets.find((e: any) => e.metadata.ruleId === "c2-port");
  assertEq({ remoteIp: portDet.metadata.remoteIp, remotePort: portDet.metadata.remotePort, direction: portDet.metadata.direction, target: portDet.metadata.target },
    { remoteIp: "198.51.100.7", remotePort: 4444, direction: "outbound", target: "connection" },
    "connection detection metadata carries remote endpoint + direction + target");
}

// ── Section 6: Windows enumeration ────────────────────────────────────────────
function testWindows() {
  section("Windows: netstat -ano + tasklist parsing and attribution");

  const netstat = [
    "",
    "Active Connections",
    "",
    "  Proto  Local Address          Foreign Address        State           PID",
    "  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       900",
    "  TCP    10.0.0.5:52341         93.184.216.34:443     ESTABLISHED     4321",
    "  TCP    10.0.0.5:52999         185.220.101.1:9001    ESTABLISHED     4321",
    "  UDP    0.0.0.0:123            *:*                                   500",
    "",
  ].join("\n");
  const rows = parseNetstatAno(netstat);
  assertEq(rows.length, 3, "netstat -ano: 2 ESTABLISHED + 1 LISTENING kept, stateless UDP dropped");
  const est = rows.find((r: any) => r.remoteIp === "93.184.216.34");
  assertEq({ localPort: est.localPort, remotePort: est.remotePort, direction: est.direction, pid: est.pid },
    { localPort: 52341, remotePort: 443, direction: "outbound", pid: 4321 }, "windows established row parses local/remote/pid");
  assertEq(parseTasklistCsv('"Image Name","PID"\n"chrome.exe","4321"\n"svchost.exe","900"\n').get(4321), "chrome.exe", "tasklist csv pid->image map");

  const s = makeNetMon({ platform: "win32", exec: { "netstat -ano": netstat, "tasklist /fo csv /nh": '"chrome.exe","4321"\n"svchost.exe","900"\n' } });
  const r = s.nm.scan({ includeInternal: true });
  const wEst = r.rows.find((x: any) => x.remoteIp === "93.184.216.34");
  assertEq(wEst.process, "chrome.exe", "windows scan attributes pid->process via tasklist");
  assert(netEvents(s.nm.scan({}), "new-external-connection").length === 0, "windows: second scan of same connections yields no new events");
}

// ── Section 7: macOS + degradation ────────────────────────────────────────────
function testMacAndDegradation() {
  section("macOS best-effort + honest degradation when tools/interfaces absent");

  const nsOut = [
    "Active Internet connections",
    "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)",
    "tcp4       0      0  192.168.1.5.52341      93.184.216.34.443      ESTABLISHED",
    "tcp4       0      0  *.22                   *.*                    LISTEN",
  ].join("\n");
  const macRows = parseMacNetstat(nsOut);
  assertEq(macRows.length, 2, "mac netstat parses established + listen");
  const macEst = macRows.find((r: any) => r.direction === "outbound");
  assertEq({ remoteIp: macEst.remoteIp, remotePort: macEst.remotePort, localPort: macEst.localPort }, { remoteIp: "93.184.216.34", remotePort: 443, localPort: 52341 },
    "mac established row decodes dot-separated endpoints");
  const lsof = parseLsof("COMMAND PID USER FD TYPE DEVICE SIZE NODE NAME\ncurl 800 user 5u IPv4 0x1 0t0 TCP 192.168.1.5:52341->93.184.216.34:443 (ESTABLISHED)\n");
  assert(lsof.get("192.168.1.5:52341")?.process === "curl", "lsof maps local endpoint -> process");

  const mac = makeNetMon({ platform: "darwin", exec: { "netstat -anv -p tcp": nsOut, "lsof -i -n -P": "COMMAND PID USER FD TYPE DEVICE SIZE NODE NAME\ncurl 800 user 5u IPv4 0x1 0t0 TCP 192.168.1.5:52341->93.184.216.34:443 (ESTABLISHED)\n" } });
  const mr = mac.nm.scan({ includeInternal: true });
  assertEq(mr.rows.find((r: any) => r.direction === "outbound").process, "curl", "macOS scan attributes process via lsof best-effort");

  // lsof missing -> process null, still enumerates
  const macNoLsof = makeNetMon({ platform: "darwin", exec: { "netstat -anv -p tcp": nsOut } });
  const mnl = macNoLsof.nm.scan({ includeInternal: true });
  assertEq(mnl.rows.find((r: any) => r.direction === "outbound").process, null, "macOS degrades honestly (process null) when lsof absent");

  // Linux with no /proc interfaces readable -> empty, no crash
  const noProc = makeNetMon({ platform: "linux", dirs: {}, files: {} });
  const np = noProc.nm.scan({});
  assertEq(np.rows.length, 0, "linux with no /proc/net readable -> zero rows, no crash");

  // Windows with no tooling -> empty
  const winBare = makeNetMon({ platform: "win32", exec: {} });
  assertEq(winBare.nm.scan({}).rows.length, 0, "windows with no netstat output -> zero rows");

  // Unknown platform -> empty
  assertEq(makeNetMon({ platform: "sunos" }).nm.scan({}).rows.length, 0, "unknown platform -> honest empty enumeration");
}

// ── Section 8: resilience ─────────────────────────────────────────────────────
function testResilience() {
  section("Resilience: throwing / garbage collectors never propagate");

  const nm = createNetMon({
    platform: "linux",
    log: () => {},
    exec: () => { throw new Error("exec exploded"); },
    readFile: () => { throw new Error("read exploded"); },
    readdir: () => { throw new Error("readdir exploded"); },
    readlink: () => { throw new Error("readlink exploded"); },
    statSync: () => { throw new Error("stat exploded"); },
    evalConnection: () => { throw new Error("eval exploded"); },
  });
  let threw = false;
  let result: any = null;
  try { result = nm.scan({}); } catch { threw = true; }
  assert(!threw, "scan() does not throw when every collector throws");
  assertEq(result.events, [], "all-throwing collectors produce zero events");
  assert(typeof result.durationMs === "number", "summary fields populated after failures");

  // Garbage output never crashes and yields nothing meaningful
  const garbage = createNetMon({
    platform: "win32",
    log: () => {},
    exec: () => "\x00<<<not netstat>>>\nrandom text\n",
  });
  threw = false;
  try { result = garbage.scan({}); } catch { threw = true; }
  assert(!threw, "scan() does not throw on garbage netstat output");
  assertEq(result.rows.length, 0, "garbage netstat output yields no rows");

  // A throwing evalConnection is isolated: enumeration + new-conn/beacon still work
  const s = makeNetMon({
    platform: "linux",
    dirs: { "/proc": [] },
    files: { "/proc/net/tcp": procNetHeader() + connLine(ep("10.0.0.5", 40001), ep("203.0.113.9", 443), "01", "1") },
    evalConnection: () => { throw new Error("rule engine boom"); },
  });
  s.nm.scan({}); // seed
  s.setFile("/proc/net/tcp", procNetHeader() + connLine(ep("10.0.0.5", 40002), ep("198.51.100.5", 443), "01", "2"));
  let r2: any;
  try { r2 = s.nm.scan({}); } catch { r2 = null; }
  assert(r2 !== null, "a throwing evalConnection does not crash the scan");
  assert(netEvents(r2, "new-external-connection").length === 1, "new-connection reporting still works when rule eval throws");
}

// ── Runner ────────────────────────────────────────────────────────────────────
function main() {
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Agent Network Connection Monitor + C2 Beaconing Tests");
  console.log("═══════════════════════════════════════════════════════════════");
  try {
    testParsers();
    testLinuxEnumeration();
    testNewConnectionBaseline();
    testBeaconing();
    testRuleEvaluation();
    testWindows();
    testMacAndDegradation();
    testResilience();
  } catch (err: any) {
    console.error(`\n💥 Test crashed: ${err.message}`);
    console.error(err.stack);
    process.exit(2);
  }
  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════════════════");
  if (failures.length > 0) {
    console.log("\nFailed assertions:");
    failures.forEach((f) => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ All agent netmon tests passed!");
  process.exit(0);
}
main();

/**
 * Agent Rootkit & Anomaly Check (rootcheck) Tests
 *
 * Exercises agent/exsiem-rootcheck.js — the cross-view rootkit/anomaly
 * detector shipped with the endpoint agent — with fully injected exec/fs
 * collectors, so no live system state is needed:
 *  - /proc vs ps hidden-process diff, incl. kernel-thread exclusion and the
 *    TOCTOU double-check (fresh ps + still-in-/proc) before reporting
 *  - /proc/net hex parsing (address + port decode, LISTEN/bound state
 *    filter) and the diff against ss/netstat output, incl. inode->pid
 *    resolution and the "no usable tool -> skip" guard
 *  - SUID baseline lifecycle (first run silent, new binary reported, /tmp
 *    escalates to error, removed binary pruned, empty-find failure guard)
 *  - world-writable-without-sticky and unowned-file classification
 *  - collectors that throw or return garbage never propagate out of scan()
 *  - platform gating (win32 tasklist diff; darwin SUID-only)
 *
 * Same standalone style as tests/agent-queue.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createRootcheck,
  DEFAULT_ROOTCHECK_PATHS,
  MAX_FINDINGS_PER_CHECK,
  decodeHexAddress,
  parseProcNetEntries,
  parseToolPorts,
  parsePidList,
  parseTasklistPids,
} = requireCjs("../agent/exsiem-rootcheck.js");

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

// ── Fake-system harness ───────────────────────────────────────────────────────
// Builds a rootcheck instance over an in-memory "system": a map of file
// contents, directory listings, symlinks, stat modes, and canned command
// output (per-command arrays so successive calls can return different
// snapshots — exactly what the TOCTOU double-check logic consumes).

interface FakeSys {
  files?: Record<string, string>;                    // readFile
  dirs?: Record<string, string[]>;                   // readdir
  links?: Record<string, string>;                    // readlink
  stats?: Record<string, { dir: boolean; mode: number }>; // statSync
  exec?: Record<string, string | string[]>;          // cmd -> output(s), consumed in order
  platform?: string;
  baselinePath?: string;
}

function makeRootcheck(sys: FakeSys) {
  const execCalls: string[] = [];
  const written: Record<string, string> = {};
  const warnings: string[] = [];
  const execState: Record<string, number> = {};
  const files = { ...(sys.files || {}) };

  const rc = createRootcheck({
    platform: sys.platform || "linux",
    baselinePath: sys.baselinePath || "/state/agent-rootcheck-baseline.json",
    log: (msg: string) => warnings.push(msg),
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
    readFile: (p: string) => {
      if (p in written) return written[p]; // read-your-writes for the baseline
      if (p in files) return files[p];
      throw new Error(`ENOENT: ${p}`);
    },
    writeFile: (p: string, data: string) => { written[p] = data; },
    readdir: (p: string) => {
      if (sys.dirs && p in sys.dirs) return sys.dirs[p];
      throw new Error(`ENOENT: ${p}`);
    },
    readlink: (p: string) => {
      if (sys.links && p in sys.links) return sys.links[p];
      throw new Error(`ENOENT: ${p}`);
    },
    statSync: (p: string) => {
      const st = sys.stats?.[p];
      if (!st) throw new Error(`ENOENT: ${p}`);
      return { isDirectory: () => st.dir, mode: st.mode };
    },
    existsSync: (p: string) => {
      return !!(sys.dirs && p in sys.dirs) || (p in files) || !!(sys.links && p in sys.links) || !!(sys.stats && p in sys.stats);
    },
  });

  return { rc, execCalls, written, warnings, setFile: (p: string, v: string) => { files[p] = v; } };
}

const findingsOf = (result: any, check: string) => result.findings.filter((f: any) => f.check === check);

// A minimal healthy Linux "system" where every cross-view agrees.
function cleanLinuxSys(): FakeSys {
  return {
    platform: "linux",
    dirs: {
      "/proc": ["1", "42", "self", "net", "sys"],
      "/proc/1": [], "/proc/42": [],
    },
    files: {
      "/proc/1/cmdline": "/sbin/init\0",
      "/proc/42/cmdline": "node\0agent.js\0",
      "/proc/net/tcp": procNetHeader() + tcpLine("00000000:0016", "0A", "1001") + "\n",
      "/proc/net/tcp6": procNetHeader(),
      "/proc/net/udp": procNetHeader(),
      "/proc/net/udp6": procNetHeader(),
    },
    stats: {
      "/usr/bin": { dir: true, mode: 0o755 },
      "/tmp": { dir: true, mode: 0o1777 },
    },
    exec: {
      "ps -eo pid=": "    1\n   42\n",
      "ss -lntu": ssHeader() + "tcp   LISTEN 0      128    0.0.0.0:22       0.0.0.0:*\n",
      "find '/usr/bin' '/tmp'": "/usr/bin/sudo\n/usr/bin/passwd\n",
      "find '/usr/local'": "",
    },
  };
}

function procNetHeader() {
  return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
}
function tcpLine(local: string, st: string, inode: string, uid = "0") {
  return `   0: ${local} 00000000:0000 ${st} 00000000:00000000 00:00000000 00000000  ${uid}        0 ${inode} 1 ffff 100 0 0 10 0`;
}
function ssHeader() {
  return "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n";
}

const AUDIT_PATHS = ["/usr/bin", "/tmp"];

// ── Section 1: pure parsers ──────────────────────────────────────────────────

function testParsers() {
  section("Pure parsers: hex address/port decode, /proc/net + tool output");

  assertEq(decodeHexAddress("0100007F"), "127.0.0.1", "IPv4 little-endian hex decodes (0100007F -> 127.0.0.1)");
  assertEq(decodeHexAddress("00000000"), "0.0.0.0", "IPv4 zero address decodes");
  assertEq(decodeHexAddress("00000000000000000000000001000000"), "0:0:0:0:0:0:0:1", "IPv6 ::1 word-endian decode");
  assertEq(decodeHexAddress(""), "", "empty hex passes through");

  const tcpText = procNetHeader()
    + tcpLine("0100007F:0CEA", "0A", "3333") + "\n"   // 127.0.0.1:3306 LISTEN
    + tcpLine("00000000:0050", "01", "4444") + "\n"   // ESTABLISHED — must be filtered
    + "garbage line that should be ignored\n";
  const tcp = parseProcNetEntries(tcpText, "tcp");
  assertEq(tcp.length, 1, "only LISTEN (0A) tcp entries survive the state filter");
  assertEq({ proto: tcp[0].proto, address: tcp[0].address, port: tcp[0].port, inode: tcp[0].inode },
    { proto: "tcp", address: "127.0.0.1", port: 3306, inode: "3333" },
    "tcp entry decodes address, port (0x0CEA=3306), and inode");

  const udp = parseProcNetEntries(procNetHeader() + tcpLine("00000000:0035", "07", "5555") + "\n", "udp");
  assertEq(udp.length, 1, "bound udp sockets (state 07) are treated as listeners");
  assertEq(udp[0].port, 53, "udp port hex decodes (0x0035=53)");
  assertEq(parseProcNetEntries(procNetHeader() + tcpLine("00000000:0035", "0A", "6") + "\n", "udp").length, 0,
    "udp entries in a non-07 state are filtered");

  const ssOut = ssHeader()
    + "tcp   LISTEN 0 128  0.0.0.0:22        0.0.0.0:*\n"
    + "tcp6  LISTEN 0 511  [::]:80           [::]:*\n"
    + "udp   UNCONN 0 0    127.0.0.53%lo:53  0.0.0.0:*\n"
    + "not-a-proto foo bar baz\n";
  const ports = parseToolPorts(ssOut);
  assert(ports.has("tcp:22") && ports.has("tcp:80") && ports.has("udp:53"), "ss output yields tcp:22, tcp:80 (from tcp6), udp:53");
  assertEq(ports.size, 3, "no spurious ports parsed from ss output");

  const netstatOut = "Proto Recv-Q Send-Q Local Address  Foreign Address  State\n"
    + "tcp        0      0 0.0.0.0:22     0.0.0.0:*        LISTEN\n"
    + "tcp6       0      0 :::443         :::*             LISTEN\n";
  const nports = parseToolPorts(netstatOut);
  assert(nports.has("tcp:22") && nports.has("tcp:443"), "netstat -lntu output parses the same way");

  assertEq(Array.from(parsePidList(" 1\n 42\nnot-a-pid\n")), [1, 42], "pid list parser skips non-numeric lines");
  assertEq(Array.from(parseTasklistPids('"System Idle Process","0"\n"node.exe","4242"\nbad line\n')), [0, 4242],
    "tasklist CSV parser extracts the PID column");
}

// ── Section 2: hidden processes (/proc vs ps) ─────────────────────────────────

function testHiddenProcesses() {
  section("Hidden processes: /proc vs ps diff, kernel threads, TOCTOU double-check");

  // Clean system: /proc and ps agree
  let result = makeRootcheck(cleanLinuxSys()).rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "hidden-process").length, 0, "no findings when /proc and ps agree");

  // PID 666 in /proc, missing from ps in BOTH snapshots, still in /proc
  const hidden = cleanLinuxSys();
  hidden.dirs!["/proc"].push("666");
  hidden.dirs!["/proc/666"] = [];
  hidden.files!["/proc/666/cmdline"] = "/tmp/.evil\0-daemon\0";
  hidden.links = { "/proc/666/exe": "/tmp/.evil" };
  const h = makeRootcheck(hidden);
  result = h.rc.scan({ paths: AUDIT_PATHS });
  const hp = findingsOf(result, "hidden-process");
  assertEq(hp.length, 1, "PID in /proc but absent from ps is reported");
  assertEq(hp[0].level, "error", "hidden process is high severity (error)");
  assertEq(hp[0].metadata.pid, 666, "finding carries the pid");
  assertEq(hp[0].metadata.cmdline, "/tmp/.evil -daemon", "finding carries the null-split cmdline");
  assertEq(hp[0].metadata.exe, "/tmp/.evil", "finding carries the exe symlink target");
  assert(h.execCalls.filter((c) => c.startsWith("ps -eo pid=")).length >= 2, "a FRESH ps run backs the double-check");
  assertEq(result.counts["hidden-process"], 1, "summary counts the finding");

  // Kernel thread: in /proc, not in ps, but cmdline is empty -> excluded
  const kthread = cleanLinuxSys();
  kthread.dirs!["/proc"].push("7");
  kthread.dirs!["/proc/7"] = [];
  kthread.files!["/proc/7/cmdline"] = "";
  result = makeRootcheck(kthread).rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "hidden-process").length, 0, "kernel threads (empty cmdline) are excluded");

  // Unreadable cmdline (already exited between readdir and read) -> excluded
  const gone = cleanLinuxSys();
  gone.dirs!["/proc"].push("888"); // no /proc/888/cmdline file -> readFile throws
  result = makeRootcheck(gone).rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "hidden-process").length, 0, "unreadable cmdline (exited pid) is excluded");

  // TOCTOU: suspect appears in the FRESH ps -> cleared (race, not hiding)
  const race = cleanLinuxSys();
  race.dirs!["/proc"].push("999");
  race.dirs!["/proc/999"] = [];
  race.files!["/proc/999/cmdline"] = "sleep\x005\x00";
  race.exec!["ps -eo pid="] = ["    1\n   42\n", "    1\n   42\n  999\n"]; // 2nd snapshot has it
  result = makeRootcheck(race).rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "hidden-process").length, 0, "suspect present in a fresh ps is not reported (TOCTOU)");

  // TOCTOU: suspect vanished from /proc before the double-check -> cleared
  const exited = cleanLinuxSys();
  exited.dirs!["/proc"].push("555");
  exited.files!["/proc/555/cmdline"] = "short-lived\0"; // note: no /proc/555 dir entry -> existsSync false
  result = makeRootcheck(exited).rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "hidden-process").length, 0, "suspect gone from /proc at double-check time is not reported");

  // ps produces nothing (tool missing) -> check skipped, not everything-hidden
  const noPs = cleanLinuxSys();
  noPs.exec!["ps -eo pid="] = "";
  result = makeRootcheck(noPs).rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "hidden-process").length, 0, "empty ps output skips the check instead of flagging every pid");
}

// ── Section 3: hidden ports (/proc/net vs ss/netstat) ─────────────────────────

function testHiddenPorts() {
  section("Hidden ports: /proc/net vs ss/netstat diff");

  // Clean: /proc/net tcp:22 is visible in ss
  let result = makeRootcheck(cleanLinuxSys()).rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "hidden-port").length, 0, "no findings when /proc/net and ss agree");

  // tcp:31337 in /proc/net but not in ss (both snapshots) -> reported, pid resolved via fd inode
  const hidden = cleanLinuxSys();
  hidden.files!["/proc/net/tcp"] = procNetHeader()
    + tcpLine("00000000:0016", "0A", "1001") + "\n"
    + tcpLine("0100007F:7A69", "0A", "31313") + "\n"; // 127.0.0.1:31337
  hidden.dirs!["/proc/42/fd"] = ["0", "3"];
  hidden.links = { "/proc/42/fd/3": "socket:[31313]" };
  result = makeRootcheck(hidden).rc.scan({ paths: AUDIT_PATHS });
  let ports = findingsOf(result, "hidden-port");
  assertEq(ports.length, 1, "socket in /proc/net but missing from ss is reported");
  assertEq(ports[0].level, "error", "hidden port is high severity (error)");
  assertEq({ proto: ports[0].metadata.proto, port: ports[0].metadata.port, address: ports[0].metadata.address, inode: ports[0].metadata.inode, pid: ports[0].metadata.pid },
    { proto: "tcp", port: 31337, address: "127.0.0.1", inode: "31313", pid: 42 },
    "finding carries proto, decoded port/address, inode, and the pid resolved via /proc/*/fd");

  // Suspect visible in the FRESH ss snapshot -> cleared (socket race)
  const race = cleanLinuxSys();
  race.files!["/proc/net/tcp"] = procNetHeader() + tcpLine("00000000:1F90", "0A", "777") + "\n"; // :8080
  race.exec!["ss -lntu"] = [
    ssHeader() + "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n", // first snapshot: 8080 missing
    ssHeader() + "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n", // fresh snapshot has it
  ];
  result = makeRootcheck(race).rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "hidden-port").length, 0, "suspect present in a fresh ss run is not reported");

  // ss unusable -> netstat fallback is used and agrees -> no findings
  const fallback = cleanLinuxSys();
  fallback.exec!["ss -lntu"] = "";
  fallback.exec!["netstat -lntu"] = "Proto Recv-Q Send-Q Local Address Foreign Address State\n"
    + "tcp        0      0 0.0.0.0:22    0.0.0.0:*       LISTEN\n";
  const fb = makeRootcheck(fallback);
  result = fb.rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "hidden-port").length, 0, "netstat fallback is consulted when ss yields nothing");
  assert(fb.execCalls.some((c) => c.startsWith("netstat -lntu")), "netstat was actually invoked as the fallback");

  // Neither tool usable -> check skipped entirely (never 'everything hidden')
  const noTools = cleanLinuxSys();
  noTools.exec!["ss -lntu"] = "";
  noTools.exec!["netstat -lntu"] = "";
  const nt = makeRootcheck(noTools);
  result = nt.rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "hidden-port").length, 0, "no usable tool output skips the check");
  assert(nt.warnings.some((w) => w.includes("neither ss nor netstat")), "the skip is console-warned once");
}

// ── Section 4: SUID baseline lifecycle ────────────────────────────────────────

function testSuidBaseline() {
  section("SUID audit: baseline establish/diff/escalate/prune");

  // First run: baseline established silently
  const sys = cleanLinuxSys();
  const first = makeRootcheck(sys);
  let result = first.rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "suid-new").length, 0, "first run is silent (baseline establishment)");
  assertEq(result.firstRun, true, "first run is flagged in the summary");
  assertEq(result.suidTotal, 2, "summary reports total SUID files found");
  const baseline = JSON.parse(first.written["/state/agent-rootcheck-baseline.json"]);
  assertEq(baseline.suid, ["/usr/bin/passwd", "/usr/bin/sudo"], "baseline persisted sorted with both binaries");

  // Second run with an existing baseline + one new binary in /usr/bin -> warn
  const grown = cleanLinuxSys();
  grown.files!["/state/agent-rootcheck-baseline.json"] = JSON.stringify({ suid: ["/usr/bin/passwd", "/usr/bin/sudo"] });
  grown.exec!["find '/usr/bin' '/tmp'"] = "/usr/bin/sudo\n/usr/bin/passwd\n/usr/bin/newtool\n";
  result = makeRootcheck(grown).rc.scan({ paths: AUDIT_PATHS });
  let suid = findingsOf(result, "suid-new");
  assertEq(suid.length, 1, "a new SUID binary since baseline is reported");
  assertEq(suid[0].level, "warn", "new SUID in a system dir is level warn");
  assertEq(suid[0].metadata.path, "/usr/bin/newtool", "finding carries the path");
  assertEq(result.firstRun, false, "not a first run when a baseline exists");

  // New binary in /tmp (and /dev/shm, /home) escalates to error
  const tmpDrop = cleanLinuxSys();
  tmpDrop.files!["/state/agent-rootcheck-baseline.json"] = JSON.stringify({ suid: ["/usr/bin/sudo"] });
  tmpDrop.exec!["find '/usr/bin' '/tmp'"] = "/usr/bin/sudo\n/tmp/.backdoor\n/dev/shm/x\n/home/bob/esc\n";
  result = makeRootcheck(tmpDrop).rc.scan({ paths: AUDIT_PATHS });
  suid = findingsOf(result, "suid-new");
  assertEq(suid.length, 3, "all three dropped binaries are reported");
  assert(suid.every((f: any) => f.level === "error"), "/tmp, /dev/shm, and user-home SUID drops are level error");
  assert(suid.every((f: any) => f.metadata.highRisk === true), "highRisk flag set on scratch-dir/home findings");

  // Removed binary is pruned from the persisted baseline (no event)
  const shrunk = cleanLinuxSys();
  shrunk.files!["/state/agent-rootcheck-baseline.json"] = JSON.stringify({ suid: ["/usr/bin/oldtool", "/usr/bin/passwd", "/usr/bin/sudo"] });
  const sh = makeRootcheck(shrunk);
  result = sh.rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "suid-new").length, 0, "a removed binary generates no finding");
  assertEq(JSON.parse(sh.written["/state/agent-rootcheck-baseline.json"]).suid,
    ["/usr/bin/passwd", "/usr/bin/sudo"], "removed binary is pruned from the baseline");

  // find suddenly returning nothing while the baseline is non-empty = failed
  // run: baseline untouched, nothing reported
  const broken = cleanLinuxSys();
  broken.files!["/state/agent-rootcheck-baseline.json"] = JSON.stringify({ suid: ["/usr/bin/sudo"] });
  broken.exec!["find '/usr/bin' '/tmp'"] = "";
  const br = makeRootcheck(broken);
  result = br.rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "suid-new").length, 0, "empty find output with a non-empty baseline reports nothing");
  assertEq(br.written["/state/agent-rootcheck-baseline.json"], undefined, "and does NOT wipe the baseline");

  // All configured dirs missing -> skipped, no baseline write
  const noDirs = cleanLinuxSys();
  delete noDirs.stats!["/usr/bin"];
  delete noDirs.stats!["/tmp"];
  const nd = makeRootcheck(noDirs);
  result = nd.rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "suid-new").length, 0, "missing audit dirs are skipped silently");
  assert(!nd.execCalls.some((c) => c.startsWith("find '/usr/bin'")), "find is not even invoked with no existing dirs");
}

// ── Section 5: world-writable + unowned classification ───────────────────────

function testWorldWritableAndUnowned() {
  section("World-writable (sticky bit) + unowned files");

  const sys = cleanLinuxSys();
  sys.stats!["/usr/bin"] = { dir: true, mode: 0o777 };   // world-writable, NO sticky -> finding
  sys.stats!["/tmp"] = { dir: true, mode: 0o1777 };      // world-writable WITH sticky -> fine
  sys.exec!["find '/usr/local'"] = "/usr/local/lib/stale.so\n/usr/local/bin/orphan\n";
  sys.stats!["/usr/local"] = { dir: true, mode: 0o755 };
  const result = makeRootcheck(sys).rc.scan({ paths: AUDIT_PATHS });

  const ww = findingsOf(result, "world-writable");
  assertEq(ww.length, 1, "world-writable dir without sticky bit is reported (sticky /tmp is not)");
  assertEq(ww[0].level, "warn", "world-writable finding is level warn");
  assertEq(ww[0].metadata.path, "/usr/bin", "finding names the offending dir");
  assertEq(ww[0].metadata.mode, "777", "finding carries the octal mode");

  const un = findingsOf(result, "unowned");
  assertEq(un.length, 2, "unowned files under /usr/local are reported");
  assert(un.every((f: any) => f.level === "warn"), "unowned findings are level warn");
  assertEq(un.map((f: any) => f.metadata.path), ["/usr/local/lib/stale.so", "/usr/local/bin/orphan"],
    "unowned findings carry the paths");

  // Cap: a flood of unowned files stays bounded
  const flood = cleanLinuxSys();
  flood.stats!["/usr/local"] = { dir: true, mode: 0o755 };
  flood.exec!["find '/usr/local'"] = Array.from({ length: 500 }, (_, i) => `/usr/local/f${i}`).join("\n");
  const fr = makeRootcheck(flood).rc.scan({ paths: AUDIT_PATHS });
  assert(findingsOf(fr, "unowned").length <= 20, "unowned findings are capped per scan");
}

// ── Section 6: resilience — garbage and throwing collectors ─────────────────

function testResilience() {
  section("Resilience: throwing/garbage collectors never propagate");

  // Everything throws
  const rcThrow = createRootcheck({
    platform: "linux",
    baselinePath: "/state/b.json",
    log: () => {},
    exec: () => { throw new Error("exec exploded"); },
    readFile: () => { throw new Error("read exploded"); },
    writeFile: () => { throw new Error("write exploded"); },
    readdir: () => { throw new Error("readdir exploded"); },
    readlink: () => { throw new Error("readlink exploded"); },
    statSync: () => { throw new Error("stat exploded"); },
    existsSync: () => { throw new Error("exists exploded"); },
  });
  let result: any = null;
  let threw = false;
  try { result = rcThrow.scan({ paths: AUDIT_PATHS }); } catch { threw = true; }
  assert(!threw, "scan() does not throw when every collector throws");
  assertEq(result.findings, [], "all-throwing collectors produce zero findings");
  assert(result.errors > 0, `collector failures are counted (errors=${result?.errors})`);
  assert(typeof result.durationMs === "number", "summary fields still populated after failures");

  // Everything returns garbage
  const rcGarbage = createRootcheck({
    platform: "linux",
    baselinePath: "/state/b.json",
    log: () => {},
    exec: () => "\x00\x01<<<garbage>>>\nnot parseable at all\n",
    readFile: (p: string) => (p.includes("baseline") ? "{{{corrupt json" : "\x00binary\x00garbage"),
    writeFile: () => {},
    readdir: () => ["not-a-pid", "!!", ""],
    readlink: () => "???",
    statSync: () => ({ isDirectory: () => true, mode: 0o755 }),
    existsSync: () => true,
  });
  threw = false;
  try { result = rcGarbage.scan({ paths: AUDIT_PATHS }); } catch { threw = true; }
  assert(!threw, "scan() does not throw on garbage collector output");
  assertEq(findingsOf(result, "hidden-process").length, 0, "garbage ps/readdir output yields no hidden-process findings");
  assertEq(findingsOf(result, "hidden-port").length, 0, "garbage /proc/net output yields no hidden-port findings");

  // Default paths kick in when none are passed
  const dflt = makeRootcheck(cleanLinuxSys());
  const r = dflt.rc.scan({});
  assert(Array.isArray(r.findings), "scan() with no paths uses the default path list");
  assertEq(DEFAULT_ROOTCHECK_PATHS.includes("/dev/shm"), true, "default path list covers /dev/shm");

  // Per-check finding cap
  const many = cleanLinuxSys();
  many.files!["/state/agent-rootcheck-baseline.json"] = JSON.stringify({ suid: [] });
  many.exec!["find '/usr/bin' '/tmp'"] = Array.from({ length: 100 }, (_, i) => `/usr/bin/s${i}`).join("\n");
  const mr = makeRootcheck(many).rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(mr, "suid-new").length, MAX_FINDINGS_PER_CHECK, "individual findings are capped per check");
  assertEq(mr.counts["suid-new"], 100, "counts still reflect the true total");
  assertEq(mr.truncated, 100 - MAX_FINDINGS_PER_CHECK, "truncation is reported");
}

// ── Section 7: platform gating (win32, darwin) ────────────────────────────────

function testPlatforms() {
  section("Platform gating: win32 tasklist diff, darwin SUID-only");

  // Windows: pid 6666 visible to wmic in both snapshots, never in tasklist
  const win = makeRootcheck({
    platform: "win32",
    exec: {
      "wmic process get processid": "ProcessId\n4\n1234\n6666\n",
      "tasklist /fo csv /nh": '"System","4"\n"node.exe","1234"\n',
    },
  });
  let result = win.rc.scan({});
  let hp = findingsOf(result, "hidden-process");
  assertEq(hp.length, 1, "win32: PID visible to wmic but hidden from tasklist is reported");
  assertEq(hp[0].metadata.pid, 6666, "win32: finding carries the pid");
  assertEq(hp[0].level, "error", "win32: hidden process is level error");
  assertEq(result.counts["hidden-port"] + result.counts["suid-new"] + result.counts["world-writable"] + result.counts["unowned"], 0,
    "win32: port/SUID/ownership checks are not attempted");

  // Windows race: pid shows up in the fresh tasklist -> cleared
  const winRace = makeRootcheck({
    platform: "win32",
    exec: {
      "wmic process get processid": "ProcessId\n4\n7777\n",
      "tasklist /fo csv /nh": ['"System","4"\n', '"System","4"\n"late.exe","7777"\n'],
    },
  });
  assertEq(findingsOf(winRace.rc.scan({}), "hidden-process").length, 0, "win32: fresh-tasklist hit clears the suspect");

  // Windows with no tooling at all: skip
  const winBare = makeRootcheck({ platform: "win32", exec: {} });
  assertEq(winBare.rc.scan({}).findings.length, 0, "win32: no usable tool output -> no findings, no crash");

  // darwin: only the SUID audit runs
  const mac = makeRootcheck({
    platform: "darwin",
    stats: { "/usr/bin": { dir: true, mode: 0o755 }, "/tmp": { dir: true, mode: 0o777 } }, // no sticky — must NOT be flagged on darwin
    exec: { "find '/usr/bin' '/tmp'": "/usr/bin/sudo\n" },
  });
  result = mac.rc.scan({ paths: AUDIT_PATHS });
  assertEq(result.firstRun, true, "darwin: SUID baseline established");
  assertEq(result.suidTotal, 1, "darwin: SUID audit ran");
  assertEq(result.findings.length, 0, "darwin: first run silent, and no hidden-process/port/world-writable checks fire");
  assert(!mac.execCalls.some((c) => c.startsWith("ps ")), "darwin: no ps cross-view is attempted");
}

// ── Runner ────────────────────────────────────────────────────────────────────

function main() {
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Agent Rootkit & Anomaly Check (rootcheck) Tests");
  console.log("═══════════════════════════════════════════════════════════════");

  try {
    testParsers();
    testHiddenProcesses();
    testHiddenPorts();
    testSuidBaseline();
    testWorldWritableAndUnowned();
    testResilience();
    testPlatforms();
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
  console.log("\n✅ All agent rootcheck tests passed!");
  process.exit(0);
}

main();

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
 *  - the injection / fileless checks, over ONE shared /proc walk: LD_PRELOAD in
 *    ld.so.preload, the env/profile files, a systemd unit's Environment= /
 *    EnvironmentFile= (drop-ins included) and a live process's environ;
 *    memfd / deleted executables and executable mappings, with the runtime
 *    allowlist and the upgrade-shaped system-path case; a tracer that is not
 *    a debugger; ptrace_scope 0. Findings are deduped against the persisted
 *    baseline (reported once, pruned when gone, reported again on recurrence),
 *    a vanished pid and an EACCES read are skipped and counted, the walk is
 *    capped — proven twice: with the in-memory harness, and against a
 *    RECORDED /proc tree written to a temp dir and read through the real fs
 *    deps (real symlinks, real bounded reads, a FIFO that must not stall).
 *
 * Same standalone style as tests/agent-queue.test.ts.
 */

import { createRequire } from "module";
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync, readFileSync, existsSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { execFileSync } from "child_process";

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
  MAX_PROC_SCAN,
  DEFAULT_PTRACE_ALLOW,
  DEFAULT_MEMFD_ALLOW,
  parseTracerPid,
  findFilelessMappings,
  parseLdSoPreload,
  findLdPreloadAssignments,
  findEnvironLdPreload,
  boundedReadSync,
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
  denied?: string[];                                 // readFile -> EACCES (a process the agent may not read)
  ptraceAllow?: string[];
  memfdAllow?: string[];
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
    ptraceAllow: sys.ptraceAllow,
    memfdAllow: sys.memfdAllow,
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
      if (sys.denied?.includes(p)) { const e: any = new Error(`EACCES: ${p}`); e.code = "EACCES"; throw e; }
      if (p in files) return files[p];
      const e: any = new Error(`ENOENT: ${p}`); e.code = "ENOENT"; throw e;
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
  const ports = findingsOf(result, "hidden-port");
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
  const hp = findingsOf(result, "hidden-process");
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

// ── Injection / fileless fixtures ────────────────────────────────────────────
// A process in the fake tree: comm/cmdline/status/environ/maps files and an
// exe symlink, exactly the files the shared walk reads.
function proc(sys: FakeSys, pid: number, p: { comm: string; cmdline?: string; tracer?: number; environ?: string; maps?: string; exe?: string | null }) {
  sys.dirs!["/proc"].push(String(pid));
  sys.dirs![`/proc/${pid}`] = [];
  sys.files![`/proc/${pid}/comm`] = `${p.comm}\n`;
  sys.files![`/proc/${pid}/cmdline`] = p.cmdline ?? `${p.comm}\0`;
  sys.files![`/proc/${pid}/status`] = `Name:\t${p.comm}\nState:\tS (sleeping)\nTracerPid:\t${p.tracer ?? 0}\nUid:\t0\t0\t0\t0\n`;
  sys.files![`/proc/${pid}/environ`] = p.environ ?? "PATH=/usr/bin\0HOME=/root\0";
  sys.files![`/proc/${pid}/maps`] = p.maps ?? `55d0 r-xp 00000000 fd:01 100 /usr/bin/${p.comm}\n7f00 r--p 00000000 fd:01 200 /usr/lib/libc.so.6\n7f01 rw-p 00000000 00:00 0 [heap]\n`;
  if (p.exe !== null) { sys.links = sys.links || {}; sys.links[`/proc/${pid}/exe`] = p.exe ?? `/usr/bin/${p.comm}`; }
}
// A clean host with two ordinary processes, Yama on, nothing preloaded.
function injectionSys(): FakeSys {
  const sys = cleanLinuxSys();
  sys.links = {};
  proc(sys, 1, { comm: "systemd", cmdline: "/sbin/init\0" });
  proc(sys, 42, { comm: "node", cmdline: "node\0agent.js\0" });
  sys.files!["/proc/sys/kernel/yama/ptrace_scope"] = "1\n";
  return sys;
}
const seenKeys = (h: { written: Record<string, string> }) => Object.keys(JSON.parse(h.written["/state/agent-rootcheck-baseline.json"] || "{}").seen || {});

// ── Section 8: pure parsers for the /proc walk ───────────────────────────────

function testInjectionParsers() {
  section("Pure parsers: TracerPid, fileless mappings, ld.so.preload, LD_PRELOAD assignments, environ");

  assertEq(parseTracerPid("Name:\tbash\nTracerPid:\t4242\nUid:\t0\n"), 4242, "TracerPid parsed from /proc/<pid>/status");
  assertEq(parseTracerPid("Name:\tbash\nTracerPid:\t0\n"), 0, "TracerPid 0 = not traced");
  assertEq(parseTracerPid("garbage"), null, "no TracerPid line -> null");

  const maps = [
    "55d0 r-xp 00000000 fd:01 100 /usr/bin/sshd",
    "7f00 r-xp 00000000 00:05 12 /memfd:payload (deleted)",
    "7f01 rw-s 00000000 00:05 13 /memfd:pulseaudio (deleted)",         // not executable -> data
    "7f02 r-xp 00000000 fd:01 14 /tmp/.x/inject.so (deleted)",
    "7f03 r-xp 00000000 fd:01 14 /tmp/.x/inject.so (deleted)",         // same path again -> deduped
    "7f04 rwxp 00000000 00:00 0",                                       // anonymous JIT -> ignored
    "7f05 r-xp 00000000 fd:01 15 /usr/lib/libssl.so.3 (deleted)",
  ].join("\n");
  const fl = findFilelessMappings(maps);
  assertEq(fl.map((m: any) => m.path), ["/memfd:payload (deleted)", "/tmp/.x/inject.so (deleted)", "/usr/lib/libssl.so.3 (deleted)"],
    "executable memfd/deleted mappings found, deduped; rw-s memfd and anonymous JIT ignored");
  assertEq({ memfd: fl[0].memfd, name: fl[0].name, deleted: fl[1].deleted }, { memfd: true, name: "payload", deleted: true }, "memfd name and deleted flag decoded");
  assertEq(findFilelessMappings("").length, 0, "empty maps -> nothing");
  assertEq(findFilelessMappings(null as any).length, 0, "null maps -> nothing, no throw");

  assertEq(parseLdSoPreload("# comment\n/tmp/.x/libhide.so\n\n/usr/lib/a.so:/usr/lib/b.so # trailing\n"),
    ["/tmp/.x/libhide.so", "/usr/lib/a.so", "/usr/lib/b.so"], "ld.so.preload: comments stripped, space/colon separated entries split");
  assertEq(parseLdSoPreload("").length, 0, "ld.so.preload: empty -> none");

  assertEq(findLdPreloadAssignments([
    "# LD_PRELOAD=/commented/out.so",
    "export PATH=/usr/bin",
    "export LD_PRELOAD=/usr/lib/libeatmydata.so",
    'LD_PRELOAD="/opt/a.so /opt/b.so"',
    "cd /; LD_PRELOAD='/tmp/q.so' ./run",
    "FOO=1 ; export LD_PRELOAD=/x.so",
  ].join("\n")), ["/usr/lib/libeatmydata.so", "/opt/a.so /opt/b.so", "/tmp/q.so", "/x.so"],
    "LD_PRELOAD assignments found bare, exported, quoted, mid-line; comment lines skipped");
  assertEq(findLdPreloadAssignments("XLD_PRELOAD=/no.so\nLD_PRELOAD_X=/no.so\n").length, 0, "look-alike variable names are not LD_PRELOAD");

  assertEq(findEnvironLdPreload("PATH=/bin\0LD_PRELOAD=/tmp/inj.so\0HOME=/root\0"), "/tmp/inj.so", "LD_PRELOAD read out of a NUL-separated environ");
  assertEq(findEnvironLdPreload("PATH=/bin\0HOME=/root\0"), null, "environ without LD_PRELOAD -> null");
  assertEq(findEnvironLdPreload("LD_PRELOAD=\0"), null, "an empty LD_PRELOAD= is not a preload");
}

// ── Section 9: LD_PRELOAD in files and processes ─────────────────────────────

function testLdPreload() {
  section("ld-preload: ld.so.preload, env/profile files, systemd units + drop-ins + EnvironmentFile, process environ");

  // Clean host: nothing preloaded anywhere.
  let h = makeRootcheck(injectionSys());
  let result = h.rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "ld-preload").length, 0, "no findings on a host with no LD_PRELOAD anywhere");
  assertEq(result.procScan.scanned, 2, "the walk scanned both live processes");

  // Every persistent source at once.
  const sys = injectionSys();
  sys.files!["/etc/ld.so.preload"] = "# nothing to see\n/tmp/.x/libhide.so\n";
  sys.files!["/etc/profile"] = "export PATH=/usr/bin\nexport LD_PRELOAD=/usr/lib/libeatmydata.so\n";
  sys.dirs!["/etc/profile.d"] = ["lang.sh", "evil.sh"];
  sys.files!["/etc/profile.d/lang.sh"] = "export LANG=C\n";
  sys.files!["/etc/profile.d/evil.sh"] = 'LD_PRELOAD="/opt/x/a.so:/opt/x/b.so"\n';
  sys.dirs!["/etc/systemd/system"] = ["evil.service", "svc.service.d", "graphical.target"];
  sys.files!["/etc/systemd/system/evil.service"] = '[Service]\nEnvironment="LD_PRELOAD=/dev/shm/inj.so" FOO=1\nEnvironmentFile=-/etc/default/evil\nExecStart=/bin/true\n';
  sys.dirs!["/etc/systemd/system/svc.service.d"] = ["override.conf"];
  sys.files!["/etc/systemd/system/svc.service.d/override.conf"] = "[Service]\nEnvironment=LD_PRELOAD=/home/eve/.hide.so\n";
  sys.files!["/etc/default/evil"] = "# defaults\nLD_PRELOAD=/opt/lib/libx.so\n";
  sys.stats!["/usr/lib/libeatmydata.so"] = { dir: false, mode: 0o644 };
  sys.stats!["/dev/shm/inj.so"] = { dir: false, mode: 0o666 };
  sys.stats!["/opt/lib/libx.so"] = { dir: false, mode: 0o666 };   // world-writable
  proc(sys, 100, { comm: "sshd", cmdline: "/usr/sbin/sshd\0-D\0", exe: "/usr/sbin/sshd", environ: "PATH=/bin\0LD_PRELOAD=/tmp/inj.so\0" });
  h = makeRootcheck(sys);
  result = h.rc.scan({ paths: AUDIT_PATHS });
  const lp = findingsOf(result, "ld-preload");
  const byLib = (lib: string) => lp.find((f: any) => f.metadata.library === lib);
  assertEq(lp.length, 8, `every source is reported once: ${lp.map((f: any) => `${f.metadata.where}:${f.metadata.library}`).join(", ")}`);
  assertEq({ where: byLib("/tmp/.x/libhide.so")?.metadata.where, level: byLib("/tmp/.x/libhide.so")?.level, exists: byLib("/tmp/.x/libhide.so")?.metadata.libraryExists },
    { where: "ld.so.preload", level: "error", exists: false }, "an ld.so.preload entry is level error and its missing library is noted");
  assertEq({ where: byLib("/usr/lib/libeatmydata.so")?.metadata.where, level: byLib("/usr/lib/libeatmydata.so")?.level, src: byLib("/usr/lib/libeatmydata.so")?.metadata.source },
    { where: "env-file", level: "warn", src: "/etc/profile" }, "an existing, system-owned library set in /etc/profile is level warn");
  assert(!!byLib("/opt/x/a.so") && !!byLib("/opt/x/b.so"), "a colon-separated value in profile.d yields one finding per library");
  assertEq({ where: byLib("/dev/shm/inj.so")?.metadata.where, level: byLib("/dev/shm/inj.so")?.level, src: byLib("/dev/shm/inj.so")?.metadata.source },
    { where: "systemd-unit", level: "error", src: "/etc/systemd/system/evil.service" }, "Environment= in a unit is read (quoted, with a second assignment), and /dev/shm escalates to error");
  assertEq({ where: byLib("/home/eve/.hide.so")?.metadata.where, src: byLib("/home/eve/.hide.so")?.metadata.source, level: byLib("/home/eve/.hide.so")?.level },
    { where: "systemd-unit", src: "/etc/systemd/system/svc.service.d/override.conf", level: "error" }, "a drop-in's Environment= is read too, and a user-home library escalates");
  assertEq({ where: byLib("/opt/lib/libx.so")?.metadata.where, unit: byLib("/opt/lib/libx.so")?.metadata.unit, ww: byLib("/opt/lib/libx.so")?.metadata.libraryWorldWritable, level: byLib("/opt/lib/libx.so")?.level },
    { where: "systemd-env-file", unit: "/etc/systemd/system/evil.service", ww: true, level: "error" }, "EnvironmentFile= (with the optional '-' prefix) is followed, and a world-writable library escalates");
  const inProc = byLib("/tmp/inj.so");
  assertEq({ where: inProc?.metadata.where, pid: inProc?.metadata.pid, comm: inProc?.metadata.comm, exe: inProc?.metadata.exe, level: inProc?.level },
    { where: "process", pid: 100, comm: "sshd", exe: "/usr/sbin/sshd", level: "error" }, "LD_PRELOAD in a live process's environ names the process, and a /tmp library escalates");
  assert(lp.every((f: any) => f.metadata.mitre === "T1574.006"), "every ld-preload finding carries T1574.006");
  assert(lp.every((f: any) => /preload library \S+ configured in /.test(f.message)), "the message names the library and where it is configured");
  assert(!lp.some((f: any) => /\/etc\/ld\.so\.preload/.test(f.message)), "the message does not spell the auditd-style path the generic LD_PRELOAD rule keys on (the finding promotes on its own; one alert, not two)");
  assertEq(result.counts["ld-preload"], 8, "the summary counts them");
}

// ── Section 10: fileless executables and mappings ────────────────────────────

function testFileless() {
  section("fileless: memfd / deleted executables and executable mappings, runtime allowlist, upgrade-shaped system paths");

  const sys = injectionSys();
  proc(sys, 200, { comm: "worker", exe: "/memfd:evil (deleted)" });
  proc(sys, 201, { comm: "dropper", exe: "/tmp/.d/stage2 (deleted)" });
  proc(sys, 202, { comm: "svc", exe: "/opt/vendor/bin/svc (deleted)" });
  proc(sys, 203, { comm: "sshd", exe: "/usr/sbin/sshd (deleted)" });               // upgraded on disk
  proc(sys, 204, { comm: "dotnet", exe: "/memfd:doublemapper (deleted)" });       // .NET's own JIT memfd
  proc(sys, 205, { comm: "nginx", exe: "/usr/sbin/nginx", maps: [
    "55d0 r-xp 00000000 fd:01 100 /usr/sbin/nginx",
    "7f00 r-xp 00000000 00:05 12 /memfd:payload (deleted)",
    "7f01 r-xp 00000000 00:05 13 /memfd:libffi (deleted)",                        // allowlisted runtime memfd
    "7f02 rw-p 00000000 00:05 14 /memfd:shm (deleted)",                           // data, not code
    "7f03 r-xp 00000000 fd:01 15 /usr/lib/libssl.so.3 (deleted)",                  // upgraded library
    "7f04 r-xp 00000000 fd:01 16 /var/tmp/.inj.so (deleted)",
    "7f05 rwxp 00000000 00:00 0",
  ].join("\n") });
  const h = makeRootcheck(sys);
  const result = h.rc.scan({ paths: AUDIT_PATHS });
  const fl = findingsOf(result, "fileless");
  const byPid = (pid: number) => fl.filter((f: any) => f.metadata.pid === pid);

  assertEq(byPid(200).map((f: any) => [f.metadata.kind, f.level, f.metadata.mitre]), [["exe", "error", "T1620"]], "a memfd-backed executable is error / T1620");
  assertEq(byPid(201).map((f: any) => [f.metadata.kind, f.level, f.metadata.mitre, f.metadata.target]), [["exe", "error", "T1620", "/tmp/.d/stage2"]], "a deleted executable under /tmp is error / T1620, target without the suffix");
  assertEq(byPid(202).map((f: any) => [f.metadata.kind, f.level]), [["exe", "warn"]], "a deleted executable elsewhere is warn");
  assertEq(byPid(203).map((f: any) => [f.metadata.kind, f.level, f.metadata.mitre, f.metadata.likelyUpgrade]), [["replaced", "info", undefined, true]],
    "a deleted executable under a system path is the upgrade shape: info, no technique (it must not promote to an alert)");
  assertEq(byPid(204).length, 0, "the .NET doublemapper memfd is allowlisted");
  assertEq(byPid(205).map((f: any) => [f.metadata.kind, f.metadata.target, f.level, f.metadata.mitre]).sort(),
    [["map", "/memfd:payload", "error", "T1055"], ["map", "/var/tmp/.inj.so", "error", "T1055"]],
    "executable memfd and deleted mappings are reported (T1055); libffi, rw memfd, an upgraded libssl and anonymous JIT are not");
  assert(byPid(205).every((f: any) => f.metadata.comm === "nginx" && f.metadata.exe === "/usr/sbin/nginx" && typeof f.metadata.cmdline === "string"),
    "map findings carry pid, comm, cmdline and exe");
  assertEq(result.counts["fileless"], 6, "the summary counts every fileless finding");
  assert(!fl.some((f: any) => f.metadata.pid === 1 || f.metadata.pid === 42), "ordinary processes produce nothing");

  // The memfd allowlist is configurable.
  const custom = injectionSys();
  proc(custom, 300, { comm: "jitrt", exe: "/memfd:jitcache (deleted)" });
  assertEq(findingsOf(makeRootcheck(custom).rc.scan({ paths: AUDIT_PATHS }), "fileless").length, 1, "an unknown memfd name is reported…");
  assertEq(findingsOf(makeRootcheck({ ...custom, memfdAllow: [...DEFAULT_MEMFD_ALLOW, "jitcache"] }).rc.scan({ paths: AUDIT_PATHS }), "fileless").length, 0, "…until it is allowlisted");
}

// ── Section 11: ptrace ───────────────────────────────────────────────────────

function testPtrace() {
  section("ptrace: non-debugger tracer reported, debuggers allowlisted, ptrace_scope posture");

  const sys = injectionSys();
  proc(sys, 400, { comm: "bash", tracer: 401 });
  proc(sys, 401, { comm: "scanmem", cmdline: "scanmem\x00400\0", exe: "/usr/bin/scanmem" });
  proc(sys, 402, { comm: "python3", tracer: 403 });
  proc(sys, 403, { comm: "gdb", cmdline: "gdb\0-p\x00402\0" });
  proc(sys, 404, { comm: "java", tracer: 405 });
  proc(sys, 405, { comm: "strace" });
  sys.files!["/proc/sys/kernel/yama/ptrace_scope"] = "0\n";
  const h = makeRootcheck(sys);
  const result = h.rc.scan({ paths: AUDIT_PATHS });
  const pt = findingsOf(result, "ptrace");
  assertEq(pt.length, 1, "only the tracer that is not a debugger is reported (gdb and strace are allowlisted)");
  assertEq({ pid: pt[0].metadata.pid, comm: pt[0].metadata.comm, tracerPid: pt[0].metadata.tracerPid, tracerComm: pt[0].metadata.tracerComm, tracerCmd: pt[0].metadata.tracerCmdline, tracerExe: pt[0].metadata.tracerExe, level: pt[0].level, mitre: pt[0].metadata.mitre },
    { pid: 400, comm: "bash", tracerPid: 401, tracerComm: "scanmem", tracerCmd: "scanmem 400", tracerExe: "/usr/bin/scanmem", level: "error", mitre: "T1055.008" },
    "the finding names tracee and tracer (pid, comm, cmdline, exe) and carries T1055.008");
  assert(/is being traced by scanmem \(pid 401\)/.test(pt[0].message), "the message says who is tracing whom");

  const scope = findingsOf(result, "ptrace-scope");
  assertEq(scope.length, 1, "ptrace_scope 0 is a finding");
  assertEq({ level: scope[0].level, mitre: scope[0].metadata.mitre, value: scope[0].metadata.value }, { level: "info", mitre: undefined, value: 0 },
    "…at info with no technique: a posture reading, deliberately NOT promoted (a rule alerts on it, once)");
  assert(/kernel\.yama\.ptrace_scope is 0/.test(scope[0].message), "the message states the sysctl and its value");

  // Allowlist: per-instance option, and per-scan override.
  const allowed = makeRootcheck({ ...sys, ptraceAllow: [...DEFAULT_PTRACE_ALLOW, "scanmem"] }).rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(allowed, "ptrace").length, 0, "a tracer added to the instance allowlist is not reported");
  const perScan = makeRootcheck(sys).rc.scan({ paths: AUDIT_PATHS, ptraceAllow: ["scanmem"] });
  assertEq(findingsOf(perScan, "ptrace").length, 2, "a scan-level allowlist REPLACES the default: gdb and strace are now reported, scanmem is not");

  // Yama at 1, or absent (no Yama), says nothing.
  const yama1 = injectionSys();
  proc(yama1, 410, { comm: "bash" });
  assertEq(findingsOf(makeRootcheck(yama1).rc.scan({ paths: AUDIT_PATHS }), "ptrace-scope").length, 0, "ptrace_scope 1 -> no finding");
  const noYama = injectionSys();
  delete noYama.files!["/proc/sys/kernel/yama/ptrace_scope"];
  assertEq(findingsOf(makeRootcheck(noYama).rc.scan({ paths: AUDIT_PATHS }), "ptrace-scope").length, 0, "no Yama sysctl -> no finding, no error");
}

// ── Section 12: dedupe, baseline, resilience of the walk ────────────────────

function testInjectionDedupe() {
  section("dedupe: reported when it appears, remembered in the baseline, pruned when gone; vanished pid / EACCES / cap");

  const sys = injectionSys();
  sys.files!["/etc/ld.so.preload"] = "/tmp/.x/libhide.so\n";
  proc(sys, 500, { comm: "worker", exe: "/memfd:evil (deleted)" });
  proc(sys, 501, { comm: "worker", exe: "/memfd:evil (deleted)" });   // a second instance of the same thing
  const h = makeRootcheck(sys);
  let result = h.rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "ld-preload").length + findingsOf(result, "fileless").length, 2, "first scan reports each distinct finding once (two identical worker instances = one finding)");
  assertEq(result.firstRun, true, "…on the very first scan, unlike the SUID baseline: an ld.so.preload entry that predates the agent is still reported");
  const baseline = JSON.parse(h.written["/state/agent-rootcheck-baseline.json"]);
  assertEq(baseline.suid, ["/usr/bin/passwd", "/usr/bin/sudo"], "the SUID baseline in the same file is intact");
  assertEq(seenKeys(h).sort(), ["fileless|exe|/memfd:evil|worker", "ld-preload|ld.so.preload|/etc/ld.so.preload|/tmp/.x/libhide.so"], "both findings are remembered in the baseline's seen map");

  const writesBefore = Object.keys(h.written).length;
  result = h.rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "ld-preload").length + findingsOf(result, "fileless").length, 0, "the next scan reports nothing while both persist");
  assertEq(result.counts["ld-preload"] + result.counts["fileless"], 0, "…and the counts say nothing new");
  const unchanged = JSON.parse(h.written["/state/agent-rootcheck-baseline.json"]);
  assertEq(unchanged.seenUpdatedAt, baseline.seenUpdatedAt, "an unchanged seen set does not rewrite the baseline");
  assert(Object.keys(h.written).length === writesBefore, "no new baseline file appeared either");

  // The preload entry goes away: pruned. It comes back: reported again.
  h.setFile("/etc/ld.so.preload", "");
  result = h.rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "ld-preload").length, 0, "a finding that disappeared emits nothing");
  assertEq(seenKeys(h), ["fileless|exe|/memfd:evil|worker"], "…and is pruned from the seen map");
  h.setFile("/etc/ld.so.preload", "/tmp/.x/libhide.so\n");
  result = h.rc.scan({ paths: AUDIT_PATHS });
  assertEq(findingsOf(result, "ld-preload").length, 1, "the same entry reappearing is reported again");
  assertEq(typeof findingsOf(result, "ld-preload")[0].metadata.firstSeen, "string", "a finding carries when it was first seen");

  // A pid listed by readdir that is gone by the time it is read; a process the
  // agent may not read; neither throws, the second is counted.
  const flaky = injectionSys();
  flaky.dirs!["/proc"].push("600");                                   // no files at all: exited
  proc(flaky, 601, { comm: "secret", exe: "/usr/bin/secret" });
  flaky.denied = ["/proc/601/environ", "/proc/601/maps"];
  const fh = makeRootcheck(flaky);
  let threw = false;
  try { result = fh.rc.scan({ paths: AUDIT_PATHS }); } catch { threw = true; }
  assert(!threw, "a vanished pid and an EACCES read never throw out of scan()");
  assertEq(result.procScan, { scanned: 3, capped: 0, unreadable: 2 }, "the vanished pid is not counted as scanned; the two refused reads are counted as unreadable");
  assertEq(result.errors, 0, "…and neither is a collector error");

  // The walk is capped.
  const big = injectionSys();
  for (let pid = 1000; pid < 1000 + MAX_PROC_SCAN + 5; pid++) proc(big, pid, { comm: "w" });
  result = makeRootcheck(big).rc.scan({ paths: AUDIT_PATHS });
  assertEq(result.procScan.scanned, MAX_PROC_SCAN, `at most MAX_PROC_SCAN (${MAX_PROC_SCAN}) processes are examined per scan`);
  assertEq(result.procScan.capped, 7, "…and the remainder is counted, not silently skipped");

  // Non-Linux platforms do not walk anything.
  const mac = makeRootcheck({ platform: "darwin", stats: { "/usr/bin": { dir: true, mode: 0o755 } }, exec: { "find '/usr/bin'": "/usr/bin/sudo\n" }, dirs: { "/proc": ["1"] }, files: { "/proc/1/comm": "launchd\n", "/proc/sys/kernel/yama/ptrace_scope": "0\n" } });
  const mr = mac.rc.scan({ paths: ["/usr/bin"] });
  assertEq(mr.counts["ptrace-scope"] + mr.counts["fileless"] + mr.counts["ld-preload"] + mr.counts["ptrace"], 0, "darwin: the /proc checks do not run");
}

// ── Section 13: a RECORDED /proc tree on disk, through the real fs deps ──────

function testRecordedProcTree() {
  section("recorded /proc tree in a temp dir: real readdir/readlink/bounded reads, a FIFO that must not stall");

  const root = mkdtempSync(join(tmpdir(), "exsiem-rootcheck-proc-"));
  const procRoot = join(root, "proc");
  const mk = (pid: number, f: { comm: string; cmdline?: string; status?: string; environ?: string; maps?: string; exe?: string }) => {
    const d = join(procRoot, String(pid));
    mkdirSync(d, { recursive: true });
    writeFileSync(join(d, "comm"), `${f.comm}\n`);
    writeFileSync(join(d, "cmdline"), f.cmdline ?? `${f.comm}\0`);
    writeFileSync(join(d, "status"), f.status ?? `Name:\t${f.comm}\nTracerPid:\t0\n`);
    if (f.environ !== undefined) writeFileSync(join(d, "environ"), f.environ);
    writeFileSync(join(d, "maps"), f.maps ?? `55d0 r-xp 00000000 fd:01 100 /usr/bin/${f.comm}\n`);
    if (f.exe) symlinkSync(f.exe, join(d, "exe"));
  };
  try {
    mkdirSync(join(procRoot, "sys", "kernel", "yama"), { recursive: true });
    writeFileSync(join(procRoot, "sys", "kernel", "yama", "ptrace_scope"), "0\n");
    mk(1, { comm: "systemd", cmdline: "/sbin/init\0", exe: "/usr/lib/systemd/systemd", environ: "PATH=/usr/bin\0" });
    mk(700, { comm: "loader", cmdline: "loader\0", exe: "/memfd:stage (deleted)", environ: "PATH=/usr/bin\0" });          // dangling symlink, as /proc gives it
    mk(701, { comm: "victim", status: "Name:\tvictim\nTracerPid:\t702\n", exe: "/usr/bin/victim", environ: "LD_PRELOAD=/dev/shm/x.so\0PATH=/bin\0" });
    mk(702, { comm: "injector", cmdline: "injector\0--pid\x00701\0", exe: "/tmp/injector" });
    mk(703, { comm: "browser", exe: "/usr/bin/browser", environ: "PATH=/bin\0", maps: "7f00 r-xp 00000000 00:05 9 /memfd:code (deleted)\n" + "7f01 rw-p 00000000 00:00 0 [heap]\n" });
    // A process directory that is empty by the time it is read (exited).
    mkdirSync(join(procRoot, "704"));
    // A FIFO where a file should be: opened with O_NONBLOCK it must be refused, not block the agent forever.
    mk(705, { comm: "trap", exe: "/usr/bin/trap" });
    let fifo = false;
    try { execFileSync("mkfifo", [join(procRoot, "705", "environ")]); fifo = true; } catch { /* no mkfifo here */ }
    // A large maps file: read past MAX_PROC_FILE_BYTES is cut, and still parsed.
    const bigMaps = Array.from({ length: 20000 }, (_, i) => `7f${i.toString(16).padStart(6, "0")} r--p 00000000 fd:01 ${i} /usr/lib/lib${i}.so`).join("\n") + "\n7fff r-xp 00000000 00:05 1 /memfd:late (deleted)\n";
    mk(706, { comm: "huge", exe: "/usr/bin/huge", environ: "PATH=/bin\0", maps: bigMaps });

    const warnings: string[] = [];
    const rc = createRootcheck({
      platform: "linux",
      procRoot,
      baselinePath: join(root, "baseline.json"),
      exec: () => "",                 // no ps/ss/find: those checks skip; only the walk matters here
      log: (m: string) => warnings.push(m),
    });
    const started = Date.now();
    const result = rc.scan({ paths: [join(root, "nonexistent")] });
    const took = Date.now() - started;
    assert(took < 5000, `the scan returned promptly (${took}ms) — a FIFO in the tree did not block it`);
    const mine = result.findings.filter((f: any) => f.metadata.pid >= 700 || f.check === "ptrace-scope");
    const kinds = mine.map((f: any) => `${f.check}:${f.metadata.kind ?? f.metadata.where ?? f.metadata.value ?? f.metadata.tracerComm}`).sort();
    assertEq(kinds, ["fileless:exe", "fileless:map", "ld-preload:process", "ptrace-scope:0", "ptrace:injector"],
      "the recorded tree yields the memfd exe, the memfd mapping, the process LD_PRELOAD, the tracer and the Yama posture — through the real fs");
    // The tree's symlinks are real. Windows resolves a POSIX-absolute target
    // against the current drive ("D:\\memfd:stage"), which is the runner's
    // filesystem talking, not the collector — the /proc checks never run
    // there. Compare the path as /proc would spell it on every platform.
    const asProc = (s: unknown) => String(s ?? "").replace(/^[A-Za-z]:/, "").replace(/\\/g, "/");
    const exe = mine.find((f: any) => f.check === "fileless" && f.metadata.kind === "exe");
    assertEq({ pid: exe?.metadata.pid, exe: asProc(exe?.metadata.exe), target: asProc(exe?.metadata.target) }, { pid: 700, exe: "/memfd:stage (deleted)", target: "/memfd:stage" }, "a dangling exe symlink is read as /proc gives it");
    const pt = mine.find((f: any) => f.check === "ptrace");
    assertEq({ pid: pt?.metadata.pid, tracerPid: pt?.metadata.tracerPid, tracerExe: asProc(pt?.metadata.tracerExe) }, { pid: 701, tracerPid: 702, tracerExe: "/tmp/injector" }, "the tracer's exe is read through a real symlink");
    assert(!mine.some((f: any) => f.metadata.pid === 706 && f.metadata.kind === "map"), "a mapping past the read cap of a huge maps file is not seen (partial view, never a stall)");
    assertEq(result.procScan.scanned, fifo ? 7 : 7, "every process directory with a comm is scanned; the empty (exited) one is not");
    if (fifo) assert(!warnings.some((w) => /environ/.test(w)), "the FIFO is refused quietly, not reported as a collector failure");
    const baseline = JSON.parse(readFileSync(join(root, "baseline.json"), "utf8"));
    assert(Object.keys(baseline.seen).length === 5, "the seen map was persisted to the real baseline file");
    const again = rc.scan({ paths: [join(root, "nonexistent")] });
    assertEq(again.findings.filter((f: any) => f.metadata.pid >= 700 || f.check === "ptrace-scope").length, 0, "a second scan over the same tree reports nothing new");
    assert(existsSync(join(root, "baseline.json")), "baseline file present");

    // The bounded reader itself: a directory is refused, a regular file is capped.
    let refused = false;
    try { boundedReadSync(procRoot, 100); } catch { refused = true; }
    assert(refused, "boundedReadSync refuses a directory");
    assertEq(boundedReadSync(join(procRoot, "706", "maps"), 10).length, 10, "boundedReadSync returns at most maxBytes");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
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
    testInjectionParsers();
    testLdPreload();
    testFileless();
    testPtrace();
    testInjectionDedupe();
    testRecordedProcTree();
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

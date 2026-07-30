/**
 * Agent FIM Who-Data + Windows Registry FIM Tests
 *
 * Exercises agent/exsiem-whodata.js (auditd-based FIM attribution) and
 * agent/exsiem-regfim.js (poll-based Windows registry FIM) with fully
 * injected exec/fs/clock collaborators — no live auditd or Windows needed:
 *  - audit.log record-group parsing: multi-line SYSCALL/CWD/PATH correlation
 *    by msg id, auid -> username resolution via /etc/passwd (incl. unset
 *    auid 4294967295), hex-encoded PATH names, syscall number -> name
 *  - ring-buffer join semantics: attribution within the window, expiry after
 *    it, no record -> null (FIM event ships unchanged), newest actor wins
 *  - auditctl rule bookkeeping: only OUR rules are removed on stop(), the
 *    ruleset is never flushed (-D), leftover exsiem_fim rules are adopted,
 *    auditd-absent hosts disable cleanly with one log line
 *  - reg query output parsing (REG_SZ/EXPAND_SZ/DWORD/BINARY, value names
 *    with spaces, subkeys, (Default)), baseline diff (added/removed/changed
 *    with truncation), severity mapping (Run/RunOnce/IFEO/Winlogon -> error,
 *    Services -> warn), first-run silence, failed-query baseline guard,
 *    non-win32 no-op
 *  - collectors that throw or return garbage never propagate
 *
 * Same standalone style as tests/agent-rootcheck.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createWhodata,
  AUDIT_KEY,
  AUID_UNSET,
  WHO_WINDOW_MS,
  parseAuditLine,
  decodeAuditField,
  parsePasswdUsers,
  syscallName,
} = requireCjs("../agent/exsiem-whodata.js");
const {
  createRegistryFim,
  DEFAULT_REGISTRY_PATHS,
  MAX_VALUE_DATA_CHARS,
  MAX_EVENTS_PER_KEY,
  parseRegQueryOutput,
  diffRegistryValues,
  severityForKey,
} = requireCjs("../agent/exsiem-regfim.js");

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

// ── Whodata harness ───────────────────────────────────────────────────────────
// Injected exec that records every auditctl invocation, a controllable
// clock, and an in-memory /etc/passwd.

const PASSWD = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\n";

interface WhodataHarness {
  execCalls: string[];
  logs: string[];
  clock: { t: number };
  wd: any;
}

function makeWhodata(opts: {
  auditctlAvailable?: boolean;
  execThrows?: Record<string, string>; // cmd prefix -> error message
  passwd?: string;
  startAt?: number;
} = {}): WhodataHarness {
  const execCalls: string[] = [];
  const logs: string[] = [];
  const clock = { t: opts.startAt ?? 1_800_000_000_000 };
  const wd = createWhodata({
    platform: "linux",
    now: () => clock.t,
    log: (m: string) => logs.push(m),
    exec: (cmd: string) => {
      execCalls.push(cmd);
      if (cmd.startsWith("auditctl -s")) {
        if (opts.auditctlAvailable === false) throw new Error("auditctl: command not found");
        return "enabled 1\nfailure 1\npid 9999\n";
      }
      for (const [prefix, msg] of Object.entries(opts.execThrows || {})) {
        if (cmd.startsWith(prefix)) {
          const err: any = new Error(msg);
          err.stderr = msg;
          throw err;
        }
      }
      return "";
    },
    readFile: (p: string) => {
      if (p === "/etc/passwd") return opts.passwd ?? PASSWD;
      throw new Error(`ENOENT: ${p}`);
    },
    statSync: () => { throw new Error("no real tail in tests"); },
  });
  return { execCalls, logs, clock, wd };
}

// Build a realistic audit record group for one file mutation.
function auditGroup(o: {
  id: number; tsMs: number; auid?: number | string; uid?: number; pid?: number;
  exe?: string; comm?: string; syscall?: number | string; key?: string;
  pathLines?: string[]; cwd?: string; eoe?: boolean;
}): string[] {
  const sec = Math.floor(o.tsMs / 1000);
  const ms = String(o.tsMs % 1000).padStart(3, "0");
  const stamp = `audit(${sec}.${ms}:${o.id})`;
  const lines = [
    `type=SYSCALL msg=${stamp}: arch=c000003e syscall=${o.syscall ?? 257} success=yes exit=3 a0=ffffff9c items=2 ppid=100 pid=${o.pid ?? 4242} auid=${o.auid ?? 1000} uid=${o.uid ?? 0} gid=0 euid=0 tty=pts0 ses=3 comm="${o.comm ?? "vim"}" exe="${o.exe ?? "/usr/bin/vim"}" key="${o.key ?? AUDIT_KEY}"`,
  ];
  if (o.cwd) lines.push(`type=CWD msg=${stamp}: cwd="${o.cwd}"`);
  for (const pl of (o.pathLines ?? [`type=PATH msg=${stamp}: item=0 name="/etc/" inode=1 nametype=PARENT`, `type=PATH msg=${stamp}: item=1 name="/etc/passwd" inode=2 mode=0100644 ouid=0 nametype=NORMAL`])) {
    lines.push(pl);
  }
  lines.push(`type=PROCTITLE msg=${stamp}: proctitle=76696D`);
  if (o.eoe !== false) lines.push(`type=EOE msg=${stamp}:`);
  return lines;
}

// ── Section 1: pure audit parsers ─────────────────────────────────────────────

function testAuditParsers() {
  section("Audit parsers: line split, field decode, hex names, passwd, syscalls");

  const rec = parseAuditLine('type=SYSCALL msg=audit(1800000000.123:777): arch=c000003e syscall=257 auid=1000 uid=0 pid=42 comm="vi m" exe="/usr/bin/vim" key="exsiem_fim"');
  assert(rec !== null, "SYSCALL line parses");
  assertEq(rec.type, "SYSCALL", "record type extracted");
  assertEq(rec.eventId, "777", "event id extracted from msg=audit(...)");
  assertEq(rec.ts, 1800000000123, "timestamp (sec.ms) converted to epoch ms");
  assertEq(decodeAuditField(rec.fields.comm), "vi m", "quoted field with spaces decodes intact");
  assertEq(decodeAuditField(rec.fields.exe), "/usr/bin/vim", "quoted exe decodes");
  assertEq(rec.fields.auid, "1000", "numeric fields stay raw tokens");
  assertEq(parseAuditLine("not an audit line"), null, "garbage line yields null");
  assertEq(parseAuditLine(""), null, "empty line yields null");

  // Hex-encoded PATH name (auditd hex-encodes names with special chars,
  // unquoted): "/etc/pass wd" -> 2F6574632F70617373207764
  assertEq(decodeAuditField("2F6574632F70617373207764"), "/etc/pass wd", "hex-encoded PATH name decodes");
  assertEq(decodeAuditField('"/etc/passwd"'), "/etc/passwd", "quoted PATH name decodes");
  assertEq(decodeAuditField("(null)"), null, "(null) decodes to null");
  assertEq(decodeAuditField("1000"), "1000", "bare numeric token is NOT hex-decoded");
  assertEq(decodeAuditField("ABCD"), "ABCD", "hex-looking token decoding to non-printable stays raw");

  assertEq(syscallName("257"), "openat", "syscall 257 maps to openat");
  assertEq(syscallName("87"), "unlink", "syscall 87 maps to unlink");
  assertEq(syscallName("316"), "renameat2", "syscall 316 maps to renameat2");
  assertEq(syscallName("99999"), "syscall-99999", "unknown syscall number falls back to syscall-<n>");
  assertEq(syscallName("openat"), "openat", "already-named syscall passes through");

  const users = parsePasswdUsers(PASSWD + "broken-line\n::\n");
  assertEq(users[0], "root", "passwd uid 0 -> root");
  assertEq(users[1000], "alice", "passwd uid 1000 -> alice");
  assertEq(users[4444], undefined, "unknown uid unresolved");
}

// ── Section 2: record-group correlation ───────────────────────────────────────

function testGroupCorrelation() {
  section("Record groups: SYSCALL/CWD/PATH correlation by msg id");

  const h = makeWhodata();
  h.wd.start(["/etc/passwd"]);

  // Interleave two groups line-by-line — correlation must be by event id,
  // not by adjacency.
  const t = h.clock.t;
  const g1 = auditGroup({ id: 101, tsMs: t, auid: 1000, uid: 0, pid: 11, comm: "vim", exe: "/usr/bin/vim" });
  const g2 = auditGroup({
    id: 102, tsMs: t, auid: 1001, uid: 1001, pid: 22, comm: "bash", exe: "/bin/bash", syscall: 87,
    pathLines: [`type=PATH msg=audit(${Math.floor(t / 1000)}.${String(t % 1000).padStart(3, "0")}:102): item=0 name="/etc/hosts" inode=9 nametype=DELETE`],
  });
  const interleaved: string[] = [];
  for (let i = 0; i < Math.max(g1.length, g2.length); i++) {
    if (g1[i]) interleaved.push(g1[i]);
    if (g2[i]) interleaved.push(g2[i]);
  }
  for (const line of interleaved) h.wd.ingestLine(line);

  const who1 = h.wd.attributionFor("/etc/passwd");
  assert(who1 !== null, "group 1 (EOE-terminated) is joinable by path");
  assertEq(who1.user, "alice", "auid 1000 resolves to alice via /etc/passwd");
  assertEq(who1.auid, 1000, "who carries auid");
  assertEq(who1.uid, 0, "who carries uid (sudo: auid alice, uid root)");
  assertEq(who1.pid, 11, "who carries pid");
  assertEq(who1.exe, "/usr/bin/vim", "who carries exe");
  assertEq(who1.comm, "vim", "who carries comm");
  assertEq(who1.syscall, "openat", "who carries the mapped syscall name");
  assertEq(who1.timestamp, new Date(t).toISOString(), "who carries the audit-event timestamp");

  const who2 = h.wd.attributionFor("/etc/hosts");
  assert(who2 !== null, "interleaved group 2 correlated independently");
  assertEq(who2.user, "bob", "group 2 attributes to bob");
  assertEq(who2.syscall, "unlink", "group 2 carries unlink");
  assertEq(who2.pid, 22, "group 2 pid not cross-contaminated by group 1");

  // PARENT path entries must not create attribution for the directory
  assertEq(h.wd.attributionFor("/etc"), null, "PARENT path entries are not attributed");

  // Group WITHOUT an EOE record finalizes after the linger window
  const h2 = makeWhodata();
  h2.wd.start(["/etc/passwd"]);
  for (const line of auditGroup({ id: 201, tsMs: h2.clock.t, eoe: false })) h2.wd.ingestLine(line);
  h2.clock.t += 2000; // past GROUP_LINGER_MS
  assert(h2.wd.attributionFor("/etc/passwd") !== null, "EOE-less group finalizes after the linger timeout");

  // Unset auid (4294967295) -> auid null, user falls back to uid resolution
  const h3 = makeWhodata();
  h3.wd.start(["/etc/passwd"]);
  for (const line of auditGroup({ id: 301, tsMs: h3.clock.t, auid: AUID_UNSET, uid: 0, comm: "cron", exe: "/usr/sbin/cron" })) h3.wd.ingestLine(line);
  const whoDaemon = h3.wd.attributionFor("/etc/passwd");
  assertEq(whoDaemon.auid, null, "unset auid (4294967295) reported as null");
  assertEq(whoDaemon.user, "root", "unset auid falls back to resolving uid (root)");

  // Hex-encoded PATH name joins by the decoded path
  const h4 = makeWhodata();
  h4.wd.start(["/etc/pass wd"]);
  const t4 = h4.clock.t;
  const stamp4 = `audit(${Math.floor(t4 / 1000)}.${String(t4 % 1000).padStart(3, "0")}:401)`;
  for (const line of auditGroup({
    id: 401, tsMs: t4,
    pathLines: [`type=PATH msg=${stamp4}: item=0 name=2F6574632F70617373207764 inode=5 nametype=NORMAL`],
  })) h4.wd.ingestLine(line);
  assert(h4.wd.attributionFor("/etc/pass wd") !== null, "hex-encoded PATH name decodes and joins");

  // Relative PATH name resolves against the CWD record
  const h5 = makeWhodata();
  h5.wd.start(["/opt/app/config.ini"]);
  const t5 = h5.clock.t;
  const stamp5 = `audit(${Math.floor(t5 / 1000)}.${String(t5 % 1000).padStart(3, "0")}:501)`;
  for (const line of auditGroup({
    id: 501, tsMs: t5, cwd: "/opt/app",
    pathLines: [`type=PATH msg=${stamp5}: item=0 name="config.ini" inode=6 nametype=NORMAL`],
  })) h5.wd.ingestLine(line);
  assert(h5.wd.attributionFor("/opt/app/config.ini") !== null, "relative PATH name resolves via the CWD record");

  // Groups with a foreign key are ignored entirely
  const h6 = makeWhodata();
  h6.wd.start(["/etc/passwd"]);
  for (const line of auditGroup({ id: 601, tsMs: h6.clock.t, key: "other_tool" })) h6.wd.ingestLine(line);
  assertEq(h6.wd.attributionFor("/etc/passwd"), null, "record groups keyed for another tool are ignored");
}

// ── Section 3: ring-buffer join semantics ─────────────────────────────────────

function testJoinSemantics() {
  section("Ring buffer: window join, expiry, newest-wins, unknown path");

  const h = makeWhodata();
  h.wd.start(["/etc/passwd"]);
  const t0 = h.clock.t;
  for (const line of auditGroup({ id: 1, tsMs: t0, auid: 1000 })) h.wd.ingestLine(line);

  assert(h.wd.attributionFor("/etc/passwd") !== null, "attribution available immediately after the event");

  h.clock.t = t0 + WHO_WINDOW_MS - 1000;
  assert(h.wd.attributionFor("/etc/passwd") !== null, "attribution still available just inside the window");

  h.clock.t = t0 + WHO_WINDOW_MS + 1000;
  assertEq(h.wd.attributionFor("/etc/passwd"), null, "attribution expires after the window");

  assertEq(h.wd.attributionFor("/never/touched"), null, "path with no records yields null (event unchanged)");
  assertEq(h.wd.attributionFor(undefined as any), null, "garbage path input yields null, never throws");

  // Two actors touch the same file: the newest wins
  const h2 = makeWhodata();
  h2.wd.start(["/etc/passwd"]);
  const tA = h2.clock.t;
  for (const line of auditGroup({ id: 10, tsMs: tA, auid: 1000, pid: 111 })) h2.wd.ingestLine(line);
  h2.clock.t = tA + 30_000;
  for (const line of auditGroup({ id: 11, tsMs: tA + 30_000, auid: 1001, pid: 222 })) h2.wd.ingestLine(line);
  const newest = h2.wd.attributionFor("/etc/passwd");
  assertEq(newest.user, "bob", "newest actor wins when several touched the file");
  assertEq(newest.pid, 222, "newest record's pid is reported");

  // Attribution object is a copy — mutating it can't poison the buffer
  newest.user = "mallory";
  assertEq(h2.wd.attributionFor("/etc/passwd").user, "bob", "attributionFor returns a copy, not the buffered record");
}

// ── Section 4: auditctl rule bookkeeping ──────────────────────────────────────

function testRuleBookkeeping() {
  section("Rule bookkeeping: add/remove only ours, adopt leftovers, no -D ever");

  const h = makeWhodata();
  const started = h.wd.start(["/etc/passwd", "/etc/shadow"]);
  assertEq(started, true, "start() succeeds when auditctl responds");
  assertEq(h.wd.isAvailable(), true, "availability probed via auditctl -s");
  const addCmds = h.execCalls.filter((c) => c.includes(" -w "));
  assertEq(addCmds.length, 2, "one watch rule added per FIM path");
  assert(addCmds.every((c) => c.includes(`-k ${AUDIT_KEY}`)), "rules carry our audit key");
  assert(addCmds.every((c) => c.includes("-p wa")), "rules watch write+attribute changes");
  assertEq(h.wd.installedRules().sort(), ["/etc/passwd", "/etc/shadow"], "our rules are tracked per path");

  // Re-start with a changed path set: only the delta is touched
  h.execCalls.length = 0;
  h.wd.start(["/etc/passwd", "/etc/sudoers"]);
  assert(h.execCalls.some((c) => c.includes(" -W ") && c.includes("/etc/shadow")), "dropped path's rule is removed (-W)");
  assert(h.execCalls.some((c) => c.includes(" -w ") && c.includes("/etc/sudoers")), "new path's rule is added");
  assert(!h.execCalls.some((c) => c.includes(" -w ") && c.includes("/etc/passwd")), "unchanged path's rule is not re-added");
  assertEq(h.wd.installedRules().sort(), ["/etc/passwd", "/etc/sudoers"], "tracking reflects the new set");

  // stop() removes exactly our rules and NEVER flushes
  h.execCalls.length = 0;
  h.wd.stop();
  const removeCmds = h.execCalls.filter((c) => c.includes(" -W "));
  assertEq(removeCmds.length, 2, "stop() removes each tracked rule individually");
  assert(removeCmds.every((c) => c.includes(`-k ${AUDIT_KEY}`)), "removals are scoped to our key");
  assertEq(h.wd.installedRules(), [], "tracking cleared after stop()");
  assert(!h.execCalls.some((c) => /auditctl\s+-D/.test(c)), "auditctl -D (flush) is NEVER issued");

  // A leftover rule from a crashed previous run ("Rule exists") is adopted
  const h2 = makeWhodata({ execThrows: { "auditctl -w '/etc/passwd'": "Error sending add rule data request (Rule exists)" } });
  h2.wd.start(["/etc/passwd"]);
  assertEq(h2.wd.installedRules(), ["/etc/passwd"], "pre-existing rule with our key is adopted as ours");
  h2.execCalls.length = 0;
  h2.wd.stop();
  assert(h2.execCalls.some((c) => c.includes(" -W ") && c.includes("/etc/passwd")), "adopted rule is cleaned up on stop()");

  // Other add failures are warned once and NOT tracked (so not removed)
  const h3 = makeWhodata({ execThrows: { "auditctl -w '/etc/shadow'": "Permission denied" } });
  h3.wd.start(["/etc/passwd", "/etc/shadow"]);
  assertEq(h3.wd.installedRules(), ["/etc/passwd"], "a failed rule add is not tracked");
  h3.execCalls.length = 0;
  h3.wd.stop();
  assert(!h3.execCalls.some((c) => c.includes(" -W ") && c.includes("/etc/shadow")), "untracked rules are never removed");

  // auditd absent: disabled cleanly, one honest log line, no rule attempts
  const h4 = makeWhodata({ auditctlAvailable: false });
  assertEq(h4.wd.start(["/etc/passwd"]), false, "start() returns false without auditd");
  assertEq(h4.wd.start(["/etc/passwd"]), false, "repeated start() stays disabled");
  assertEq(h4.logs.filter((l) => l.includes("auditd not available")).length, 1, "unavailability is logged exactly once");
  assert(!h4.execCalls.some((c) => c.includes(" -w ")), "no rule adds are attempted without auditd");
  assertEq(h4.wd.attributionFor("/etc/passwd"), null, "attribution is null when disabled (FIM event unchanged)");

  // Non-linux platform: no-op
  const win = createWhodata({ platform: "win32", exec: () => { throw new Error("never"); }, log: () => {} });
  assertEq(win.start(["/etc/passwd"]), false, "non-linux start() is a silent no-op");
}

// ── Section 5: whodata resilience ─────────────────────────────────────────────

function testWhodataResilience() {
  section("Whodata resilience: throwing/garbage collaborators never propagate");

  const wd = createWhodata({
    platform: "linux",
    log: () => {},
    exec: () => "enabled 1",
    readFile: () => { throw new Error("passwd exploded"); },
    statSync: () => { throw new Error("stat exploded"); },
    openSync: () => { throw new Error("open exploded"); },
  });
  let threw = false;
  try {
    wd.start(["/etc/passwd"]);
    wd.ingestLine('type=SYSCALL msg=audit(1800000000.000:1): auid=1000 uid=0 pid=1 comm="x" exe="/x" syscall=2 key="exsiem_fim"');
    wd.ingestLine('type=PATH msg=audit(1800000000.000:1): item=0 name="/etc/passwd" nametype=NORMAL');
    wd.ingestLine('type=EOE msg=audit(1800000000.000:1):');
    wd.pollTail();
    wd.flush();
  } catch { threw = true; }
  assert(!threw, "start/ingest/pollTail/flush never throw with broken fs");
  const who = wd.attributionFor("/etc/passwd");
  assert(who !== null && who.user === null, "unresolvable /etc/passwd degrades to user:null, record still joins");
  wd.stop();

  // Garbage lines by the bucketful
  const wd2 = createWhodata({ platform: "linux", log: () => {}, exec: () => "enabled 1", readFile: () => PASSWD });
  threw = false;
  try {
    for (const junk of ["", "\x00\x01garbage", "type=", "type=SYSCALL msg=nope", "a=b c=d", "type=PATH msg=audit(x:y): name=zzz"]) {
      wd2.ingestLine(junk);
    }
    wd2.flush();
  } catch { threw = true; }
  assert(!threw, "garbage audit lines never throw");
  assertEq(wd2.attributionFor("/etc/passwd"), null, "garbage lines produce no attribution");
}

// ── Section 6: reg query parsing ──────────────────────────────────────────────

const RUN_KEY = "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const SVC_KEY = "HKLM\\SYSTEM\\CurrentControlSet\\Services";
const IFEO_KEY = "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";

const RUN_OUTPUT = [
  "",
  "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
  "    SecurityHealth    REG_EXPAND_SZ    %windir%\\system32\\SecurityHealthSystray.exe",
  "    VMware User Process    REG_SZ    \"C:\\Program Files\\VMware\\vmtoolsd.exe\" -n vmusr",
  "    StartupDelay    REG_DWORD    0x0",
  "    Blob    REG_BINARY    0102030405",
  "    (Default)    REG_SZ    ",
  "",
  "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\OptionalComponents",
  "    Setup    REG_SZ    installed",
  "",
].join("\r\n");

function testRegParsing() {
  section("reg query parsing: types, spaced value names, subkeys, (Default)");

  const parsed = parseRegQueryOutput(RUN_OUTPUT);
  const vals = parsed.values;
  const key = "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
  assertEq(parsed.subkeys.length, 2, "both key headers parsed as subkeys");
  assertEq(vals[`${key}\u0000SecurityHealth`]?.type, "REG_EXPAND_SZ", "REG_EXPAND_SZ value parsed");
  assertEq(vals[`${key}\u0000SecurityHealth`]?.data, "%windir%\\system32\\SecurityHealthSystray.exe", "expand-sz data intact");
  assertEq(vals[`${key}\u0000VMware User Process`]?.type, "REG_SZ", "value name containing spaces parsed via the REG_* separator");
  assertEq(vals[`${key}\u0000VMware User Process`]?.data, "\"C:\\Program Files\\VMware\\vmtoolsd.exe\" -n vmusr", "spaced value's data intact");
  assertEq(vals[`${key}\u0000StartupDelay`]?.type, "REG_DWORD", "REG_DWORD parsed");
  assertEq(vals[`${key}\u0000StartupDelay`]?.data, "0x0", "dword data intact");
  assertEq(vals[`${key}\u0000Blob`]?.type, "REG_BINARY", "REG_BINARY parsed");
  assertEq(vals[`${key}\u0000(Default)`]?.data, "", "(Default) with empty data parsed");
  assertEq(vals[`${key}\\OptionalComponents\u0000Setup`]?.data, "installed", "subkey values keyed under the subkey path");
  assertEq(Object.keys(vals).length, 6, "no spurious values parsed");

  // Long data: truncated + hashed
  const long = "x".repeat(500);
  const p2 = parseRegQueryOutput(`HKEY_LOCAL_MACHINE\\K\n    Big    REG_SZ    ${long}\n`);
  const big = p2.values["HKEY_LOCAL_MACHINE\\K\u0000Big"];
  assertEq(big.data.length, MAX_VALUE_DATA_CHARS, "long value data truncated to the cap");
  assert(typeof big.hash === "string" && big.hash.length > 0, "long value carries a hash of the full data");

  assertEq(Object.keys(parseRegQueryOutput("").values).length, 0, "empty output parses to empty snapshot");
  assertEq(Object.keys(parseRegQueryOutput("ERROR: The system was unable to find the specified registry key or value.").values).length, 0, "reg error text parses to empty snapshot");
}

// ── Section 7: registry baseline diff + severity ──────────────────────────────

function makeRegFim(sys: {
  platform?: string;
  exec?: Record<string, string | string[]>;
  baseline?: any;
}) {
  const execCalls: string[] = [];
  const written: Record<string, string> = {};
  const warnings: string[] = [];
  const execState: Record<string, number> = {};
  const rf = createRegistryFim({
    platform: sys.platform ?? "win32",
    baselinePath: "/state/agent-registry-baseline.json",
    log: (m: string) => warnings.push(m),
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
      if (p in written) return written[p];
      if (sys.baseline !== undefined && p === "/state/agent-registry-baseline.json") return JSON.stringify(sys.baseline);
      throw new Error(`ENOENT: ${p}`);
    },
    writeFile: (p: string, data: string) => { written[p] = data; },
  });
  return { rf, execCalls, written, warnings };
}

function testRegistryDiff() {
  section("Registry FIM: first-run silence, add/remove/change, severity, guards");

  // First run: silent, baseline persisted
  const first = makeRegFim({ exec: { [`reg query "${RUN_KEY}" /s`]: RUN_OUTPUT } });
  let result = first.rf.scan([RUN_KEY]);
  assertEq(result.events.length, 0, "first scan of a key is silent (baseline establishment)");
  assertEq(result.firstRunKeys, [RUN_KEY], "first-run key is reported in the summary");
  const persisted = JSON.parse(first.written["/state/agent-registry-baseline.json"]);
  assert(!!persisted.keys[RUN_KEY]?.values, "baseline persisted with the parsed values");
  assert(first.execCalls[0].includes('/s'), "reg query uses /s for recursive value listing");

  // Second scan: same output -> no events, no rewrite
  const steady = makeRegFim({ exec: { [`reg query "${RUN_KEY}" /s`]: RUN_OUTPUT }, baseline: persisted });
  result = steady.rf.scan([RUN_KEY]);
  assertEq(result.events.length, 0, "unchanged registry produces no events");
  assertEq(result.firstRunKeys, [], "not a first run with a baseline present");

  // Value added / changed / removed
  const mutated = RUN_OUTPUT
    .replace('    StartupDelay    REG_DWORD    0x0', '    StartupDelay    REG_DWORD    0x5')       // changed
    .replace('    Blob    REG_BINARY    0102030405\r\n', '')                                        // removed
    + '\r\nHKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n    Backdoor    REG_SZ    C:\\Users\\Public\\evil.exe\r\n';
  const diffRun = makeRegFim({ exec: { [`reg query "${RUN_KEY}" /s`]: mutated }, baseline: persisted });
  result = diffRun.rf.scan([RUN_KEY]);
  const byAction = (a: string) => result.events.filter((e: any) => e.metadata.action === a);
  assertEq(result.events.length, 3, "added+changed+removed values each produce one event");
  const added = byAction("added")[0];
  assertEq(added.metadata.valueName, "Backdoor", "added event names the new value");
  assertEq(added.metadata.newData, "C:\\Users\\Public\\evil.exe", "added event carries the new data");
  assertEq(added.metadata.kind, "registry", "events are metadata.kind=registry");
  assertEq(added.source, "file-integrity", "events ride the file-integrity source");
  assertEq(added.category, "file-integrity", "events ride the file-integrity category");
  assertEq(added.level, "error", "Run key changes are level error");
  const changed = byAction("changed")[0];
  assertEq(changed.metadata.valueName, "StartupDelay", "changed event names the value");
  assertEq({ o: changed.metadata.oldData, n: changed.metadata.newData }, { o: "0x0", n: "0x5" }, "changed event carries old and new data");
  const removed = byAction("removed")[0];
  assertEq(removed.metadata.valueName, "Blob", "removed event names the value");
  assertEq(removed.metadata.oldData, "0102030405", "removed event carries the old data");
  const updatedBaseline = JSON.parse(diffRun.written["/state/agent-registry-baseline.json"]);
  assert(!!updatedBaseline.keys[RUN_KEY].values[`HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\u0000Backdoor`],
    "baseline updated after a diff");

  // Severity mapping across the default keys
  assertEq(severityForKey(RUN_KEY), "error", "Run -> error");
  assertEq(severityForKey("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"), "error", "RunOnce -> error");
  assertEq(severityForKey(IFEO_KEY), "error", "Image File Execution Options -> error");
  assertEq(severityForKey("HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"), "error", "Winlogon -> error");
  assertEq(severityForKey(SVC_KEY), "warn", "Services -> warn");
  assertEq(severityForKey("HKLM\\Software\\Whatever"), "warn", "unrecognized keys default to warn");

  // Services event actually goes out as warn
  const svcBase = { keys: { [SVC_KEY]: { values: {} } } };
  const svcOut = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\EvilSvc\n    ImagePath    REG_EXPAND_SZ    C:\\evil.exe\n";
  const svc = makeRegFim({ exec: { [`reg query "${SVC_KEY}" /s`]: svcOut }, baseline: svcBase });
  result = svc.rf.scan([SVC_KEY]);
  assertEq(result.events.length, 1, "new service value reported");
  assertEq(result.events[0].level, "warn", "Services change is level warn");
  assertEq(result.events[0].metadata.keyPath, "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\EvilSvc", "event carries the subkey path");

  // Failed/empty reg query with an existing baseline: keep baseline, warn once, no events
  const broken = makeRegFim({ exec: {}, baseline: persisted });
  result = broken.rf.scan([RUN_KEY]);
  assertEq(result.events.length, 0, "empty reg output with a baseline reports nothing (not a mass-removal)");
  assertEq(broken.written["/state/agent-registry-baseline.json"], undefined, "and does NOT wipe the baseline");
  assert(broken.warnings.some((w) => w.includes("query-failed")), "the failed query is warned");
  broken.rf.scan([RUN_KEY]);
  assertEq(broken.warnings.filter((w) => w.includes("query-failed")).length, 1, "warned only once across scans");

  // Baseline pruning: keys no longer configured are dropped
  const prune = makeRegFim({
    exec: { [`reg query "${RUN_KEY}" /s`]: RUN_OUTPUT },
    baseline: { keys: { [RUN_KEY]: persisted.keys[RUN_KEY], "HKLM\\Old\\Key": { values: {} } } },
  });
  prune.rf.scan([RUN_KEY]);
  assertEq(Object.keys(JSON.parse(prune.written["/state/agent-registry-baseline.json"]).keys), [RUN_KEY],
    "baseline entries for unconfigured keys are pruned");

  // Event cap per key
  let flood = "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n";
  for (let i = 0; i < 80; i++) flood += `    V${i}    REG_SZ    data${i}\n`;
  const capped = makeRegFim({ exec: { [`reg query "${RUN_KEY}" /s`]: flood }, baseline: { keys: { [RUN_KEY]: { values: {} } } } });
  result = capped.rf.scan([RUN_KEY]);
  assertEq(result.events.length, MAX_EVENTS_PER_KEY, "events are capped per key per scan");
  assertEq(result.truncated, 80 - MAX_EVENTS_PER_KEY, "truncation is reported");

  // Long-data change detected via hash even though stored data is truncated
  const longA = "A".repeat(250) + "tail1";
  const longB = "A".repeat(250) + "tail2"; // differs only past the truncation point
  const snapA = parseRegQueryOutput(`HKEY_LOCAL_MACHINE\\K\n    Big    REG_SZ    ${longA}\n`).values;
  const snapB = parseRegQueryOutput(`HKEY_LOCAL_MACHINE\\K\n    Big    REG_SZ    ${longB}\n`).values;
  const longDiffs = diffRegistryValues(snapA, snapB);
  assertEq(longDiffs.length, 1, "change beyond the 200-char truncation point still detected (hash compare)");
  assertEq(longDiffs[0].newData.length, MAX_VALUE_DATA_CHARS, "reported data stays truncated to ~200 chars");
}

// ── Section 8: registry gating + resilience ───────────────────────────────────

function testRegistryGating() {
  section("Registry FIM: non-win32 no-op, empty list, unsafe keys, resilience");

  // Non-win32: silent no-op, no exec at all
  const linux = makeRegFim({ platform: "linux", exec: { [`reg query "${RUN_KEY}" /s`]: RUN_OUTPUT } });
  let result = linux.rf.scan([RUN_KEY]);
  assertEq(result.skipped, true, "non-win32 scan is skipped");
  assertEq(result.events.length, 0, "non-win32 scan yields no events");
  assertEq(linux.execCalls.length, 0, "non-win32 scan never executes reg");
  assertEq(linux.warnings.length, 0, "non-win32 no-op is silent");

  // Empty path list disables
  const empty = makeRegFim({ exec: {} });
  result = empty.rf.scan([]);
  assertEq(result.skipped, true, "empty registryPaths disables the scan");
  assertEq(empty.execCalls.length, 0, "no reg invocation with an empty list");

  // Defaults sanity: the persistence classics are all present and safe
  assertEq(DEFAULT_REGISTRY_PATHS.length, 7, "seven default persistence keys");
  assert(DEFAULT_REGISTRY_PATHS.includes(SVC_KEY), "defaults include Services");
  assert(DEFAULT_REGISTRY_PATHS.includes(IFEO_KEY), "defaults include IFEO");
  assert(DEFAULT_REGISTRY_PATHS.some((k: string) => k.startsWith("HKCU\\")), "defaults include HKCU autoruns");

  // Command-injection-shaped keys are rejected, valid ones still scanned
  const inj = makeRegFim({ exec: { [`reg query "${RUN_KEY}" /s`]: RUN_OUTPUT } });
  result = inj.rf.scan(['HKLM\\Run" & del C:\\*', "not-a-key", RUN_KEY]);
  assert(result.errors >= 2, "unsafe/garbage keys are counted as errors");
  assertEq(inj.execCalls.length, 1, "only the valid key reaches reg query");
  assert(inj.execCalls[0].includes(RUN_KEY), "the valid key is still scanned");

  // Throwing exec/fs never propagates
  const rfThrow = createRegistryFim({
    platform: "win32",
    baselinePath: "/state/b.json",
    log: () => {},
    exec: () => { throw new Error("exec exploded"); },
    readFile: () => { throw new Error("read exploded"); },
    writeFile: () => { throw new Error("write exploded"); },
  });
  let threw = false;
  let r: any = null;
  try { r = rfThrow.scan([RUN_KEY]); } catch { threw = true; }
  assert(!threw, "scan() never throws when every dependency throws");
  assertEq(r.events, [], "all-throwing deps produce zero events");

  // Garbage reg output never propagates
  const rfGarbage = makeRegFim({ exec: { [`reg query "${RUN_KEY}" /s`]: "\x00\x01<<<garbage>>>\nnot registry output\n    also not  a value\n" } });
  threw = false;
  try { r = rfGarbage.rf.scan([RUN_KEY]); } catch { threw = true; }
  assert(!threw, "garbage reg output never throws");
  assertEq(r.events.length, 0, "garbage output produces no events");
}

// ── Section: rotation-safe audit.log tail (R333/R363 class) ───────────────────
// Models auditd's default rename-rotation (max_log_file_action=ROTATE:
// audit.log → audit.log.1, a fresh new-inode audit.log is created). A held fd
// keeps reading the OLD inode; a fresh open-by-path sees the NEW inode. The
// pre-fix whodata tail re-opened by PATH each tick and reset tailPos=0 on inode
// change, so the un-read tail of the rotated-away inode — the who-records for
// files touched right before rotation — was silently dropped.

class RotatingAuditFs {
  private inodes = new Map<number, { ino: number; data: string }>();
  private pathIno: number;
  private fds = new Map<number, { ino: number }>();
  private nextFd = 10;
  constructor(initialIno: number) {
    this.inodes.set(initialIno, { ino: initialIno, data: "" });
    this.pathIno = initialIno;
  }
  append(text: string) { this.inodes.get(this.pathIno)!.data += text; }
  rotate(newIno: number) {
    // Old inode object is retained (any held fd still reads it); path repoints.
    this.inodes.set(newIno, { ino: newIno, data: "" });
    this.pathIno = newIno;
  }
  statSync = (_p: string) => {
    const i = this.inodes.get(this.pathIno)!;
    return { ino: i.ino, size: Buffer.byteLength(i.data, "utf8") } as any;
  };
  openSync = (_p: string, _f: string) => {
    const fd = this.nextFd++;
    this.fds.set(fd, { ino: this.pathIno });
    return fd;
  };
  fstatSync = (fd: number) => {
    const i = this.inodes.get(this.fds.get(fd)!.ino)!;
    return { ino: i.ino, size: Buffer.byteLength(i.data, "utf8") } as any;
  };
  readSync = (fd: number, buf: Buffer, off: number, len: number, pos: number) => {
    const i = this.inodes.get(this.fds.get(fd)!.ino)!;
    const b = Buffer.from(i.data, "utf8");
    return b.copy(buf, off, pos, Math.min(pos + len, b.length));
  };
  closeSync = (fd: number) => { this.fds.delete(fd); };
}

function testTailRotation() {
  section("audit.log tail survives auditd rename-rotation (no lost who-records)");

  const t = 1_800_000_000_000;
  const fsv = new RotatingAuditFs(1);
  const wd = createWhodata({
    platform: "linux",
    now: () => t,
    log: () => {},
    exec: (cmd: string) => (cmd.startsWith("auditctl -s") ? "enabled 1\n" : ""),
    readFile: (p: string) => { if (p === "/etc/passwd") return PASSWD; throw new Error(`ENOENT: ${p}`); },
    statSync: fsv.statSync,
    openSync: fsv.openSync,
    readSync: fsv.readSync,
    closeSync: fsv.closeSync,
    fstatSync: fsv.fstatSync,
  });

  const grp = (id: number, name: string) =>
    auditGroup({ id, tsMs: t, pathLines: [`type=PATH msg=audit(${Math.floor(t / 1000)}.${String(t % 1000).padStart(3, "0")}:${id}): item=0 name="${name}" inode=${id} nametype=NORMAL`] }).join("\n") + "\n";

  // Tick 1: a normal event on the current (soon-to-be-rotated) inode is read.
  fsv.append(grp(1, "/etc/passwd"));
  wd.pollTail();
  assert(wd.attributionFor("/etc/passwd") !== null, "tick 1: event on the live inode is attributed");

  // Between ticks: a second event lands on the SAME inode (its un-read tail),
  // THEN auditd rotates (old inode → .1, new inode becomes the path), and a
  // third event lands on the NEW inode. pollTail did NOT run in between.
  fsv.append(grp(2, "/etc/hosts"));   // written to the OLD inode, not yet read
  fsv.rotate(2);                       // rename-rotation: path now a new inode
  fsv.append(grp(3, "/etc/shadow"));   // written to the NEW inode

  // Tick 2: the held fd must first drain the OLD inode's tail (the /etc/hosts
  // record) before switching to the rotated inode. The pre-fix path-reopen tail
  // reset tailPos=0 straight to the new inode and lost /etc/hosts.
  wd.pollTail();
  assert(wd.attributionFor("/etc/hosts") !== null,
    "tick 2: who-record written to the rotated-away inode's tail is recovered (not dropped)");

  // Tick 3: after the held inode drained, the tail switches to the new inode and
  // reads the post-rotation event — forward progress, no permanent stall.
  wd.pollTail();
  assert(wd.attributionFor("/etc/shadow") !== null,
    "tick 3: post-rotation event on the new inode is read after the switch");
}

// ── Runner ────────────────────────────────────────────────────────────────────

function main() {
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Agent FIM Who-Data + Windows Registry FIM Tests");
  console.log("═══════════════════════════════════════════════════════════════");

  try {
    testAuditParsers();
    testGroupCorrelation();
    testTailRotation();
    testJoinSemantics();
    testRuleBookkeeping();
    testWhodataResilience();
    testRegParsing();
    testRegistryDiff();
    testRegistryGating();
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
  console.log("\n✅ All agent whodata/registry tests passed!");
  process.exit(0);
}

main();

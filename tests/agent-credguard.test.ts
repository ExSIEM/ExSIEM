/**
 * Agent Credential-Theft / Memory-Access Detection Tests (MITRE T1003).
 *
 * Exercises agent/exsiem-credguard.js with fully injected exec/fs/clock
 * collaborators — no live auditd, Sysmon, ps or Windows needed:
 *  - Windows Sysmon EventID 10 (ProcessAccess) lsass parse + GrantedAccess mask
 *    logic: a dangerous mask (VM_READ / mimikatz masks) from an unusual image
 *    fires T1003.001 carrying the source process; a QUERY-only mask from a
 *    whitelisted image does NOT fire; VM_READ from a whitelisted (Defender) image
 *    is suppressed; VM_READ from an unusual image fires
 *  - Windows Security 4656/4663 handle-to-lsass fallback (Sysmon absent)
 *  - SAM/reg-save + procdump-lsass + tool-name cmdline detection via 4688/Sysmon-1
 *    (T1003.002 / .001)
 *  - Linux auditd ptrace / process_vm_readv / /etc/shadow read parse (each with
 *    the right T1003 sub-technique + who), and the /proc/<pid>/mem cmdline
 *    heuristics
 *  - audit rule add/remove bookkeeping: only OUR cred rules (key exsiem_cred:
 *    ptrace/process_vm_readv syscall rules + /etc/shadow,/etc/gshadow watches)
 *    are added/removed, the ruleset is never flushed (-D), and exsiem_fim /
 *    exsiem_exec groups are ignored (coexistence)
 *  - macOS cmdline heuristics (dscl dump, security dump-keychain)
 *  - each finding carries the correct T1003 sub-technique id
 *  - the whitelist reduces false positives; the emit path is rate-limited
 *  - the offending cmdline is fed through pre-detection
 *  - collectors / inputs that throw or are garbage never propagate
 *
 * Same standalone style as tests/agent-proctree.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createCredGuard,
  AUDIT_KEY,
  BUILTIN_SIGNATURES,
  parseSysmon10,
  parseLsassHandleAccess,
  parseAccessMask,
  grantedAccessDangerous,
  handleAccessDangerous,
  compileSignatures,
  techniqueOf,
  baseName,
} = requireCjs("../agent/exsiem-credguard.js");
const { createPreDetect } = requireCjs("../agent/exsiem-predetect.js");

// ── Test framework ────────────────────────────────────────────────────────────
let passed = 0;
let failed = 0;
const failures: string[] = [];

function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = JSON.stringify(a) === JSON.stringify(e);
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }

const PASSWD = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\n";
const AUID_UNSET = 4294967295;

// ── Harness ───────────────────────────────────────────────────────────────────
interface Harness {
  events: any[];
  execCalls: string[];
  logs: string[];
  clock: { t: number };
  fed: any[];
  cg: any;
}

function makeCredGuard(opts: {
  platform?: string;
  auditctlAvailable?: boolean;
  sysmonPresent?: boolean;
  signatures?: any[];
  lsassWhitelist?: string[];
  psOutputs?: string[];
  winOutputs?: Record<string, string>; // "EventID=10" -> text
  execThrows?: Record<string, string>;
  evalProcess?: (rec: any) => any[];
  maxEventsPerSec?: number;
  startAt?: number;
} = {}): Harness {
  const events: any[] = [];
  const execCalls: string[] = [];
  const logs: string[] = [];
  const fed: any[] = [];
  const clock = { t: opts.startAt ?? 1_800_000_000_000 };
  let psCall = 0;

  const cg = createCredGuard({
    platform: opts.platform || "linux",
    now: () => clock.t,
    maxEventsPerSec: opts.maxEventsPerSec,
    signatures: opts.signatures,
    lsassWhitelist: opts.lsassWhitelist,
    log: (m: string) => logs.push(m),
    emit: (ev: any) => events.push(ev),
    evalProcess: (rec: any) => { fed.push(rec); return opts.evalProcess ? opts.evalProcess(rec) : []; },
    exec: (cmd: string) => {
      execCalls.push(cmd);
      for (const pref of Object.keys(opts.execThrows || {})) {
        if (cmd.startsWith(pref)) throw new Error((opts.execThrows as any)[pref]);
      }
      if (cmd.startsWith("auditctl -s")) {
        if (opts.auditctlAvailable) return "enabled 1\npid 999\n";
        throw new Error("auditctl: command not found");
      }
      if (cmd.startsWith("auditctl")) return ""; // -a / -w / -d / -W succeed
      if (cmd.includes("gli") && cmd.includes("Sysmon")) {
        if (opts.sysmonPresent) return "creationTime: ...\n";
        throw new Error("channel not found");
      }
      if (cmd.startsWith("wevtutil qe")) {
        for (const q of Object.keys(opts.winOutputs || {})) {
          if (cmd.includes(q)) return (opts.winOutputs as any)[q];
        }
        return "";
      }
      if (cmd.startsWith("ps ")) {
        const out = (opts.psOutputs || [])[psCall] ?? "";
        psCall++;
        return out;
      }
      return "";
    },
    readFile: (p: string) => {
      if (p === "/etc/passwd") return PASSWD;
      throw new Error("ENOENT " + p);
    },
    statSync: (_p: string) => ({ ino: 1, size: 0 }),
    openSync: () => 3,
    readSync: () => 0,
    closeSync: () => {},
  });

  return { events, execCalls, logs, clock, fed, cg };
}

const findings = (h: Harness) => h.events.filter((e) => e.source === "credential-guard" && e.level === "error");
const dropSummaries = (h: Harness) => h.events.filter((e) => e.source === "credential-guard" && e.level === "warn" && e.metadata && e.metadata.droppedCount != null);
const detections = (h: Harness) => h.events.filter((e) => e.source === "pre-detection");
const lastFinding = (h: Harness) => findings(h)[findings(h).length - 1];

// A Sysmon EventID 10 (ProcessAccess) rendered block.
function sysmon10(sourceImage: string, granted: string, opts: { srcPid?: number; tgtPid?: number; target?: string } = {}): string {
  return [
    "Event[0]:",
    "  Log Name: Microsoft-Windows-Sysmon/Operational",
    "  Source: Microsoft-Windows-Sysmon",
    "  EventID: 10",
    "  UtcTime: 2026-07-04 10:00:00.000",
    `  SourceProcessId: ${opts.srcPid ?? 6543}`,
    `  SourceImage: ${sourceImage}`,
    `  TargetProcessId: ${opts.tgtPid ?? 700}`,
    `  TargetImage: ${opts.target ?? "C:\\Windows\\system32\\lsass.exe"}`,
    `  GrantedAccess: ${granted}`,
    "  CallTrace: C:\\Windows\\SYSTEM32\\ntdll.dll+9c534",
  ].join("\n");
}

// ── Pure helpers ──────────────────────────────────────────────────────────────
section("Pure helpers: masks, signatures, parsing");
{
  assertEq(parseAccessMask("0x1410"), 0x1410, "parseAccessMask: hex with 0x");
  assertEq(parseAccessMask("1fffff"), 0x1fffff, "parseAccessMask: bare hex");
  assertEq(parseAccessMask("nothex"), null, "parseAccessMask: garbage -> null");

  assert(grantedAccessDangerous("0x1410") === true, "granted: 0x1410 (VM_READ|QUERY) dangerous");
  assert(grantedAccessDangerous("0x1010") === true, "granted: 0x1010 dangerous");
  assert(grantedAccessDangerous("0x1438") === true, "granted: 0x1438 dangerous");
  assert(grantedAccessDangerous("0x143a") === true, "granted: 0x143a dangerous");
  assert(grantedAccessDangerous("0x1fffff") === true, "granted: 0x1fffff (ALL_ACCESS) dangerous");
  assert(grantedAccessDangerous("0x0010") === true, "granted: bare VM_READ bit dangerous");
  assert(grantedAccessDangerous("0x1400") === false, "granted: 0x1400 (QUERY-only) NOT dangerous");
  assert(grantedAccessDangerous("0x1000") === false, "granted: 0x1000 (QUERY_LIMITED) NOT dangerous");

  assert(handleAccessDangerous("PROCESS_VM_READ") === true, "handleAccess: PROCESS_VM_READ dangerous");
  assert(handleAccessDangerous("Read from process memory") === true, "handleAccess: read-memory text dangerous");
  assert(handleAccessDangerous("0x1410") === true, "handleAccess: hex mask dangerous");
  assert(handleAccessDangerous("Query limited information") === false, "handleAccess: query-only NOT dangerous");

  assertEq(techniqueOf("T1003.001"), "T1003", "techniqueOf: sub -> family");
  assertEq(techniqueOf("T1003"), "T1003", "techniqueOf: family unchanged");
  assertEq(baseName("C:\\Tools\\mimikatz.exe"), "mimikatz.exe", "baseName: windows path");
  assertEq(baseName("/usr/bin/gcore"), "gcore", "baseName: posix path");

  // compileSignatures validates + skips bad entries.
  const { compiled, warnings } = compileSignatures([
    { id: "ok", pattern: "foo", sub: "T1003.001", detail: "d" },
    { id: "badsub", pattern: "foo", sub: "nope" },
    { id: "badregex", pattern: "(", sub: "T1003.001" },
    { id: "nopattern", sub: "T1003.001" },
    { id: "ok", pattern: "dup", sub: "T1003.001" },
  ]);
  assertEq(compiled.length, 1, "compileSignatures: only the one valid rule compiled");
  assert(warnings.length === 4, "compileSignatures: 4 warnings for the bad/dup rules");

  // The built-ins all compile and every one maps to a T#### sub-technique.
  const c = compileSignatures(BUILTIN_SIGNATURES);
  assertEq(c.compiled.length, BUILTIN_SIGNATURES.length, "compileSignatures: all built-ins valid");
  assert(BUILTIN_SIGNATURES.every((s: any) => /^T\d{4}(\.\d{3})?$/.test(s.sub)), "built-ins: every signature has a T#### sub-technique");
}

// ── Windows Sysmon 10 lsass access (T1003.001) ────────────────────────────────
section("Windows Sysmon EventID 10 — LSASS access (T1003.001)");
{
  // Dangerous GrantedAccess from an unusual image → fires, carries source proc.
  const h = makeCredGuard({ platform: "win32" });
  h.cg.handleWindowsEvent(sysmon10("C:\\Tools\\mimikatz.exe", "0x1410", { srcPid: 6543 }));
  const f = lastFinding(h);
  assert(!!f, "sysmon10: dangerous VM_READ from mimikatz.exe fires");
  if (f) {
    assertEq(f.metadata.subTechnique, "T1003.001", "sysmon10: sub-technique T1003.001");
    assertEq(f.metadata.technique, "T1003", "sysmon10: technique family T1003");
    assertEq(f.metadata.process, "mimikatz.exe", "sysmon10: source process captured");
    assertEq(f.metadata.pid, 6543, "sysmon10: source pid captured");
    assert(String(f.metadata.target).includes("lsass.exe"), "sysmon10: target is lsass.exe");
    assertEq(f.metadata.grantedAccess, "0x1410", "sysmon10: granted mask recorded");
    assertEq(f.category, "credential-access", "sysmon10: category credential-access");
    assertEq(f.level, "error", "sysmon10: level error");
  }
}
{
  // QUERY-only from a whitelisted image (taskmgr) → does NOT fire.
  const h = makeCredGuard({ platform: "win32" });
  h.cg.handleWindowsEvent(sysmon10("C:\\Windows\\system32\\taskmgr.exe", "0x1400"));
  assertEq(findings(h).length, 0, "sysmon10: QUERY-only from whitelisted taskmgr does NOT fire");
}
{
  // VM_READ from a whitelisted (Defender) image → suppressed (noise reduction).
  const h = makeCredGuard({ platform: "win32" });
  h.cg.handleWindowsEvent(sysmon10("C:\\ProgramData\\Microsoft\\Windows Defender\\MsMpEng.exe", "0x1410"));
  assertEq(findings(h).length, 0, "sysmon10: VM_READ from whitelisted MsMpEng suppressed");
}
{
  // Non-lsass target with dangerous access → ignored.
  const h = makeCredGuard({ platform: "win32" });
  h.cg.handleWindowsEvent(sysmon10("C:\\Tools\\mimikatz.exe", "0x1fffff", { target: "C:\\Windows\\explorer.exe" }));
  assertEq(findings(h).length, 0, "sysmon10: dangerous access to a NON-lsass target ignored");
}

// ── Windows 4656/4663 fallback ────────────────────────────────────────────────
section("Windows Security 4656/4663 — handle-to-lsass fallback");
{
  const text = [
    "Event[0]:",
    "  EventID: 4656",
    "  A handle to an object was requested.",
    "  Account Name: attacker",
    "  Process ID: 0x1a2b",
    "  Process Name: C:\\Temp\\dumper.exe",
    "  Object Type: Process",
    "  Object Name: \\Device\\...\\lsass.exe",
    "  Accesses: PROCESS_VM_READ",
  ].join("\n");
  const h = makeCredGuard({ platform: "win32" });
  h.cg.handleWindowsEvent(text);
  const f = lastFinding(h);
  assert(!!f, "4656: lsass handle with VM_READ fires");
  if (f) {
    assertEq(f.metadata.subTechnique, "T1003.001", "4656: sub-technique T1003.001");
    assertEq(f.metadata.process, "dumper.exe", "4656: source process captured");
    assertEq(f.metadata.user, "attacker", "4656: account captured");
  }
}
{
  // Whitelisted accessor → suppressed.
  const text = "EventID: 4663\nAccount Name: SYSTEM\nProcess Name: C:\\Windows\\system32\\wininit.exe\nObject Name: lsass.exe\nAccesses: PROCESS_VM_READ";
  const h = makeCredGuard({ platform: "win32" });
  h.cg.handleWindowsEvent(text);
  assertEq(findings(h).length, 0, "4663: whitelisted wininit.exe accessor suppressed");
}
{
  // Non-lsass object → ignored.
  const text = "EventID: 4656\nProcess Name: C:\\a.exe\nObject Name: C:\\some\\file.txt\nAccesses: ReadData";
  const h = makeCredGuard({ platform: "win32" });
  h.cg.handleWindowsEvent(text);
  assertEq(findings(h).length, 0, "4656: non-lsass object ignored");
}

// ── Windows SAM / reg-save / procdump / tool cmdlines (T1003.002 / .001) ──────
section("Windows SAM/reg-save + procdump + tool cmdlines (4688 / Sysmon 1)");
{
  const mk = (cmdline: string) =>
    ["Event[0]:", "  EventID: 4688", "  A new process has been created.",
     "  New Process Name: C:\\Windows\\system32\\reg.exe",
     "  Account Name: attacker",
     "  New Process ID: 0x111",
     `  Process Command Line: ${cmdline}`].join("\n");
  {
    const h = makeCredGuard({ platform: "win32" });
    h.cg.handleWindowsEvent(mk("reg save hklm\\sam c:\\temp\\sam.save"));
    const f = lastFinding(h);
    assert(!!f && f.metadata.subTechnique === "T1003.002", "4688: reg save HKLM\\SAM -> T1003.002");
  }
  {
    const h = makeCredGuard({ platform: "win32" });
    h.cg.handleWindowsEvent(mk("reg save hklm\\system c:\\temp\\sys.save"));
    assert(lastFinding(h)?.metadata.subTechnique === "T1003.002", "4688: reg save HKLM\\SYSTEM -> T1003.002");
  }
  {
    const h = makeCredGuard({ platform: "win32" });
    h.cg.handleWindowsEvent(mk("procdump.exe -accepteula -ma lsass.exe c:\\temp\\lsass.dmp"));
    assert(lastFinding(h)?.metadata.subTechnique === "T1003.001", "4688: procdump lsass -> T1003.001");
  }
  {
    const h = makeCredGuard({ platform: "win32" });
    h.cg.handleWindowsEvent(mk("mimikatz.exe sekurlsa::logonpasswords"));
    assert(lastFinding(h)?.metadata.subTechnique === "T1003.001", "4688: mimikatz tool name -> T1003.001");
  }
  {
    const h = makeCredGuard({ platform: "win32" });
    h.cg.handleWindowsEvent(mk("vssadmin create shadow /for=c:"));
    assert(lastFinding(h)?.metadata.subTechnique === "T1003.002", "4688: vssadmin create shadow -> T1003.002");
  }
  {
    // Benign cmdline → no finding.
    const h = makeCredGuard({ platform: "win32" });
    h.cg.handleWindowsEvent(mk("notepad.exe c:\\users\\me\\notes.txt"));
    assertEq(findings(h).length, 0, "4688: benign notepad cmdline does NOT fire");
  }
}

// ── Linux auditd ptrace / process_vm_readv / shadow ───────────────────────────
section("Linux auditd — ptrace / process_vm_readv / /etc/shadow (T1003.007/.008)");
{
  // ptrace ATTACH (a0=10 hex=16) of pid 500 (a1=1f4) by python3.
  const h = makeCredGuard({ platform: "linux" });
  const id = 5001;
  h.cg.ingestLine(`type=SYSCALL msg=audit(1712345678.100:${id}): arch=c000003e syscall=101 success=yes exit=0 a0=10 a1=1f4 a2=0 ppid=1000 pid=6543 auid=1000 uid=0 gid=0 comm="python3" exe="/usr/bin/python3.9" key="exsiem_cred"`);
  h.cg.ingestLine(`type=EOE msg=audit(1712345678.100:${id}):`);
  const f = lastFinding(h);
  assert(!!f, "auditd: ptrace ATTACH fires");
  if (f) {
    assertEq(f.metadata.subTechnique, "T1003.007", "auditd ptrace: sub-technique T1003.007");
    assertEq(f.metadata.process, "python3", "auditd ptrace: comm captured");
    assertEq(f.metadata.pid, 6543, "auditd ptrace: attacker pid captured");
    assertEq(f.metadata.user, "alice", "auditd ptrace: auid->user resolved");
    assertEq(f.metadata.target, "pid 500", "auditd ptrace: target pid resolved from a1");
    assertEq(f.metadata.ptraceRequest, "ATTACH", "auditd ptrace: request ATTACH");
  }
}
{
  // ptrace TRACEME (a0=0) — benign, must NOT fire.
  const h = makeCredGuard({ platform: "linux" });
  const id = 5002;
  h.cg.ingestLine(`type=SYSCALL msg=audit(1712345678.110:${id}): syscall=101 a0=0 a1=0 ppid=1 pid=7000 auid=1000 uid=1000 comm="gdb" exe="/usr/bin/gdb" key="exsiem_cred"`);
  h.cg.ingestLine(`type=EOE msg=audit(1712345678.110:${id}):`);
  assertEq(findings(h).length, 0, "auditd: ptrace TRACEME (a0=0) does NOT fire");
}
{
  // process_vm_readv (syscall 310) of pid 500 (a0=1f4).
  const h = makeCredGuard({ platform: "linux" });
  const id = 5003;
  h.cg.ingestLine(`type=SYSCALL msg=audit(1712345678.120:${id}): syscall=310 a0=1f4 a1=0 ppid=1 pid=8000 auid=1001 uid=1001 comm="scraper" exe="/tmp/scraper" key="exsiem_cred"`);
  h.cg.ingestLine(`type=EOE msg=audit(1712345678.120:${id}):`);
  const f = lastFinding(h);
  assert(!!f && f.metadata.subTechnique === "T1003.007", "auditd: process_vm_readv -> T1003.007");
  if (f) {
    assertEq(f.metadata.target, "pid 500", "auditd vm_readv: target pid from a0");
    assertEq(f.metadata.user, "bob", "auditd vm_readv: auid->user resolved");
  }
}
{
  // /etc/shadow read via the -w watch (openat + PATH).
  const h = makeCredGuard({ platform: "linux" });
  const id = 5004;
  h.cg.ingestLine(`type=SYSCALL msg=audit(1712345678.130:${id}): syscall=257 success=yes ppid=900 pid=9000 auid=1000 uid=1000 comm="cat" exe="/usr/bin/cat" key="exsiem_cred"`);
  h.cg.ingestLine(`type=PATH msg=audit(1712345678.130:${id}): item=0 name="/etc/shadow" nametype=NORMAL`);
  h.cg.ingestLine(`type=EOE msg=audit(1712345678.130:${id}):`);
  const f = lastFinding(h);
  assert(!!f && f.metadata.subTechnique === "T1003.008", "auditd: /etc/shadow read -> T1003.008");
  if (f) assertEq(f.metadata.target, "/etc/shadow", "auditd shadow: target path");
}
{
  // A group with a DIFFERENT key (exsiem_fim) must be ignored (coexistence).
  const h = makeCredGuard({ platform: "linux" });
  const id = 5005;
  h.cg.ingestLine(`type=SYSCALL msg=audit(1712345678.140:${id}): syscall=257 ppid=1 pid=100 auid=1000 uid=1000 comm="vi" exe="/usr/bin/vi" key="exsiem_fim"`);
  h.cg.ingestLine(`type=PATH msg=audit(1712345678.140:${id}): item=0 name="/etc/shadow" nametype=NORMAL`);
  h.cg.ingestLine(`type=EOE msg=audit(1712345678.140:${id}):`);
  assertEq(findings(h).length, 0, "auditd: exsiem_fim group ignored (coexistence)");
}

// ── Linux/proc cmdline heuristics ─────────────────────────────────────────────
section("Cmdline heuristics — /proc mem, shadow, tools");
{
  const cases: Array<[string, string]> = [
    ["cat /proc/1234/mem", "T1003.007"],
    ["dd if=/proc/self/mem bs=1", "T1003.007"],
    ["gcore -o /tmp/dump 1234", "T1003.007"],
    ["gdb -p 1234 -batch -ex 'gcore /tmp/x'", "T1003.007"],
    ["strings /proc/1234/mem", "T1003.007"],
    ["python3 /opt/mimipenguin/mimipenguin.py", "T1003.008"],
    ["python lazagne.py all", "T1003.008"],
    ["unshadow /etc/passwd /etc/shadow > /tmp/hashes", "T1003.008"],
    ["cat /etc/shadow", "T1003.008"],
  ];
  for (const [cmd, sub] of cases) {
    const h = makeCredGuard({ platform: "linux" });
    const fired = h.cg.evalCmdline({ pid: 42, cmdline: cmd, user: "eve" });
    const f = lastFinding(h);
    assert(fired === true && !!f && f.metadata.subTechnique === sub, `cmdline: "${cmd}" -> ${sub}`);
  }
  // Benign commands do NOT fire.
  for (const cmd of ["ls -la /home", "cat /etc/passwd", "grep root /etc/group", "systemctl status sshd"]) {
    const h = makeCredGuard({ platform: "linux" });
    const fired = h.cg.evalCmdline({ pid: 1, cmdline: cmd, user: "bob" });
    assert(fired === false && findings(h).length === 0, `cmdline: benign "${cmd}" does NOT fire`);
  }
}
{
  // Linux no-auditd ps-diff poll catches a tool cmdline on a NEW pid.
  const h = makeCredGuard({
    platform: "linux",
    auditctlAvailable: false,
    psOutputs: [
      "1 0 root systemd /sbin/init\n", // seed
      "1 0 root systemd /sbin/init\n55 1 eve mimipenguin python3 /opt/mimipenguin.py\n", // new pid 55
    ],
  });
  assertEq(h.cg.start(), "cmdline", "ps-poll: source is cmdline when auditd absent");
  h.cg.poll(); // seed
  h.cg.poll(); // diff -> new pid 55
  const f = lastFinding(h);
  assert(!!f && f.metadata.subTechnique === "T1003.008", "ps-poll: new mimipenguin pid -> T1003.008");
  if (f) assertEq(f.metadata.pid, 55, "ps-poll: new pid captured");
}

// ── Audit rule bookkeeping + coexistence ──────────────────────────────────────
section("Audit rule bookkeeping (key exsiem_cred; coexists; never -D)");
{
  const h = makeCredGuard({ platform: "linux", auditctlAvailable: true });
  const src = h.cg.start();
  assertEq(src, "auditd+cmdline", "bookkeeping: source auditd+cmdline");
  const added = h.execCalls.filter((c) => c.startsWith("auditctl -a") || c.startsWith("auditctl -w"));
  assert(added.every((c) => c.includes(`key=${AUDIT_KEY}`) || c.includes(`-k ${AUDIT_KEY}`)), "bookkeeping: all adds carry key=exsiem_cred");
  assert(added.some((c) => c.includes("-S ptrace")), "bookkeeping: ptrace syscall rule added");
  assert(added.some((c) => c.includes("-S process_vm_readv")), "bookkeeping: process_vm_readv rule added");
  assert(added.some((c) => c.includes("/etc/shadow")), "bookkeeping: /etc/shadow watch added");
  assert(added.some((c) => c.includes("/etc/gshadow")), "bookkeeping: /etc/gshadow watch added");
  assertEq(h.cg.installedSyscallRules().sort(), ["b32:process_vm_readv", "b32:ptrace", "b64:process_vm_readv", "b64:ptrace"], "bookkeeping: 4 syscall rules tracked");
  assertEq(h.cg.installedWatches().sort(), ["/etc/gshadow", "/etc/shadow"], "bookkeeping: 2 watches tracked");
  // Never references the other modules' keys.
  assert(!h.execCalls.some((c) => c.includes("exsiem_fim") || c.includes("exsiem_exec")), "bookkeeping: never touches fim/exec keys");

  h.cg.stop();
  const removed = h.execCalls.filter((c) => c.startsWith("auditctl -d") || c.startsWith("auditctl -W"));
  assert(removed.length >= 6, "bookkeeping: stop removes all our rules + watches");
  assert(removed.every((c) => c.includes(`key=${AUDIT_KEY}`) || c.includes(`-k ${AUDIT_KEY}`)), "bookkeeping: removes carry our key");
  assert(!h.execCalls.some((c) => c.trim() === "auditctl -D" || c.startsWith("auditctl -D")), "bookkeeping: NEVER issues auditctl -D");
  assertEq(h.cg.installedSyscallRules().length, 0, "bookkeeping: syscall rules cleared after stop");
  assertEq(h.cg.installedWatches().length, 0, "bookkeeping: watches cleared after stop");
}
{
  // A rule-add failure (kernel rejects -S process_vm_readv) is isolated.
  const h = makeCredGuard({
    platform: "linux", auditctlAvailable: true,
    execThrows: { "auditctl -a always,exit -F arch=b64 -S process_vm_readv": "Syscall name unknown" },
  });
  h.cg.start();
  assert(!h.cg.installedSyscallRules().includes("b64:process_vm_readv"), "bookkeeping: rejected rule not tracked");
  assert(h.cg.installedSyscallRules().includes("b64:ptrace"), "bookkeeping: other rules still added despite one failure");
}

// ── macOS cmdline heuristics ──────────────────────────────────────────────────
section("macOS cmdline heuristics (best-effort)");
{
  const h = makeCredGuard({ platform: "darwin" });
  assertEq(h.cg.start(), "cmdline", "macOS: source cmdline");
  assert(h.cg.isPollDriven() === true, "macOS: poll-driven");
  h.cg.evalCmdline({ pid: 10, cmdline: "security dump-keychain -d login.keychain", user: "eve" });
  assert(lastFinding(h)?.metadata.subTechnique === "T1555.001", "macOS: security dump-keychain -> T1555.001");
  const h2 = makeCredGuard({ platform: "darwin" });
  h2.cg.evalCmdline({ pid: 11, cmdline: "dscl . -read /Users/admin ShadowHashData", user: "eve" });
  assert(lastFinding(h2)?.metadata.subTechnique === "T1003.008", "macOS: dscl ShadowHashData -> T1003.008");
}

// ── Whitelist tuning + extensibility ──────────────────────────────────────────
section("Whitelist + signature extensibility");
{
  // A custom whitelist entry suppresses that image; built-in whitelist still applies.
  const h = makeCredGuard({ platform: "win32", lsassWhitelist: ["customedr.exe"] });
  h.cg.handleWindowsEvent(sysmon10("C:\\Program Files\\CustomEDR\\customedr.exe", "0x1410"));
  assertEq(findings(h).length, 0, "whitelist: custom entry suppresses its image");
  h.cg.handleWindowsEvent(sysmon10("C:\\evil\\rogue.exe", "0x1410"));
  assertEq(findings(h).length, 1, "whitelist: a non-whitelisted image still fires");
}
{
  // A server/inline-pushed signature ADDS to the built-ins.
  const h = makeCredGuard({ platform: "linux", signatures: [{ id: "custom-tool", pattern: "supersecretdumper", sub: "T1003.001", detail: "custom dumper" }] });
  assert(h.cg.signatureCount() === BUILTIN_SIGNATURES.length + 1, "signatures: custom signature merged with built-ins");
  h.cg.evalCmdline({ pid: 5, cmdline: "/opt/supersecretdumper --lsass", user: "eve" });
  assert(lastFinding(h)?.metadata.subTechnique === "T1003.001", "signatures: custom signature fires");
}

// ── Rate limiting ─────────────────────────────────────────────────────────────
section("Rate limiting");
{
  const h = makeCredGuard({ platform: "linux", maxEventsPerSec: 2 });
  for (let i = 0; i < 6; i++) h.cg.evalCmdline({ pid: 1000 + i, cmdline: "cat /proc/self/mem", user: "eve" });
  assert(findings(h).length === 2, "rate-limit: at most 2 findings/sec emitted");
  assert(dropSummaries(h).length >= 1, "rate-limit: a drop-count summary is emitted");
  // Next second resets the window.
  h.clock.t += 1000;
  h.cg.evalCmdline({ pid: 2000, cmdline: "cat /proc/self/mem", user: "eve" });
  assert(findings(h).length === 3, "rate-limit: window resets next second");
}

// ── Pre-detection feed ────────────────────────────────────────────────────────
section("Finding -> pre-detection feed");
{
  const pre = createPreDetect({ now: () => 1 });
  pre.load({ rules: [{ id: "cred-line", name: "shadow read rule", severity: "high", target: "process", mitre: "T1003",
    match: { any: [{ field: "cmd", contains: "mem", nocase: true }] } }] });
  const h = makeCredGuard({ platform: "linux", evalProcess: (rec: any) => pre.evalProcess(rec) });
  h.cg.evalCmdline({ pid: 77, cmdline: "cat /proc/self/mem", user: "eve" });
  assert(h.fed.length === 1, "predetect-feed: the offending cmdline is fed once");
  assert(h.fed[0].cmd === "cat /proc/self/mem", "predetect-feed: fed rec carries the cmdline");
  assert(detections(h).length === 1, "predetect-feed: the pre-detection verdict is emitted");
}

// ── Resilience ────────────────────────────────────────────────────────────────
section("Resilience — garbage / throwing inputs isolated");
{
  const h = makeCredGuard({ platform: "linux" });
  let threw = false;
  try {
    h.cg.ingestLine("this is not an audit line");
    h.cg.ingestLine("");
    h.cg.ingestLine("type=EOE msg=audit(1.1:999):");
    h.cg.handleWindowsEvent("");
    h.cg.handleWindowsEvent("garbage with no fields");
    h.cg.handleWindowsEvent(null as any);
    h.cg.evalCmdline(null as any);
    h.cg.evalCmdline({});
    h.cg.evalCmdline({ cmdline: 12345 as any });
    grantedAccessDangerous(undefined);
    parseSysmon10(null);
    parseLsassHandleAccess(undefined);
    h.cg.flush();
  } catch { threw = true; }
  assert(!threw, "resilience: garbage / null inputs never throw");
  assertEq(findings(h).length, 0, "resilience: garbage produced no findings");
}
{
  // A throwing exec during the ps poll is isolated.
  const h = makeCredGuard({ platform: "linux", execThrows: { "ps ": "ps: not found" } });
  let threw = false;
  try { h.cg.pollPs(); } catch { threw = true; }
  assert(!threw, "resilience: a throwing ps poll is isolated");
}

// ── Summary ───────────────────────────────────────────────────────────────────
console.log(`\n${"═".repeat(60)}`);
console.log(`Credential-guard tests: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`  ❌ ${f}`);
  process.exit(1);
}
console.log("All credential-guard tests passed ✅");

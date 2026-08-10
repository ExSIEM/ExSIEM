/**
 * Agent Kernel-Telemetry Sidecar Integration Tests (Wave K-0 — GATED, off by default).
 *
 * Exercises agent/exsiem-ktelemetry.js with fully injected spawn / existsSync /
 * clock / timers / emit / evalProcess / evalConnection collaborators — no live
 * sidecar, kernel or child process needed:
 *  - pure helpers: parseSidecarEvent (valid / garbage / partial / array / primitive
 *    / empty / null), normalizeEvent for EVERY `t` type incl. unknown, isSuspiciousMount
 *  - the graceful no-sidecar default: start() returns "ktel-disabled(no-sidecar)",
 *    spawns NOTHING, emits NOTHING, never throws (both no-path and path-absent cases)
 *  - NDJSON line buffering: multiple events per chunk, a partial line split across
 *    chunks, a garbage line, an event allowlist filter
 *  - the emit + evalProcess/evalConnection feed via an INJECTED fake spawn returning
 *    a fake child with a scripted stdout stream (incl. a real pre-detection engine)
 *  - rate-limiting with a periodic drop-count summary
 *  - restart / exponential backoff on child exit (injected timers), the restart-storm
 *    cap, and that stop() suppresses restarts + SIGTERMs the child + is idempotent
 *  - isPollDriven() === false (stream-driven, like proctree's auditd source)
 *
 * Same standalone style as tests/agent-proctree.test.ts / agent-cryptomine.test.ts.
 */

import { createRequire } from "module";
import { EventEmitter } from "events";

const requireCjs = createRequire(import.meta.url);
const {
  createKTelemetry,
  KTEL_EVENT_MAP,
  DEFAULT_MAX_EVENTS_PER_SEC,
  parseSidecarEvent,
  normalizeEvent,
  isSuspiciousMount,
} = requireCjs("../agent/exsiem-ktelemetry.js");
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

// ── Fake child process + harness ───────────────────────────────────────────────
class FakeStream extends EventEmitter {
  setEncoding(_enc: string) { return this; }
}
class FakeChild extends EventEmitter {
  stdout = new FakeStream();
  stderr = new FakeStream();
  killed: string | null = null;
  kill(sig: string) { this.killed = sig; return true; }
}

interface FakeTimer { id: number; fn: () => void; ms: number; }
interface Harness {
  kt: any;
  events: any[];
  logs: string[];
  children: FakeChild[];
  spawnArgs: any[];
  clock: { t: number };
  fireTimers: () => number;
  pendingTimers: () => FakeTimer[];
  evalProcCalls: any[];
  evalConnCalls: any[];
}

function makeKtel(opts: {
  sidecarPath?: string | null;
  exists?: boolean;
  eventAllowlist?: string[];
  maxEventsPerSec?: number;
  platform?: string;
  evalProcess?: (rec: any) => any[];
  evalConnection?: (rec: any) => any[];
  startAt?: number;
  expectedSha256?: string | null;
  computeSha256?: (p: string) => string;
} = {}): Harness {
  const events: any[] = [];
  const logs: string[] = [];
  const children: FakeChild[] = [];
  const spawnArgs: any[] = [];
  const clock = { t: opts.startAt ?? 1_800_000_000_000 };
  const evalProcCalls: any[] = [];
  const evalConnCalls: any[] = [];

  const timers: FakeTimer[] = [];
  let timerId = 1;
  const setTimeoutFn = (fn: () => void, ms: number) => {
    const id = timerId++;
    timers.push({ id, fn, ms });
    return { id, unref() { return this; } };
  };
  const clearTimeoutFn = (h: any) => {
    const i = timers.findIndex((t) => t.id === (h && h.id));
    if (i >= 0) timers.splice(i, 1);
  };
  const fireTimers = () => {
    const pending = timers.splice(0);
    for (const t of pending) t.fn();
    return pending.length;
  };

  const kt = createKTelemetry({
    platform: opts.platform || "linux",
    sidecarPath: "sidecarPath" in opts ? opts.sidecarPath : "/opt/exsiem/ktel-sidecar",
    eventAllowlist: opts.eventAllowlist,
    maxEventsPerSec: opts.maxEventsPerSec,
    expectedSha256: opts.expectedSha256,
    computeSha256: opts.computeSha256,
    now: () => clock.t,
    log: (m: string) => logs.push(m),
    emit: (ev: any) => events.push(ev),
    existsSync: (_p: string) => (opts.exists !== undefined ? opts.exists : true),
    spawn: (cmd: string, args: any, o: any) => {
      spawnArgs.push({ cmd, args, o });
      const c = new FakeChild();
      children.push(c);
      return c;
    },
    setTimeout: setTimeoutFn,
    clearTimeout: clearTimeoutFn,
    evalProcess: opts.evalProcess || ((rec: any) => { evalProcCalls.push(rec); return []; }),
    evalConnection: opts.evalConnection || ((rec: any) => { evalConnCalls.push(rec); return []; }),
  });

  return { kt, events, logs, children, spawnArgs, clock, fireTimers, pendingTimers: () => timers.slice(), evalProcCalls, evalConnCalls };
}

const telEvents = (h: Harness) => h.events.filter((e) => e.source === "kernel-telemetry" && !(e.metadata && e.metadata.droppedCount != null));
const dropSummaries = (h: Harness) => h.events.filter((e) => e.source === "kernel-telemetry" && e.metadata && e.metadata.droppedCount != null);
const line = (obj: any) => JSON.stringify(obj) + "\n";

// ── parseSidecarEvent ─────────────────────────────────────────────────────────
section("parseSidecarEvent");
{
  assertEq(parseSidecarEvent('{"t":"exec","pid":10}'), { t: "exec", pid: 10 }, "parse: valid object");
  assertEq(parseSidecarEvent('  {"t":"exit"}  '), { t: "exit" }, "parse: surrounding whitespace tolerated");
  assertEq(parseSidecarEvent('{"t":"exec"}\r'), { t: "exec" }, "parse: trailing CR tolerated");
  assertEq(parseSidecarEvent("not json"), null, "parse: garbage -> null");
  assertEq(parseSidecarEvent('{"t":"exec"'), null, "parse: partial/truncated JSON -> null");
  assertEq(parseSidecarEvent(""), null, "parse: empty -> null");
  assertEq(parseSidecarEvent("   "), null, "parse: whitespace-only -> null");
  assertEq(parseSidecarEvent(null as any), null, "parse: null -> null (no throw)");
  assertEq(parseSidecarEvent(undefined as any), null, "parse: undefined -> null");
  assertEq(parseSidecarEvent("[1,2,3]"), null, "parse: JSON array -> null (contract is one object)");
  assertEq(parseSidecarEvent("42"), null, "parse: JSON primitive number -> null");
  assertEq(parseSidecarEvent('"str"'), null, "parse: JSON primitive string -> null");
  assertEq(parseSidecarEvent("true"), null, "parse: JSON boolean -> null");
  assertEq(parseSidecarEvent("null"), null, "parse: JSON null literal -> null");
}

// ── normalizeEvent: every t type ───────────────────────────────────────────────
section("normalizeEvent — exec");
{
  const r = normalizeEvent({ t: "exec", ts: 1_700_000_000_000, pid: 100, ppid: 5, comm: "sh", exe: "/bin/sh", args: "/bin/sh -c id", user: "root", pcomm: "bash" }, { platform: "linux" });
  assertEq(r.event.source, "kernel-telemetry", "exec: source");
  assertEq(r.event.category, "process", "exec: category process");
  assertEq(r.event.level, "info", "exec: level info");
  assert(typeof r.event.timestamp === "string" && r.event.timestamp.startsWith("2023"), "exec: ts -> ISO timestamp");
  assertEq(r.event.metadata.pid, 100, "exec: metadata.pid");
  assertEq(r.event.metadata.ppid, 5, "exec: metadata.ppid");
  assertEq(r.event.metadata.parentName, "bash", "exec: parentName from pcomm");
  assertEq(r.event.metadata.exe, "/bin/sh", "exec: exe");
  assertEq(r.event.metadata.cmd, "/bin/sh -c id", "exec: cmd from args");
  assertEq(r.event.metadata.user, "root", "exec: user");
  assertEq(r.event.metadata.stream, "kernel", "exec: stream=kernel");
  assertEq(r.event.metadata.mitre.techniqueId, "T1059", "exec: mitre T1059");
  assert(/exec/.test(r.event.message), "exec: message names exec");
  // procRecord fed to evalProcess.
  assertEq(r.procRecord.pid, 100, "exec: procRecord.pid");
  assertEq(r.procRecord.ppid, 5, "exec: procRecord.ppid");
  assertEq(r.procRecord.parentName, "bash", "exec: procRecord.parentName");
  assertEq(r.procRecord.exe, "/bin/sh", "exec: procRecord.exe");
  assertEq(r.procRecord.cmd, "/bin/sh -c id", "exec: procRecord.cmd");
  assertEq(r.procRecord.user, "root", "exec: procRecord.user");
  assertEq(r.connRecord, null, "exec: no connRecord");
}
section("normalizeEvent — connect");
{
  const r = normalizeEvent({ t: "connect", pid: 200, comm: "curl", raddr: "203.0.113.9", rport: 443, proto: "tcp", direction: "outbound" }, { platform: "linux" });
  assertEq(r.event.category, "network", "connect: category network");
  assertEq(r.event.metadata.mitre.techniqueId, "T1071", "connect: mitre T1071");
  assertEq(r.event.metadata.raddr, "203.0.113.9", "connect: raddr");
  assertEq(r.event.metadata.rport, 443, "connect: rport");
  assertEq(r.connRecord.remoteIp, "203.0.113.9", "connect: connRecord.remoteIp");
  assertEq(r.connRecord.remotePort, 443, "connect: connRecord.remotePort");
  assertEq(r.connRecord.proto, "tcp", "connect: connRecord.proto");
  assertEq(r.connRecord.direction, "outbound", "connect: connRecord.direction");
  assertEq(r.connRecord.process, "curl", "connect: connRecord.process");
  assertEq(r.connRecord.pid, 200, "connect: connRecord.pid");
  assertEq(r.procRecord, null, "connect: no procRecord");
  // Defaults when proto/direction absent.
  const d = normalizeEvent({ t: "connect", pid: 1, raddr: "10.0.0.1", rport: 80 }, {});
  assertEq(d.connRecord.proto, "tcp", "connect: proto defaults to tcp");
  assertEq(d.connRecord.direction, "outbound", "connect: direction defaults to outbound");
}
section("normalizeEvent — ptrace");
{
  const r = normalizeEvent({ t: "ptrace", pid: 300, comm: "gdb", target: 4321, args: "gdb -p 4321" }, {});
  assertEq(r.event.category, "credential-access", "ptrace: category credential-access");
  assertEq(r.event.level, "warning", "ptrace: level warning");
  assertEq(r.event.metadata.mitre.techniqueId, "T1003", "ptrace: mitre T1003");
  assertEq(r.event.metadata.targetPid, 4321, "ptrace: targetPid");
  assert(r.procRecord != null && r.procRecord.pid === 300, "ptrace: feeds a procRecord (pre-detection)");
  assertEq(r.procRecord.cmd, "gdb -p 4321", "ptrace: procRecord.cmd from args");
}
section("normalizeEvent — module_load");
{
  const r = normalizeEvent({ t: "module_load", module: "evil_rootkit", path: "/tmp/evil.ko" }, {});
  assertEq(r.event.category, "kernel", "module_load: category kernel");
  assertEq(r.event.level, "warning", "module_load: level warning");
  assertEq(r.event.metadata.mitre.techniqueId, "T1547.006", "module_load: mitre T1547.006");
  assertEq(r.event.metadata.module, "evil_rootkit", "module_load: module name");
  assertEq(r.procRecord, null, "module_load: no procRecord");
  assertEq(r.connRecord, null, "module_load: no connRecord");
}
section("normalizeEvent — file_open");
{
  const r = normalizeEvent({ t: "file_open", pid: 7, comm: "cat", path: "/etc/shadow" }, {});
  assertEq(r.event.category, "process", "file_open: category process");
  assertEq(r.event.level, "debug", "file_open: level debug (low noise)");
  assert(r.event.metadata.mitre == null, "file_open: no mitre by default");
  assertEq(r.event.metadata.path, "/etc/shadow", "file_open: path");
}
section("normalizeEvent — setuid");
{
  const r = normalizeEvent({ t: "setuid", pid: 9, comm: "sudo", newuid: 0 }, {});
  assertEq(r.event.category, "identity", "setuid: category identity");
  assertEq(r.event.metadata.mitre.techniqueId, "T1548", "setuid: mitre T1548");
  assertEq(r.event.metadata.newuid, 0, "setuid: newuid");
}
section("normalizeEvent — mount");
{
  const benign = normalizeEvent({ t: "mount", pid: 11, path: "/mnt/data", source: "/dev/sdb1" }, {});
  assertEq(benign.event.category, "process", "mount(benign): category process");
  assertEq(benign.event.level, "info", "mount(benign): level info");
  assertEq(benign.event.metadata.suspicious, false, "mount(benign): not suspicious");
  assertEq(benign.event.metadata.mitre, null, "mount(benign): no mitre when not suspicious");

  const escape = normalizeEvent({ t: "mount", pid: 12, path: "/host/root", source: "overlay" }, {});
  assertEq(escape.event.level, "warning", "mount(escape): level warning");
  assertEq(escape.event.metadata.suspicious, true, "mount(escape): suspicious");
  assertEq(escape.event.metadata.mitre.techniqueId, "T1611", "mount(escape): mitre T1611");
  assert(/container escape/.test(escape.event.message), "mount(escape): message flags container escape");
}
section("normalizeEvent — exit + unknown + null");
{
  const ex = normalizeEvent({ t: "exit", pid: 50, comm: "sh", code: 137 }, {});
  assertEq(ex.event.category, "process", "exit: category process");
  assertEq(ex.event.metadata.exitCode, 137, "exit: exitCode");
  assert(ex.event.metadata.mitre == null, "exit: no mitre");

  const unk = normalizeEvent({ t: "xyzzy_unknown_type", pid: 88, comm: "loader" }, {});
  assertEq(unk.event.category, "process", "unknown t: falls back to category process");
  assertEq(unk.event.level, "info", "unknown t: level info");
  assert(/xyzzy/.test(unk.event.message), "unknown t: message names the type");
  assertEq(unk.event.metadata.t, "xyzzy_unknown_type", "unknown t: metadata carries raw t");
  assertEq(unk.procRecord, null, "unknown t: no procRecord");

  assertEq(normalizeEvent(null as any, {}), null, "normalizeEvent(null) -> null (no throw)");
  assertEq(normalizeEvent(42 as any, {}), null, "normalizeEvent(non-object) -> null");
  // A well-formed object with no `t` becomes the generic unknown event.
  const noT = normalizeEvent({ pid: 1 }, {});
  assert(noT && noT.event && noT.event.category === "process", "normalizeEvent(no t) -> generic process event");
}

section("normalizeEvent — kill (signal)");
{
  // Killing a security tool → warning + T1562.001 tamper.
  const tamper = normalizeEvent({ t: "kill", pid: 100, comm: "bash", target: 200, targetcomm: "falcon-sensor", signal: 9 }, {});
  assertEq(tamper.event.category, "process", "kill(tamper): category process");
  assertEq(tamper.event.level, "warning", "kill(tamper): level warning");
  assertEq(tamper.event.metadata.mitre.techniqueId, "T1562.001", "kill(tamper): mitre T1562.001");
  assertEq(tamper.event.metadata.targetPid, 200, "kill(tamper): targetPid");
  assertEq(tamper.event.metadata.signal, 9, "kill(tamper): signal number");
  assertEq(tamper.event.metadata.tamper, true, "kill(tamper): tamper flag set");
  assert(/SIGKILL/.test(tamper.event.message), "kill(tamper): message names SIGKILL");
  assert(/tamper/.test(tamper.event.message), "kill(tamper): message flags tamper");

  // Killing an ordinary process → info, no elevated mitre.
  const benign = normalizeEvent({ t: "kill", pid: 100, comm: "make", target: 300, targetcomm: "cc1", signal: 15 }, {});
  assertEq(benign.event.level, "info", "kill(benign): level info");
  assert(benign.event.metadata.mitre == null, "kill(benign): no mitre for ordinary target");
  assertEq(benign.event.metadata.tamper, false, "kill(benign): tamper flag false");
  assert(/SIGTERM/.test(benign.event.message), "kill(benign): message names SIGTERM");
  assertEq(benign.procRecord, null, "kill: no procRecord");
  assertEq(benign.connRecord, null, "kill: no connRecord");
}

section("normalizeEvent — bpf (eBPF program load)");
{
  const r = normalizeEvent({ t: "bpf", pid: 501, ppid: 1, comm: "loader", exe: "/tmp/x", args: "/tmp/x --load", prog_type: "kprobe" }, {});
  assertEq(r.event.category, "kernel", "bpf: category kernel");
  assertEq(r.event.level, "warning", "bpf: level warning");
  assertEq(r.event.metadata.mitre.techniqueId, "T1014", "bpf: mitre T1014 (rootkit)");
  assertEq(r.event.metadata.progType, "kprobe", "bpf: progType surfaced");
  assert(/BPF program/.test(r.event.message), "bpf: message describes the load");
  assert(r.procRecord != null && r.procRecord.pid === 501, "bpf: feeds a procRecord (loader → process rules)");
  assertEq(r.procRecord.cmd, "/tmp/x --load", "bpf: procRecord.cmd from args");
}
section("normalizeEvent — image_load (Windows DLL/driver)");
{
  const unsigned = normalizeEvent({ t: "image_load", pid: 620, comm: "winword.exe", image: "C:\\Temp\\evil.dll", signed: false, args: "winword.exe /n" }, { platform: "windows" });
  assertEq(unsigned.event.category, "process", "image_load: category process");
  assertEq(unsigned.event.level, "warning", "image_load(unsigned): escalated to warning");
  assertEq(unsigned.event.metadata.mitre.techniqueId, "T1574", "image_load: mitre T1574 (hijack execution flow)");
  assertEq(unsigned.event.metadata.image, "C:\\Temp\\evil.dll", "image_load: image path");
  assertEq(unsigned.event.metadata.signed, false, "image_load: signed=false surfaced");
  assert(/unsigned/.test(unsigned.event.message), "image_load(unsigned): message flags unsigned");
  assert(unsigned.procRecord != null && unsigned.procRecord.pid === 620, "image_load: feeds a procRecord");

  const signed = normalizeEvent({ t: "image_load", pid: 621, comm: "app.exe", image: "C:\\Windows\\System32\\ok.dll", signed: true }, {});
  assertEq(signed.event.level, "info", "image_load(signed): stays info");
}
section("normalizeEvent — reg_set (Windows Kernel-Registry)");
{
  const r = normalizeEvent({ t: "reg_set", pid: 700, comm: "malware.exe", key: "HKLM\\...\\Run", value: "Updater", data: "C:\\Temp\\m.exe", args: "malware.exe" }, { platform: "windows" });
  assertEq(r.event.category, "persistence", "reg_set: category persistence");
  assertEq(r.event.metadata.mitre.techniqueId, "T1112", "reg_set: mitre T1112 (modify registry)");
  assertEq(r.event.metadata.key, "HKLM\\...\\Run", "reg_set: key path");
  assertEq(r.event.metadata.valueName, "Updater", "reg_set: value name");
  assert(r.procRecord != null && r.procRecord.pid === 700, "reg_set: feeds a procRecord (writer → process rules)");
}
section("normalizeEvent — lsass_access (Windows ETW-TI credential dumping)");
{
  const r = normalizeEvent({ t: "lsass_access", pid: 800, comm: "mimikatz.exe", target: 640, access: "0x1010", args: "mimikatz.exe sekurlsa::logonpasswords" }, { platform: "windows" });
  assertEq(r.event.category, "credential-access", "lsass_access: category credential-access");
  assertEq(r.event.level, "error", "lsass_access: level error (highest fidelity)");
  assertEq(r.event.metadata.mitre.techniqueId, "T1003.001", "lsass_access: mitre T1003.001 (LSASS memory)");
  assertEq(r.event.metadata.targetPid, 640, "lsass_access: targetPid (LSASS)");
  assertEq(r.event.metadata.access, "0x1010", "lsass_access: access mask surfaced");
  assert(/LSASS/.test(r.event.message), "lsass_access: message names LSASS");
  assert(r.procRecord != null && r.procRecord.cmd === "mimikatz.exe sekurlsa::logonpasswords", "lsass_access: feeds accessing process cmdline");
}

// ── isSuspiciousMount ───────────────────────────────────────────────────────────
section("isSuspiciousMount");
{
  assert(isSuspiciousMount({ suspicious: true }) === true, "mount: explicit suspicious flag");
  assert(isSuspiciousMount({ path: "/host/etc/passwd" }) === true, "mount: /host target");
  assert(isSuspiciousMount({ source: "/var/run/docker.sock" }) === true, "mount: docker.sock source");
  assert(isSuspiciousMount({ path: "/proc/sys" }) === true, "mount: /proc target");
  assert(isSuspiciousMount({ path: "/sys/fs/cgroup" }) === true, "mount: cgroup target");
  assert(isSuspiciousMount({ path: "/mnt/usb", source: "/dev/sdb1" }) === false, "mount: benign external disk");
  assert(isSuspiciousMount({}) === false, "mount: empty -> false");
  assert(isSuspiciousMount(null as any) === false, "mount: null -> false (no throw)");
}

// ── KTEL_EVENT_MAP shape ────────────────────────────────────────────────────────
section("KTEL_EVENT_MAP");
{
  assertEq(KTEL_EVENT_MAP.exec.category, "process", "map: exec->process");
  assertEq(KTEL_EVENT_MAP.exec.evalAs, "process", "map: exec evalAs process");
  assertEq(KTEL_EVENT_MAP.connect.category, "network", "map: connect->network");
  assertEq(KTEL_EVENT_MAP.connect.evalAs, "connection", "map: connect evalAs connection");
  assertEq(KTEL_EVENT_MAP.ptrace.category, "credential-access", "map: ptrace->credential-access");
  assertEq(KTEL_EVENT_MAP.module_load.category, "kernel", "map: module_load->kernel");
  assertEq(KTEL_EVENT_MAP.setuid.category, "identity", "map: setuid->identity");
  assertEq(KTEL_EVENT_MAP.mount.mitre.techniqueId, "T1611", "map: mount mitre T1611");
  assertEq(DEFAULT_MAX_EVENTS_PER_SEC, 500, "map: high default event cap (kernel volume)");
}

// ── Graceful no-sidecar default (the OFF-BY-DEFAULT path) ───────────────────────
section("Graceful no-sidecar default");
{
  // No path configured at all.
  const h = makeKtel({ sidecarPath: null });
  const src = h.kt.start();
  assertEq(src, "ktel-disabled(no-sidecar)", "no-sidecar: start returns disabled status");
  assertEq(h.spawnArgs.length, 0, "no-sidecar: spawn NEVER called");
  assertEq(h.events.length, 0, "no-sidecar: emits nothing");
  assertEq(h.kt.isActive(), false, "no-sidecar: not active");
  assertEq(h.kt.isPollDriven(), false, "no-sidecar: not poll-driven");
  assert(h.logs.some((l) => /not configured\/present/.test(l) && /KERNEL_TELEMETRY_SCOPING/.test(l)), "no-sidecar: honest log message + doc pointer");
  let threw = false;
  try { h.kt.stop(); h.kt.stop(); } catch { threw = true; }
  assert(!threw, "no-sidecar: stop() is a safe no-op (idempotent, no throw)");

  // Path configured but the binary is absent.
  const h2 = makeKtel({ sidecarPath: "/opt/exsiem/ktel-sidecar", exists: false });
  assertEq(h2.kt.start(), "ktel-disabled(no-sidecar)", "absent-binary: start returns disabled");
  assertEq(h2.spawnArgs.length, 0, "absent-binary: spawn NEVER called");
  assertEq(h2.events.length, 0, "absent-binary: emits nothing");
}

// ── Verify-before-spawn integrity gate (signed-distribution / anti-tamper) ──────
section("Integrity gate — verify sidecar sha256 before spawn");
{
  const GOOD = "a".repeat(64);
  const BAD = "b".repeat(64);

  // Matching hash → the sidecar is spawned and active.
  const ok = makeKtel({ expectedSha256: GOOD, computeSha256: () => GOOD });
  assertEq(ok.kt.start(), "ktel-active", "pin-match: spawns (ktel-active)");
  assertEq(ok.spawnArgs.length, 1, "pin-match: spawn called exactly once");
  assert(ok.logs.some((l) => /integrity verified/.test(l)), "pin-match: logs integrity-verified");
  assertEq(ok.kt.summary().integrityPinned, true, "pin-match: summary reports pinned");

  // Mismatched hash → FAIL CLOSED: refuse to spawn, degrade to polling.
  const bad = makeKtel({ expectedSha256: GOOD, computeSha256: () => BAD });
  assertEq(bad.kt.start(), "ktel-disabled(hash-mismatch)", "pin-mismatch: refuses (hash-mismatch)");
  assertEq(bad.spawnArgs.length, 0, "pin-mismatch: spawn NEVER called (tamper blocked)");
  assertEq(bad.events.length, 0, "pin-mismatch: emits nothing");
  assert(bad.logs.some((l) => /SHA256 mismatch/.test(l) && /refusing to spawn/.test(l)), "pin-mismatch: honest tamper log");

  // Hash computation throws (unreadable) → FAIL CLOSED too.
  const err = makeKtel({ expectedSha256: GOOD, computeSha256: () => { throw new Error("EACCES"); } });
  assertEq(err.kt.start(), "ktel-disabled(hash-error)", "pin-error: refuses (hash-error)");
  assertEq(err.spawnArgs.length, 0, "pin-error: spawn NEVER called");

  // No pin configured → unchanged behavior (spawns), summary reports not pinned.
  const none = makeKtel({});
  assertEq(none.kt.start(), "ktel-active", "no-pin: spawns as before");
  assertEq(none.kt.summary().integrityPinned, false, "no-pin: summary reports not pinned");
}

// ── Integrity gate is re-checked on EVERY restart (tamper AFTER first spawn) ─────
section("Integrity gate — re-verify on restart (not a one-time check)");
{
  const GOOD = "a".repeat(64);
  const hashState = { v: GOOD };
  const h = makeKtel({ expectedSha256: GOOD, computeSha256: () => hashState.v });
  assertEq(h.kt.start(), "ktel-active", "restart-tamper: initial spawn OK");
  assertEq(h.spawnArgs.length, 1, "restart-tamper: spawned once");

  // The on-disk binary is swapped after the first spawn, then the sidecar exits
  // (attacker kill / crash) — the restart path must re-verify and refuse.
  hashState.v = "b".repeat(64);
  h.children[0].emit("exit", 0, null); // → onChildExit → scheduleRestart (backoff timer)
  h.fireTimers();                      // fire backoff → spawnChild re-verifies

  assertEq(h.spawnArgs.length, 1, "restart-tamper: REFUSED to re-spawn tampered binary (no 2nd spawn)");
  assertEq(h.kt.summary().source, "ktel-disabled(hash-mismatch)", "restart-tamper: source flipped to hash-mismatch on restart");
  assertEq(h.kt.isActive(), false, "restart-tamper: not active after refusing tampered restart");
  // And it must NOT busy-loop: no further restart timers were scheduled.
  h.fireTimers();
  assertEq(h.spawnArgs.length, 1, "restart-tamper: does not busy-loop respawning the tampered binary");

  // Control: a legit restart (hash still good) DOES respawn.
  const h2State = { v: GOOD };
  const h2 = makeKtel({ expectedSha256: GOOD, computeSha256: () => h2State.v });
  h2.kt.start();
  h2.children[0].emit("exit", 0, null);
  h2.fireTimers();
  assertEq(h2.spawnArgs.length, 2, "restart-clean: re-spawns when the binary is still verified");
}

// ── Streaming: spawn + NDJSON ingest ────────────────────────────────────────────
section("Streaming — spawn + NDJSON ingest");
{
  const h = makeKtel({});
  const src = h.kt.start();
  assertEq(src, "ktel-active", "stream: start returns ktel-active");
  assertEq(h.spawnArgs.length, 1, "stream: sidecar spawned once");
  assertEq(h.spawnArgs[0].o.stdio[0], "ignore", "stream: stdin ignored");
  assertEq(h.spawnArgs[0].o.stdio[1], "pipe", "stream: stdout piped");
  assertEq(h.spawnArgs[0].o.stdio[2], "pipe", "stream: stderr piped");
  assertEq(h.kt.isActive(), true, "stream: active after spawn");
  assertEq(h.kt.isPollDriven(), false, "stream: NOT poll-driven (sidecar self-drives)");

  // One exec line through the real stdout 'data' path.
  h.children[0].stdout.emit("data", line({ t: "exec", pid: 111, ppid: 1, comm: "id", args: "id", user: "root" }));
  assertEq(telEvents(h).length, 1, "stream: one event from one line");
  assertEq(telEvents(h)[0].metadata.pid, 111, "stream: event carries pid");
  assertEq(telEvents(h)[0].category, "process", "stream: exec category process");

  // Two events in a single chunk.
  h.children[0].stdout.emit("data", line({ t: "exit", pid: 111 }) + line({ t: "setuid", pid: 9, newuid: 0 }));
  assertEq(telEvents(h).length, 3, "stream: two-line chunk yields two more events");
  assert(telEvents(h).some((e) => e.category === "identity"), "stream: setuid event present (identity)");

  // stderr is logged (best-effort), does not throw, no event.
  h.children[0].stderr.emit("data", "sidecar warning: attach retry\n");
  assert(h.logs.some((l) => /sidecar stderr/.test(l)), "stream: stderr logged at debug");
  assertEq(dropSummaries(h).length, 0, "stream: no drop summary under the cap");
}

// ── NDJSON partial-line buffering across chunks ─────────────────────────────────
section("NDJSON partial-line buffering");
{
  const h = makeKtel({});
  h.kt.start();
  // A single event split across two chunks — no event until the newline arrives.
  h.children[0].stdout.emit("data", '{"t":"exec","pid":50');
  assertEq(telEvents(h).length, 0, "buffer: partial line holds — no event yet");
  h.children[0].stdout.emit("data", ',"comm":"bash"}\n');
  assertEq(telEvents(h).length, 1, "buffer: event emitted once the line completes");
  assertEq(telEvents(h)[0].metadata.pid, 50, "buffer: reassembled pid correct");

  // Chunk with two complete lines and a trailing partial; the partial waits.
  h.children[0].stdout.emit("data", line({ t: "exit", pid: 1 }) + line({ t: "exit", pid: 2 }) + '{"t":"exit","pid":3');
  assertEq(telEvents(h).length, 3, "buffer: two complete lines flush, partial retained");
  h.children[0].stdout.emit("data", "}\n");
  assertEq(telEvents(h).length, 4, "buffer: retained partial completes on next chunk");
  assertEq(telEvents(h)[3].metadata.pid, 3, "buffer: final pid correct");

  // A garbage line is dropped (counted), no throw, no event.
  h.children[0].stdout.emit("data", "this is not json\n");
  assertEq(telEvents(h).length, 4, "buffer: garbage line yields no event");
  assert(h.kt.summary().badLines >= 1, "buffer: badLines counter incremented");
}

// ── Event allowlist ─────────────────────────────────────────────────────────────
section("Event allowlist filter");
{
  const h = makeKtel({ eventAllowlist: ["exec"] });
  h.kt.start();
  h.children[0].stdout.emit("data", line({ t: "exec", pid: 1, comm: "a" }));
  h.children[0].stdout.emit("data", line({ t: "connect", pid: 2, raddr: "1.1.1.1", rport: 53 }));
  h.children[0].stdout.emit("data", line({ t: "module_load", module: "x" }));
  assertEq(telEvents(h).length, 1, "allowlist: only allowed `t` (exec) passes");
  assertEq(telEvents(h)[0].category, "process", "allowlist: the passed event is the exec");
  assert(h.kt.summary().filteredByAllowlist === 2, "allowlist: filtered count = 2");
}

// ── emit + evalProcess / evalConnection feed (injected fakes) ───────────────────
section("Pre-detection feed — injected fakes");
{
  const h = makeKtel({
    evalProcess: (rec) => { (h as any)._proc = rec; return [{ source: "pre-detection", metadata: { ruleId: "r-proc", pid: rec.pid } }]; },
    evalConnection: (rec) => { (h as any)._conn = rec; return [{ source: "pre-detection", metadata: { ruleId: "r-conn", pid: rec.pid } }]; },
  });
  h.kt.start();
  h.children[0].stdout.emit("data", line({ t: "exec", pid: 777, ppid: 1, comm: "sh", exe: "/bin/sh", args: "/bin/sh -c x", user: "root" }));
  const procDet = h.events.filter((e) => e.source === "pre-detection" && e.metadata.ruleId === "r-proc");
  assertEq(procDet.length, 1, "feed: exec runs through evalProcess and emits its detection");
  assertEq((h as any)._proc.cmd, "/bin/sh -c x", "feed: evalProcess got the exec cmd");
  assertEq((h as any)._proc.parentName, undefined, "feed: procRecord parentName undefined when no pcomm");
  assert(telEvents(h).length === 1, "feed: the underlying telemetry event still ships alongside the detection");

  h.children[0].stdout.emit("data", line({ t: "connect", pid: 888, comm: "curl", raddr: "9.9.9.9", rport: 443 }));
  const connDet = h.events.filter((e) => e.source === "pre-detection" && e.metadata.ruleId === "r-conn");
  assertEq(connDet.length, 1, "feed: connect runs through evalConnection and emits its detection");
  assertEq((h as any)._conn.remoteIp, "9.9.9.9", "feed: evalConnection got the remoteIp");

  // Non-process/connection events are NOT fed to either evaluator.
  const h2 = makeKtel({
    evalProcess: () => { (h2 as any)._p = true; return []; },
    evalConnection: () => { (h2 as any)._c = true; return []; },
  });
  h2.kt.start();
  h2.children[0].stdout.emit("data", line({ t: "module_load", module: "m" }));
  h2.children[0].stdout.emit("data", line({ t: "setuid", pid: 3, newuid: 0 }));
  assert(!(h2 as any)._p && !(h2 as any)._c, "feed: module_load/setuid never hit evalProcess/evalConnection");

  // A throwing evaluator is isolated — the telemetry event still ships, no crash.
  const h3 = makeKtel({ evalProcess: () => { throw new Error("predetect boom"); } });
  h3.kt.start();
  let threw = false;
  try { h3.children[0].stdout.emit("data", line({ t: "exec", pid: 1, comm: "x" })); } catch { threw = true; }
  assert(!threw, "feed: a throwing evalProcess does not propagate");
  assertEq(telEvents(h3).length, 1, "feed: exec event survives a throwing evalProcess");
}

// ── Pre-detection feed — a REAL engine (lineage rule) ───────────────────────────
section("Pre-detection feed — real engine");
{
  const eng = createPreDetect({});
  eng.load({ includeDefaults: false, rules: [
    { id: "susp-shell", name: "root shell from cron", severity: "high", target: "process",
      match: { all: [
        { field: "parentName", equals: "cron", nocase: true },
        { field: "cmd", contains: "/bin/sh", nocase: true },
      ] } },
  ] });
  const h = makeKtel({ evalProcess: (rec) => eng.evalProcess(rec) });
  h.kt.start();
  h.children[0].stdout.emit("data", line({ t: "exec", pid: 1000, ppid: 1, comm: "sh", exe: "/bin/sh", args: "/bin/sh -c wget evil", pcomm: "cron", user: "root" }));
  const dets = h.events.filter((e) => e.source === "pre-detection");
  assert(dets.length === 1, "real: lineage rule fires on the kernel exec stream");
  assertEq(dets[0].metadata.ruleId, "susp-shell", "real: correct rule id");
  assert(telEvents(h).length === 1, "real: the exec telemetry event still ships");
  // A benign exec (parent not cron) produces no detection but still the event.
  h.children[0].stdout.emit("data", line({ t: "exec", pid: 1001, ppid: 1, comm: "ls", exe: "/bin/ls", args: "ls", pcomm: "bash" }));
  assert(h.events.filter((e) => e.source === "pre-detection").length === 1, "real: benign exec adds no detection");
  assert(telEvents(h).length === 2, "real: benign exec still emits its telemetry event");
}

// ── Rate limiting ───────────────────────────────────────────────────────────────
section("Rate limiting");
{
  const h = makeKtel({ maxEventsPerSec: 2 });
  h.kt.start();
  // Five exec events in the same clock second: only the first 2 pass the cap.
  let chunk = "";
  for (let i = 1; i <= 5; i++) chunk += line({ t: "exec", pid: i, comm: "x" });
  h.children[0].stdout.emit("data", chunk);
  assertEq(telEvents(h).length, 2, "rate: cap of 2/s enforced");
  const sums = dropSummaries(h);
  assert(sums.length >= 1, "rate: a drop-count summary is emitted");
  assertEq(sums[0].source, "kernel-telemetry", "rate: drop summary source kernel-telemetry");
  assertEq(sums[0].level, "warning", "rate: drop summary is a warning");
  assert(sums[0].metadata.droppedCount >= 1, "rate: droppedCount carried");
  assertEq(sums[0].metadata.capPerSec, 2, "rate: capPerSec carried");
  // Next second: the window resets and events flow again.
  h.clock.t += 1000;
  h.children[0].stdout.emit("data", line({ t: "exec", pid: 6, comm: "x" }));
  assertEq(telEvents(h).length, 3, "rate: window resets next second");
  assert(h.kt.summary().droppedByRateLimit >= 3, "rate: total dropped tracked in summary");
}

// ── Restart / exponential backoff on child exit (injected timers) ───────────────
section("Restart / backoff supervision");
{
  const h = makeKtel({});
  h.kt.start();
  assertEq(h.spawnArgs.length, 1, "backoff: initial spawn");

  // First exit -> schedule a restart at 1s.
  h.children[0].emit("exit", 1, null);
  let pend = h.pendingTimers();
  assertEq(pend.length, 1, "backoff: one restart timer scheduled after exit");
  assertEq(pend[0].ms, 1000, "backoff: first restart delay 1s");
  assertEq(h.kt.isActive(), false, "backoff: not active between exit and restart");
  h.fireTimers();
  assertEq(h.spawnArgs.length, 2, "backoff: sidecar respawned");
  assertEq(h.kt.isActive(), true, "backoff: active again after respawn");

  // Second exit -> 2s; third -> 4s (exponential).
  h.children[1].emit("exit", 1, null);
  assertEq(h.pendingTimers()[0].ms, 2000, "backoff: second restart delay 2s");
  h.fireTimers();
  h.children[2].emit("exit", 1, null);
  assertEq(h.pendingTimers()[0].ms, 4000, "backoff: third restart delay 4s (doubling)");
  h.fireTimers();
  assertEq(h.spawnArgs.length, 4, "backoff: three respawns total");

  // A restarted sidecar that streams before dying still ingests.
  h.children[3].stdout.emit("data", line({ t: "exec", pid: 42, comm: "x" }));
  assertEq(telEvents(h).length, 1, "backoff: the respawned sidecar's stream is consumed");
}

// ── Restart-storm cap ───────────────────────────────────────────────────────────
section("Restart-storm cap");
{
  const h = makeKtel({});
  h.kt.start();
  // Crash-loop: exit immediately (uptime 0, so backoff never resets) many times.
  for (let i = 0; i < 15; i++) {
    const c = h.children[h.children.length - 1];
    c.emit("exit", 1, null);
    if (h.pendingTimers().length) h.fireTimers();
  }
  assert(/restart-storm/.test(h.kt.getSource()), "storm: gives up after the consecutive-restart cap");
  const spawnsAtCap = h.spawnArgs.length;
  // Further exits do nothing (we already gave up).
  const last = h.children[h.children.length - 1];
  last.emit("exit", 1, null);
  h.fireTimers();
  assertEq(h.spawnArgs.length, spawnsAtCap, "storm: no further respawns after giving up");
  assert(h.logs.some((l) => /giving up/.test(l)), "storm: logs that it gave up");
}

// ── stop(): suppresses restart, SIGTERMs child, idempotent ──────────────────────
section("stop() semantics");
{
  const h = makeKtel({});
  h.kt.start();
  const child0 = h.children[0];
  h.kt.stop();
  assertEq(child0.killed, "SIGTERM", "stop: child SIGTERMed");
  assertEq(h.kt.isActive(), false, "stop: not active after stop");
  // An exit after stop() must NOT schedule a restart.
  child0.emit("exit", null, "SIGTERM");
  assertEq(h.pendingTimers().length, 0, "stop: exit after stop schedules no restart");
  assertEq(h.spawnArgs.length, 1, "stop: no respawn after stop");
  let threw = false;
  try { h.kt.stop(); h.kt.stop(); } catch { threw = true; }
  assert(!threw, "stop: idempotent (safe to call repeatedly)");

  // A pending restart timer is cleared by stop().
  const h2 = makeKtel({});
  h2.kt.start();
  h2.children[0].emit("exit", 1, null);
  assert(h2.pendingTimers().length === 1, "stop: restart timer pending before stop");
  h2.kt.stop();
  assertEq(h2.pendingTimers().length, 0, "stop: clears the pending restart timer");
}

// ── isPollDriven + summary + introspection ──────────────────────────────────────
section("isPollDriven + summary");
{
  const h = makeKtel({ eventAllowlist: ["exec", "connect"] });
  assertEq(h.kt.isPollDriven(), false, "poll-driven: always false (stream-driven)");
  h.kt.start();
  const s = h.kt.summary();
  assertEq(s.source, "ktel-active", "summary: source");
  assertEq(s.active, true, "summary: active");
  assertEq(s.sidecarPath, "/opt/exsiem/ktel-sidecar", "summary: sidecarPath");
  assertEq(s.allowlist.sort(), ["connect", "exec"], "summary: allowlist echoed");
  assertEq(h.kt.getSource(), "ktel-active", "getSource matches");
}

// ── Summary ─────────────────────────────────────────────────────────────────────
console.log("\n═══════════════════════════════════════════════════════════════");
console.log(`  Kernel-telemetry tests: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════════════════");
if (failures.length > 0) {
  console.log("\nFailed assertions:");
  failures.forEach((f) => console.log(`  ❌ ${f}`));
  process.exit(1);
}
console.log("\n✅ All agent kernel-telemetry tests passed!");
process.exit(0);

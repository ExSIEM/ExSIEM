/**
 * ExSIEM kernel-telemetry sidecar integration (Wave K-0 — GATED, OFF BY DEFAULT).
 *
 * This is the AGENT-SIDE half of the kernel-telemetry story scoped in
 * docs/KERNEL_TELEMETRY_SCOPING.md. Every other capability module reads host
 * state from userland on a timer (/proc, /sys, wevtutil, …) or tails a log — so it
 * is blind to anything that happens and disappears BETWEEN polls. Kernel telemetry
 * closes that gap with an EVENT stream, but doing it in-process would require a
 * compiled eBPF/ETW component and would break the agent's defining constraint —
 * pure-JS, zero-dependency. The scoping decision keeps the Node core pure and moves
 * the kernel-adjacent work into an OPTIONAL, separately-distributed native SIDECAR
 * (Go CO-RE eBPF on Linux, .NET-AOT ETW on Windows — a documented FUTURE phase, NOT
 * built here) that streams normalized JSON events into the agent over a local
 * channel. This module is the SUPERVISOR + NORMALIZER that consumes that stream and
 * feeds it into the SAME enqueue() + pre-detection path every module already uses.
 *
 * Relationship to exsiem-proctree.js: proctree is the one existing module that is
 * NOT purely poll-driven — with auditd it runs its own tail and self-drives, feeding
 * evalProcess. Kernel telemetry is likewise STREAM-driven (the sidecar self-drives),
 * so isPollDriven() returns FALSE: the agent does NOT arm a managed poll interval for
 * it; start() spawns/attaches the source and the events flow on their own — exactly
 * like proctree's auditd case.
 *
 * GRACEFUL DEGRADATION IS THE DEFAULT. With no sidecar configured or present, start()
 * logs an HONEST message and returns "ktel-disabled(no-sidecar)" — it spawns nothing,
 * emits nothing, never throws, and the agent stays on its existing userland polling.
 * A sidecar is an opt-in, hash+HMAC-verified add-on (reusing the selfupdate
 * machinery), never a requirement.
 *
 * ── Sidecar wire contract (NDJSON — one JSON event per line on the sidecar's
 *    stdout) ───────────────────────────────────────────────────────────────────
 * The future compiled sidecars MUST emit newline-delimited JSON, one event per line:
 *   { "t": "exec"|"exit"|"connect"|"file_open"|"ptrace"|"module_load"|"setuid"|"mount"|"kill"
 *          |"bpf"|"image_load"|"reg_set"|"lsass_access",
 *     "ts": <unix ms>, "pid": N, "ppid": N, "comm": "...", "exe": "...",
 *     "args": "...", "user": "...", "raddr": "...", "rport": N, "proto": "tcp",
 *     "direction": "outbound", "path": "...", "module": "...", "target": N,
 *     "newuid": N, "signal": N, "targetcomm": "...", "source": "...",
 *     "prog_type": "...", "image": "...", "signed": <bool>, "key": "...",
 *     "value": "...", "data": "...", "access": "0x....", ... }
 * Linux eBPF tracepoints: exec/exit/connect/file_open(openat)/ptrace/module_load/
 * setuid/mount/kill + bpf() (eBPF-rootkit program loads). Windows ETW providers:
 * Kernel-Process (exec/exit), Kernel-Network (connect), image_load (Kernel-Process/
 * Image + Kernel-File → DLL side-load / BYOVD), reg_set (Kernel-Registry → Run-key /
 * IFEO persistence), and lsass_access (Microsoft-Windows-Threat-Intelligence, the
 * PPL ETW-TI provider → LSASS handle-open = credential dumping).
 * Unknown / extra fields are ignored; a malformed line is dropped (never throws);
 * an unknown `t` becomes a generic process info event. The t→{category,level,mitre,
 * evalAs} mapping is the KTEL_EVENT_MAP table below — the events reuse the agent's
 * EXISTING promotable categories (process / network / credential-access / kernel /
 * identity / persistence), so no new category is introduced and the same detection
 * rules fire on the real-time kernel stream.
 *
 * Supervision: the sidecar is spawned with stdio ['ignore','pipe','pipe']; its stdout
 * is read as NDJSON with partial-line buffering across chunks; its stderr is logged
 * at debug. On an unexpected exit the sidecar is RESTARTED with exponential backoff
 * (1s, 2s, 4s … capped ~60s), with a restart-storm cap and a stable-uptime reset —
 * unless stop() was called. The high-volume kernel stream is rate-limited
 * (maxEventsPerSec, default 500) with a periodic dropped-count summary.
 *
 * Zero dependencies (Node core only: child_process, fs). All impurity (spawn,
 * existsSync, clock, emit, evalProcess, evalConnection, log) is injectable via
 * createKTelemetry() so the parse / normalize / line-buffering / rate-limit /
 * supervise logic is fully unit-testable with an injected fake spawn — the same
 * testability pattern as exsiem-proctree.js / exsiem-cryptomine.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const child_process = require("child_process");
const fs = require("fs");
const crypto = require("crypto");

// ── Bounds / defaults ─────────────────────────────────────────────────────────
// Kernel streams are HIGH-VOLUME, so the emit cap is much higher than the
// poll-driven modules' (a fork-bomb / connection flood must not swamp the SIEM).
const DEFAULT_MAX_EVENTS_PER_SEC = 500;
const RATE_SUMMARY_MIN_INTERVAL_MS = 10_000; // at most one drop-summary per 10s

// Sidecar restart supervision (exponential backoff, storm-capped).
const BASE_BACKOFF_MS = 1_000;   // first restart waits 1s
const MAX_BACKOFF_MS = 60_000;   // …doubling, capped at ~60s
const STABLE_UPTIME_MS = 60_000; // a sidecar that ran this long resets the backoff
const MAX_CONSECUTIVE_RESTARTS = 10; // give up after this many rapid restarts

// NDJSON line buffering: a single line larger than this (a wedged / hostile
// sidecar) is dropped rather than growing the buffer without bound.
const MAX_CARRY_BYTES = 1024 * 1024;
const MAX_FIELD_LEN = 4096;      // per-field string cap on normalized events
const MAX_STDERR_LOG_LINES = 8;  // cap stderr noise per sidecar lifetime

// ── t → agent-event mapping (the wire contract, made explicit) ────────────────
// For each sidecar event type `t`:
//   category — an EXISTING agent detection category (all promotable already).
//   level    — the default severity of the emitted event.
//   mitre    — the ATT&CK technique the event class surfaces (null = telemetry).
//   evalAs   — 'process'   → also feed a procRecord through evalProcess (pre-detect)
//              'connection'→ also feed a connRecord through evalConnection
//              null        → emit only; not a rule-matchable subject.
const KTEL_EVENT_MAP = {
  // Every process exec — the between-poll gap proctree's /proc-poll can miss.
  exec: {
    category: "process",
    level: "info",
    mitre: { techniqueId: "T1059", techniqueName: "Command and Scripting Interpreter" },
    evalAs: "process",
  },
  // Process exit — lineage completeness; low-noise telemetry, no technique.
  exit: {
    category: "process",
    level: "info",
    mitre: null,
    evalAs: null,
  },
  // Outbound/inbound connect with PID — real-time + short-lived connections.
  connect: {
    category: "network",
    level: "info",
    mitre: { techniqueId: "T1071", techniqueName: "Application Layer Protocol" },
    evalAs: "connection",
  },
  // File open on a sensitive path (path-filtered in the sidecar) — low level.
  file_open: {
    category: "process",
    level: "debug",
    mitre: null,
    evalAs: null,
  },
  // ptrace / process_vm_readv — the real-time LSASS-equivalent credential access.
  ptrace: {
    category: "credential-access",
    level: "warning",
    mitre: { techniqueId: "T1003", techniqueName: "OS Credential Dumping" },
    evalAs: "process",
  },
  // Kernel module / driver load — rootkit / persistence surface.
  module_load: {
    category: "kernel",
    level: "warning",
    mitre: { techniqueId: "T1547.006", techniqueName: "Boot or Logon Autostart Execution: Kernel Modules and Extensions" },
    evalAs: null,
  },
  // setuid / setgid / credential change — privilege-escalation surface.
  setuid: {
    category: "identity",
    level: "info",
    mitre: { techniqueId: "T1548", techniqueName: "Abuse Elevation Control Mechanism" },
    evalAs: null,
  },
  // mount / umount — container-escape (T1611) when suspicious, else plain info.
  mount: {
    category: "process",
    level: "info",
    mitre: { techniqueId: "T1611", techniqueName: "Escape to Host" },
    evalAs: null,
  },
  // kill — one process sending a terminate/stop signal to another. Elevated to a
  // warning (defense-evasion / tamper, T1562.001) when the target is a security
  // or monitoring tool; otherwise plain process telemetry.
  kill: {
    category: "process",
    level: "info",
    mitre: { techniqueId: "T1562.001", techniqueName: "Impair Defenses: Disable or Modify Tools" },
    evalAs: null,
  },
  // bpf — a process loaded an eBPF program (Linux bpf() syscall). Modern eBPF
  // rootkits/backdoors load BPF programs to hook syscalls, hide PIDs/ports, or
  // tap traffic; legitimate loaders (systemd, cilium, bpftrace) exist too, so the
  // sidecar comm/path-filters and we surface at warning with the loading process
  // as a rule-matchable subject.
  bpf: {
    category: "kernel",
    level: "warning",
    mitre: { techniqueId: "T1014", techniqueName: "Rootkit" },
    evalAs: "process",
  },
  // image_load — Windows ETW image/DLL/driver load (Kernel-Process/Image + the
  // Kernel-File provider). DLL side-loading and BYOVD driver loads ride this; the
  // sidecar filters to unsigned / out-of-baseline / suspicious-path images. The
  // loading process is the rule-matchable subject.
  image_load: {
    category: "process",
    level: "info",
    mitre: { techniqueId: "T1574", techniqueName: "Hijack Execution Flow" },
    evalAs: "process",
  },
  // reg_set — Windows ETW Kernel-Registry set/create on a security-relevant key
  // (Run/RunOnce, services, IFEO, Winlogon, ...). Persistence + defense-evasion
  // surface; the sidecar filters to the interesting hives. The writing process is
  // the rule-matchable subject.
  reg_set: {
    category: "persistence",
    level: "info",
    mitre: { techniqueId: "T1112", techniqueName: "Modify Registry" },
    evalAs: "process",
  },
  // lsass_access — Windows ETW-TI (Microsoft-Windows-Threat-Intelligence, PPL) a
  // process opened a handle to LSASS with read / VM-read rights: the textbook
  // credential-dumping signal (mimikatz, comsvcs MiniDump, procdump, nanodump).
  // Highest fidelity of the set — emitted at error. The accessing process is the
  // rule-matchable subject.
  lsass_access: {
    category: "credential-access",
    level: "error",
    mitre: { techniqueId: "T1003.001", techniqueName: "OS Credential Dumping: LSASS Memory" },
    evalAs: "process",
  },
};

// Signal-number → name, for readable `kill` messages. Only the control/terminate
// signals the sidecar forwards are listed; anything else renders as "SIG<n>".
const SIGNAL_NAMES = { 2: "SIGINT", 3: "SIGQUIT", 6: "SIGABRT", 9: "SIGKILL", 15: "SIGTERM", 19: "SIGSTOP" };
function sigName(n) {
  if (n == null) return "signal";
  return Object.prototype.hasOwnProperty.call(SIGNAL_NAMES, n) ? SIGNAL_NAMES[n] : "SIG" + n;
}

// Comm (≤15 chars, kernel-truncated) substrings of common security / monitoring
// agents. A terminate signal aimed at one of these is treated as a tamper /
// defense-evasion attempt (T1562.001) rather than routine process churn.
const SECURITY_TOOL_COMMS = [
  "exsiem", "exsiem-ktel", "wazuh", "ossec", "osquery", "auditd", "falcon",
  "sentinel", "carbonblack", "cbagent", "mfetp", "mcafee", "sophos", "savd",
  "clamd", "clamav", "crowdstrike", "cortex", "traps", "elastic-agent",
  "metricbeat", "filebeat", "auditbeat", "splunkd", "nessus", "qualys",
  "defender", "mdatp", "rapid7", "insight",
];
/** True when a signalled target comm looks like a security / monitoring tool. */
function isSecurityToolTarget(comm) {
  if (comm == null) return false;
  const c = String(comm).toLowerCase();
  if (!c) return false;
  for (const m of SECURITY_TOOL_COMMS) {
    if (c.indexOf(m) !== -1) return true;
  }
  return false;
}

// ── Pure helpers (exported for tests) ─────────────────────────────────────────

/** Clamp a string field to MAX_FIELD_LEN. Null-safe; returns null for empty. */
function clampField(s) {
  if (s == null) return null;
  const t = String(s);
  if (!t) return null;
  return t.length > MAX_FIELD_LEN ? t.slice(0, MAX_FIELD_LEN) : t;
}

/** Slice a string to n chars for a human-readable message. Null-safe. */
function clip(s, n) {
  if (s == null) return "";
  const t = String(s);
  return t.length > n ? t.slice(0, n) : t;
}

/** parseInt guard → a finite int or null (never NaN, never throws). */
function toInt(v) {
  if (v == null) return null;
  const n = typeof v === "number" ? v : parseInt(String(v), 10);
  return Number.isFinite(n) ? Math.trunc(n) : null;
}

/**
 * Parse one NDJSON line from the sidecar's stdout into an event object, or null on
 * a blank / malformed / non-object line. PURE and total — never throws. A `\r`
 * (CRLF) and surrounding whitespace are tolerated. An array or a JSON primitive is
 * rejected (the wire contract is one object per line).
 */
function parseSidecarEvent(line) {
  if (line == null) return null;
  const s = String(line).trim();
  if (!s) return null;
  let obj;
  try {
    obj = JSON.parse(s);
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  return obj;
}

/**
 * Decide whether a `mount` event is the container-escape shape (T1611). A sidecar
 * may set `suspicious:true` explicitly; otherwise a mount whose source or target
 * touches a host-namespace / runtime-control path (the classic escape vector) is
 * flagged. Everything else is a benign info-level mount. Pure; never throws.
 */
function isSuspiciousMount(ev) {
  if (!ev) return false;
  if (ev.suspicious === true) return true;
  const path = String(ev.path == null ? "" : ev.path).toLowerCase();
  const src = String(ev.source == null ? "" : ev.source).toLowerCase();
  if (!path && !src) return false;
  const markers = ["/host", "/proc", "/sys/fs/cgroup", "docker.sock", "/var/run/docker", "/run/docker"];
  for (const m of markers) {
    if (path.indexOf(m) !== -1 || src.indexOf(m) !== -1) return true;
  }
  return false;
}

/**
 * Map a parsed sidecar event to the normalized agent event shape. Returns
 *   { event, procRecord, connRecord }
 * where `event` is the object to emit() (source:'kernel-telemetry', an EXISTING
 * promotable category, a MITRE tag where the class warrants it), and procRecord /
 * connRecord are non-null ONLY for process- / connection-shaped events so the
 * caller can ALSO feed them through evalProcess / evalConnection (pre-detection) —
 * exactly like proctree feeds its exec stream. An unknown `t` maps to a generic
 * process info event (never throws, never null for a well-formed object). PURE.
 */
function normalizeEvent(ev, options) {
  if (!ev || typeof ev !== "object") return null;
  const opts = options || {};
  const t = ev.t != null ? String(ev.t) : "unknown";
  const spec = Object.prototype.hasOwnProperty.call(KTEL_EVENT_MAP, t) ? KTEL_EVENT_MAP[t] : null;

  const pid = toInt(ev.pid);
  const ppid = toInt(ev.ppid);
  const comm = clampField(ev.comm);
  const exe = clampField(ev.exe);
  const args = clampField(ev.args);
  const user = clampField(ev.user);
  const parentName = clampField(ev.parentName != null ? ev.parentName : ev.pcomm);
  const tsMs = Number.isFinite(ev.ts) ? ev.ts : null;
  const mitre = spec ? spec.mitre : null;

  const base = {
    source: "kernel-telemetry",
    level: spec ? spec.level : "info",
    category: spec ? spec.category : "process",
  };
  if (tsMs != null) base.timestamp = new Date(tsMs).toISOString();
  if (opts.platform) base.platform = opts.platform;

  let event;
  let procRecord = null;
  let connRecord = null;

  switch (t) {
    case "exec": {
      const cmd = args || exe || comm || null;
      event = {
        ...base,
        message: `kernel exec: ${comm || exe || "pid " + pid}${cmd ? ` — ${clip(cmd, 200)}` : ""}`,
        metadata: { pid, ppid, parentName, exe, cmd, user, stream: "kernel", mitre },
      };
      // A real exec record → the same pre-detection subject proctree produces.
      procRecord = {
        pid,
        ppid,
        parentName: parentName || undefined,
        exe: exe || undefined,
        cmd: cmd || "",
        user: user || undefined,
      };
      break;
    }
    case "connect": {
      const raddr = clampField(ev.raddr);
      const rport = toInt(ev.rport);
      const proto = clampField(ev.proto) || "tcp";
      const direction = clampField(ev.direction) || "outbound";
      event = {
        ...base,
        message: `kernel connect: ${comm || "pid " + pid} → ${raddr || "?"}:${rport != null ? rport : "?"}`,
        metadata: { pid, ppid, comm, raddr, rport, proto, direction, user, stream: "kernel", mitre },
      };
      connRecord = {
        remoteIp: raddr || undefined,
        remotePort: rport,
        proto,
        direction,
        process: comm || exe || undefined,
        pid,
      };
      break;
    }
    case "ptrace": {
      const target = toInt(ev.target != null ? ev.target : ev.tpid);
      event = {
        ...base,
        message: `kernel ptrace: ${comm || "pid " + pid} → target pid ${target != null ? target : "?"}`,
        metadata: { pid, ppid, comm, exe, targetPid: target, user, stream: "kernel", mitre },
      };
      // ptrace carries a subject process/cmdline — route it through pre-detection
      // so credential-access cmdline rules can fire on the live kernel signal.
      procRecord = {
        pid,
        ppid,
        parentName: parentName || undefined,
        exe: exe || undefined,
        cmd: args || comm || "",
        user: user || undefined,
      };
      break;
    }
    case "module_load": {
      const module = clampField(ev.module != null ? ev.module : ev.path);
      event = {
        ...base,
        message: `kernel module_load: ${module || "?"}`,
        metadata: { pid, module, path: clampField(ev.path), user, stream: "kernel", mitre },
      };
      break;
    }
    case "file_open": {
      const path = clampField(ev.path);
      event = {
        ...base,
        message: `kernel file_open: ${comm || "pid " + pid} ${path || ""}`.trim(),
        metadata: { pid, ppid, comm, exe, path, user, stream: "kernel" },
      };
      break;
    }
    case "setuid": {
      const newuid = toInt(ev.newuid != null ? ev.newuid : ev.uid);
      const olduid = toInt(ev.olduid);
      // A sensor that reports the syscall's ENTRY (the eBPF sidecar's
      // sys_enter_setuid) saw a REQUEST, not a change: the kernel had not yet
      // granted or refused it, so an EPERM'd setuid(0) read exactly like a
      // successful one (2.1402.0 AGT-15). Say which it is. A sensor that does
      // report the outcome sends result "success" / "failed" (and errno).
      const result = ev.result === "success" || ev.result === "failed" ? ev.result : (ev.attempt ? "unobserved" : null);
      const attempted = result !== "success";
      const who = `${comm || "pid " + pid}${olduid != null ? ` (uid ${olduid})` : ""}`;
      const target = `uid ${newuid != null ? newuid : "?"}`;
      // The eBPF sidecar's exit probes also say which call it was
      // (setuid / setreuid / setresuid), the errno's name and the caller's
      // real uid once the kernel returned.
      const syscall = /^set(re|res)?uid$/.test(String(ev.syscall || "")) ? ev.syscall : null;
      const verb = syscall || "setuid";
      const errnoName = /^E[A-Z]{1,15}$/.test(String(ev.errnoname || "")) ? ev.errnoname : null;
      const errno = ev.errno != null ? toInt(ev.errno) : null;
      const uidAfter = toInt(ev.uidafter);
      event = {
        ...base,
        message: result === "success" ? `kernel ${verb}: ${who} → ${target}`
          : result === "failed" ? `kernel ${verb} refused: ${who} asked for ${target}${errno != null ? ` (errno ${errno}${errnoName ? ` ${errnoName}` : ""})` : ""}`
          : `kernel ${verb} attempt: ${who} asked for ${target} — whether the kernel allowed it was not observed`,
        metadata: {
          pid, ppid, comm, user, newuid, olduid, attempted, result: result || "unknown",
          syscall, errno, errnoName, uidAfter, stream: "kernel", mitre,
        },
      };
      break;
    }
    case "mount": {
      const path = clampField(ev.path);
      const suspicious = isSuspiciousMount(ev);
      event = {
        ...base,
        level: suspicious ? "warning" : "info",
        message: `kernel mount: ${path || "?"}${suspicious ? " (possible container escape)" : ""}`,
        metadata: {
          pid, comm, path, mountSource: clampField(ev.source), suspicious,
          stream: "kernel", mitre: suspicious ? mitre : null,
        },
      };
      break;
    }
    case "exit": {
      const code = ev.code != null ? ev.code : null;
      event = {
        ...base,
        message: `kernel exit: ${comm || "pid " + pid}${code != null ? ` (code ${code})` : ""}`,
        metadata: { pid, ppid, comm, exitCode: code, stream: "kernel" },
      };
      break;
    }
    case "kill": {
      const target = toInt(ev.target != null ? ev.target : ev.tpid);
      const targetComm = clampField(ev.targetcomm != null ? ev.targetcomm : ev.targetComm);
      const signal = toInt(ev.signal);
      const tamper = isSecurityToolTarget(targetComm);
      event = {
        ...base,
        level: tamper ? "warning" : "info",
        message: `kernel kill: ${comm || "pid " + pid} → ${sigName(signal)} ${targetComm || "pid " + (target != null ? target : "?")}${tamper ? " (possible defense evasion / agent tamper)" : ""}`,
        metadata: {
          pid, comm, exe, targetPid: target, targetComm, signal, tamper,
          user, stream: "kernel", mitre: tamper ? mitre : null,
        },
      };
      break;
    }
    case "bpf": {
      const progType = clampField(ev.progType != null ? ev.progType : ev.prog_type);
      event = {
        ...base,
        message: `kernel bpf: ${comm || "pid " + pid} loaded a BPF program${progType ? ` (${progType})` : ""}`,
        metadata: { pid, ppid, comm, exe, progType, user, stream: "kernel", mitre },
      };
      // The loading process is a real cmdline subject — route it through pre-
      // detection so eBPF-rootkit loader rules fire on the live kernel signal.
      procRecord = {
        pid, ppid,
        parentName: parentName || undefined,
        exe: exe || undefined,
        cmd: args || comm || "",
        user: user || undefined,
      };
      break;
    }
    case "image_load": {
      const image = clampField(ev.image != null ? ev.image : ev.path);
      // A sidecar may tag signature state; an unsigned image is the escalated shape.
      const signed = ev.signed === true ? true : ev.signed === false ? false : null;
      event = {
        ...base,
        level: signed === false ? "warning" : base.level,
        message: `kernel image_load: ${comm || "pid " + pid} ← ${image || "?"}${signed === false ? " (unsigned)" : ""}`,
        metadata: { pid, ppid, comm, exe, image, signed, user, stream: "kernel", mitre },
      };
      procRecord = {
        pid, ppid,
        parentName: parentName || undefined,
        exe: exe || undefined,
        cmd: args || comm || "",
        user: user || undefined,
      };
      break;
    }
    case "reg_set": {
      const key = clampField(ev.key != null ? ev.key : ev.path);
      const valueName = clampField(ev.value != null ? ev.value : ev.valueName);
      const data = clampField(ev.data);
      event = {
        ...base,
        message: `kernel reg_set: ${comm || "pid " + pid} ${key || "?"}${valueName ? "\\" + valueName : ""}`,
        metadata: { pid, ppid, comm, exe, key, valueName, data, user, stream: "kernel", mitre },
      };
      procRecord = {
        pid, ppid,
        parentName: parentName || undefined,
        exe: exe || undefined,
        cmd: args || comm || "",
        user: user || undefined,
      };
      break;
    }
    case "lsass_access": {
      const target = toInt(ev.target != null ? ev.target : ev.tpid);
      const access = clampField(ev.access != null ? ev.access : ev.accessMask);
      event = {
        ...base,
        message: `kernel lsass_access: ${comm || "pid " + pid} opened a handle to LSASS (pid ${target != null ? target : "?"})${access ? ` [${access}]` : ""}`,
        metadata: { pid, ppid, comm, exe, targetPid: target, access, user, stream: "kernel", mitre },
      };
      procRecord = {
        pid, ppid,
        parentName: parentName || undefined,
        exe: exe || undefined,
        cmd: args || comm || "",
        user: user || undefined,
      };
      break;
    }
    default: {
      // Unknown `t`: a generic, honest process info event. NEVER throw.
      event = {
        ...base,
        category: "process",
        level: "info",
        message: `kernel event: ${clip(t, 64)}`,
        metadata: { pid, ppid, comm, exe, user, stream: "kernel", t },
      };
    }
  }

  return { event, procRecord, connRecord };
}

// ── Factory ───────────────────────────────────────────────────────────────────
/**
 * @param {{
 *   platform?: string,
 *   log?: (msg: string) => void,
 *   emit?: (event: object) => void,          // wired to enqueue()
 *   evalProcess?: (rec: object) => object[], // pre-detection (returns events)
 *   evalConnection?: (rec: object) => object[],
 *   spawn?: (cmd, args, opts) => ChildProcess,// defaults to child_process.spawn
 *   existsSync?: (p: string) => boolean,      // defaults to fs.existsSync
 *   now?: () => number,
 *   sidecarPath?: string|null,
 *   sidecarArgs?: string[],
 *   expectedSha256?: string|null,             // pin: verify binary hash before spawn
 *   computeSha256?: (path: string) => string, // injectable (tests); defaults to fs+sha256
 *   eventAllowlist?: string[],                // if set, only these `t` types pass
 *   maxEventsPerSec?: number,
 * }} options
 */
function createKTelemetry(options = {}) {
  const platform = options.platform || process.platform;
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((m) => console.warn("[kernel-telemetry] " + m));
  const emitRaw = typeof options.emit === "function" ? options.emit : () => {};
  const evalProcess = typeof options.evalProcess === "function" ? options.evalProcess : () => [];
  const evalConnection = typeof options.evalConnection === "function" ? options.evalConnection : () => [];
  const spawn = typeof options.spawn === "function" ? options.spawn : ((cmd, args, o) => child_process.spawn(cmd, args, o));
  const existsSync = typeof options.existsSync === "function" ? options.existsSync : ((p) => fs.existsSync(p));
  // Timers are injectable so the restart/backoff supervision is unit-testable
  // without real 1s+ waits; they default to the Node globals.
  const setTimeoutFn = typeof options.setTimeout === "function" ? options.setTimeout : ((fn, ms) => setTimeout(fn, ms));
  const clearTimeoutFn = typeof options.clearTimeout === "function" ? options.clearTimeout : ((h) => clearTimeout(h));
  const sidecarPath = options.sidecarPath || null;
  const sidecarArgs = Array.isArray(options.sidecarArgs) ? options.sidecarArgs : [];
  // Optional integrity pin: a hex sha256 the on-disk sidecar binary MUST match
  // before the agent will execute it. Sourced from the server's signed
  // /api/agents/addons manifest. A mismatch (tamper / corruption / wrong arch)
  // refuses the spawn and the agent stays on polling — the native binary runs
  // with the agent's privileges, so this is a real anti-tamper control.
  const expectedSha256 = typeof options.expectedSha256 === "string" && /^[0-9a-f]{64}$/i.test(options.expectedSha256)
    ? options.expectedSha256.toLowerCase()
    : null;
  // Injectable for tests; defaults to a real fs read + sha256.
  const computeSha256 = typeof options.computeSha256 === "function"
    ? options.computeSha256
    : ((p) => crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex"));
  const maxEventsPerSec = options.maxEventsPerSec > 0 ? options.maxEventsPerSec : DEFAULT_MAX_EVENTS_PER_SEC;
  // An allowlist of `t` types; empty/absent means "all events pass".
  const allowSet = Array.isArray(options.eventAllowlist) && options.eventAllowlist.length
    ? new Set(options.eventAllowlist.filter((s) => typeof s === "string" && s.trim()).map((s) => s.trim()))
    : null;

  // ── State ──
  let source = null;         // null | 'ktel-disabled(no-sidecar)' | 'ktel-active'
  let stopped = false;       // set by stop(); suppresses restarts
  let child = null;          // the current sidecar ChildProcess (or null)
  let spawnedAt = 0;         // ms clock when the current child was spawned
  let restartCount = 0;      // consecutive restarts (reset on a stable run)
  let restartTimer = null;   // pending backoff timer
  let stdoutCarry = "";      // NDJSON partial-line buffer
  let stderrLogged = 0;      // stderr lines logged this lifetime (capped)

  // Counters (introspection / summary()).
  let totalEvents = 0;       // events emitted
  let badLines = 0;          // non-blank lines that failed to parse
  let filtered = 0;          // events dropped by the allowlist
  let droppedTotal = 0;      // events dropped by the rate limiter

  // Rate-limit window state (same shape as the sibling modules).
  let rateWindowStart = now();
  let rateCount = 0;
  let dropped = 0;           // dropped in the current summary window
  let lastDropSummaryAt = 0;

  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`${name} failed (continuing): ${err && err.message ? err.message : err}`);
  }

  // ── Rate limiting ──
  function rateAllows() {
    const t = now();
    if (t - rateWindowStart >= 1000) { rateWindowStart = t; rateCount = 0; }
    if (rateCount >= maxEventsPerSec) return false;
    rateCount++;
    return true;
  }
  function maybeEmitDropSummary() {
    const t = now();
    if (dropped > 0 && t - lastDropSummaryAt >= RATE_SUMMARY_MIN_INTERVAL_MS) {
      const n = dropped;
      dropped = 0;
      lastDropSummaryAt = t;
      try {
        emitRaw({
          message: `kernel-telemetry: rate limit exceeded — dropped ${n} event${n === 1 ? "" : "s"} (cap ${maxEventsPerSec}/s)`,
          source: "kernel-telemetry",
          level: "warning",
          category: "process",
          timestamp: new Date(t).toISOString(),
          metadata: { droppedCount: n, capPerSec: maxEventsPerSec, stream: "kernel" },
        });
      } catch (e) { warnOnce("drop-summary", e); }
    }
  }

  // ── One parsed sidecar event → emit + pre-detection fan-out ──
  function handleEvent(ev) {
    try {
      if (!ev) return;
      const t = ev.t != null ? String(ev.t) : "unknown";
      // Allowlist: if configured, only the named `t` types pass.
      if (allowSet && !allowSet.has(t)) { filtered++; return; }
      const norm = normalizeEvent(ev, { platform });
      if (!norm || !norm.event) return;
      if (!rateAllows()) { dropped++; droppedTotal++; maybeEmitDropSummary(); return; }
      try { emitRaw(norm.event); } catch (e) { warnOnce("emit", e); }
      totalEvents++;
      // Feed process- / connection-shaped events through pre-detection so the
      // real-time kernel stream drives the same rules (matches ride the durable
      // spool, offline-capable). Detections are isolated — a throwing predetect
      // never drops the underlying telemetry event.
      if (norm.procRecord) {
        let dets = [];
        try { dets = evalProcess(norm.procRecord) || []; } catch (e) { warnOnce("evalProcess", e); dets = []; }
        for (const d of dets) { try { emitRaw(d); } catch (e) { warnOnce("emit-detection", e); } }
      }
      if (norm.connRecord) {
        let dets = [];
        try { dets = evalConnection(norm.connRecord) || []; } catch (e) { warnOnce("evalConnection", e); dets = []; }
        for (const d of dets) { try { emitRaw(d); } catch (e) { warnOnce("emit-detection", e); } }
      }
      maybeEmitDropSummary();
    } catch (e) {
      warnOnce("handle-event", e);
    }
  }

  /**
   * Feed a raw stdout chunk into the NDJSON line buffer, dispatching each COMPLETE
   * line and retaining any trailing partial line for the next chunk. Exposed for
   * tests (the injected fake child's stdout drives this). Never throws.
   */
  function handleStdoutChunk(chunk) {
    try {
      stdoutCarry += chunk == null ? "" : String(chunk);
      if (stdoutCarry.length > MAX_CARRY_BYTES) {
        // A single oversize line (a wedged / hostile sidecar) — drop the buffer
        // rather than growing without bound, and resync on the next newline.
        const nl = stdoutCarry.lastIndexOf("\n");
        stdoutCarry = nl === -1 ? "" : stdoutCarry.slice(nl + 1);
        warnOnce("oversize-line", new Error("dropped oversize NDJSON buffer"));
      }
      let idx;
      while ((idx = stdoutCarry.indexOf("\n")) !== -1) {
        const line = stdoutCarry.slice(0, idx);
        stdoutCarry = stdoutCarry.slice(idx + 1);
        const ev = parseSidecarEvent(line);
        if (ev) handleEvent(ev);
        else if (line.trim()) badLines++;
      }
    } catch (e) {
      warnOnce("stdout-chunk", e);
    }
  }

  function onStderr(chunk) {
    try {
      if (stderrLogged >= MAX_STDERR_LOG_LINES) return;
      const text = String(chunk == null ? "" : chunk);
      for (const raw of text.split("\n")) {
        const line = raw.trim();
        if (!line) continue;
        if (stderrLogged >= MAX_STDERR_LOG_LINES) return;
        stderrLogged++;
        log(`[sidecar stderr] ${clip(line, 500)}`);
      }
    } catch { /* stderr logging is best-effort */ }
  }

  // ── Supervision: spawn + restart-with-backoff ──
  function scheduleRestart(reason) {
    if (stopped) return;
    restartCount++;
    if (restartCount > MAX_CONSECUTIVE_RESTARTS) {
      log(`sidecar restarted ${restartCount - 1} times without stabilizing — giving up (${reason}); reconfigure or restart the agent to retry`);
      source = "ktel-disabled(restart-storm)";
      return;
    }
    const delay = Math.min(MAX_BACKOFF_MS, BASE_BACKOFF_MS * Math.pow(2, restartCount - 1));
    log(`sidecar exited (${reason}) — restarting in ${Math.round(delay / 1000)}s (attempt ${restartCount})`);
    restartTimer = setTimeoutFn(() => {
      restartTimer = null;
      if (!stopped) spawnChild();
    }, delay);
    if (restartTimer && restartTimer.unref) restartTimer.unref();
  }

  function onChildExit(code, signal) {
    child = null;
    stderrLogged = 0;
    if (stopped) return;
    // A sidecar that ran long enough to be considered stable resets the backoff,
    // so a single crash after days of uptime restarts at 1s, not at the cap.
    const uptime = now() - spawnedAt;
    if (uptime >= STABLE_UPTIME_MS) restartCount = 0;
    scheduleRestart(`code=${code == null ? "?" : code} signal=${signal == null ? "?" : signal}`);
  }

  // Verify the sidecar binary before EVERY (re)spawn: it must still exist and,
  // when a pin is configured, its bytes must still match. Returns true to
  // proceed, or false after setting `source` to the fail-closed reason. Called
  // by both start() and every restart via spawnChild(), so a binary that is
  // swapped/corrupted AFTER the first successful spawn can never be re-executed
  // on the restart path (the integrity gate is not a one-time check).
  function verifyBinaryOrRefuse() {
    if (!sidecarPath || !existsSync(sidecarPath)) {
      source = "ktel-disabled(no-sidecar)";
      return false;
    }
    if (!expectedSha256) return true;
    let actual;
    try {
      actual = String(computeSha256(sidecarPath)).toLowerCase();
    } catch (e) {
      source = "ktel-disabled(hash-error)";
      log(`kernel-telemetry sidecar hash check failed to read ${sidecarPath} (${e && e.message ? e.message : e}) — refusing to spawn; staying on polling`);
      return false;
    }
    if (actual !== expectedSha256) {
      source = "ktel-disabled(hash-mismatch)";
      log(`kernel-telemetry sidecar SHA256 mismatch (expected ${expectedSha256.slice(0, 12)}…, got ${actual.slice(0, 12)}…) — refusing to spawn (possible tamper/corruption); staying on polling`);
      return false;
    }
    return true;
  }

  function spawnChild() {
    if (stopped) return;
    // Re-verify integrity on EVERY (re)spawn. A restart (crash / SIGKILL by an
    // attacker who has just swapped the binary) must NOT execute a tampered
    // binary. On failure, HALT — do not scheduleRestart, or a tampered binary
    // would busy-loop; the source stays disabled until a fresh start()/config
    // re-arms it (e.g. after the provisioner re-downloads the verified copy).
    if (!verifyBinaryOrRefuse()) {
      return;
    }
    let c;
    try {
      c = spawn(sidecarPath, sidecarArgs, { stdio: ["ignore", "pipe", "pipe"] });
    } catch (e) {
      warnOnce("spawn", e);
      scheduleRestart("spawn-failed");
      return;
    }
    child = c;
    spawnedAt = now();
    stdoutCarry = "";
    try {
      if (c && c.stdout && typeof c.stdout.on === "function") {
        if (typeof c.stdout.setEncoding === "function") c.stdout.setEncoding("utf8");
        c.stdout.on("data", (d) => handleStdoutChunk(d));
      }
      if (c && c.stderr && typeof c.stderr.on === "function") {
        if (typeof c.stderr.setEncoding === "function") c.stderr.setEncoding("utf8");
        c.stderr.on("data", (d) => onStderr(d));
      }
      if (c && typeof c.on === "function") {
        c.on("exit", (code, signal) => onChildExit(code, signal));
        // 'error' (e.g. spawn ENOENT) — log; the 'exit' handler drives restart.
        c.on("error", (err) => warnOnce("child-error", err));
      }
    } catch (e) {
      warnOnce("attach", e);
    }
  }

  // ── Lifecycle ──
  /**
   * Arm the kernel-telemetry source. With no sidecar configured or present, this is
   * a SILENT, SAFE NO-OP: it logs an honest message, spawns nothing, and returns
   * "ktel-disabled(no-sidecar)" — the graceful-degradation default. Otherwise it
   * spawns + supervises the sidecar and returns "ktel-active". STREAM-driven, so no
   * managed poll interval is needed (isPollDriven() === false).
   */
  function start() {
    stopped = false;
    try {
      // Integrity gate (existence + pinned sha256) — the SAME check every restart
      // runs. Fail CLOSED: on no-sidecar / hash-mismatch / hash-error, degrade to
      // userland polling and never spawn.
      if (!verifyBinaryOrRefuse()) {
        if (source === "ktel-disabled(no-sidecar)") {
          log("kernel-telemetry sidecar not configured/present — staying on userland polling; see docs/KERNEL_TELEMETRY_SCOPING.md");
        }
        return source;
      }
      if (expectedSha256) {
        log("kernel-telemetry sidecar integrity verified (sha256 pinned) — proceeding");
      }
      source = "ktel-active";
      restartCount = 0;
      spawnChild();
      // spawnChild re-verifies; if the binary vanished/changed between the check
      // above and the spawn, it will have flipped `source` to a disabled reason.
      if (source === "ktel-active") {
        log(`kernel-telemetry sidecar started (${sidecarPath}) — consuming NDJSON kernel event stream`);
      }
      return source;
    } catch (e) {
      warnOnce("start", e);
      source = source || "ktel-disabled(no-sidecar)";
      return source;
    }
  }

  /**
   * Stop the source: mark stopped (suppress restarts), clear the backoff timer, and
   * SIGTERM the child if one is running. Idempotent — safe to call repeatedly and
   * safe to call when start() never spawned anything.
   */
  function stop() {
    stopped = true;
    try {
      if (restartTimer) { clearTimeoutFn(restartTimer); restartTimer = null; }
      if (child) {
        try { if (typeof child.kill === "function") child.kill("SIGTERM"); }
        catch (e) { warnOnce("kill", e); }
        child = null;
      }
      stdoutCarry = "";
    } catch (e) {
      warnOnce("stop", e);
    }
  }

  /**
   * FALSE — kernel telemetry is STREAM-driven (the sidecar self-drives its event
   * stream), so the agent does NOT arm a managed poll interval, exactly like
   * proctree's auditd source. Contrast the poll-driven modules (cryptomine, kmod,
   * dnsmon, …) which return true.
   */
  function isPollDriven() { return false; }

  /** True when a sidecar child is live and streaming. */
  function isActive() { return !stopped && child !== null && source === "ktel-active"; }

  /** Introspection snapshot. */
  function summary() {
    return {
      source,
      active: isActive(),
      sidecarPath: sidecarPath || null,
      restarts: restartCount,
      events: totalEvents,
      droppedByRateLimit: droppedTotal,
      badLines,
      filteredByAllowlist: filtered,
      allowlist: allowSet ? Array.from(allowSet) : null,
      integrityPinned: expectedSha256 != null,
    };
  }

  return {
    start,
    stop,
    isPollDriven,
    isActive,
    summary,
    getSource: () => source,
    // Test / introspection hooks (also used internally)
    handleStdoutChunk,
    handleEvent,
    childRef: () => child,
  };
}

module.exports = {
  createKTelemetry,
  KTEL_EVENT_MAP,
  DEFAULT_MAX_EVENTS_PER_SEC,
  // Pure helpers exported for unit tests
  parseSidecarEvent,
  normalizeEvent,
  isSuspiciousMount,
  isSecurityToolTarget,
  sigName,
};

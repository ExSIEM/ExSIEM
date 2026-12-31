/**
 * ExSIEM persistence / autoruns change monitor (MITRE Persistence, TA0003).
 *
 * Attackers survive reboots and logouts by planting an autostart entry — a cron
 * job, a systemd service/timer, a Run-key value, a scheduled task, a LaunchAgent
 * plist. Each of those surfaces is individually visible to the agent's FIM, but
 * nothing tied them together into ONE cross-OS "a new autorun appeared" stream.
 * This module enumerates the persistence surfaces per platform every poll,
 * baselines them on the first cycle (silently, like a FIM baseline), and from
 * then on emits an event for every autorun that was ADDED or CHANGED (its
 * command/path differs for the same id) — and a low-noise info event when one is
 * REMOVED (an attacker cleaning up after themselves is also signal). Every entry
 * is normalized to { surface, id, path, command, user, techniqueId,
 * techniqueName } and mapped to a MITRE ATT&CK (sub-)technique.
 *
 * Surfaces per platform (each collector is best-effort and independently
 * wrapped — a broken/absent surface warns once and yields nothing):
 *   Linux:
 *     • crontabs — /etc/crontab, /etc/cron.d/*, per-user spool
 *       (/var/spool/cron/crontabs/* or `crontab -l`) and the
 *       cron.{hourly,daily,weekly,monthly} run-parts dirs.            (T1053.003)
 *     • systemd — *.service ExecStart under /etc/systemd/system +
 *       /lib/systemd/system.                                          (T1543.002)
 *       and *.timer units (OnCalendar/OnBootSec).                     (T1053.006)
 *     • /etc/rc.local legacy boot script.                             (T1037.004)
 *     • shell init profiles — /etc/profile, /etc/profile.d/*,
 *       /etc/bash.bashrc and per-user ~/.bashrc/.bash_profile/.profile.(T1546.004)
 *   Windows (via exec of reg/schtasks/sc, best-effort):
 *     • Run / RunOnce registry keys (HKLM + HKCU).                    (T1547.001)
 *     • the per-user + common Startup folder.                         (T1547.001)
 *     • scheduled tasks (`schtasks /query`).                          (T1053.005)
 *     • services (`sc query` + registry ImagePath).                   (T1543.003)
 *     • Winlogon Shell/Userinit + Image File Execution Options
 *       Debugger hijacks.                                             (T1546.012)
 *     • WMI permanent event subscriptions in root\subscription — every
 *       __FilterToConsumerBinding with its __EventFilter query and the
 *       CommandLineEventConsumer / ActiveScriptEventConsumer it runs, plus
 *       any such consumer staged without a binding. One PowerShell
 *       Get-CimInstance call (wmic is deprecated and gone from new builds).
 *       The binding is the persistence; the filter is WHEN, the consumer
 *       is WHAT. The SCM Event Log binding present on every host is
 *       enumerated too and simply sits in the baseline.               (T1546.003)
 *   macOS (best-effort):
 *     • LaunchAgents / LaunchDaemons plists in the standard dirs.     (T1543.001)
 *     • login items (osascript).                                      (T1547.015)
 *
 * Poll-driven only (isPollDriven() === true): the agent drives poll() on a
 * managed interval, exactly like exsiem-container.js / exsiem-rootcheck.js. It is
 * READ-ONLY — it only enumerates; it never writes a crontab, enables a unit, or
 * mutates a registry key. Emits are rate-limited with a periodic dropped-count
 * summary (same approach as proctree/credguard) and the offending record is fed
 * through the injected pre-detection evalProcess so cmdline rules can also fire.
 * OFF BY DEFAULT.
 *
 * Zero dependencies (Node core only). All impurity (exec, fs reads, clock, emit,
 * pre-detect) is injectable via createPersist() so the enumeration / parse / diff
 * logic is fully unit-testable without a live OS — same testability pattern as
 * exsiem-credguard.js / exsiem-container.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync, exec: execCb } = require("child_process");

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_EXEC_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_RECORDS = 4096;      // autorun records enumerated per cycle
const DEFAULT_MAX_EVENTS_PER_SEC = 20; // emit cap; excess is summarized
const RATE_SUMMARY_MIN_INTERVAL_MS = 10_000;
const MAX_COMMAND_LEN = 1024;          // per-record command field cap
const MAX_HOME_DIRS = 512;             // per-user surface enumeration cap
const MAX_SAFE_READ_BYTES = 4 * 1024 * 1024; // cap on any single attacker-influenced file

/**
 * Hardened replacement for fs.readFileSync on paths an unprivileged user controls.
 *
 * This module runs as ROOT and reads files inside user-owned home directories
 * (~/.bashrc, ~/.profile, …). A plain fs.readFileSync there is two local attacks:
 *
 *  1. DoS / EDR blackout — `mkfifo ~/.bashrc`. open(2) on a FIFO with no writer blocks
 *     FOREVER, and readFileSync never returns, so the caller's try/catch never runs.
 *     persist.poll() is driven synchronously on the agent's single event loop, so one
 *     mkfifo froze the entire root agent: no heartbeat, no log shipping, no spool flush,
 *     no other collectors, no remote config or kill-switch — the host's EDR silently dead
 *     while the process still looks alive. O_NONBLOCK makes such an open return
 *     immediately, and the S_ISREG check then refuses the FIFO outright.
 *  2. Root-privileged arbitrary read — `ln -sf /etc/shadow ~/.bashrc`. Root followed the
 *     symlink and the contents were emitted verbatim into the record's `command` field,
 *     shipping /etc/shadow (or the agent's own credentials) into the log stream.
 *     O_NOFOLLOW refuses a symlinked final component.
 *
 * Returns null on any refusal, matching the previous failure contract exactly.
 */
function safeReadTextSync(p) {
  let fd = null;
  try {
    // O_NOFOLLOW → ELOOP on a symlinked final component; O_NONBLOCK → never block on a
    // FIFO/device. (O_NONBLOCK is a no-op for regular files.)
    fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const st = fs.fstatSync(fd);
    // Refuse anything that is not a regular file: FIFO, device, socket, directory.
    if (!st.isFile()) return null;
    if (st.size > MAX_SAFE_READ_BYTES) return null;
    const buf = Buffer.alloc(Number(st.size));
    let off = 0;
    while (off < buf.length) {
      const n = fs.readSync(fd, buf, off, buf.length - off, off);
      if (n <= 0) break; // short read (file truncated under us) — return what we got
      off += n;
    }
    return buf.subarray(0, off).toString("utf8");
  } catch {
    return null;
  } finally {
    if (fd !== null) { try { fs.closeSync(fd); } catch { /* already gone */ } }
  }
}

// MITRE ATT&CK technique names for every (sub-)technique this module surfaces.
const TECHNIQUES = {
  "T1053.003": "Scheduled Task/Job: Cron",
  "T1053.005": "Scheduled Task/Job: Scheduled Task",
  "T1053.006": "Scheduled Task/Job: Systemd Timers",
  "T1543.001": "Create or Modify System Process: Launch Agent",
  "T1543.002": "Create or Modify System Process: Systemd Service",
  "T1543.003": "Create or Modify System Process: Windows Service",
  "T1546.004": "Event Triggered Execution: Unix Shell Configuration Modification",
  "T1546.012": "Event Triggered Execution: Image File Execution Options Injection",
  "T1546.003": "Event Triggered Execution: Windows Management Instrumentation Event Subscription",
  "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
  "T1547.015": "Boot or Logon Autostart Execution: Login Items",
  "T1037.004": "Boot or Logon Initialization Scripts: RC Scripts",
};

/** Technique family from a (sub-)technique id ("T1053.003" → "T1053"). */
function techniqueFamily(id) {
  const s = String(id || "");
  const dot = s.indexOf(".");
  return dot === -1 ? s : s.slice(0, dot);
}

/** basename of a Windows or POSIX path. */
function baseName(p) {
  if (!p) return null;
  return String(p).replace(/^.*[\\/]/, "").trim() || null;
}

// A registry subkey name parsed from `reg query` output is interpolated into a
// second `reg query "<key>\<sub>" ...` command run via the shell, so a subkey
// literally named `x" & calc.exe & "` would break out and execute. Legitimate
// service / IFEO subkey names never contain cmd metacharacters — reject any that
// do (and control chars) rather than shell them out.
function isSafeRegSubkey(name) {
  return typeof name === "string" && name.length > 0 && name.length <= 255
    && !/["&|<>^%\r\n\t`]/.test(name);
}

/** Clamp a command/value string to MAX_COMMAND_LEN, collapsing whitespace. */
function clampCommand(s) {
  const t = String(s == null ? "" : s).replace(/\s+/g, " ").trim();
  return t.length > MAX_COMMAND_LEN ? t.slice(0, MAX_COMMAND_LEN) : t;
}

/**
 * Ids for one crontab's entries: `cron|<file>|<digest of the entry>`.
 *
 * They used to be `cron|<file>|<position>`. A position names whatever sits
 * there NOW: an analyst who asked for entry 2 to be removed had a different
 * job removed if a line above it had been deleted in between, and adding one
 * line at the top reported every job below it as changed. Identical entries
 * in one file get `~2`, `~3` so ids stay unique.
 */
function cronEntryIds(file, entryTexts) {
  const seen = new Map();
  return entryTexts.map((text) => {
    const digest = require("crypto").createHash("sha256").update(String(text)).digest("hex").slice(0, 16);
    const n = (seen.get(digest) || 0) + 1;
    seen.set(digest, n);
    return `cron|${file}|${digest}${n > 1 ? `~${n}` : ""}`;
  });
}

/**
 * Build a normalized autorun record. Any missing field is nulled; the technique
 * name is resolved from the TECHNIQUES table (or the family label as a fallback).
 */
function makeRecord(surface, id, path, command, user, techniqueId) {
  return {
    surface: String(surface || ""),
    id: String(id || ""),
    path: path != null ? String(path) : null,
    command: clampCommand(command),
    user: user != null ? String(user) : null,
    techniqueId: String(techniqueId || ""),
    techniqueName: TECHNIQUES[techniqueId] || techniqueFamily(techniqueId),
  };
}

// ── Pure parsing helpers (exported for tests) ─────────────────────────────────

/**
 * Parse crontab text into [{ schedule, user, command }]. Comments (#…) and
 * environment assignments (NAME=value) are skipped. System-format crontabs
 * (/etc/crontab, /etc/cron.d/*) carry a user field between the schedule and the
 * command — pass { hasUser: true }; per-user spool crontabs do not. `@reboot`,
 * `@daily`, … nickname schedules are handled (one token replaces the 5 time
 * fields). Never throws.
 */
function parseCrontab(text, opts = {}) {
  const hasUser = !!opts.hasUser;
  const entries = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    // Environment assignment (NAME=value, no whitespace before '=') — not a job.
    if (/^[A-Za-z_][A-Za-z0-9_]*\s*=/.test(line)) continue;
    let schedule;
    let user = null;
    let command;
    const parts = line.split(/\s+/);
    if (line.charAt(0) === "@") {
      schedule = parts[0];
      if (hasUser) { user = parts[1] || null; command = parts.slice(2).join(" "); }
      else { command = parts.slice(1).join(" "); }
    } else {
      const need = hasUser ? 7 : 6;
      if (parts.length < need) continue;
      schedule = parts.slice(0, 5).join(" ");
      if (hasUser) { user = parts[5]; command = parts.slice(6).join(" "); }
      else { command = parts.slice(5).join(" "); }
    }
    command = (command || "").trim();
    if (!command) continue;
    entries.push({ schedule, user, command });
  }
  return entries;
}

/**
 * Extract the meaningful directive from a systemd unit body. For a .service the
 * ExecStart= line(s) are the executed command; for a .timer the OnCalendar= /
 * OnBootSec= / OnUnitActiveSec= schedule plus the Unit= it triggers. Returns a
 * single normalized command string ("" when nothing relevant is present).
 * Leading '@'/'-'/'+' ExecStart prefixes are preserved as-is. Never throws.
 */
function parseSystemdUnit(text, opts = {}) {
  const isTimer = !!opts.timer;
  const lines = String(text || "").split("\n");
  const execs = [];
  const timing = [];
  let triggers = null;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    if (/^ExecStart(Pre|Post)?$/i.test(key) && val) execs.push(val);
    else if (/^On(Calendar|BootSec|UnitActiveSec|Startup|ActiveSec)$/i.test(key) && val) timing.push(`${key}=${val}`);
    else if (/^Unit$/i.test(key) && val) triggers = val;
  }
  if (isTimer) {
    const bits = timing.slice();
    if (triggers) bits.push(`Unit=${triggers}`);
    return bits.join(" ");
  }
  return execs.join(" ; ");
}

/**
 * The Environment= / EnvironmentFile= directives of a systemd unit (or drop-in).
 *
 * `Environment=` takes whitespace-separated KEY=VALUE assignments, any of which
 * may be double- or single-quoted as a whole ("A=1 B=2" is one assignment with a
 * space in the value); the directive may repeat. `EnvironmentFile=` names a
 * file, with a leading `-` meaning "ignore if missing". Returns
 * { env: [{ key, value }], envFiles: [{ path, optional }] }. Never throws.
 *
 * Exported because exsiem-rootcheck.js reads the same directives for its
 * LD_PRELOAD check — a unit that sets `Environment=LD_PRELOAD=/tmp/x.so` is
 * dynamic-linker hijacking (T1574.006), which is not an autorun and so is not
 * a record of THIS module; but the parsing is one thing and lives here.
 */
function parseSystemdEnvironment(text) {
  const env = [];
  const envFiles = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    if (/^EnvironmentFile$/i.test(key)) {
      if (!val) continue;
      const optional = val.startsWith("-");
      envFiles.push({ path: optional ? val.slice(1).trim() : val, optional });
    } else if (/^Environment$/i.test(key)) {
      for (const tok of splitShellWords(val)) {
        const teq = tok.indexOf("=");
        if (teq <= 0) continue;
        env.push({ key: tok.slice(0, teq), value: tok.slice(teq + 1) });
      }
    }
  }
  return { env, envFiles };
}

/** Whitespace-split honouring "…" and '…' quoting (systemd's Environment= rules). */
function splitShellWords(s) {
  const out = [];
  let cur = "";
  let quote = null;
  let any = false;
  for (const c of String(s || "")) {
    if (quote) {
      if (c === quote) quote = null; else cur += c;
    } else if (c === '"' || c === "'") { quote = c; any = true; }
    else if (/\s/.test(c)) { if (any || cur) { out.push(cur); cur = ""; any = false; } }
    else { cur += c; any = true; }
  }
  if (any || cur) out.push(cur);
  return out;
}

/**
 * The one PowerShell call that enumerates the WMI permanent-subscription
 * surface. Pinned as a constant so the gate can assert the exact text: it is
 * the only thing here that runs on a real Windows host, and it cannot be
 * exercised from a Linux CI box, so at least the string is checked verbatim.
 *
 * Why this shape:
 *   - Get-CimInstance, not wmic (deprecated, removed from Windows 11 24H2 and
 *     Server 2025) and not Get-WmiObject (absent from PowerShell 7).
 *   - -ErrorAction SilentlyContinue per class: an edition without the class
 *     yields an empty array, not a failed command.
 *   - The binding's Filter / Consumer are CIM references; `.Name` resolves
 *     the key and `[string]$_.Consumer` keeps the reference text as a fallback
 *     the parser can read a Name out of if the object form ever changes.
 *   - One ConvertTo-Json at the end: four queries, one process, one parse.
 *   - Single quotes only inside the -Command: the outer double quotes belong
 *     to cmd.exe, which treats `|` and `$` inside them as literal text.
 */
const WMI_SUBSCRIPTION_PS =
  "powershell -NoProfile -NonInteractive -Command \""
  + "$ns='root/subscription'; $ea='SilentlyContinue'; "
  + "$f=@(Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction $ea | Select-Object Name,Query,QueryLanguage); "
  + "$c=@(Get-CimInstance -Namespace $ns -ClassName CommandLineEventConsumer -ErrorAction $ea | Select-Object Name,CommandLineTemplate,ExecutablePath); "
  + "$s=@(Get-CimInstance -Namespace $ns -ClassName ActiveScriptEventConsumer -ErrorAction $ea | Select-Object Name,ScriptingEngine,ScriptText,ScriptFileName); "
  + "$b=@(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction $ea | ForEach-Object { [pscustomobject]@{ Filter=[string]$_.Filter.Name; FilterRef=[string]$_.Filter; Consumer=[string]$_.Consumer.Name; ConsumerRef=[string]$_.Consumer; ConsumerClass=[string]$_.Consumer.CimClass.CimClassName } }); "
  + "@{ filters=$f; commandLine=$c; activeScript=$s; bindings=$b } | ConvertTo-Json -Depth 4 -Compress"
  + "\"";

/**
 * Parse the JSON WMI_SUBSCRIPTION_PS prints into
 * { filters: Map(name -> { query, language }),
 *   consumers: Map(name -> { class, command }),
 *   bindings: [{ filter, consumer, consumerClass }] }.
 * Tolerates a BOM, console chatter before the first "{", a single object where
 * ConvertTo-Json collapsed a one-element array, and any missing key. Returns
 * null when there is no JSON object at all (the command failed). Never throws.
 */
function parseWmiSubscriptions(text) {
  const raw = String(text || "");
  const start = raw.indexOf("{");
  if (start === -1) return null;
  let obj;
  try { obj = JSON.parse(raw.slice(start).replace(/^\uFEFF/, "").trim()); } catch { return null; }
  if (!obj || typeof obj !== "object") return null;
  const list = (v) => (Array.isArray(v) ? v : (v && typeof v === "object" ? [v] : []));
  const str = (v) => (v == null ? "" : String(v).trim());
  // `__EventFilter (Name = "x")` from CIM, `__EventFilter.Name="x"` from WMI.
  const nameOfRef = (ref) => { const m = /Name\s*=\s*"([^"]*)"/.exec(str(ref)); return m ? m[1] : ""; };

  const filters = new Map();
  for (const f of list(obj.filters)) {
    const name = str(f && f.Name);
    if (name) filters.set(name, { query: str(f.Query), language: str(f.QueryLanguage) || "WQL" });
  }
  const consumers = new Map();
  for (const c of list(obj.commandLine)) {
    const name = str(c && c.Name);
    if (!name) continue;
    const cmd = str(c.CommandLineTemplate) || str(c.ExecutablePath);
    consumers.set(name, { class: "CommandLineEventConsumer", command: cmd });
  }
  for (const c of list(obj.activeScript)) {
    const name = str(c && c.Name);
    if (!name) continue;
    const body = str(c.ScriptText) || (str(c.ScriptFileName) ? `file:${str(c.ScriptFileName)}` : "");
    const engine = str(c.ScriptingEngine);
    consumers.set(name, { class: "ActiveScriptEventConsumer", command: engine ? `${engine}: ${body}` : body });
  }
  const bindings = [];
  for (const b of list(obj.bindings)) {
    if (!b || typeof b !== "object") continue;
    const filter = str(b.Filter) || nameOfRef(b.FilterRef);
    const consumer = str(b.Consumer) || nameOfRef(b.ConsumerRef);
    if (!filter && !consumer) continue;
    let consumerClass = str(b.ConsumerClass);
    if (!consumerClass) {
      const m = /^([A-Za-z_][\w]*)\s*[.(]/.exec(str(b.ConsumerRef));
      consumerClass = m ? m[1] : "";
    }
    bindings.push({ filter, consumer, consumerClass });
  }
  return { filters, consumers, bindings };
}

/**
 * Parse `reg query <key>` output into [{ name, command }] value rows. Each value
 * line is rendered as "    <Name>    <Type>    <Data>" (indented, tab- or
 * multi-space separated). The "(Default)" value and the echoed key-path header
 * lines are skipped. Never throws.
 */
function parseRegValues(text) {
  const rows = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "");
    if (!/^\s/.test(line)) continue;              // key-path headers are unindented
    const m = line.trim().match(/^(.+?)\s+(REG_[A-Z_]+)\s+(.*)$/);
    if (!m) continue;
    const name = m[1].trim();
    if (!name || name === "(Default)") continue;
    rows.push({ name, command: (m[3] || "").trim() });
  }
  return rows;
}

/**
 * Parse `schtasks /query /fo csv /nh /v` output into [{ name, command }]. The
 * verbose CSV columns vary by locale/version, so we take the TaskName (col 1)
 * and the "Task To Run" column when a header is present, else the whole row as
 * the command. Header rows ("TaskName","Status",…) are skipped. Never throws.
 */
function parseSchtasksCsv(text) {
  const rows = [];
  let taskToRunIdx = -1;
  let taskNameIdx = 0;
  let sawHeader = false;
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "").trim();
    if (!line) continue;
    const cols = parseCsvLine(line);
    if (cols.length < 2) continue;
    // Find the header row by locating the TaskName / Task To Run columns BY NAME,
    // not by assuming column 0 is TaskName. The verbose (/v) layout leads with
    // HostName, so TaskName is a later column: the old cols[0] assumption made
    // `name` the HostName value for every task (all records collided on one id)
    // and, because /nh had stripped the header, taskToRunIdx stayed -1 so
    // `command` became the whole volatile row — which flapped "changed" every
    // time a task's Last Run Time updated. (The caller now omits /nh.)
    const tnIdx = cols.findIndex((c) => /^"?taskname"?$/i.test(c));
    const trIdx = cols.findIndex((c) => /^"?task to run"?$/i.test(c));
    if (tnIdx >= 0 || trIdx >= 0) {
      if (tnIdx >= 0) taskNameIdx = tnIdx;
      if (trIdx >= 0) taskToRunIdx = trIdx;
      sawHeader = true;
      continue;
    }
    const name = cols[taskNameIdx] ?? cols[0];
    if (!name) continue;
    let command = "";
    if (taskToRunIdx >= 0 && taskToRunIdx < cols.length) command = cols[taskToRunIdx];
    // Only fall back to the raw row when we never resolved a column map (no
    // header) — never persist the volatile verbose columns as the command.
    if (!command && !sawHeader) command = cols.slice(1).join(" ");
    rows.push({ name, command });
  }
  return rows;
}

/** Minimal CSV line splitter (double-quoted fields, "" escape). Never throws. */
function parseCsvLine(line) {
  const out = [];
  let cur = "";
  let inQ = false;
  const s = String(line || "");
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ) {
      if (c === '"') {
        if (s[i + 1] === '"') { cur += '"'; i++; }
        else inQ = false;
      } else cur += c;
    } else if (c === '"') inQ = true;
    else if (c === ",") { out.push(cur); cur = ""; }
    else cur += c;
  }
  out.push(cur);
  return out.map((f) => f.trim());
}

/**
 * Extract the launched program from an XML .plist body: the ProgramArguments
 * array (joined) or a bare Program string. Binary plists / unparseable bodies
 * yield "". Best-effort regex parse (no XML dependency). Never throws.
 */
function parsePlistProgram(text) {
  const t = String(text || "");
  // ProgramArguments: <key>ProgramArguments</key><array><string>…</string>…</array>
  const argsM = t.match(/<key>\s*ProgramArguments\s*<\/key>\s*<array>([\s\S]*?)<\/array>/i);
  if (argsM) {
    const strs = [];
    const re = /<string>([\s\S]*?)<\/string>/gi;
    let m;
    while ((m = re.exec(argsM[1])) !== null) strs.push(m[1].trim());
    if (strs.length) return strs.join(" ");
  }
  const progM = t.match(/<key>\s*Program\s*<\/key>\s*<string>([\s\S]*?)<\/string>/i);
  if (progM) return progM[1].trim();
  return "";
}

/**
 * Diff two autorun-record lists keyed by record.id. Returns
 * { added, changed, removed } where each element is the record carrying a
 * `changeType`. A record is CHANGED when the same id's command or path differs.
 * Pure; the caller handles rate-limiting + event building. Never throws.
 */
function diffAutoruns(prev, curr) {
  const prevMap = new Map();
  for (const r of Array.isArray(prev) ? prev : []) if (r && r.id) prevMap.set(r.id, r);
  const currMap = new Map();
  for (const r of Array.isArray(curr) ? curr : []) if (r && r.id) currMap.set(r.id, r);

  const added = [];
  const changed = [];
  const removed = [];
  for (const [id, r] of currMap) {
    const before = prevMap.get(id);
    if (!before) { added.push({ ...r, changeType: "added" }); continue; }
    if (before.command !== r.command || before.path !== r.path) {
      changed.push({ ...r, changeType: "changed", previousCommand: before.command });
    }
  }
  for (const [id, r] of prevMap) {
    if (!currMap.has(id)) removed.push({ ...r, changeType: "removed" });
  }
  // A crontab entry's id is a digest of its text (cronEntryIds), so an edited
  // entry arrives as one removed and one added. Where a file lost exactly one
  // entry and gained exactly one, that IS an edit: say "changed", with the
  // command it replaced, as before.
  const cronIn = (list, file) => list.filter((r) => r.surface === "cron" && r.path === file);
  for (const file of new Set(added.filter((r) => r.surface === "cron").map((r) => r.path))) {
    const a = cronIn(added, file), gone = cronIn(removed, file);
    if (a.length !== 1 || gone.length !== 1) continue;
    added.splice(added.indexOf(a[0]), 1);
    removed.splice(removed.indexOf(gone[0]), 1);
    changed.push({ ...a[0], changeType: "changed", previousCommand: gone[0].command });
  }
  return { added, changed, removed };
}

// ── Factory ───────────────────────────────────────────────────────────────────
/**
 * @param {{
 *   platform?: string,
 *   pollSecs?: number,
 *   maxEventsPerSec?: number,
 *   maxRecords?: number,
 *   homeRoot?: string,               // where per-user homes live (default /home)
 *   now?: () => number,
 *   log?: (msg: string) => void,
 *   emit?: (event: object) => void,
 *   evalProcess?: (rec: object) => object[],
 *   exec?: (cmd: string, timeoutMs: number) => string,
 *   readFileSync?: (p: string) => string,
 *   readdirSync?: (p: string) => string[],
 *   existsSync?: (p: string) => boolean,
 * }} options
 */
function createPersist(options = {}) {
  const platform = options.platform || process.platform;
  const pollSecs = options.pollSecs > 0 ? options.pollSecs : 300;
  const maxEventsPerSec = options.maxEventsPerSec > 0 ? options.maxEventsPerSec : DEFAULT_MAX_EVENTS_PER_SEC;
  const maxRecords = options.maxRecords > 0 ? options.maxRecords : DEFAULT_MAX_RECORDS;
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : DEFAULT_EXEC_TIMEOUT_MS;
  const homeRoot = options.homeRoot || "/home";
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((m) => console.warn("[persistence] " + m));
  const emitRaw = typeof options.emit === "function" ? options.emit : () => {};
  const evalProcess = typeof options.evalProcess === "function" ? options.evalProcess : () => [];

  const deps = {
    exec: options.exec || ((cmd, timeoutMs) => {
      try {
        return execSync(cmd, {
          encoding: "utf8",
          timeout: timeoutMs,
          maxBuffer: 16 * 1024 * 1024,
          stdio: ["ignore", "pipe", "ignore"],
        });
      } catch (e) {
        // A non-zero exit (missing key/tool) has no usable stdout; "" degrades
        // the collector honestly rather than throwing.
        return (e && typeof e.stdout === "string") ? e.stdout : "";
      }
    }),
    // Default reader is symlink-/FIFO-hardened (see safeReadTextSync): this module reads
    // files inside user-owned home directories as root. An injected reader (tests) is
    // used as-is.
    readFileSync: options.readFileSync || ((p) => safeReadTextSync(p)),
    readdirSync: options.readdirSync || ((p) => fs.readdirSync(p)),
    existsSync: options.existsSync || ((p) => fs.existsSync(p)),
  };

  // ── State ──
  let source = null;
  let baseline = null;      // Map(id -> record) — null until the first poll seeds it
  let started = false;

  // Rate-limit state (same shape as credguard).
  let rateWindowStart = now();
  let rateCount = 0;
  let dropped = 0;
  let lastDropSummaryAt = 0;

  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`${name} failed (continuing): ${err && err.message ? err.message : err}`);
  }

  // ── Safe fs helpers (never throw) ──
  function readText(p) {
    // The hardened default reader signals refusal by RETURNING null (it does not throw),
    // so null must pass through as null — String(null) would yield the literal "null" and
    // be treated as real file content by every caller's `text == null` check.
    try {
      const v = deps.readFileSync(p);
      return v == null ? null : String(v);
    } catch { return null; }
  }
  function listDir(p) {
    try { const l = deps.readdirSync(p); return Array.isArray(l) ? l : []; } catch { return []; }
  }
  function exists(p) {
    try { return !!deps.existsSync(p); } catch { return false; }
  }
  function joinPath(dir, name) {
    const sep = platform === "win32" ? "\\" : "/";
    return dir.endsWith(sep) ? dir + name : dir + sep + name;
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
          message: `persistence: rate limit exceeded — dropped ${n} change${n === 1 ? "" : "s"} (cap ${maxEventsPerSec}/s)`,
          source: "persistence",
          level: "warning",
          category: "persistence",
          timestamp: new Date(t).toISOString(),
          metadata: { droppedCount: n, capPerSec: maxEventsPerSec },
        });
      } catch (e) { warnOnce("drop-summary", e); }
    }
  }

  // ── Linux collectors ──────────────────────────────────────────────────────
  function collectLinuxCron(out) {
    // System crontab + drop-in dir (both carry a user field).
    const sysFiles = ["/etc/crontab"];
    for (const f of listDir("/etc/cron.d")) sysFiles.push(joinPath("/etc/cron.d", f));
    for (const path of sysFiles) {
      const text = readText(path);
      if (text == null) continue;
      const entries = parseCrontab(text, { hasUser: true });
      const ids = cronEntryIds(path, entries.map((e) => `${e.user}\n${e.schedule} ${e.command}`));
      entries.forEach((e, i) => {
        out.push(makeRecord("cron", ids[i], path,
          `${e.schedule} ${e.command}`, e.user, "T1053.003"));
      });
    }
    // Per-user spool crontabs (no user field — the file name is the user).
    for (const spoolDir of ["/var/spool/cron/crontabs", "/var/spool/cron"]) {
      for (const uname of listDir(spoolDir)) {
        const path = joinPath(spoolDir, uname);
        const text = readText(path);
        if (text == null) continue;
        const entries = parseCrontab(text, { hasUser: false });
        const ids = cronEntryIds(path, entries.map((e) => `${uname}\n${e.schedule} ${e.command}`));
        entries.forEach((e, i) => {
          out.push(makeRecord("cron", ids[i], path,
            `${e.schedule} ${e.command}`, uname, "T1053.003"));
        });
      }
    }
    // run-parts directories: every script file is itself an autorun.
    for (const dir of ["/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"]) {
      for (const name of listDir(dir)) {
        if (name === ".placeholder" || name === "README") continue;
        const path = joinPath(dir, name);
        out.push(makeRecord("cron-script", `cron-script|${path}`, path, path, null, "T1053.003"));
      }
    }
  }

  function collectLinuxSystemd(out) {
    for (const dir of ["/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"]) {
      for (const name of listDir(dir)) {
        const isService = /\.service$/i.test(name);
        const isTimer = /\.timer$/i.test(name);
        if (!isService && !isTimer) continue;
        const path = joinPath(dir, name);
        const text = readText(path);
        if (text == null) continue; // symlink-to-missing / unreadable — skip
        if (isTimer) {
          const cmd = parseSystemdUnit(text, { timer: true });
          out.push(makeRecord("systemd-timer", `systemd-timer|${name}`, path, cmd || name, null, "T1053.006"));
        } else {
          const cmd = parseSystemdUnit(text, { timer: false });
          if (!cmd) continue; // .target/oneshot-less units carry no ExecStart
          out.push(makeRecord("systemd-service", `systemd-service|${name}`, path, cmd, null, "T1543.002"));
        }
      }
    }
  }

  function collectLinuxRcLocal(out) {
    for (const path of ["/etc/rc.local", "/etc/rc.d/rc.local"]) {
      const text = readText(path);
      if (text == null) continue;
      const body = text.split("\n")
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith("#") && !/^exit\s+0$/.test(l) && l !== "exit 0")
        .join(" ; ");
      if (!body) continue;
      out.push(makeRecord("rc-local", `rc-local|${path}`, path, body, "root", "T1037.004"));
    }
  }

  function collectLinuxProfiles(out) {
    const systemProfiles = ["/etc/profile", "/etc/bash.bashrc"];
    for (const name of listDir("/etc/profile.d")) systemProfiles.push(joinPath("/etc/profile.d", name));
    for (const path of systemProfiles) {
      const text = readText(path);
      if (text == null) continue;
      out.push(makeRecord("shell-profile", `shell-profile|${path}`, path, hashableBody(text), "root", "T1546.004"));
    }
    // Per-user shell init files.
    const homes = [];
    if (exists("/root")) homes.push({ dir: "/root", user: "root" });
    for (const uname of listDir(homeRoot).slice(0, MAX_HOME_DIRS)) {
      homes.push({ dir: joinPath(homeRoot, uname), user: uname });
    }
    for (const h of homes) {
      for (const fname of [".bashrc", ".bash_profile", ".profile", ".zshrc"]) {
        const path = joinPath(h.dir, fname);
        const text = readText(path);
        if (text == null) continue;
        out.push(makeRecord("shell-profile", `shell-profile|${path}`, path, hashableBody(text), h.user, "T1546.004"));
      }
    }
  }

  // A profile's meaningful content = its non-comment, non-blank lines joined.
  // Used as the record's `command` so an edit (a planted line) reads as changed.
  function hashableBody(text) {
    return String(text || "").split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"))
      .join(" ; ");
  }

  // ── Windows collectors ────────────────────────────────────────────────────
  function collectWindowsRunKeys(out) {
    const keys = [
      ["HKLM", "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Run"],
      ["HKLM", "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "RunOnce"],
      ["HKCU", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Run"],
      ["HKCU", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "RunOnce"],
    ];
    for (const [hive, key, label] of keys) {
      const text = safeExec(`reg query "${key}"`, `reg-run-${hive}-${label}`);
      if (!text) continue;
      for (const v of parseRegValues(text)) {
        out.push(makeRecord("run-key", `run-key|${key}|${v.name}`, key, v.command, hive === "HKLM" ? "SYSTEM" : "user", "T1547.001"));
      }
    }
  }

  function collectWindowsStartup(out) {
    const dirs = [
      "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
      joinPath(process.env.APPDATA || "%APPDATA%", "Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
    ];
    for (const dir of dirs) {
      for (const name of listDir(dir)) {
        if (name.toLowerCase() === "desktop.ini") continue;
        const path = joinPath(dir, name);
        out.push(makeRecord("startup-folder", `startup-folder|${path}`, path, path, null, "T1547.001"));
      }
    }
  }

  function collectWindowsSchtasks(out) {
    // Keep the header row (no /nh): parseSchtasksCsv resolves the TaskName and
    // "Task To Run" column indices from it. Without the header the verbose layout
    // put HostName in column 0, collapsing every task's record id and turning the
    // command into the whole volatile row.
    const text = safeExec("schtasks /query /fo csv /v", "schtasks");
    if (!text) return;
    for (const t of parseSchtasksCsv(text)) {
      if (!t.command || t.command === "N/A") continue;
      out.push(makeRecord("scheduled-task", `scheduled-task|${t.name}`, t.name, t.command, null, "T1053.005"));
    }
  }

  function collectWindowsServices(out) {
    // ImagePath per service from the registry — auto-start services are the
    // persistence-relevant ones, but we record all resolvable binaries.
    const key = "HKLM\\System\\CurrentControlSet\\Services";
    const listing = safeExec(`reg query "${key}"`, "svc-list");
    if (!listing) return;
    const names = [];
    for (const line of listing.split("\n")) {
      const m = line.trim().match(/\\Services\\([^\\\r\n]+)$/);
      if (m && isSafeRegSubkey(m[1].trim())) names.push(m[1].trim());
    }
    for (const svc of names.slice(0, maxRecords)) {
      const text = safeExec(`reg query "${key}\\${svc}" /v ImagePath`, "svc-imagepath");
      if (!text) continue;
      const rows = parseRegValues(text);
      const img = rows.find((r) => /^ImagePath$/i.test(r.name));
      if (!img || !img.command) continue;
      out.push(makeRecord("service", `service|${svc}`, `${key}\\${svc}`, img.command, "SYSTEM", "T1543.003"));
    }
  }

  function collectWindowsWinlogon(out) {
    const key = "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    const text = safeExec(`reg query "${key}"`, "winlogon");
    if (text) {
      for (const v of parseRegValues(text)) {
        if (!/^(Shell|Userinit|Taskman|AppSetup|GinaDLL)$/i.test(v.name)) continue;
        out.push(makeRecord("winlogon", `winlogon|${v.name}`, key, v.command, "SYSTEM", "T1547.001"));
      }
    }
    // Image File Execution Options Debugger hijacks (T1546.012).
    const ifeoKey = "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    const listing = safeExec(`reg query "${ifeoKey}"`, "ifeo-list");
    if (listing) {
      const subs = [];
      for (const line of listing.split("\n")) {
        const m = line.trim().match(/Image File Execution Options\\([^\\\r\n]+)$/);
        if (m && isSafeRegSubkey(m[1].trim())) subs.push(m[1].trim());
      }
      for (const img of subs.slice(0, maxRecords)) {
        const dbg = safeExec(`reg query "${ifeoKey}\\${img}" /v Debugger`, "ifeo-dbg");
        if (!dbg) continue;
        const row = parseRegValues(dbg).find((r) => /^Debugger$/i.test(r.name));
        if (!row || !row.command) continue;
        out.push(makeRecord("ifeo", `ifeo|${img}`, `${ifeoKey}\\${img}`, row.command, "SYSTEM", "T1546.012"));
      }
    }
  }

  function collectWindowsWmiSubscriptions(out) {
    const text = safeExec(WMI_SUBSCRIPTION_PS, "wmi-subscription");
    if (!text) return;
    const parsed = parseWmiSubscriptions(text);
    if (!parsed) return; // no JSON at all: PowerShell missing or refused — skipped, not "no subscriptions"
    const ns = "root\\subscription";
    const bound = new Set();
    for (const b of parsed.bindings) {
      const filter = parsed.filters.get(b.filter);
      const consumer = parsed.consumers.get(b.consumer);
      if (consumer) bound.add(b.consumer);
      const cls = (consumer && consumer.class) || b.consumerClass || "consumer";
      const what = consumer ? consumer.command : `(${cls} not enumerated)`;
      const when = filter ? filter.query : "(filter not enumerated)";
      out.push(makeRecord("wmi-subscription", `wmi-subscription|${b.filter}|${b.consumer}`, ns,
        `${cls} ${b.consumer}: ${what} ; filter ${b.filter}: ${when}`, "SYSTEM", "T1546.003"));
    }
    // A consumer nobody has bound yet runs nothing, but it is the half an
    // attacker stages first; its appearance is signal in its own right.
    for (const [name, c] of parsed.consumers) {
      if (bound.has(name)) continue;
      out.push(makeRecord("wmi-consumer", `wmi-consumer|${c.class}|${name}`, ns,
        `${c.class} ${name}: ${c.command} ; unbound`, "SYSTEM", "T1546.003"));
    }
  }

  // ── macOS collectors ──────────────────────────────────────────────────────
  function collectMacLaunch(out) {
    const dirs = [
      { dir: "/System/Library/LaunchDaemons", user: "root" },
      { dir: "/Library/LaunchDaemons", user: "root" },
      { dir: "/System/Library/LaunchAgents", user: "root" },
      { dir: "/Library/LaunchAgents", user: "root" },
    ];
    for (const uname of listDir("/Users").slice(0, MAX_HOME_DIRS)) {
      dirs.push({ dir: `/Users/${uname}/Library/LaunchAgents`, user: uname });
    }
    for (const { dir, user } of dirs) {
      for (const name of listDir(dir)) {
        if (!/\.plist$/i.test(name)) continue;
        const path = joinPath(dir, name);
        const text = readText(path);
        if (text == null) continue;
        const cmd = parsePlistProgram(text) || name;
        out.push(makeRecord("launch-item", `launch-item|${path}`, path, cmd, user, "T1543.001"));
      }
    }
  }

  function collectMacLoginItems(out) {
    const text = safeExec(
      `osascript -e 'tell application "System Events" to get the name of every login item'`,
      "login-items",
    );
    if (!text) return;
    for (const name of text.split(",").map((s) => s.trim()).filter(Boolean)) {
      out.push(makeRecord("login-item", `login-item|${name}`, null, name, null, "T1547.015"));
    }
  }

  // During pollAsync, commands are answered from a cache filled asynchronously;
  // a command not yet in it is recorded and answered "" for this pass.
  let execCache = null;
  function safeExec(cmd, name) {
    if (execCache) {
      if (execCache.done.has(cmd)) return execCache.done.get(cmd);
      execCache.missing.add(cmd);
      return "";
    }
    try { return String(deps.exec(cmd, execTimeoutMs) || ""); }
    catch (e) { warnOnce(name, e); return ""; }
  }

  // ── Enumeration dispatch ──────────────────────────────────────────────────
  /**
   * Enumerate every persistence surface applicable to this platform into a flat
   * list of normalized autorun records. Never throws: each collector is wrapped;
   * a failure warns once and yields nothing. The list is capped at maxRecords.
   */
  function enumerate() {
    const out = [];
    const run = (name, fn) => { try { fn(out); } catch (e) { warnOnce(name, e); } };
    if (platform === "linux") {
      run("cron", collectLinuxCron);
      run("systemd", collectLinuxSystemd);
      run("rc-local", collectLinuxRcLocal);
      run("profiles", collectLinuxProfiles);
    } else if (platform === "win32") {
      run("run-keys", collectWindowsRunKeys);
      run("startup", collectWindowsStartup);
      run("schtasks", collectWindowsSchtasks);
      run("services", collectWindowsServices);
      run("winlogon", collectWindowsWinlogon);
      run("wmi-subscription", collectWindowsWmiSubscriptions);
    } else if (platform === "darwin") {
      run("launch", collectMacLaunch);
      run("login-items", collectMacLoginItems);
    }
    // De-dupe by id (a unit can be present in two dirs) — first-seen wins — and
    // cap the total so a pathological host can't blow up the baseline.
    const seen = new Set();
    const deduped = [];
    for (const r of out) {
      if (!r || !r.id || seen.has(r.id)) continue;
      seen.add(r.id);
      deduped.push(r);
      if (deduped.length >= maxRecords) break;
    }
    return deduped;
  }

  // ── Event emit + pre-detect feed ──────────────────────────────────────────
  function emitChange(rec) {
    if (!rateAllows()) { dropped++; maybeEmitDropSummary(); return; }
    const changeType = rec.changeType;
    const level = changeType === "removed" ? "info" : "warning";
    const verb = changeType === "added" ? "new" : changeType;
    const metadata = {
      surface: rec.surface,
      id: rec.id,
      path: rec.path,
      command: rec.command,
      user: rec.user,
      techniqueId: rec.techniqueId,
      techniqueName: rec.techniqueName,
      changeType,
      mitre: { techniqueId: rec.techniqueId, techniqueName: rec.techniqueName },
    };
    if (rec.previousCommand !== undefined) metadata.previousCommand = rec.previousCommand;
    try {
      emitRaw({
        message: `Persistence ${verb} autorun [${rec.techniqueId} ${rec.techniqueName}]: ${rec.surface} ${baseName(rec.path) || rec.id} — ${rec.command || "(empty)"}`,
        source: "persistence",
        level,
        category: "persistence",
        timestamp: new Date(now()).toISOString(),
        metadata,
      });
    } catch (e) { warnOnce("emit", e); }
    // Feed the offending autorun through pre-detection (added/changed only — a
    // removed entry has no live command to rule-match). Same as credguard.
    if (changeType === "removed") return;
    let detections;
    try {
      detections = evalProcess({
        pid: null,
        cmd: rec.command || "",
        user: rec.user || undefined,
        exe: rec.path || undefined,
        surface: rec.surface,
        techniqueId: rec.techniqueId,
      }) || [];
    } catch (e) { warnOnce("predetect", e); detections = []; }
    for (const ev of detections) {
      try { emitRaw(ev); } catch (e) { warnOnce("emit-detection", e); }
    }
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────────
  /** Arm the module. Persistence is always poll-driven; returns "persist-poll". */
  function start() {
    started = true;
    source = "persist-poll";
    return source;
  }

  /**
   * One enumeration + diff cycle. The first call seeds the baseline SILENTLY
   * (logs the count, emits nothing) exactly like a FIM baseline; later calls emit
   * added/changed (warning) and removed (info) events. Never throws out.
   */
  function poll() {
    try {
      let records;
      try { records = enumerate(); } catch (e) { warnOnce("enumerate", e); return; }
      applyRecords(records);
    } catch (e) {
      warnOnce("poll", e);
    }
  }

  /**
   * The same cycle without blocking the caller's event loop. poll() runs every
   * reg/schtasks/service/WMI query with execSync, one after another: on a
   * Windows host that is ~20 s, every persistPollSecs, during which the agent
   * cannot send — the Windows runner delivered ~5 events/s with 21.7 s loop
   * stalls. Here the collectors run unchanged against a cache: a pass records
   * the commands it needs, they run asynchronously, and the next pass reads
   * their output — until a pass asks for nothing new (a later query can depend
   * on an earlier result). An injected exec (tests) keeps the synchronous path.
   */
  let asyncInFlight = false;
  async function pollAsync() {
    if (options.exec && typeof options.execAsync !== "function") { poll(); return; }
    const runAsync = typeof options.execAsync === "function" ? options.execAsync : execAsync;
    if (asyncInFlight) return;            // a slow host: never overlap cycles
    asyncInFlight = true;
    try {
      const done = new Map();
      for (let pass = 0; pass < ASYNC_MAX_PASSES; pass++) {
        const missing = new Set();
        execCache = { done, missing };
        let records;
        try { records = enumerate(); } catch (e) { warnOnce("enumerate", e); return; } finally { execCache = null; }
        if (missing.size === 0) { applyRecords(records); return; }
        for (const cmd of missing) done.set(cmd, String((await runAsync(cmd, execTimeoutMs)) || ""));
      }
      warnOnce("async-passes", new Error(`persistence enumeration still asked for new commands after ${ASYNC_MAX_PASSES} passes; this cycle is skipped`));
    } catch (e) {
      warnOnce("poll-async", e);
    } finally {
      asyncInFlight = false;
    }
  }

  function applyRecords(records) {
    try {
      if (!Array.isArray(records)) records = [];
      if (baseline === null) {
        baseline = new Map(records.map((r) => [r.id, r]));
        log(`baseline established: ${baseline.size} autorun entr${baseline.size === 1 ? "y" : "ies"} across persistence surfaces`);
        return;
      }
      const prev = Array.from(baseline.values());
      const { added, changed, removed } = diffAutoruns(prev, records);
      for (const r of added) emitChange(r);
      for (const r of changed) emitChange(r);
      for (const r of removed) emitChange(r);
      baseline = new Map(records.map((r) => [r.id, r]));
      maybeEmitDropSummary();
    } catch (e) {
      warnOnce("poll", e);
    }
  }

  /** Persistence is always agent-driven on a managed interval. */
  function isPollDriven() { return true; }

  /** Stop the module. No timers/rules are owned, so this only clears state. */
  function stop() {
    started = false;
    baseline = null;
  }

  return {
    start,
    stop,
    poll,
    pollAsync,
    isPollDriven,
    getSource: () => source,
    isStarted: () => started,
    pollSecs: () => pollSecs,
    baselineSize: () => (baseline ? baseline.size : 0),
    // Test / introspection hooks
    enumerate,
  };
}

/** One command, asynchronously, with poll()'s options; stdout even on a non-zero exit, "" on failure. */
function execAsync(cmd, timeoutMs) {
  return new Promise((resolve) => {
    try {
      execCb(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, windowsHide: true }, (err, stdout) => {
        resolve(typeof stdout === "string" ? stdout : "");
      });
    } catch { resolve(""); }
  });
}
const ASYNC_MAX_PASSES = 6;

module.exports = {
  createPersist,
  TECHNIQUES,
  DEFAULT_MAX_EVENTS_PER_SEC,
  // Pure helpers exported for unit tests
  parseCrontab,
  parseSystemdUnit,
  parseSystemdEnvironment,
  parseWmiSubscriptions,
  WMI_SUBSCRIPTION_PS,
  parseRegValues,
  parseSchtasksCsv,
  parseCsvLine,
  parsePlistProgram,
  diffAutoruns,
  techniqueFamily,
  baseName,
  makeRecord,
};

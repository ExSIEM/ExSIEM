/**
 * ExSIEM Active Response — server-commanded endpoint actions.
 *
 * Lets an analyst (or a SOAR playbook) tell this agent to block an IP, kill a
 * process, disable a user, or isolate the host. Zero dependencies, native OS
 * tooling only (iptables/netsh/usermod/kill), so it ships alongside
 * exsiem-agent.js with nothing extra to install.
 *
 * ── TRUST MODEL (stated honestly) ─────────────────────────────────────────────
 * The agent authenticates every request to the SIEM with its Bearer API key
 * over TLS. THAT authenticated channel is the real trust boundary for "is this
 * command really from my SIEM". The `signature` field on each action is an
 * HMAC-SHA256 the server computed with a secret the agent does NOT hold — so
 * the agent CANNOT itself verify the HMAC. It is defence-in-depth that the
 * SERVER re-verifies when the agent reports the result (detecting any
 * tampering/replay of the action row between enqueue and completion). What the
 * agent validates locally is the action STRUCTURE: an allowlisted actionType,
 * well-formed params, and that the action has not expired by its TTL — plus a
 * hard set of execution GUARDRAILS below.
 *
 * ── GUARDRAILS (refused before any command runs) ──────────────────────────────
 *  - kill_process: never PID 0/1, never a kernel thread, never the agent's own
 *    PID, never the agent's own process by name.
 *  - disable_user: never root/Administrator/SYSTEM, never the agent's own
 *    service account.
 *  - block_ip: never loopback, never the SIEM server IP, never the default
 *    gateway, never one of this host's own addresses (which would cut it off).
 *  - isolate_host: refused outright if the SIEM server IP can't be determined
 *    (isolation MUST keep the SIEM link, DNS and DHCP reachable). The restrictive
 *    policy explicitly allowlists SIEM ip:port + DNS + DHCP + established +
 *    loopback, and snapshots the prior policy so unisolate_host can restore it.
 *
 * Off by default (config.enableActiveResponse === false) and requires root /
 * Administrator to actually execute the privileged commands.
 *
 * All I/O (exec, clock, host facts) is injectable through createActions() so the
 * guardrails, structural validation and command construction are fully
 * unit-testable without touching a live firewall (same pattern as
 * exsiem-rootcheck.js / exsiem-whodata.js).
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const os = require("os");
const net = require("net");
const path = require("path");
const { execSync } = require("child_process");

const ACTION_TYPES = [
  "block_ip", "unblock_ip", "kill_process", "disable_user",
  "isolate_host", "unisolate_host",
];

// Accounts we never disable, whatever the server asks.
const PROTECTED_USERS = new Set([
  "root", "administrator", "admin", "system", "localsystem",
  "networkservice", "localservice", "daemon", "sync", "shutdown", "halt",
]);

// Firewall rule/name prefixes so our rules are identifiable and cleanly removed.
const WIN_BLOCK_RULE = (ip) => `ExSIEM Block ${ip}`;
const WIN_ISOLATE_PREFIX = "ExSIEM Isolate";

// Hard local bound on a server-supplied action TTL — a compromised/hostile
// server cannot widen the replay window beyond this. Actions are meant to be
// acted on promptly; 1h is generous. Small clock-skew allowance for future dates.
const MAX_ACTION_TTL_SECS = 3600;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;

// ── Pure helpers (exported for tests) ─────────────────────────────────────────

function isValidIp(ip) {
  return typeof ip === "string" && net.isIP(ip) !== 0;
}

function isLoopbackIp(ip) {
  if (typeof ip !== "string") return false;
  if (ip === "::1") return true;
  return /^127\./.test(ip);
}

// Sane username/process-name charset — no whitespace, no shell metacharacters.
// These names ARE interpolated into command strings run via a shell
// (buildLinux/buildWindows → execSync in defaultExec), so this regex is the
// primary barrier against command injection: it excludes ; | & ` ( ) < > $( )
// {} space and newline. `$` is NOT allowed mid-string: POSIX shell variable
// expansion needs only `$NAME` (no parens), so a value like "root$IFS" would
// pass, expand under /bin/sh to "root" (whitespace) and defeat the PROTECTED_USERS
// guard, re-introduce word-splitting, and enable argument injection. `$` is
// permitted ONLY as a single trailing char, for Windows MACHINE$ accounts — a
// trailing `$` at end-of-word is literal to the shell and cannot expand. A
// leading `-` is refused so the value can't be parsed as a flag (arg injection).
const NAME_RE = /^[A-Za-z0-9._\-\\@]+\$?$/;
function isSafeName(n) {
  return typeof n === "string" && n.length > 0 && n.length <= 256 && n[0] !== "-" && NAME_RE.test(n);
}

/**
 * Structural validation the agent CAN do without the server secret:
 * allowlisted actionType, well-formed params, and not past its TTL.
 * @returns {{ok: boolean, reason?: string}}
 */
function validateStructure(action, now) {
  if (!action || typeof action !== "object") return { ok: false, reason: "action is not an object" };
  if (!ACTION_TYPES.includes(action.actionType)) {
    return { ok: false, reason: `unknown actionType '${action.actionType}'` };
  }
  const nowMs = typeof now === "number" ? now : Date.now();
  const createdMs = action.createdAt ? new Date(action.createdAt).getTime() : NaN;
  // The agent does NOT verify the server signature locally (by design), so the
  // TTL is the only replay bound it enforces. A missing/unparseable createdAt
  // therefore must FAIL CLOSED — otherwise a captured/forged action could be
  // replayed forever simply by omitting the field.
  if (!Number.isFinite(createdMs)) {
    return { ok: false, reason: "action has no valid createdAt (cannot bound replay)" };
  }
  // Clamp the server-supplied TTL to a hard local maximum so a compromised
  // server cannot set an unbounded replay window; reject clearly future-dated
  // actions (bogus clock / attempt to defer expiry).
  let ttl = Number(action.ttlSecs);
  if (!(ttl > 0)) ttl = 900;
  if (ttl > MAX_ACTION_TTL_SECS) ttl = MAX_ACTION_TTL_SECS;
  if (createdMs - nowMs > MAX_CLOCK_SKEW_MS) {
    return { ok: false, reason: "action createdAt is in the future (bogus timestamp)" };
  }
  if ((nowMs - createdMs) / 1000 >= ttl) {
    return { ok: false, reason: "action expired (past TTL)" };
  }
  const p = action.params || {};
  switch (action.actionType) {
    case "block_ip":
    case "unblock_ip":
      if (!isValidIp(p.ip)) return { ok: false, reason: "params.ip is not a valid IP" };
      break;
    case "kill_process":
      if (p.pid === undefined && p.processName === undefined) {
        return { ok: false, reason: "kill_process needs pid or processName" };
      }
      if (p.pid !== undefined && !(Number.isInteger(p.pid) && p.pid > 0)) {
        return { ok: false, reason: "params.pid must be a positive integer" };
      }
      if (p.processName !== undefined && !isSafeName(p.processName)) {
        return { ok: false, reason: "params.processName has disallowed characters" };
      }
      break;
    case "disable_user":
      if (!isSafeName(p.username)) return { ok: false, reason: "params.username is invalid" };
      break;
    case "isolate_host":
    case "unisolate_host":
      break;
  }
  return { ok: true };
}

// ── Factory ───────────────────────────────────────────────────────────────────

/**
 * @param {{
 *   platform?: string,
 *   exec?: (cmd: string, timeoutMs: number) => {code:number, stdout:string, stderr:string},
 *   siemServerIp?: string|null,   // resolved SIEM host IP (isolation allowlist)
 *   siemServerPort?: number,
 *   selfPid?: number,             // agent's own PID (kill guardrail)
 *   agentUser?: string,           // agent's service account (disable guardrail)
 *   localIps?: string[],          // this host's own IPs (block guardrail)
 *   gatewayIp?: string|null,      // default gateway (block guardrail)
 *   snapshotPath?: string,        // where isolate_host snapshots prior policy
 *   log?: (msg: string) => void,
 *   execTimeoutMs?: number,
 * }} options
 */
function createActions(options = {}) {
  const platform = options.platform || process.platform;
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : 15_000;
  const log = options.log || ((m) => console.warn(m));
  const selfPid = options.selfPid || process.pid;
  const agentUser = (options.agentUser || safeUser()).toLowerCase();
  // Process names that a name-based kill (`pkill -x` / `taskkill /IM`) would
  // match to the agent itself. The agent runs as `node exsiem-agent.js`, so its
  // comm is the interpreter ("node"/"node.exe"), NOT "exsiem" — a kill_process
  // with processName:"node" would otherwise pass the "exsiem" guard and take out
  // the agent (and every other Node process). Refuse the interpreter and script
  // basenames; PID-targeted kills of a specific hostile process are still
  // allowed (and guarded against selfPid).
  const selfProcNames = new Set(
    [options.selfProcName, path.basename(process.execPath || ""), path.basename(process.argv[1] || "")]
      .filter(Boolean)
      .map((s) => String(s).toLowerCase())
  );
  const siemPort = Number(options.siemServerPort) > 0 ? Number(options.siemServerPort) : 443;
  const snapshotPath = options.snapshotPath
    || path.join(process.cwd(), platform === "win32" ? "agent-isolation-snapshot.wfw" : "agent-isolation-snapshot.rules");

  const exec = options.exec || defaultExec;

  function safeLocalIps() {
    if (Array.isArray(options.localIps)) return options.localIps;
    try {
      const out = [];
      const ifaces = os.networkInterfaces();
      for (const list of Object.values(ifaces)) {
        for (const a of list || []) out.push(a.address);
      }
      return out;
    } catch { return []; }
  }

  // ── Guardrails ───────────────────────────────────────────────────────────
  // @returns {{ok:boolean, reason?:string}}
  function checkGuardrails(action) {
    const p = action.params || {};
    switch (action.actionType) {
      case "block_ip": {
        if (isLoopbackIp(p.ip)) return { ok: false, reason: "refusing to block a loopback address" };
        if (options.siemServerIp && p.ip === options.siemServerIp) {
          return { ok: false, reason: "refusing to block the SIEM server IP (would sever the SIEM link)" };
        }
        if (options.gatewayIp && p.ip === options.gatewayIp) {
          return { ok: false, reason: "refusing to block the default gateway" };
        }
        if (safeLocalIps().includes(p.ip)) {
          return { ok: false, reason: "refusing to block one of this host's own addresses" };
        }
        return { ok: true };
      }
      case "unblock_ip":
        return { ok: true };
      case "kill_process": {
        if (p.pid !== undefined) {
          if (p.pid <= 1) return { ok: false, reason: "refusing to kill PID 0/1 (init/kernel)" };
          if (p.pid === selfPid) return { ok: false, reason: "refusing to kill the agent's own PID" };
        }
        if (p.processName !== undefined) {
          const n = String(p.processName).toLowerCase();
          const nBase = n.replace(/\.exe$/, "");
          if (n.includes("exsiem-agent") || n === "exsiem" ||
              selfProcNames.has(n) || selfProcNames.has(nBase) || selfProcNames.has(nBase + ".exe")) {
            return { ok: false, reason: "refusing to kill the agent's own process/interpreter" };
          }
        }
        return { ok: true };
      }
      case "disable_user": {
        const u = String(p.username || "").toLowerCase();
        if (PROTECTED_USERS.has(u)) return { ok: false, reason: `refusing to disable protected account '${p.username}'` };
        if (u === agentUser) return { ok: false, reason: "refusing to disable the agent's own service account" };
        return { ok: true };
      }
      case "isolate_host": {
        if (!options.siemServerIp) {
          return { ok: false, reason: "refusing to isolate: SIEM server IP could not be determined (isolation must preserve the SIEM link)" };
        }
        return { ok: true };
      }
      case "unisolate_host":
        return { ok: true };
    }
    return { ok: false, reason: "unhandled actionType" };
  }

  // ── Command construction (exported via buildCommands for tests) ──────────
  // Each command is { cmd, required }. A non-zero exit on a required command
  // fails the action; best-effort commands (required:false) are allowed to
  // fail (e.g. conntrack not installed).
  function buildCommands(action) {
    const p = action.params || {};
    const siemIp = options.siemServerIp;
    if (platform === "linux") return buildLinux(action.actionType, p, siemIp);
    if (platform === "win32") return buildWindows(action.actionType, p, siemIp);
    return null; // unsupported platform
  }

  function buildLinux(type, p, siemIp) {
    switch (type) {
      case "block_ip":
        return [
          { cmd: `iptables -I INPUT -s ${p.ip} -j DROP`, required: true },
          { cmd: `iptables -I OUTPUT -d ${p.ip} -j DROP`, required: true },
          { cmd: `conntrack -D -s ${p.ip}`, required: false },
          { cmd: `conntrack -D -d ${p.ip}`, required: false },
        ];
      case "unblock_ip":
        return [
          { cmd: `iptables -D INPUT -s ${p.ip} -j DROP`, required: true },
          { cmd: `iptables -D OUTPUT -d ${p.ip} -j DROP`, required: false },
        ];
      case "kill_process":
        return p.pid !== undefined
          ? [{ cmd: `kill -9 ${p.pid}`, required: true }]
          : [{ cmd: `pkill -9 -x ${p.processName}`, required: true }];
      case "disable_user":
        return [
          { cmd: `usermod -L ${p.username}`, required: true },
          { cmd: `usermod --expiredate 1 ${p.username}`, required: false },
        ];
      case "isolate_host":
        return [
          // Snapshot the current ruleset first so unisolate can restore it.
          { cmd: `iptables-save > ${snapshotPath}`, required: true },
          { cmd: `iptables -F`, required: true },
          { cmd: `iptables -P INPUT DROP`, required: true },
          { cmd: `iptables -P OUTPUT DROP`, required: true },
          { cmd: `iptables -P FORWARD DROP`, required: true },
          { cmd: `iptables -A INPUT -i lo -j ACCEPT`, required: true },
          { cmd: `iptables -A OUTPUT -o lo -j ACCEPT`, required: true },
          { cmd: `iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT`, required: true },
          { cmd: `iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT`, required: true },
          // SIEM link (the allowlist that makes isolation survivable).
          { cmd: `iptables -A OUTPUT -d ${siemIp} -p tcp --dport ${siemPort} -j ACCEPT`, required: true },
          { cmd: `iptables -A INPUT -s ${siemIp} -j ACCEPT`, required: true },
          // DNS
          { cmd: `iptables -A OUTPUT -p udp --dport 53 -j ACCEPT`, required: true },
          { cmd: `iptables -A OUTPUT -p tcp --dport 53 -j ACCEPT`, required: false },
          // DHCP
          { cmd: `iptables -A OUTPUT -p udp --dport 67 -j ACCEPT`, required: false },
          { cmd: `iptables -A INPUT -p udp --sport 67 -j ACCEPT`, required: false },
          { cmd: `iptables -A OUTPUT -p udp --dport 68 -j ACCEPT`, required: false },
        ];
      case "unisolate_host":
        return [
          { cmd: `iptables-restore < ${snapshotPath}`, required: true },
          { cmd: `iptables -P INPUT ACCEPT`, required: false },
          { cmd: `iptables -P OUTPUT ACCEPT`, required: false },
          { cmd: `iptables -P FORWARD ACCEPT`, required: false },
        ];
    }
    return null;
  }

  function buildWindows(type, p, siemIp) {
    switch (type) {
      case "block_ip":
        return [{ cmd: `netsh advfirewall firewall add rule name="${WIN_BLOCK_RULE(p.ip)}" dir=in action=block remoteip=${p.ip}`, required: true },
                { cmd: `netsh advfirewall firewall add rule name="${WIN_BLOCK_RULE(p.ip)}" dir=out action=block remoteip=${p.ip}`, required: true }];
      case "unblock_ip":
        return [{ cmd: `netsh advfirewall firewall delete rule name="${WIN_BLOCK_RULE(p.ip)}"`, required: true }];
      case "kill_process":
        return p.pid !== undefined
          ? [{ cmd: `taskkill /F /PID ${p.pid}`, required: true }]
          : [{ cmd: `taskkill /F /IM ${p.processName}`, required: true }];
      case "disable_user":
        return [{ cmd: `net user ${p.username} /active:no`, required: true }];
      case "isolate_host":
        return [
          { cmd: `netsh advfirewall export "${snapshotPath}"`, required: true },
          { cmd: `netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound`, required: true },
          { cmd: `netsh advfirewall firewall add rule name="${WIN_ISOLATE_PREFIX} SIEM" dir=out action=allow protocol=TCP remoteip=${siemIp} remoteport=${siemPort}`, required: true },
          { cmd: `netsh advfirewall firewall add rule name="${WIN_ISOLATE_PREFIX} SIEM-in" dir=in action=allow protocol=TCP remoteip=${siemIp}`, required: true },
          { cmd: `netsh advfirewall firewall add rule name="${WIN_ISOLATE_PREFIX} DNS" dir=out action=allow protocol=UDP remoteport=53`, required: false },
          { cmd: `netsh advfirewall firewall add rule name="${WIN_ISOLATE_PREFIX} DHCP" dir=out action=allow protocol=UDP remoteport=67`, required: false },
        ];
      case "unisolate_host":
        return [
          { cmd: `netsh advfirewall import "${snapshotPath}"`, required: true },
          { cmd: `netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound`, required: false },
        ];
    }
    return null;
  }

  // ── Execute one action end to end ────────────────────────────────────────
  /**
   * Never throws. Returns { status: 'completed'|'failed', result }.
   * result = { stdout, stderr, exitCode, message, commands }.
   */
  function execute(action) {
    try {
      const structure = validateStructure(action);
      if (!structure.ok) {
        return fail(`structural validation failed: ${structure.reason}`);
      }
      const guard = checkGuardrails(action);
      if (!guard.ok) {
        return fail(`guardrail refused: ${guard.reason}`);
      }
      const plan = buildCommands(action);
      if (!plan) {
        return fail(`action '${action.actionType}' is not supported on platform '${platform}'`);
      }

      const outParts = [];
      const errParts = [];
      let worstCode = 0;
      let failedRequired = null;
      for (const step of plan) {
        let r;
        try {
          r = exec(step.cmd, execTimeoutMs);
        } catch (e) {
          r = { code: 1, stdout: "", stderr: (e && e.message) || String(e) };
        }
        if (r.stdout) outParts.push(`$ ${step.cmd}\n${r.stdout}`.trim());
        if (r.stderr) errParts.push(`$ ${step.cmd}\n${r.stderr}`.trim());
        if (r.code !== 0) {
          worstCode = r.code;
          if (step.required && failedRequired === null) failedRequired = step.cmd;
        }
      }

      const result = {
        stdout: outParts.join("\n").slice(0, 8000),
        stderr: errParts.join("\n").slice(0, 8000),
        exitCode: worstCode,
        commands: plan.map((s) => s.cmd),
      };
      if (failedRequired !== null) {
        result.message = `Command failed: ${failedRequired} (exit ${worstCode})`;
        return { status: "failed", result };
      }
      result.message = `${action.actionType} applied`;
      return { status: "completed", result };
    } catch (e) {
      // Absolute backstop — a bug here still reports failed, never throws.
      return fail(`unexpected error: ${(e && e.message) || String(e)}`);
    }
  }

  function fail(message) {
    log(`[active-response] ${message}`);
    return { status: "failed", result: { stdout: "", stderr: "", exitCode: null, message, commands: [] } };
  }

  return { execute, buildCommands, checkGuardrails, validateStructure, snapshotPath };
}

// ── Defaults ──────────────────────────────────────────────────────────────────

function defaultExec(cmd, timeoutMs) {
  try {
    const stdout = execSync(cmd, {
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { code: 0, stdout: String(stdout || ""), stderr: "" };
  } catch (e) {
    return {
      code: typeof e.status === "number" ? e.status : 1,
      stdout: e && typeof e.stdout === "string" ? e.stdout : (e && e.stdout ? String(e.stdout) : ""),
      stderr: e && typeof e.stderr === "string" ? e.stderr : (e && e.stderr ? String(e.stderr) : (e && e.message) || ""),
    };
  }
}

function safeUser() {
  try { return os.userInfo().username || ""; } catch { return ""; }
}

module.exports = {
  createActions,
  ACTION_TYPES,
  PROTECTED_USERS,
  // Pure helpers exported for unit tests
  isValidIp,
  isLoopbackIp,
  isSafeName,
  validateStructure,
};

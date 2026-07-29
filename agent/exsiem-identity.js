/**
 * ExSIEM identity / local-account & logon-activity monitor (MITRE Persistence,
 * Privilege Escalation, Defense Evasion via Valid Accounts — TA0003 / TA0004 /
 * TA0005).
 *
 * Attackers rarely stop at a single implant: they create a local account, add
 * themselves to a privileged group, drop an SSH key, hand out a NOPASSWD sudo
 * grant, or flip an existing service account's UID to 0 — so they still have a
 * way in after the loud tooling is cleaned up. Each of those surfaces is visible
 * to FIM as "a file changed", but nothing tied them together into ONE cross-OS
 * "an account / privilege just changed" stream. This module enumerates the
 * identity surfaces per platform every poll, baselines them on the first cycle
 * (silently, like a FIM baseline), and from then on emits an event for every
 * account/key/grant that was ADDED or CHANGED — and a low-noise info event when
 * one is REMOVED (an attacker tidying up is also signal). Every entry is
 * normalized to { surface, id, subject, detail, user, techniqueId,
 * techniqueName, changeType } and mapped to a MITRE ATT&CK (sub-)technique.
 *
 * Surfaces per platform (each collector is best-effort and independently
 * wrapped — a broken/absent surface warns once and yields nothing):
 *   Linux:
 *     • local users — /etc/passwd diff: a new account (T1136.001), a removed
 *       account, a UID flipped to 0 (privilege escalation to root, flagged
 *       high, T1078.003), or a login shell changed from nologin to a real
 *       shell (a dormant service account made interactive, T1078.003).
 *     • local groups — /etc/group diff: a new member of a privileged group
 *       (root/sudo/wheel/docker/adm) → T1098; docker membership is root-
 *       equivalent and noted as such.
 *     • sudoers — /etc/sudoers + /etc/sudoers.d/*: a new NOPASSWD grant or a
 *       new user/group with sudo → T1548.003 (NOPASSWD flagged high).
 *     • SSH authorized_keys — per real user's ~/.ssh/authorized_keys: a NEW key
 *       is a classic persistence / lateral-movement vector → T1098.004. Only a
 *       short SHA256 fingerprint id (never the key blob) rides the event.
 *   Windows (via exec of net/PowerShell + a wevtutil Security-log poll,
 *   best-effort):
 *     • local users — `net user` diff: added/removed account (T1136.001).
 *     • Administrators membership — `net localgroup administrators` diff → T1098
 *       (new member flagged high).
 *     • Security event log — 4720 user created (T1136.001), 4722 enabled
 *       (T1136.001), 4724 password reset (T1098), 4728/4732 added to a
 *       security-enabled group (T1098; Administrators flagged high), 4672
 *       special privileges assigned to a new logon (admin logon, T1078).
 *   macOS (best-effort):
 *     • local users — `dscl . -list /Users` diff for added accounts (T1136.001).
 *     • admin membership — `dscl . -read /Groups/admin` diff → T1098 (high).
 *
 * Poll-driven only (isPollDriven() === true): the agent drives poll() on a
 * managed interval, exactly like exsiem-persist.js / exsiem-container.js. It is
 * READ-ONLY — it only enumerates; it never creates, modifies, enables or deletes
 * an account, key, group or sudoers entry. Emits are rate-limited with a periodic
 * dropped-count summary (same approach as persist/credguard) and the offending
 * record is fed through the injected pre-detection evalProcess so cmdline/subject
 * rules can also fire. OFF BY DEFAULT.
 *
 * Zero dependencies (Node core only). All impurity (exec, fs reads, clock, emit,
 * pre-detect) is injectable via createIdentity() so the enumeration / parse /
 * diff logic is fully unit-testable without a live OS — same testability pattern
 * as exsiem-persist.js / exsiem-credguard.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const crypto = require("crypto");
const { execSync } = require("child_process");

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_EXEC_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_RECORDS = 4096;      // identity records enumerated per cycle
const DEFAULT_MAX_EVENTS_PER_SEC = 20; // emit cap; excess is summarized
const RATE_SUMMARY_MIN_INTERVAL_MS = 10_000;
const MAX_DETAIL_LEN = 1024;           // per-record detail field cap
const MAX_HOME_DIRS = 512;             // per-user surface enumeration cap
const MAX_WIN_EVENTS_PER_POLL = 40;    // wevtutil /c: cap per channel query
const MAX_SAFE_READ_BYTES = 4 * 1024 * 1024; // cap on any single attacker-influenced file

/**
 * Hardened replacement for fs.readFileSync on paths an unprivileged user controls.
 *
 * This module runs as ROOT and reads ~/.ssh/authorized_keys out of user-owned home
 * directories. A plain fs.readFileSync there is two local attacks:
 *
 *  1. DoS / EDR blackout — `mkfifo ~/.ssh/authorized_keys`. open(2) on a FIFO with no
 *     writer blocks FOREVER and readFileSync never returns, so the caller's try/catch
 *     never runs. The poll is driven synchronously on the agent's single event loop, so
 *     one mkfifo froze the entire root agent (no heartbeat, no log shipping, no other
 *     collectors, no kill-switch) while the process still looked alive. O_NONBLOCK makes
 *     such an open return immediately and the S_ISREG check refuses the FIFO.
 *  2. Root-privileged arbitrary read — `ln -sf /etc/shadow ~/.ssh/authorized_keys`. Root
 *     followed the symlink and the contents were parsed and emitted into the log stream.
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

// Privileged Linux groups whose membership grants elevated (often root-
// equivalent) access. `docker` and `adm` are less obvious but still dangerous:
// docker-group members can mount the host fs as root; adm reads sensitive logs.
const PRIV_GROUPS = ["root", "sudo", "wheel", "docker", "adm"];

// Membership of these groups (Linux + the Windows/macOS admin groups) is
// root/administrator-equivalent, so a NEW member is emitted at level:'error'.
const HIGH_GROUPS = new Set(["root", "sudo", "wheel", "docker", "administrators", "admin"]);

// Login shells that mean "no interactive login" — a change AWAY from one of
// these (to a real shell) is how a dormant service account is made usable.
const NOLOGIN_SHELL_RE = /(nologin|false|\/bin\/true|\/bin\/sync|\/dev\/null)\s*$/i;

// MITRE ATT&CK technique names for every (sub-)technique this module surfaces.
const TECHNIQUES = {
  "T1136.001": "Create Account: Local Account",
  "T1078": "Valid Accounts",
  "T1078.003": "Valid Accounts: Local Accounts",
  "T1098": "Account Manipulation",
  "T1098.004": "Account Manipulation: SSH Authorized Keys",
  "T1548.003": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
};

/** Technique family from a (sub-)technique id ("T1078.003" → "T1078"). */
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

/** Clamp a detail string to MAX_DETAIL_LEN, collapsing whitespace. */
function clampDetail(s) {
  const t = String(s == null ? "" : s).replace(/\s+/g, " ").trim();
  return t.length > MAX_DETAIL_LEN ? t.slice(0, MAX_DETAIL_LEN) : t;
}

/** True when a login shell denies interactive access (nologin/false/…). */
function isNologinShell(shell) {
  const s = String(shell == null ? "" : shell).trim();
  if (!s) return true;               // empty shell field == no login
  return NOLOGIN_SHELL_RE.test(s);
}

/**
 * Derive a short, stable SSH key fingerprint from the base64 key BLOB — the
 * OpenSSH-style SHA256 of the decoded key. We NEVER put the raw key material in
 * an event; this id is enough to correlate "the same key appeared/disappeared"
 * without leaking the secret. Never throws.
 */
function sshFingerprint(blob) {
  try {
    const raw = Buffer.from(String(blob || ""), "base64");
    if (!raw.length) return "SHA256:invalid";
    const h = crypto.createHash("sha256").update(raw).digest("base64").replace(/=+$/, "");
    return "SHA256:" + h;
  } catch {
    return "SHA256:invalid";
  }
}

/**
 * Build a normalized identity record. Missing string fields are nulled; the
 * technique name is resolved from the TECHNIQUES table (or the family label as a
 * fallback). `extra` merges surface-specific fields (uid, shell, nopasswd,
 * keyType, high, …) used by the diff/classify/level logic — they do NOT change
 * the normalized event shape.
 */
function makeRecord(surface, id, subject, detail, user, techniqueId, extra) {
  const rec = {
    surface: String(surface || ""),
    id: String(id || ""),
    subject: subject != null ? String(subject) : null,
    detail: detail != null ? clampDetail(detail) : null,
    user: user != null ? String(user) : null,
    techniqueId: String(techniqueId || ""),
    techniqueName: TECHNIQUES[techniqueId] || techniqueFamily(techniqueId),
  };
  if (extra && typeof extra === "object") Object.assign(rec, extra);
  return rec;
}

// ── Pure parsing helpers (exported for tests) ─────────────────────────────────

/**
 * Parse /etc/passwd text into [{ name, uid, gid, gecos, home, shell }]. Comment
 * and malformed lines are skipped. Never throws.
 */
function parsePasswd(text) {
  const users = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "");
    if (!line || line.startsWith("#")) continue;
    const parts = line.split(":");
    if (parts.length < 7 || !parts[0]) continue;
    const uid = parseInt(parts[2], 10);
    const gid = parseInt(parts[3], 10);
    users.push({
      name: parts[0],
      uid: Number.isFinite(uid) ? uid : null,
      gid: Number.isFinite(gid) ? gid : null,
      gecos: parts[4] || "",
      home: parts[5] || "",
      shell: parts[6] || "",
    });
  }
  return users;
}

/**
 * Parse /etc/group text into [{ name, gid, members: [] }]. Format is
 * name:passwd:gid:member,member,… Comment / malformed lines are skipped. The
 * primary-group members implied by /etc/passwd's gid are NOT included (this is
 * the supplementary-membership list only). Never throws.
 */
function parseGroup(text) {
  const groups = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "");
    if (!line || line.startsWith("#")) continue;
    const parts = line.split(":");
    if (parts.length < 3 || !parts[0]) continue;
    const gid = parseInt(parts[2], 10);
    const members = (parts[3] || "").split(",").map((m) => m.trim()).filter(Boolean);
    groups.push({ name: parts[0], gid: Number.isFinite(gid) ? gid : null, members });
  }
  return groups;
}

/**
 * Parse an authorized_keys file into [{ type, keyId, comment, options }]. Each
 * key line is: [options] <type> <base64-blob> [comment]. Comment (#…) and blank
 * lines are skipped. `keyId` is the SHA256 fingerprint (NOT the blob). A line
 * with no recognizable key type is skipped. Never throws.
 */
function parseAuthorizedKeys(text) {
  const KEY_TYPES = new Set([
    "ssh-rsa", "ssh-dss", "ssh-ed25519",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-ed25519-cert-v01@openssh.com", "ssh-rsa-cert-v01@openssh.com",
  ]);
  const keys = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "").trim();
    if (!line || line.startsWith("#")) continue;
    const tokens = line.split(/\s+/);
    let idx = -1;
    for (let i = 0; i < tokens.length; i++) {
      if (KEY_TYPES.has(tokens[i])) { idx = i; break; }
    }
    if (idx === -1 || idx + 1 >= tokens.length) continue; // no type / no blob
    const type = tokens[idx];
    const blob = tokens[idx + 1];
    const comment = tokens.slice(idx + 2).join(" ") || null;
    const options = idx > 0 ? tokens.slice(0, idx).join(" ") : null;
    keys.push({ type, keyId: sshFingerprint(blob), comment, options });
  }
  return keys;
}

/**
 * Parse sudoers text (a /etc/sudoers or /etc/sudoers.d/* file) into
 * [{ spec, nopasswd, rule }]. Comments, #include(dir) directives, blank lines,
 * `Defaults` lines and alias definitions (User_Alias/Cmnd_Alias/…) are skipped —
 * only actual privilege-grant lines (a principal followed by `host = commands`)
 * are returned. `spec` is the granted principal (a %group or a user/alias);
 * `nopasswd` is true when the rule carries a NOPASSWD tag. Never throws.
 */
function parseSudoers(text) {
  const grants = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "").trim();
    if (!line || line.startsWith("#")) continue;                 // comment / #include
    if (/^Defaults\b/.test(line)) continue;                      // not a grant
    if (/^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|Cmd_Alias)\b/.test(line)) continue;
    if (line.indexOf("=") === -1) continue;                      // not a spec line
    const spec = line.split(/\s+/)[0];
    if (!spec) continue;
    const nopasswd = /NOPASSWD\s*:/i.test(line);
    grants.push({ spec, nopasswd, rule: line });
  }
  return grants;
}

/**
 * Parse `net user` output into a list of local usernames. The grid layout lists
 * names across multiple columns between two dashed rules; header ("User accounts
 * for …") and footer ("The command completed …") lines are skipped. Never
 * throws.
 */
function parseNetUsers(text) {
  const names = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "");
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (/^-+$/.test(trimmed)) continue;                          // dashed rule
    if (/^User accounts for/i.test(trimmed)) continue;
    if (/The command completed/i.test(trimmed)) continue;
    for (const tok of trimmed.split(/\s{2,}|\t+/)) {
      const name = tok.trim();
      if (name) names.push(name);
    }
  }
  return names;
}

/**
 * Parse `net localgroup <group>` output into the member username list. Members
 * follow the "Members" header + a dashed rule, one per line, until the "command
 * completed" footer. Never throws.
 */
function parseNetLocalGroup(text) {
  const members = [];
  let inMembers = false;
  for (const raw of String(text || "").split("\n")) {
    const line = raw.replace(/\r$/, "");
    const trimmed = line.trim();
    if (/^-+$/.test(trimmed)) { inMembers = true; continue; }    // rule precedes members
    if (!inMembers) continue;
    if (!trimmed) continue;
    if (/The command completed/i.test(trimmed)) break;
    members.push(trimmed);
  }
  return members;
}

/**
 * Parse a wevtutil `/f:text` Security-event block into
 * { eventId, subjectUser, targetUser, groupName } or null. Multiple "Account
 * Name:" fields appear (Subject then Target); we take the first as the actor and
 * the last as the affected account. Never throws.
 */
function parseWinSecurityEvent(text) {
  const t = String(text || "");
  const idM = t.match(/Event\s*ID\s*[:>]?\s*(\d+)/i) || t.match(/\bEventID['">\s:=]+(\d+)/i);
  if (!idM) return null;
  const eventId = parseInt(idM[1], 10);
  if (!Number.isFinite(eventId)) return null;
  const accts = [];
  const re = /Account\s+Name\s*:\s*(.+)/gi;
  let m;
  while ((m = re.exec(t)) !== null) {
    const v = m[1].trim();
    if (v) accts.push(v);
  }
  const grpM = t.match(/Group\s+Name\s*:\s*(.+)/i);
  return {
    eventId,
    subjectUser: accts.length ? accts[0] : null,
    targetUser: accts.length ? accts[accts.length - 1] : null,
    groupName: grpM ? grpM[1].trim() : null,
  };
}

/**
 * Map a Windows Security event id to an identity classification, or null when
 * the id isn't one we surface. `groupName` escalates group-add to a high-signal
 * (error) finding when it names the Administrators group. Pure; exported for
 * tests. Returns { techniqueId, changeType, detail, high }.
 */
function classifyWinEvent(eventId, groupName) {
  const g = String(groupName || "").toLowerCase();
  const adminGroup = /administrators/.test(g);
  switch (Number(eventId)) {
    case 4720: return { techniqueId: "T1136.001", changeType: "added", detail: "Windows local account created", high: false };
    case 4722: return { techniqueId: "T1136.001", changeType: "enabled", detail: "Windows account enabled", high: false };
    case 4724: return { techniqueId: "T1098", changeType: "password-reset", detail: "Windows account password reset", high: false };
    case 4728: return { techniqueId: "T1098", changeType: "group-add", detail: `added to security-enabled global group${groupName ? ` '${groupName}'` : ""}`, high: adminGroup };
    case 4732: return { techniqueId: "T1098", changeType: "group-add", detail: `added to security-enabled local group${groupName ? ` '${groupName}'` : ""}`, high: adminGroup };
    case 4672: return { techniqueId: "T1078", changeType: "admin-logon", detail: "special privileges assigned to new logon (admin logon)", high: false };
    default: return null;
  }
}

/**
 * Diff two identity-record lists keyed by record.id. Returns
 * { added, changed, removed } where each element is the record carrying a
 * `changeType`. A record is CHANGED when the same id's `detail` differs; the
 * changed record additionally carries `previous` (the prior record) and
 * `previousDetail` so the caller can reclassify the change (e.g. UID→0). Pure;
 * the caller handles rate-limiting + event building. Never throws.
 */
function diffAccounts(prev, curr) {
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
    if (before.detail !== r.detail) {
      changed.push({ ...r, changeType: "changed", previous: before, previousDetail: before.detail });
    }
  }
  for (const [id, r] of prevMap) {
    if (!currMap.has(id)) removed.push({ ...r, changeType: "removed" });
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
function createIdentity(options = {}) {
  const platform = options.platform || process.platform;
  const pollSecs = options.pollSecs > 0 ? options.pollSecs : 300;
  const maxEventsPerSec = options.maxEventsPerSec > 0 ? options.maxEventsPerSec : DEFAULT_MAX_EVENTS_PER_SEC;
  const maxRecords = options.maxRecords > 0 ? options.maxRecords : DEFAULT_MAX_RECORDS;
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : DEFAULT_EXEC_TIMEOUT_MS;
  const homeRoot = options.homeRoot || "/home";
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((m) => console.warn("[identity] " + m));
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
        // A non-zero exit (missing tool / empty group) has no usable stdout; ""
        // degrades the collector honestly rather than throwing.
        return (e && typeof e.stdout === "string") ? e.stdout : "";
      }
    }),
    // Default reader is symlink-/FIFO-hardened (see safeReadTextSync): this module reads
    // ~/.ssh/authorized_keys out of user-owned home directories as root. An injected
    // reader (tests) is used as-is.
    readFileSync: options.readFileSync || ((p) => safeReadTextSync(p)),
    readdirSync: options.readdirSync || ((p) => fs.readdirSync(p)),
    existsSync: options.existsSync || ((p) => fs.existsSync(p)),
  };

  // ── State ──
  let source = null;
  let baseline = null;      // Map(id -> record) — null until the first poll seeds it
  let started = false;
  let lastWinEventTime = null; // ISO cursor for the wevtutil Security-log poll

  // Rate-limit state (same shape as persist/credguard).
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
  function safeExec(cmd, name) {
    try { return String(deps.exec(cmd, execTimeoutMs) || ""); }
    catch (e) { warnOnce(name, e); return ""; }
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
          message: `identity: rate limit exceeded — dropped ${n} change${n === 1 ? "" : "s"} (cap ${maxEventsPerSec}/s)`,
          source: "identity",
          level: "warning",
          category: "identity",
          timestamp: new Date(t).toISOString(),
          metadata: { droppedCount: n, capPerSec: maxEventsPerSec },
        });
      } catch (e) { warnOnce("drop-summary", e); }
    }
  }

  // ── Linux collectors ──────────────────────────────────────────────────────
  function collectLinuxUsers(out) {
    const text = readText("/etc/passwd");
    if (text == null) return;
    for (const u of parsePasswd(text)) {
      // detail carries the diff-relevant critical fields so a UID/shell edit to
      // an EXISTING account reads as "changed".
      const detail = `uid=${u.uid} gid=${u.gid} shell=${u.shell} home=${u.home}`;
      out.push(makeRecord("local-user", `local-user|${u.name}`, u.name, detail, u.name, "T1136.001", {
        uid: u.uid, shell: u.shell, home: u.home,
      }));
    }
  }

  function collectLinuxGroups(out) {
    const text = readText("/etc/group");
    if (text == null) return;
    const priv = new Set(PRIV_GROUPS);
    for (const g of parseGroup(text)) {
      if (!priv.has(g.name)) continue;
      const rootEquiv = g.name === "docker" || g.name === "root" || g.name === "sudo" || g.name === "wheel";
      for (const member of g.members) {
        const note = g.name === "docker" ? " (docker = root-equivalent)" : "";
        out.push(makeRecord("group-member", `group-member|${g.name}|${member}`, member,
          `member of privileged group '${g.name}'${note}`, member, "T1098", {
            group: g.name, high: HIGH_GROUPS.has(g.name), rootEquiv,
          }));
      }
    }
  }

  function collectLinuxSudoers(out) {
    const files = ["/etc/sudoers"];
    for (const name of listDir("/etc/sudoers.d")) {
      if (name === "README" || name.startsWith(".") || name.endsWith("~")) continue;
      files.push(joinPath("/etc/sudoers.d", name));
    }
    for (const path of files) {
      const text = readText(path);
      if (text == null) continue;
      parseSudoers(text).forEach((grant, i) => {
        out.push(makeRecord("sudoers", `sudoers|${path}|${grant.spec}|${i}`, grant.spec,
          `${grant.nopasswd ? "NOPASSWD " : ""}sudo grant: ${grant.rule}`, null, "T1548.003", {
            nopasswd: grant.nopasswd, high: grant.nopasswd, path,
          }));
      });
    }
  }

  function collectLinuxSshKeys(out) {
    const text = readText("/etc/passwd");
    if (text == null) return;
    const users = parsePasswd(text).slice(0, MAX_HOME_DIRS);
    for (const u of users) {
      if (!u.home || !u.home.startsWith("/")) continue;
      const path = joinPath(joinPath(u.home, ".ssh"), "authorized_keys");
      const body = readText(path);
      if (body == null) continue;
      for (const key of parseAuthorizedKeys(body)) {
        const detail = `${key.type} ${key.keyId}${key.comment ? ` (${key.comment})` : ""}${key.options ? " [restricted]" : ""}`;
        out.push(makeRecord("ssh-authorized-key", `ssh-authorized-key|${u.name}|${key.keyId}`, u.name,
          detail, u.name, "T1098.004", { keyType: key.type, keyId: key.keyId, path }));
      }
    }
  }

  // ── Windows collectors (baseline/diff surfaces) ─────────────────────────────
  function collectWindowsUsers(out) {
    const text = safeExec("net user", "net-user");
    if (!text) return;
    for (const name of parseNetUsers(text)) {
      out.push(makeRecord("win-local-user", `win-local-user|${name}`, name,
        "local Windows account", name, "T1136.001", {}));
    }
  }

  function collectWindowsAdmins(out) {
    const text = safeExec("net localgroup administrators", "net-localgroup-admins");
    if (!text) return;
    for (const member of parseNetLocalGroup(text)) {
      out.push(makeRecord("win-admin-member", `win-admin-member|${member}`, member,
        "member of the Administrators group", member, "T1098", { high: true, group: "Administrators" }));
    }
  }

  // ── macOS collectors ────────────────────────────────────────────────────────
  function collectMacUsers(out) {
    const text = safeExec("dscl . -list /Users", "dscl-list-users");
    if (!text) return;
    for (const raw of text.split("\n")) {
      const name = raw.trim();
      if (!name || name.startsWith("_")) continue; // skip macOS service accounts
      out.push(makeRecord("mac-local-user", `mac-local-user|${name}`, name,
        "local macOS account", name, "T1136.001", {}));
    }
  }

  function collectMacAdmins(out) {
    const text = safeExec("dscl . -read /Groups/admin GroupMembership", "dscl-read-admin");
    if (!text) return;
    // Output: "GroupMembership: root admin user1 user2"
    const m = text.match(/GroupMembership\s*:\s*(.+)/i);
    if (!m) return;
    for (const member of m[1].split(/\s+/).map((s) => s.trim()).filter(Boolean)) {
      out.push(makeRecord("mac-admin-member", `mac-admin-member|${member}`, member,
        "member of the macOS admin group", member, "T1098", { high: true, group: "admin" }));
    }
  }

  // ── Enumeration dispatch ──────────────────────────────────────────────────
  /**
   * Enumerate every identity surface applicable to this platform into a flat
   * list of normalized records. Never throws: each collector is wrapped; a
   * failure warns once and yields nothing. The list is deduped by id and capped
   * at maxRecords.
   */
  function enumerate() {
    const out = [];
    const run = (name, fn) => { try { fn(out); } catch (e) { warnOnce(name, e); } };
    if (platform === "linux") {
      run("users", collectLinuxUsers);
      run("groups", collectLinuxGroups);
      run("sudoers", collectLinuxSudoers);
      run("ssh-keys", collectLinuxSshKeys);
    } else if (platform === "win32") {
      run("win-users", collectWindowsUsers);
      run("win-admins", collectWindowsAdmins);
    } else if (platform === "darwin") {
      run("mac-users", collectMacUsers);
      run("mac-admins", collectMacAdmins);
    }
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

  // ── Change classification ──────────────────────────────────────────────────
  /**
   * Reclassify a CHANGED local-user record from its previous state: a UID
   * flipped to 0 is privilege escalation to root (T1078.003, high); a login
   * shell moved away from nologin enables a dormant account (T1078.003);
   * anything else is generic account manipulation (T1098). Mutates the record's
   * techniqueId/techniqueName/detail/high in place.
   */
  function reclassifyUserChange(rec) {
    const prev = rec.previous || {};
    if (rec.uid === 0 && prev.uid !== 0) {
      rec.techniqueId = "T1078.003";
      rec.techniqueName = TECHNIQUES["T1078.003"];
      rec.high = true;
      rec.detail = clampDetail(`UID changed to 0 (was ${prev.uid}) — privilege escalation to root; shell=${rec.shell}`);
      return;
    }
    if (isNologinShell(prev.shell) && !isNologinShell(rec.shell)) {
      rec.techniqueId = "T1078.003";
      rec.techniqueName = TECHNIQUES["T1078.003"];
      rec.detail = clampDetail(`login shell enabled: ${prev.shell || "(none)"} -> ${rec.shell} — dormant account made interactive`);
      return;
    }
    rec.techniqueId = "T1098";
    rec.techniqueName = TECHNIQUES["T1098"];
    rec.detail = clampDetail(`account changed: ${rec.detail}`);
  }

  // ── Event emit + pre-detect feed ──────────────────────────────────────────
  /** Level for a record: removed → info; high-signal → error; else warning. */
  function levelFor(rec) {
    if (rec.changeType === "removed") return "info";
    return rec.high ? "error" : "warning";
  }

  function emitChange(rec) {
    if (!rateAllows()) { dropped++; maybeEmitDropSummary(); return; }
    const level = levelFor(rec);
    const verb = rec.changeType === "added" ? "new" : rec.changeType;
    const metadata = {
      surface: rec.surface,
      id: rec.id,
      subject: rec.subject,
      detail: rec.detail,
      user: rec.user,
      techniqueId: rec.techniqueId,
      techniqueName: rec.techniqueName,
      changeType: rec.changeType,
      mitre: { techniqueId: rec.techniqueId, techniqueName: rec.techniqueName },
    };
    if (rec.previousDetail !== undefined) metadata.previousDetail = rec.previousDetail;
    if (rec.group !== undefined) metadata.group = rec.group;
    if (rec.keyId !== undefined) metadata.keyId = rec.keyId;
    if (rec.nopasswd !== undefined) metadata.nopasswd = rec.nopasswd;
    if (rec.eventId !== undefined) metadata.eventId = rec.eventId;
    try {
      emitRaw({
        message: `Identity ${verb} [${rec.techniqueId} ${rec.techniqueName}]: ${rec.surface} ${rec.subject || rec.id} — ${rec.detail || "(no detail)"}`,
        source: "identity",
        level,
        category: "identity",
        timestamp: new Date(now()).toISOString(),
        metadata,
      });
    } catch (e) { warnOnce("emit", e); }
    // Feed the offending record through pre-detection (added/changed only — a
    // removed entry has no live subject to rule-match). Same as persist.
    if (rec.changeType === "removed") return;
    let detections = [];
    try {
      detections = evalProcess({
        pid: null,
        cmd: rec.detail || rec.subject || "",
        user: rec.user || undefined,
        subject: rec.subject || undefined,
        surface: rec.surface,
        techniqueId: rec.techniqueId,
      }) || [];
    } catch (e) { warnOnce("predetect", e); detections = []; }
    for (const ev of detections) {
      try { emitRaw(ev); } catch (e) { warnOnce("emit-detection", e); }
    }
  }

  // ── Windows Security-event log poll (point-in-time, not baseline/diff) ──────
  /** Handle one raw wevtutil Security-event text block: classify + emit. */
  function handleWinSecurityEvent(text) {
    try {
      const ev = parseWinSecurityEvent(text);
      if (!ev) return;
      const cls = classifyWinEvent(ev.eventId, ev.groupName);
      if (!cls) return;
      // 4672 (admin logon) is about the SUBJECT that logged on; the others are
      // about the affected/target account.
      const subject = ev.eventId === 4672 ? (ev.subjectUser || ev.targetUser) : (ev.targetUser || ev.subjectUser);
      const rec = makeRecord("win-security-log", `win-security-log|${ev.eventId}|${subject || ""}|${ev.groupName || ""}`,
        subject, cls.detail, subject, cls.techniqueId, {
          changeType: cls.changeType,
          high: cls.high,
          eventId: ev.eventId,
          group: ev.groupName || undefined,
        });
      emitChange(rec);
    } catch (e) { warnOnce("win-security-event", e); }
  }

  /** Query the Security channel for the identity event ids since the cursor. */
  function pollWinEvents() {
    if (platform !== "win32") return;
    const query = "EventID=4720 or EventID=4722 or EventID=4724 or EventID=4728 or EventID=4732 or EventID=4672";
    const timeFilter = lastWinEventTime ? ` and TimeCreated[@SystemTime >= '${lastWinEventTime}']` : "";
    const cmd = `wevtutil qe Security "/q:*[System[(${query})${timeFilter}]]" /f:text /rd:true /c:${MAX_WIN_EVENTS_PER_POLL} 2>nul`;
    const out = safeExec(cmd, "wevtutil-security");
    if (out.trim()) {
      let current = [];
      for (const line of out.split("\n")) {
        if (line.startsWith("Event[")) {
          if (current.length) { handleWinSecurityEvent(current.join("\n")); current = []; }
        }
        current.push(line);
      }
      if (current.length) handleWinSecurityEvent(current.join("\n"));
    }
    lastWinEventTime = new Date(now()).toISOString();
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────────
  /** Arm the module. Identity is always poll-driven; returns "identity-poll". */
  function start() {
    started = true;
    source = "identity-poll";
    // Start the Windows event cursor at "now" so the first poll only reports
    // account events that happen AFTER the agent armed (no historical flood).
    lastWinEventTime = new Date(now()).toISOString();
    return source;
  }

  /**
   * One enumeration + diff cycle. The first call seeds the baseline SILENTLY
   * (logs the count, emits nothing) exactly like a FIM baseline; later calls emit
   * added/changed (warning/error) and removed (info) events, plus any new Windows
   * Security-log identity events. Never throws out.
   */
  function poll() {
    try {
      let records;
      try { records = enumerate(); } catch (e) { warnOnce("enumerate", e); return; }
      if (!Array.isArray(records)) records = [];
      if (baseline === null) {
        baseline = new Map(records.map((r) => [r.id, r]));
        log(`baseline established: ${baseline.size} identity record${baseline.size === 1 ? "" : "s"} across account surfaces`);
        return;
      }
      const prev = Array.from(baseline.values());
      const { added, changed, removed } = diffAccounts(prev, records);
      for (const r of added) {
        // A brand-new local account with UID 0 is a root-equivalent backdoor —
        // the highest-signal account event there is. Escalate to error and
        // attribute it to Valid Accounts: Local (root), same as a UID→0 flip.
        if (r.surface === "local-user" && r.uid === 0) {
          r.high = true;
          r.techniqueId = "T1078.003";
          r.techniqueName = TECHNIQUES["T1078.003"] || r.techniqueName;
          r.detail = clampDetail(`NEW account with UID 0 (root-equivalent backdoor); shell=${r.shell}`);
        }
        emitChange(r);
      }
      for (const r of changed) {
        if (r.surface === "local-user") reclassifyUserChange(r);
        emitChange(r);
      }
      for (const r of removed) emitChange(r);
      baseline = new Map(records.map((r) => [r.id, r]));
      // Windows Security event log — point-in-time account/logon events.
      if (platform === "win32") { try { pollWinEvents(); } catch (e) { warnOnce("win-events", e); } }
      maybeEmitDropSummary();
    } catch (e) {
      warnOnce("poll", e);
    }
  }

  /** Identity is always agent-driven on a managed interval. */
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
    isPollDriven,
    getSource: () => source,
    isStarted: () => started,
    pollSecs: () => pollSecs,
    baselineSize: () => (baseline ? baseline.size : 0),
    // Test / introspection hooks
    enumerate,
    handleWinSecurityEvent,
    pollWinEvents,
  };
}

module.exports = {
  createIdentity,
  TECHNIQUES,
  DEFAULT_MAX_EVENTS_PER_SEC,
  PRIV_GROUPS,
  HIGH_GROUPS,
  // Pure helpers exported for unit tests
  parsePasswd,
  parseGroup,
  parseAuthorizedKeys,
  parseSudoers,
  parseNetUsers,
  parseNetLocalGroup,
  parseWinSecurityEvent,
  classifyWinEvent,
  diffAccounts,
  techniqueFamily,
  baseName,
  isNologinShell,
  sshFingerprint,
  makeRecord,
};

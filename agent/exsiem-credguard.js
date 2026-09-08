/**
 * ExSIEM credential-theft / memory-access detection (MITRE T1003, OS Credential
 * Dumping).
 *
 * Credential dumping — LSASS memory reads on Windows, /proc memory + /etc/shadow
 * on Linux, keychain/dscl on macOS — is one of the highest-signal attacker
 * techniques and the agent otherwise can't see it. This module adds focused,
 * high-confidence detection for the concrete behaviors per OS, mapping each
 * finding to a MITRE T1003 sub-technique.
 *
 * Sources, best-first per platform (chosen at start(), reported honestly):
 *   Windows → the module runs its own wevtutil poll (same shape the agent and
 *     exsiem-proctree.js use):
 *       • Sysmon EventID 10 (ProcessAccess) where TargetImage is lsass.exe and
 *         GrantedAccess grants PROCESS_VM_READ (or a known mimikatz/procdump mask
 *         0x1010/0x1410/0x1438/0x143a/0x1fffff) — the classic LSASS-dump
 *         signature. (T1003.001) Benign accessors (Defender/MsMpEng, wininit,
 *         csrss, services, taskmgr, …) are whitelisted to cut noise; VM_READ
 *         from an unusual image still fires.
 *       • Security 4656/4663 handle-to-lsass with read access, as a fallback when
 *         Sysmon is absent. (T1003.001)
 *       • 4688 / Sysmon 1 command lines: reg save HKLM\SAM|SYSTEM, esentutl \SAM,
 *         vssadmin create shadow, procdump/comsvcs MiniDump lsass, and known tool
 *         names (mimikatz, gsecdump, pwdump, lsassy, nanodump). (T1003.002/.001)
 *   Linux + auditd → install our OWN audit rules (distinct key `exsiem_cred`,
 *     coexisting with whodata's exsiem_fim and proctree's exsiem_exec; each module
 *     removes ONLY its own rules, the ruleset is never flushed):
 *       • ptrace (PTRACE_ATTACH/SEIZE/PEEK*) of another process → memory read.
 *       • process_vm_readv → cross-process memory read. (T1003.007)
 *       • `-w /etc/shadow -p r` (+ /etc/gshadow) → any read of the shadow file.
 *         (T1003.008)
 *     We tail /var/log/audit/audit.log (rotation-aware) and correlate
 *     SYSCALL+PATH record groups by event id, REUSING exsiem-whodata.js's parse
 *     helpers. /proc/<pid>/mem|maps reads are caught by the cmdline heuristics.
 *   Linux (no auditd) / macOS → cmdline heuristics only, from a light ps-diff
 *     poll: `cat /proc/<pid>/mem`, gcore, `gdb -p … dump`, `strings /proc`,
 *     mimipenguin, LaZagne, unshadow, reads of /etc/shadow; macOS dscl dump,
 *     `security dump-keychain`. HONEST LIMIT: cmdline heuristics can be evaded by
 *     renaming a tool, and a ps diff misses processes that live and die inside a
 *     poll interval — auditd (Linux) / Sysmon (Windows) are strictly better.
 *
 * Each finding is emitted as a source:'credential-guard' / category:
 * 'credential-access' / level:'error' event whose metadata is
 * {technique:'T1003', subTechnique, detail, pid, process, user, target}, and the
 * matched process/cmdline is ALSO fed through the injected pre-detection
 * evalProcess so cmdline-based rules fire and the verdict rides the durable
 * spool. A noisy host can't flood the SIEM: the emit path is rate-limited with a
 * periodic dropped-count summary, and a short dedupe window suppresses repeats.
 *
 * Zero dependencies (Node core + the pure helpers already in exsiem-whodata.js /
 * exsiem-proctree.js). All impurity (exec, fs, clock, emit, predetect) is
 * injectable via createCredGuard() so the parse / classification / rule
 * bookkeeping / rate-limit logic is fully unit-testable without a live auditd,
 * Sysmon, ps or Windows — same pattern as exsiem-proctree.js / exsiem-whodata.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const crypto = require("crypto");
const fs = require("fs");
const { execSync } = require("child_process");
// REUSE the robust audit.log parse machinery and the Windows exec parsers.
const { parseAuditLine, decodeAuditField, parsePasswdUsers } = require("./exsiem-whodata.js");
const { parseSysmon1, parseWindows4688 } = require("./exsiem-proctree.js");

// Audit key on every cred rule we add — DISTINCT from whodata's exsiem_fim and
// proctree's exsiem_exec, so the three coexist and each removes only its own.
const AUDIT_KEY = "exsiem_cred";

// auditd reports an unset login uid (daemons, pre-login) as 2^32-1.
const AUID_UNSET = 4294967295;

const DEFAULT_AUDIT_LOG = "/var/log/audit/audit.log";
const MAX_TAIL_READ_BYTES = 512 * 1024;
const GROUP_LINGER_MS = 1500;
const MAX_OPEN_GROUPS = 512;

// Rate limiting (findings are high-severity but a scanner sweeping /proc must
// still not flood the SIEM).
const DEFAULT_MAX_EVENTS_PER_SEC = 20;
const RATE_SUMMARY_MIN_INTERVAL_MS = 10_000;

// Short dedupe so the same handle-access / syscall isn't re-reported when a
// wevtutil time window overlaps or an audit group is finalized twice.
const DEDUPE_WINDOW_MS = 30_000;
const MAX_DEDUPE_KEYS = 1024;

const MAX_NEW_PIDS_PER_TICK = 4096;
const MAX_CMDLINE_LEN = 4096;
const MAX_SIGNATURES = 512;
const MAX_SIG_PATTERN_LEN = 4096;

// ── Windows GrantedAccess mask logic (Sysmon EventID 10) ──────────────────────
// PROCESS_VM_READ is THE bit mimikatz/procdump need to scrape LSASS memory.
const PROCESS_VM_READ = 0x0010;
// Classic malicious masks observed from mimikatz / procdump / comsvcs MiniDump.
const KNOWN_BAD_MASKS = new Set([0x1010, 0x1410, 0x1438, 0x143a, 0x1fffff]);

/** Parse a GrantedAccess / access-mask string (e.g. "0x1410") → int, or null. */
function parseAccessMask(str) {
  if (str === undefined || str === null) return null;
  const n = parseInt(String(str).trim().replace(/^0x/i, ""), 16);
  return Number.isFinite(n) ? n : null;
}

/**
 * True when a Sysmon-10 GrantedAccess mask is a credential-dumping signature:
 * it grants PROCESS_VM_READ (memory read) or is one of the known mimikatz/
 * procdump masks (which include ALL_ACCESS 0x1fffff). A QUERY-only mask
 * (PROCESS_QUERY_(LIMITED_)INFORMATION, e.g. 0x1000 / 0x1400) is NOT dangerous —
 * that is what taskmgr / benign tooling does to enumerate processes.
 */
function grantedAccessDangerous(str) {
  const n = parseAccessMask(str);
  if (n === null) return false;
  if (KNOWN_BAD_MASKS.has(n)) return true;
  if ((n & PROCESS_VM_READ) === PROCESS_VM_READ) return true;
  return false;
}

/**
 * Textual access classification for Security 4656/4663 (Accesses field is
 * rendered as names like "Read from process memory" / "PROCESS_VM_READ", or a
 * hex Access Mask). Dangerous when a read-memory right is present.
 */
function handleAccessDangerous(accesses) {
  const s = String(accesses || "");
  if (/vm_read|read\s+from\s+process\s+memory|all\s+access/i.test(s)) return true;
  // Hex masks that may appear inline.
  const m = s.match(/0x[0-9a-f]+/i);
  if (m && grantedAccessDangerous(m[0])) return true;
  return false;
}

// ── Windows event parsers (exported for tests) ────────────────────────────────
// Undo the five predefined XML entities wevtutil /f:xml emits inside <Data>
// values. Replace &amp; LAST so a "&" decoded from another entity isn't
// re-processed.
function unescapeXml(s) {
  if (s == null) return s;
  return String(s)
    .replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

function makeFieldGetter(text) {
  const t = String(text || "");
  // Accept BOTH wevtutil formats: /f:xml `<Data Name='X'>v</Data>` (the live path
  // — the Windows poller requests /f:xml, Round 342) and legacy /f:text
  // `Label : v`. xmlName defaults to the label with spaces stripped (correct for
  // Sysmon fields whose Data Name equals the label); pass it explicitly where the
  // friendly text label differs from the XML Data Name (e.g. "Account Name" →
  // "SubjectUserName").
  return (label, xmlName) => {
    const xn = (xmlName || label.replace(/\s+/g, "")).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const xm = t.match(new RegExp("<Data Name=['\"]" + xn + "['\"]\\s*>([^<]*)</Data>"));
    if (xm) { const v = unescapeXml(xm[1]).trim(); return v ? v : null; }
    const re = new RegExp("\\b" + label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\s*:\\s*(.+)");
    const m = t.match(re);
    return m ? m[1].trim() : null;
  };
}

/**
 * Parse a Sysmon EventID 10 (ProcessAccess) text block into a normalized
 * lsass-access record, or null. Detected by the presence of a GrantedAccess
 * field. Fields as rendered by `wevtutil ... /f:text`.
 */
function parseSysmon10(text) {
  const t = String(text || "");
  if (!/GrantedAccess/i.test(t)) return null;
  const field = makeFieldGetter(t);
  const targetImage = field("TargetImage");
  const grantedAccess = field("GrantedAccess");
  if (!targetImage || !grantedAccess) return null;
  const intOf = (v) => { const n = parseInt(v, 10); return Number.isFinite(n) ? n : null; };
  return {
    sourceImage: field("SourceImage"),
    sourcePid: intOf(field("SourceProcessId")),
    sourceUser: field("SourceUser") || field("User"),
    targetImage,
    targetPid: intOf(field("TargetProcessId")),
    grantedAccess,
    callTrace: field("CallTrace") || null,
  };
}

/**
 * Parse a Security EventID 4656/4663 (handle to an object) text block naming
 * lsass.exe with a read access, or null. Sysmon-10 is preferred; this is the
 * fallback when Sysmon is absent (needs "Audit Handle Manipulation" + a SACL on
 * lsass). Robust to the varied rendering: requires 4656|4663, an lsass mention,
 * and a read-memory access.
 */
function parseLsassHandleAccess(text) {
  const t = String(text || "");
  if (!/\b(4656|4663)\b/.test(t)) return null;
  if (!/lsass\.exe/i.test(t)) return null;
  const field = makeFieldGetter(t);
  // Combine (not `||`-shortcircuit) the readable access list AND the hex mask: in
  // /f:xml the AccessList Data is opaque `%%NNNN` codes while AccessMask carries
  // the hex right (0x10 = PROCESS_VM_READ), so both must reach handleAccessDangerous.
  const accesses = [
    field("Accesses", "AccessList"),
    field("Access Mask", "AccessMask"),
    field("Access Request Information"),
  ].filter(Boolean).join(" ");
  return {
    processName: field("Process Name", "ProcessName"),
    processId: field("Process ID", "ProcessId"),
    user: field("Account Name", "SubjectUserName"),
    objectName: field("Object Name", "ObjectName"),
    accesses,
  };
}

/** basename of a Windows or POSIX path. */
function baseName(p) {
  if (!p) return null;
  return String(p).replace(/^.*[\\/]/, "").trim() || null;
}

// ── Built-in cmdline / tool signatures (exported for tests) ───────────────────
// Each maps to a MITRE sub-technique. Extensible: config.credSignatures are
// validated + merged in AFTER these (built-ins always present). Patterns are
// case-insensitive.
const BUILTIN_SIGNATURES = [
  // Windows SAM / registry hive dump (T1003.002)
  { id: "reg-save-sam", pattern: "reg\\s+save\\s+hk(lm|ey_local_machine)\\\\sam", sub: "T1003.002", detail: "reg save of the SAM hive" },
  { id: "reg-save-system", pattern: "reg\\s+save\\s+hk(lm|ey_local_machine)\\\\system", sub: "T1003.002", detail: "reg save of the SYSTEM hive" },
  { id: "reg-save-security", pattern: "reg\\s+save\\s+hk(lm|ey_local_machine)\\\\security", sub: "T1003.002", detail: "reg save of the SECURITY hive" },
  { id: "esentutl-sam", pattern: "esentutl.*\\\\sam", sub: "T1003.002", detail: "esentutl copy of the SAM hive" },
  { id: "vssadmin-shadow", pattern: "vssadmin\\s+create\\s+shadow", sub: "T1003.002", detail: "volume shadow copy creation (SAM/NTDS staging)" },
  // Windows LSASS dumping tools (T1003.001)
  { id: "procdump-lsass", pattern: "procdump.*lsass", sub: "T1003.001", detail: "procdump against LSASS" },
  { id: "comsvcs-minidump", pattern: "comsvcs\\.dll.*minidump", sub: "T1003.001", detail: "rundll32 comsvcs.dll MiniDump of LSASS" },
  { id: "mimikatz", pattern: "\\bmimikatz\\b|sekurlsa|lsadump", sub: "T1003.001", detail: "mimikatz / sekurlsa credential tool" },
  { id: "gsecdump", pattern: "\\bgsecdump\\b", sub: "T1003.002", detail: "gsecdump credential tool" },
  { id: "pwdump", pattern: "\\bpwdump\\b|\\bfgdump\\b", sub: "T1003.002", detail: "pwdump / fgdump credential tool" },
  { id: "lsassy", pattern: "\\blsassy\\b", sub: "T1003.001", detail: "lsassy remote LSASS tool" },
  { id: "nanodump", pattern: "\\bnanodump\\b", sub: "T1003.001", detail: "nanodump LSASS tool" },
  // Linux process memory (T1003.007 — Proc Filesystem)
  { id: "proc-mem", pattern: "/proc/[^/\\s]+/mem\\b", sub: "T1003.007", detail: "read of /proc/<pid>/mem (process memory)" },
  { id: "proc-maps", pattern: "/proc/[0-9]+/maps\\b", sub: "T1003.007", detail: "read of /proc/<pid>/maps" },
  { id: "gcore", pattern: "\\bgcore\\b", sub: "T1003.007", detail: "gcore process core dump" },
  { id: "gdb-dump", pattern: "gdb\\s+.*(-p\\s+[0-9]+|--pid|attach)", sub: "T1003.007", detail: "gdb attach to a running process (memory access)" },
  { id: "strings-proc", pattern: "strings\\s+.*/proc/", sub: "T1003.007", detail: "strings over /proc memory" },
  { id: "mimipenguin", pattern: "\\bmimipenguin\\b", sub: "T1003.008", detail: "mimipenguin credential scraper" },
  { id: "lazagne", pattern: "\\blazagne\\b", sub: "T1003.008", detail: "LaZagne credential harvester" },
  { id: "unshadow", pattern: "\\bunshadow\\b", sub: "T1003.008", detail: "unshadow (john) of /etc/shadow" },
  // Linux /etc/shadow (T1003.008 — /etc/passwd and /etc/shadow)
  { id: "read-shadow", pattern: "(cat|less|more|cp|head|tail|xxd|od|nano|vi|vim|dd\\s+if=)\\s+\\S*/etc/shadow\\b", sub: "T1003.008", detail: "read/copy of /etc/shadow" },
  { id: "read-gshadow", pattern: "(cat|less|more|cp|head|tail)\\s+\\S*/etc/gshadow\\b", sub: "T1003.008", detail: "read/copy of /etc/gshadow" },
  // macOS (best-effort cmdline heuristics)
  { id: "dscl-shadowhash", pattern: "dscl\\s+.*(shadowhashdata|-read.*passwd)", sub: "T1003.008", detail: "dscl dump of macOS password hashes" },
  { id: "security-keychain", pattern: "security\\s+dump-keychain", sub: "T1555.001", detail: "security dump-keychain (macOS Keychain)" },
];

/** technique family from a sub-technique id ("T1003.001" → "T1003"). */
function techniqueOf(sub) {
  const s = String(sub || "");
  const dot = s.indexOf(".");
  return dot === -1 ? s : s.slice(0, dot);
}

/**
 * Validate + compile a signature list into [{ id, re, sub, detail }]. Never
 * throws — a bad entry is skipped. Used for both the built-ins and the merged
 * server/inline additions. Returns { compiled, warnings }.
 */
function compileSignatures(list) {
  const compiled = [];
  const warnings = [];
  const seen = new Set();
  for (let raw of Array.isArray(list) ? list : []) {
    if (compiled.length >= MAX_SIGNATURES) { warnings.push("signature list truncated at cap"); break; }
    // The server pushes credSignatures as plain pattern strings (schema:
    // z.array(z.string())); they were all discarded here with a warning.
    if (typeof raw === "string") {
      const src = raw;
      raw = { id: "cfg-" + crypto.createHash("sha1").update(src).digest("hex").slice(0, 8), pattern: src, sub: "T1003" };
    }
    if (!raw || typeof raw !== "object") { warnings.push("signature must be an object"); continue; }
    const id = typeof raw.id === "string" && raw.id.trim() ? raw.id.trim() : null;
    const pattern = typeof raw.pattern === "string" ? raw.pattern : null;
    const sub = typeof raw.sub === "string" && /^T\d{4}(\.\d{3})?$/.test(raw.sub) ? raw.sub : null;
    if (!id) { warnings.push("signature missing id"); continue; }
    if (!pattern || pattern.length === 0 || pattern.length > MAX_SIG_PATTERN_LEN) { warnings.push(`signature '${id}': bad pattern`); continue; }
    if (!sub) { warnings.push(`signature '${id}': sub must be a T#### / T####.### id`); continue; }
    if (seen.has(id)) { warnings.push(`signature '${id}': duplicate id skipped`); continue; }
    // Reject catastrophic-backtracking patterns before compiling. A server-pushed
    // signature runs .test() against attacker-influenced command lines every poll
    // with no execution timeout, so a nested-quantifier pattern like `(a+)+$` or
    // `(.*a){20}` would hang the agent's poll loop. Mirrors the server-side
    // gate-rule ReDoS guard (nested quantifier / quantifier-after-quantifier).
    if (/(\([^)]*[+*][^)]*\)|\{\d+,?\d*\})\s*[+*{]/.test(pattern) || /[+*]\s*[+*]/.test(pattern)
        || (pattern.match(/(\.\s*[*+]|\\[SDW]\s*[*+]|\[\^[^\]]*\]\s*[*+])/g) || []).length >= 3 || /\.[*+]\.[*+]/.test(pattern)) {
      warnings.push(`signature '${id}': rejected — pattern risks catastrophic backtracking`);
      continue;
    }
    let re;
    try { re = new RegExp(pattern, "i"); }
    catch (e) { warnings.push(`signature '${id}': invalid regex — ${e.message}`); continue; }
    seen.add(id);
    compiled.push({ id, re, sub, detail: typeof raw.detail === "string" ? raw.detail : id });
  }
  return { compiled, warnings };
}

// Default benign LSASS accessors (case-insensitive basenames). Merged with
// config.credLsassWhitelist. VM_READ from any of these is treated as noise;
// VM_READ from anything else fires. Includes common third-party EDR/AV agents,
// which routinely open LSASS with PROCESS_VM_READ — without them, any host
// running a non-Microsoft security product gets a recurring T1003.001 alert
// storm. Operators should still add their specific product via
// config.credLsassWhitelist; this list only suppresses the well-known ones.
const DEFAULT_LSASS_WHITELIST = [
  // Windows / Defender
  "wininit.exe", "csrss.exe", "services.exe", "lsass.exe", "svchost.exe",
  "taskmgr.exe", "MsMpEng.exe", "MsSense.exe", "SenseNdr.exe", "SenseCncProxy.exe",
  "NisSrv.exe", "SecurityHealthService.exe", "wmiprvse.exe", "System",
  // Common third-party EDR/AV (routine legitimate LSASS readers)
  "CSFalconService.exe",                 // CrowdStrike Falcon
  "SentinelAgent.exe", "SentinelStaticEngine.exe", "SentinelServiceHost.exe", // SentinelOne
  "cb.exe", "RepMgr.exe", "RepUtils.exe", "RepUx.exe", // Carbon Black
  "CylanceSvc.exe",                      // Cylance
  "elastic-endpoint.exe", "elastic-agent.exe", // Elastic
  "xagt.exe",                            // FireEye/Trellix Endpoint
  "ekrn.exe", "egui.exe",                // ESET
  "SophosED.exe", "SophosFS.exe", "SophosHealth.exe", // Sophos
  "ccSvcHst.exe",                        // Symantec/Broadcom
  "avp.exe", "kavfs.exe",                // Kaspersky
  "mcshield.exe", "MfeAVSvc.exe",        // McAfee/Trellix
];

// ── Factory ───────────────────────────────────────────────────────────────────
/**
 * @param {{
 *   platform?: string,
 *   auditKey?: string,
 *   auditLogPath?: string,
 *   signatures?: object[],          // config.credSignatures (merged w/ built-ins)
 *   lsassWhitelist?: string[],      // config.credLsassWhitelist (merged w/ defaults)
 *   maxEventsPerSec?: number,
 *   tailIntervalMs?: number,
 *   now?: () => number,
 *   log?: (msg: string) => void,
 *   emit?: (event: object) => void,
 *   evalProcess?: (rec: object) => object[],
 *   exec?, readFile?, readdir?, statSync?, openSync?, readSync?, closeSync?,
 * }} options
 */
function createCredGuard(options = {}) {
  const platform = options.platform || process.platform;
  const auditKey = options.auditKey || AUDIT_KEY;
  const auditLogPath = options.auditLogPath || process.env.EXSIEM_AUDIT_LOG || DEFAULT_AUDIT_LOG;
  const maxEventsPerSec = options.maxEventsPerSec > 0 ? options.maxEventsPerSec : DEFAULT_MAX_EVENTS_PER_SEC;
  const tailIntervalMs = options.tailIntervalMs > 0 ? options.tailIntervalMs : 2000;
  const now = options.now || (() => Date.now());
  const log = options.log || ((m) => console.warn("[credential-guard] " + m));
  const emitRaw = typeof options.emit === "function" ? options.emit : () => {};
  const evalProcess = typeof options.evalProcess === "function" ? options.evalProcess : () => [];

  const deps = {
    // maxBuffer 16MB: wevtutil pulling Sysmon-10 events with large CallTrace/
    // Hashes fields can exceed Node's 1MB default → execSync throws ENOBUFS and
    // the whole batch of credential-access detections is dropped for that poll —
    // exactly when they matter. Matches netmon/persist/identity.
    exec: options.exec || ((cmd) => execSync(cmd, { encoding: "utf8", timeout: 6000, maxBuffer: 16 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] })),
    readFile: options.readFile || ((p) => fs.readFileSync(p, "utf8")),
    readFileBuf: options.readFileBuf || ((p) => fs.readFileSync(p)),
    readdir: options.readdir || ((p) => fs.readdirSync(p)),
    statSync: options.statSync || ((p) => fs.statSync(p)),
    openSync: options.openSync || ((p, flags) => fs.openSync(p, flags)),
    readSync: options.readSync || ((fd, buf, off, len, pos) => fs.readSync(fd, buf, off, len, pos)),
    closeSync: options.closeSync || ((fd) => fs.closeSync(fd)),
    fstatSync: options.fstatSync || ((fd) => fs.fstatSync(fd)),
  };

  // Compile the signature set (built-ins first, then merged additions).
  const { compiled: signatures } = compileSignatures(BUILTIN_SIGNATURES.concat(Array.isArray(options.signatures) ? options.signatures : []));
  const whitelist = new Set(
    DEFAULT_LSASS_WHITELIST.concat(Array.isArray(options.lsassWhitelist) ? options.lsassWhitelist : [])
      .filter((s) => typeof s === "string" && s.trim())
      .map((s) => s.trim().toLowerCase()),
  );

  // ── State ──
  let source = null;
  let tailTimer = null;
  let winTimer = null;
  let tailPos = 0;
  let tailIno = null;
  let tailCarry = "";
  let tailFd = null;            // held fd bound to the inode being drained (rotation-safe)
  const groups = new Map();
  let knownPids = null;
  let passwdCache = null;
  let passwdCacheAt = 0;
  const winCursors = new Map(); // per channel+query → newest SystemTime processed

  // audit rule bookkeeping (add/remove ONLY ours; never `auditctl -D`).
  const ourSyscallRules = new Set(); // "arch:syscall"
  const ourWatches = new Set();      // path

  // Rate-limit + dedupe state
  let rateWindowStart = now();
  let rateCount = 0;
  let dropped = 0;
  let lastDropSummaryAt = 0;
  const dedupe = new Map(); // key -> lastTs

  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`${name} failed (continuing): ${err && err.message ? err.message : err}`);
  }

  const shq = (p) => `'${String(p).replace(/'/g, "'\\''")}'`;

  function resolveUid(uid) {
    if (uid === null || uid === undefined || !Number.isFinite(uid)) return null;
    try {
      if (!passwdCache || now() - passwdCacheAt > 60_000) {
        passwdCache = parsePasswdUsers(String(deps.readFile("/etc/passwd")));
        passwdCacheAt = now();
      }
      return passwdCache[uid] !== undefined ? passwdCache[uid] : null;
    } catch {
      return null;
    }
  }

  // ── Rate limiting + dedupe ──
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
          message: `credential-guard: rate limit exceeded — dropped ${n} finding${n === 1 ? "" : "s"} (cap ${maxEventsPerSec}/s)`,
          source: "credential-guard",
          level: "warn",
          category: "credential-access",
          metadata: { droppedCount: n, capPerSec: maxEventsPerSec },
        });
      } catch (e) { warnOnce("drop-summary", e); }
    }
  }

  function isDuplicate(key) {
    const t = now();
    // Prune occasionally.
    if (dedupe.size >= MAX_DEDUPE_KEYS) {
      for (const [k, ts] of dedupe) { if (t - ts > DEDUPE_WINDOW_MS) dedupe.delete(k); }
      if (dedupe.size >= MAX_DEDUPE_KEYS) dedupe.clear();
    }
    const prev = dedupe.get(key);
    if (prev !== undefined && t - prev < DEDUPE_WINDOW_MS) return true;
    dedupe.set(key, t);
    return false;
  }

  /**
   * Emit one credential-access finding and feed the offending process/cmdline
   * through pre-detection. `f`: { subTechnique, detail, pid?, process?, user?,
   * target?, cmdline?, ppid?, parentName?, exe?, extra? }. Never throws.
   */
  function emitFinding(f) {
    try {
      if (!f || !f.subTechnique) return;
      const dedupeKey = `${f.subTechnique}|${f.process || ""}|${f.pid != null ? f.pid : ""}|${f.target || ""}`;
      if (isDuplicate(dedupeKey)) return;
      if (!rateAllows()) { dropped++; maybeEmitDropSummary(); return; }
      const technique = techniqueOf(f.subTechnique);
      const label = f.process || (f.pid != null ? `pid ${f.pid}` : (f.target || "?"));
      const metadata = {
        technique,
        subTechnique: f.subTechnique,
        detail: f.detail || null,
        pid: f.pid != null ? f.pid : null,
        process: f.process || null,
        user: f.user || null,
        target: f.target || null,
        detectionSource: f.detectionSource || source,
      };
      if (f.cmdline) metadata.cmdline = String(f.cmdline).slice(0, 500);
      if (f.ppid != null) metadata.ppid = f.ppid;
      if (f.parentName) metadata.parentName = f.parentName;
      if (f.exe) metadata.exe = String(f.exe).slice(0, 500);
      if (f.extra && typeof f.extra === "object") Object.assign(metadata, f.extra);
      emitRaw({
        message: `Credential dumping [${f.subTechnique}]: ${f.detail || "credential access"} — ${label}`,
        source: "credential-guard",
        level: "error",
        category: "credential-access",
        metadata,
      });
      // Feed the offending process/cmdline through pre-detection so cmdline rules
      // fire and the verdict rides the durable spool (offline-capable).
      let detections = [];
      try {
        detections = evalProcess({
          pid: f.pid,
          cmd: f.cmdline || f.process || f.detail || "",
          user: f.user || undefined,
          ppid: f.ppid,
          parentName: f.parentName || undefined,
          exe: f.exe || undefined,
        }) || [];
      } catch (e) { warnOnce("predetect", e); detections = []; }
      for (const ev of detections) {
        try { emitRaw(ev); } catch (e) { warnOnce("emit-detection", e); }
      }
    } catch (e) {
      warnOnce("emit-finding", e);
    }
  }

  // ── Cmdline heuristics ──
  /**
   * Evaluate one process/cmdline against the compiled signatures. `rec`:
   * { pid?, cmdline|cmd?, user?, exe?, comm?, ppid?, parentName? }. Emits a
   * finding for the FIRST matching signature (highest-value first-match wins to
   * avoid multi-emit on one cmdline). Returns true if a finding fired. Public —
   * also the poll + Windows-cmdline path. Never throws.
   */
  function evalCmdline(rec) {
    try {
      if (!rec) return false;
      let cmd = rec.cmdline != null ? rec.cmdline : (rec.cmd != null ? rec.cmd : "");
      cmd = String(cmd);
      if (!cmd) return false;
      if (cmd.length > MAX_CMDLINE_LEN) cmd = cmd.slice(0, MAX_CMDLINE_LEN);
      for (const sig of signatures) {
        let hit = false;
        try { hit = sig.re.test(cmd); } catch { hit = false; }
        if (!hit) continue;
        emitFinding({
          subTechnique: sig.sub,
          detail: sig.detail,
          pid: rec.pid,
          process: rec.comm || (rec.exe ? baseName(rec.exe) : null) || (cmd.split(/\s+/)[0] ? baseName(cmd.split(/\s+/)[0]) : null),
          user: rec.user,
          target: sig.id,
          cmdline: cmd,
          ppid: rec.ppid,
          parentName: rec.parentName,
          exe: rec.exe,
          detectionSource: "cmdline-heuristic",
          extra: { signatureId: sig.id },
        });
        return true; // first (highest-value) match wins
      }
      return false;
    } catch (e) {
      warnOnce("eval-cmdline", e);
      return false;
    }
  }

  // ── Windows handlers ──
  function handleSysmon10(rec) {
    try {
      if (!rec || !rec.targetImage) return;
      if (!/lsass\.exe$/i.test(String(rec.targetImage).trim())) return;
      if (!grantedAccessDangerous(rec.grantedAccess)) return; // QUERY-only etc.
      const srcBase = baseName(rec.sourceImage);
      // Whitelisted benign accessors (Defender, wininit, …) are treated as noise.
      if (srcBase && whitelist.has(srcBase.toLowerCase())) return;
      emitFinding({
        subTechnique: "T1003.001",
        detail: `LSASS memory access with dangerous rights (GrantedAccess ${rec.grantedAccess})`,
        pid: rec.sourcePid,
        process: srcBase,
        user: rec.sourceUser,
        target: `lsass.exe${rec.targetPid != null ? ` (pid ${rec.targetPid})` : ""}`,
        cmdline: rec.sourceImage,
        exe: rec.sourceImage,
        detectionSource: "sysmon-10",
        extra: { grantedAccess: rec.grantedAccess, sourceImage: rec.sourceImage || null },
      });
    } catch (e) { warnOnce("sysmon10", e); }
  }

  function handleLsassHandle(rec) {
    try {
      if (!rec) return;
      if (!handleAccessDangerous(rec.accesses)) return;
      const srcBase = baseName(rec.processName);
      if (srcBase && whitelist.has(srcBase.toLowerCase())) return;
      emitFinding({
        subTechnique: "T1003.001",
        detail: `LSASS handle opened with read access (${String(rec.accesses).slice(0, 80)})`,
        // Windows Security 4656/4663 render "Process ID" in HEX (e.g. 0x4a8);
        // parseInt(raw, 10) read the leading 0, stopped at 'x', and returned 0,
        // so every LSASS-handle finding lost the accessing PID (always 0) — the
        // attacking process could never be identified/correlated. Number() honors
        // the 0x prefix (and a bare decimal). Sysmon-10's path is decimal and
        // stays base-10.
        pid: (() => { const raw = String(rec.processId ?? "").trim(); if (!raw) return null; const n = Number(raw); return Number.isFinite(n) ? n : null; })(),
        process: srcBase,
        user: rec.user,
        target: "lsass.exe",
        cmdline: rec.processName,
        exe: rec.processName,
        detectionSource: "security-4656",
      });
    } catch (e) { warnOnce("lsass-handle", e); }
  }

  /** Dispatch one raw Windows event text block through all Windows detectors. */
  function handleWindowsEvent(text) {
    try {
      const s10 = parseSysmon10(text);
      if (s10) { handleSysmon10(s10); return; }
      const handle = parseLsassHandleAccess(text);
      if (handle) { handleLsassHandle(handle); return; }
      // Command-line events (Sysmon 1 / Security 4688) → cmdline heuristics.
      const rec = parseSysmon1(text) || parseWindows4688(text);
      if (rec) evalCmdline(rec);
    } catch (e) { warnOnce("win-event", e); }
  }

  // ── auditd: cred syscall/watch record-group correlation ──
  // x86_64 syscall numbers for the calls our cred rules produce.
  const SYSCALL_NUM = {
    101: "ptrace", 310: "process_vm_readv",
    2: "open", 257: "openat", 0: "read", 17: "pread64", 437: "openat2",
  };
  // ptrace request codes (a0, hex in the audit log) that read another process.
  const PTRACE_READ_REQUESTS = { 1: "PEEKTEXT", 2: "PEEKDATA", 3: "PEEKUSER", 16: "ATTACH", 16902: "SEIZE" };

  function ingestLine(line) {
    try {
      const rec = parseAuditLine(line);
      if (!rec) return;
      if (rec.type === "EOE") {
        const g = groups.get(rec.eventId);
        if (g) { groups.delete(rec.eventId); finalizeGroup(g); }
        return;
      }
      let g = groups.get(rec.eventId);
      if (!g) {
        if (groups.size >= MAX_OPEN_GROUPS) finalizeStale(true);
        g = { ts: rec.ts, lastTouched: now(), syscall: null, paths: [] };
        groups.set(rec.eventId, g);
      }
      g.lastTouched = now();
      if (rec.type === "SYSCALL") g.syscall = rec.fields;
      else if (rec.type === "PATH") {
        const name = decodeAuditField(rec.fields.name);
        const nametype = String(rec.fields.nametype || "").toUpperCase();
        if (name && nametype !== "PARENT" && g.paths.length < 16) g.paths.push(name);
      }
    } catch (e) {
      warnOnce("ingest", e);
    }
  }

  function finalizeGroup(g) {
    try {
      if (!g || !g.syscall) return;
      const key = decodeAuditField(g.syscall.key);
      if (!key || key.indexOf(auditKey) === -1) return; // not our cred rule

      const auidRaw = parseInt(g.syscall.auid, 10);
      const auid = Number.isFinite(auidRaw) && auidRaw !== AUID_UNSET ? auidRaw : null;
      const uidRaw = parseInt(g.syscall.uid, 10);
      const uid = Number.isFinite(uidRaw) ? uidRaw : null;
      const pid = parseInt(g.syscall.pid, 10);
      const ppid = parseInt(g.syscall.ppid, 10);
      const exe = decodeAuditField(g.syscall.exe) || null;
      const comm = decodeAuditField(g.syscall.comm) || (exe ? baseName(exe) : null);
      const user = resolveUid(auid !== null ? auid : uid);
      const scRaw = decodeAuditField(g.syscall.syscall);
      const scNum = parseInt(scRaw, 10);
      const scName = /^\d+$/.test(String(scRaw || "")) ? (SYSCALL_NUM[scNum] || `syscall-${scNum}`) : String(scRaw || "");

      const base = {
        pid: Number.isFinite(pid) ? pid : null,
        ppid: Number.isFinite(ppid) ? ppid : null,
        process: comm,
        user,
        exe,
      };

      if (scName === "ptrace") {
        const a0 = parseInt(g.syscall.a0, 16);
        const targetPid = parseInt(g.syscall.a1, 16);
        const reqName = PTRACE_READ_REQUESTS[a0];
        if (!reqName) return; // TRACEME/CONT/etc — benign
        if (Number.isFinite(targetPid) && targetPid === base.pid) return; // self
        emitFinding({
          ...base,
          subTechnique: "T1003.007",
          detail: `ptrace ${reqName} of another process (memory read)`,
          target: Number.isFinite(targetPid) ? `pid ${targetPid}` : null,
          detectionSource: "auditd",
          extra: { syscall: "ptrace", ptraceRequest: reqName },
        });
        return;
      }
      if (scName === "process_vm_readv") {
        const targetPid = parseInt(g.syscall.a0, 16);
        if (Number.isFinite(targetPid) && targetPid === base.pid) return; // self-read is not credential theft (mirror ptrace guard)
        emitFinding({
          ...base,
          subTechnique: "T1003.007",
          detail: "process_vm_readv (cross-process memory read)",
          target: Number.isFinite(targetPid) ? `pid ${targetPid}` : null,
          detectionSource: "auditd",
          extra: { syscall: "process_vm_readv" },
        });
        return;
      }
      // File-access syscalls from our -w /etc/shadow watch (or a proc-mem read).
      for (const name of g.paths) {
        if (/\/etc\/shadow\b/.test(name)) {
          emitFinding({ ...base, subTechnique: "T1003.008", detail: "read of /etc/shadow", target: name, detectionSource: "auditd", extra: { syscall: scName } });
          return;
        }
        if (/\/etc\/gshadow\b/.test(name)) {
          emitFinding({ ...base, subTechnique: "T1003.008", detail: "read of /etc/gshadow", target: name, detectionSource: "auditd", extra: { syscall: scName } });
          return;
        }
        if (/\/proc\/[0-9]+\/(mem|maps)\b/.test(name)) {
          emitFinding({ ...base, subTechnique: "T1003.007", detail: `read of ${name}`, target: name, detectionSource: "auditd", extra: { syscall: scName } });
          return;
        }
      }
    } catch (e) {
      warnOnce("finalize", e);
    }
  }

  function finalizeStale(force) {
    const cutoff = now() - GROUP_LINGER_MS;
    for (const [id, g] of groups) {
      if (force || g.lastTouched <= cutoff) {
        groups.delete(id);
        finalizeGroup(g);
      }
    }
  }

  // ── auditd availability + rule bookkeeping ──
  function auditctlAvailable() {
    try { return String(deps.exec("auditctl -s")).trim().length > 0; }
    catch { return false; }
  }

  function addCredRules() {
    for (const arch of ["b64", "b32"]) {
      for (const sc of ["ptrace", "process_vm_readv"]) {
        const rk = `${arch}:${sc}`;
        try {
          deps.exec(`auditctl -a always,exit -F arch=${arch} -S ${sc} -F key=${auditKey}`);
          ourSyscallRules.add(rk);
        } catch (e) {
          const msg = String((e && (e.stderr || e.message)) || e);
          if (/exist/i.test(msg)) { ourSyscallRules.add(rk); }
          else warnOnce(`rule-add ${rk}`, e);
        }
      }
    }
    for (const p of ["/etc/shadow", "/etc/gshadow"]) {
      try {
        deps.exec(`auditctl -w ${shq(p)} -p r -k ${auditKey}`);
        ourWatches.add(p);
      } catch (e) {
        const msg = String((e && (e.stderr || e.message)) || e);
        if (/exist/i.test(msg)) { ourWatches.add(p); }
        else warnOnce(`watch-add ${p}`, e);
      }
    }
  }

  function removeCredRules() {
    for (const rk of Array.from(ourSyscallRules)) {
      const [arch, sc] = rk.split(":");
      try { deps.exec(`auditctl -d always,exit -F arch=${arch} -S ${sc} -F key=${auditKey}`); }
      catch (e) { warnOnce(`rule-remove ${rk}`, e); }
      ourSyscallRules.delete(rk);
    }
    for (const p of Array.from(ourWatches)) {
      try { deps.exec(`auditctl -W ${shq(p)} -p r -k ${auditKey}`); }
      catch (e) { warnOnce(`watch-remove ${p}`, e); }
      ourWatches.delete(p);
    }
  }

  function closeTailFd() {
    if (tailFd !== null) { try { deps.closeSync(tailFd); } catch {} tailFd = null; }
  }

  // ── Rotation-aware audit.log tail ──
  // HOLDS an fd across ticks and drains the HELD inode via fstat(fd) — after a
  // rename-rotation (auditd's default max_log_file_action=ROTATE) the held fd still
  // points at the OLD file, so its un-read tail (T1003 credential-dumping records:
  // ptrace/process_vm_readv/etc/shadow) is recovered before switching. The old code
  // opened the PATH fresh each tick and reset tailPos=0 on inode change, silently
  // dropping the rotated-away file's tail — the R333 class. The MAX_TAIL_READ_BYTES
  // per-tick cap is preserved: the switch to a rotated inode happens ONLY once the
  // held inode is fully drained, so a credential-dumper flood just delays the switch.
  function pollTail() {
    try {
      if (tailFd === null) {
        let st0;
        try { st0 = deps.statSync(auditLogPath); } catch { return; }
        try { tailFd = deps.openSync(auditLogPath, "r"); } catch { return; }
        tailIno = st0.ino;
      }
      let heldSize;
      try { heldSize = deps.fstatSync(tailFd).size; } catch { closeTailFd(); return; }
      if (heldSize < tailPos) { tailPos = 0; tailCarry = ""; } // in-place truncation
      if (heldSize > tailPos) {
        const want = Math.min(heldSize - tailPos, MAX_TAIL_READ_BYTES);
        const buf = Buffer.alloc(want);
        const n = deps.readSync(tailFd, buf, 0, want, tailPos);
        if (n > 0) {
          tailPos += n;
          const text = tailCarry + buf.slice(0, n).toString("utf8");
          const lines = text.split("\n");
          tailCarry = lines.pop() || "";
          for (const line of lines) ingestLine(line);
        }
      }
      // Switch to a rename-rotated new inode ONLY after the held inode is drained.
      if (tailPos >= heldSize) {
        let st;
        try { st = deps.statSync(auditLogPath); } catch { st = null; }
        if (st && st.ino !== tailIno) {
          closeTailFd();
          try { tailFd = deps.openSync(auditLogPath, "r"); } catch { tailFd = null; return; }
          tailIno = st.ino; tailPos = 0; tailCarry = "";
        }
      }
      finalizeStale(false);
      maybeEmitDropSummary();
    } catch (e) {
      warnOnce("tail", e);
    }
  }

  function startTail() {
    if (tailTimer) return;
    try {
      const st = deps.statSync(auditLogPath);
      tailPos = st.size; tailIno = st.ino;
    } catch {
      tailPos = 0; tailIno = null;
    }
    tailTimer = setInterval(pollTail, tailIntervalMs);
    if (tailTimer.unref) tailTimer.unref();
  }

  // ── ps-diff cmdline poll (Linux no-auditd cmdline tools + macOS) ──
  function psCommand() {
    return platform === "darwin"
      ? "ps -ax -o pid=,ppid=,user=,comm=,command= 2>/dev/null"
      : "ps -eo pid=,ppid=,user=,comm=,args= 2>/dev/null";
  }

  function parsePs(text) {
    const rows = [];
    for (const line of String(text || "").split("\n")) {
      const s = line.trim();
      if (!s) continue;
      const m = s.match(/^(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.*)$/);
      if (!m) continue;
      rows.push({
        pid: parseInt(m[1], 10),
        ppid: parseInt(m[2], 10),
        user: m[3],
        comm: m[4].replace(/^.*[\\/]/, ""),
        cmdline: (m[5] || m[4]).trim(),
      });
    }
    return rows;
  }

  function pollPs() {
    let out;
    try { out = deps.exec(psCommand()); } catch (e) { warnOnce("ps", e); return; }
    const rows = parsePs(out);
    const byPid = new Map(rows.map((r) => [r.pid, r]));
    const current = new Set(rows.map((r) => r.pid));
    if (knownPids === null) { knownPids = current; return; } // seed silently
    let produced = 0;
    for (const r of rows) {
      if (knownPids.has(r.pid)) continue;
      if (produced >= MAX_NEW_PIDS_PER_TICK) break;
      produced++;
      const parent = byPid.get(r.ppid);
      evalCmdline({
        pid: r.pid, cmdline: r.cmdline, user: r.user, comm: r.comm,
        ppid: r.ppid, parentName: parent ? parent.comm : undefined,
      });
    }
    knownPids = current;
    maybeEmitDropSummary();
  }

  // ── Windows wevtutil poll ──
  function pollWindows() {
    const scan = (channel, query) => {
      try {
        const scanKey = `${channel}|${query}`;
        const cursor = winCursors.get(scanKey);
        // Seed silently on first sighting of a channel (see proctree pollWindows):
        // record the cursor and process nothing, so startup doesn't replay
        // arbitrarily-old history as if it just happened.
        if (cursor === undefined) {
          winCursors.set(scanKey, new Date(now()).toISOString());
          return;
        }
        // Strict `>` (was `>=`) so the boundary event isn't re-emitted each poll.
        const timeFilter = ` and TimeCreated[@SystemTime > '${cursor}']`;
        // Oldest-first (/rd:false) + XML (/f:xml) — Round 342, mirroring the Round
        // 327 startWindowsEventWatcher fix. /rd:false makes the /c cap keep the
        // OLDEST events so a credential-access burst > /c (e.g. an LSASS
        // handle-access storm amid normal object-access noise) drains across polls
        // instead of dropping its START — the most forensically important events.
        // /f:xml yields the UTC `SystemTime` the cursor compares against (the text
        // `Date:` field is machine-LOCAL and would skew the cursor by the TZ offset).
        const cmd = `wevtutil qe ${channel} "/q:*[System[(${query})${timeFilter}]]" /f:xml /rd:false /c:200 2>nul`;
        const out = String(deps.exec(cmd) || "");
        if (!out.trim()) return;
        // Each record is a self-contained `<Event …>…</Event>` element.
        const blocks = out.split(/(?=<Event\b)/).filter((b) => b.includes("</Event>"));
        // Advance the per-channel cursor to the newest event ACTUALLY returned,
        // not wall-clock now() — a capped burst resumes mid-burst next poll and
        // drains the tail. Per-channel (keyed by channel+query) so a busier
        // channel's higher watermark can't skip an un-returned tail on a quieter one.
        let maxSystemTime = null;
        for (const block of blocks) {
          handleWindowsEvent(block);
          const tsMatch = block.match(/SystemTime=['"]([^'"]+)['"]/);
          if (tsMatch && (maxSystemTime === null || tsMatch[1] > maxSystemTime)) {
            maxSystemTime = tsMatch[1];
          }
        }
        if (maxSystemTime) winCursors.set(scanKey, maxSystemTime);
      } catch (e) { warnOnce(`win-scan ${channel}`, e); }
    };
    scan("Microsoft-Windows-Sysmon/Operational", "EventID=10");
    scan("Microsoft-Windows-Sysmon/Operational", "EventID=1");
    scan("Security", "EventID=4656 or EventID=4663");
    scan("Security", "EventID=4688");
    maybeEmitDropSummary();
  }

  function sysmonChannelPresent() {
    try { return String(deps.exec('wevtutil gli "Microsoft-Windows-Sysmon/Operational" 2>nul') || "").trim().length > 0; }
    catch { return false; }
  }

  // ── Lifecycle ──
  /**
   * Probe the best source(s) for this platform and arm them. Windows runs its
   * own wevtutil timer; Linux with auditd runs its own audit-tail timer AND is
   * ps-poll-driven for cmdline tools; Linux without auditd and macOS are
   * ps-poll-driven only. Returns the chosen source string.
   */
  function start() {
    try {
      if (platform === "linux") {
        if (auditctlAvailable()) {
          addCredRules();
          startTail();
          source = "auditd+cmdline";
        } else {
          source = "cmdline";
        }
        knownPids = null; // seed the cmdline ps poll on first tick
      } else if (platform === "win32") {
        source = "eventlog";
        try { if (sysmonChannelPresent()) source = "eventlog+sysmon"; } catch {}
        if (!winTimer) {
          winTimer = setInterval(() => { try { pollWindows(); } catch (e) { warnOnce("win-timer", e); } }, 30_000);
          if (winTimer.unref) winTimer.unref();
        }
      } else if (platform === "darwin") {
        knownPids = null;
        source = "cmdline";
      } else {
        source = "none";
      }
    } catch (e) {
      warnOnce("start", e);
      source = source || "none";
    }
    return source;
  }

  /** One poll cycle for the cmdline ps poll (Linux/macOS). No-op elsewhere. */
  function poll() {
    try {
      if (platform === "linux" || platform === "darwin") pollPs();
    } catch (e) {
      warnOnce("poll", e);
    }
  }

  /** True when the agent must drive poll() on an interval (the cmdline ps poll). */
  function isPollDriven() {
    return platform === "linux" || platform === "darwin";
  }

  /** Stop timers and remove ONLY our cred audit rules. Never flushes. */
  function stop() {
    try {
      if (tailTimer) { clearInterval(tailTimer); tailTimer = null; }
      if (winTimer) { clearInterval(winTimer); winTimer = null; }
      closeTailFd();
      removeCredRules();
      groups.clear();
      knownPids = null;
    } catch (e) {
      warnOnce("stop", e);
    }
  }

  return {
    start,
    stop,
    poll,
    isPollDriven,
    getSource: () => source,
    signatureCount: () => signatures.length,
    installedSyscallRules: () => Array.from(ourSyscallRules),
    installedWatches: () => Array.from(ourWatches),
    // Test / simulation hooks (also used internally)
    evalCmdline,
    handleWindowsEvent,
    handleSysmon10,
    handleLsassHandle,
    ingestLine,
    pollPs,
    pollTail,
    pollWindows,
    flush: () => finalizeStale(true),
  };
}

module.exports = {
  createCredGuard,
  AUDIT_KEY,
  AUID_UNSET,
  DEFAULT_MAX_EVENTS_PER_SEC,
  BUILTIN_SIGNATURES,
  DEFAULT_LSASS_WHITELIST,
  // Pure helpers exported for unit tests
  parseSysmon10,
  parseLsassHandleAccess,
  parseAccessMask,
  grantedAccessDangerous,
  handleAccessDangerous,
  compileSignatures,
  techniqueOf,
  baseName,
};

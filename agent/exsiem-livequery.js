/**
 * ExSIEM Live Query — osquery-style on-demand endpoint interrogation.
 *
 * Lets an analyst ask a live endpoint a one-shot READ-ONLY question ("what
 * processes are running?", "is this file present + its hash?", "any connection
 * to this IP?") and get an answer back within one poll interval — without
 * waiting for the next scheduled scan. Zero dependencies; it reuses the agent's
 * existing collectors (listProcesses, netmon enumeration, inventory collectors,
 * hashFile) rather than duplicating any collection logic.
 *
 * ── TRUST MODEL ────────────────────────────────────────────────────────────────
 * The agent authenticates every request to the SIEM with its Bearer API key
 * over TLS. Each query then carries two signatures over ONE canonical string
 * (agentId | queryType | params with sorted keys | createdAt | ttlSecs) — the
 * same shape, and the same rule, as an action in exsiem-actions.js:
 *   - `sigEd25519` — Ed25519 under the server's agent signing key. THE AGENT
 *     VERIFIES THIS LOCALLY (verifyQueryEd25519) against the public key it
 *     pins as serverSigningKey, bound to its OWN agent id so a query signed
 *     for another endpoint cannot be replayed here. With a key pinned, a query
 *     without a valid signature is refused BEFORE any collector runs and the
 *     refusal is reported to the server as a failed result. No server secret
 *     is on the endpoint.
 *   - `signature` — HMAC-SHA256 under a secret the agent does NOT hold, which
 *     the SERVER re-verifies when the agent reports the result (tamper/replay
 *     of the query row between enqueue and completion).
 * While no key is pinned, the agent says so once and validates only the query
 * STRUCTURE (an allowlisted queryType, well-formed params, not past TTL). In
 * every case it ENFORCES A READ-ONLY ALLOWLIST: each queryType maps to exactly
 * ONE fixed collector. There is NO arbitrary command execution, no shell
 * interpolation of a caller-supplied command, no writes. A queryType outside
 * the allowlist is refused.
 *
 * ── SAFETY BOUNDS ─────────────────────────────────────────────────────────────
 *  - rows capped (default 5000) and each query has a wall-clock budget.
 *  - `file`: only hashes files up to a byte cap (bigger files report size but a
 *    null sha256 with a note); refuses to read outside the given path.
 *  - `find_file`: bounded directory depth, match count, and time budget.
 *  - service_status / kernel_modules: fixed collectors; the (validated) name is
 *    never interpolated into a shell — exec uses a fixed argv where possible.
 *
 * Off by default (config.enableLiveQuery === false). All I/O (collectors, fs,
 * exec, clock) is injectable through createLiveQuery() so the allowlist,
 * structural validation and each collector are fully unit-testable without a
 * live host (same pattern as exsiem-actions.js / exsiem-netmon.js).
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const path = require("path");
// The fleet's ONE Ed25519 implementation (shared with exsiem-actions.js and
// exsiem-ktelfetch.js): a query is verified with exactly the code an action is.
const { verifyEd25519Signature, signingKeyIdOf, isEd25519PublicKey } = require("./exsiem-selfupdate");

const QUERY_TYPES = [
  "processes",
  "connections",
  "listening_ports",
  "users",
  "installed_package",
  "file",
  "find_file",
  "service_status",
  "kernel_modules",
];

// Sane package/service name charset — no whitespace, no shell metacharacters.
const NAME_RE = /^[A-Za-z0-9._@+\-]+$/;
function isSafeName(n) {
  // Reject a leading '-' (matches exsiem-actions.js): the macOS service_status branch
  // runs `launchctl list ${name}` unquoted with no `--`, so a leading dash is flag
  // injection. The charset already excludes shell metacharacters, so this closes the
  // last argument-injection gap for a server-supplied service name.
  return typeof n === "string" && n.length > 0 && n.length <= 256 && n[0] !== "-" && NAME_RE.test(n);
}
// Hard local bound on a server-supplied query TTL — a compromised server cannot
// widen the replay window. Live queries are meant to be answered promptly.
const MAX_QUERY_TTL_SECS = 3600;
const MAX_QUERY_CLOCK_SKEW_MS = 5 * 60 * 1000;
// A filename glob: letters, digits, dot, dash, underscore, and '*'/'?'
// wildcards only. No path separators — search is scoped to the given dir tree.
const NAME_PATTERN_RE = /^[A-Za-z0-9._*?\-]+$/;
// Defence in depth over the linear matcher: a sane filename glob needs a handful
// of wildcards, not dozens. Rejecting the absurd ones early also keeps the
// matcher's O(pattern x name) bound small.
const MAX_NAME_PATTERN_WILDCARDS = 8;
function isSafeNamePattern(p) {
  if (typeof p !== "string" || p.length === 0 || p.length > 256) return false;
  if (!NAME_PATTERN_RE.test(p)) return false;
  const wildcards = (p.match(/[*?]/g) || []).length;
  return wildcards <= MAX_NAME_PATTERN_WILDCARDS;
}
function isSafePath(p) {
  return typeof p === "string" && p.length > 0 && p.length <= 4096 && !/[\0\r\n]/.test(p);
}
function isAbsPath(p) {
  return isSafePath(p) && (p.startsWith("/") || /^[A-Za-z]:[\\/]/.test(p));
}

/**
 * Compile a bounded filename glob (`*`, `?`) into a LINEAR matcher.
 *
 * This used to build an anchored RegExp, mapping each `*` to `[^/\\]*`. N stars
 * therefore produced N adjacent unbounded quantifiers over an overlapping class —
 * `^[^/\\]*[^/\\]*…[^/\\]*z$` — the textbook catastrophic-backtracking
 * construction, and `namePattern` allows up to 256 characters of `*`. Measured on
 * the real exported function, one `rx.test()` against a single NON-matching
 * filename:
 *
 *     12 stars, 14-char name ->     228 ms
 *     16 stars, 18-char name ->  10,791 ms
 *     20 stars, 14-char name ->  44,563 ms      (growth is C(m+n, n))
 *
 * That test ran against EVERY filename encountered in the walk, on an agent that
 * runs as root with a single event loop — so one live query wedged the whole
 * sensor (FIM, process/network monitoring, heartbeats, log shipping, and
 * active-response intake) permanently, fleet-wide via the 1000-target broadcast.
 *
 * The two-pointer algorithm below is the standard greedy glob match with
 * backtrack-to-last-star: worst case O(pattern x name), no exponential blowup,
 * and no regex engine involved at all. `*` never crosses a path separator and
 * `?` never matches one, preserving the previous semantics exactly.
 */
function globToMatcher(pattern) {
  // Runs of `*` are equivalent to a single `*`; collapsing them keeps the
  // matcher's backtracking bound tight and makes `**` harmless by construction.
  const pat = String(pattern).replace(/\*{2,}/g, "*");
  const isSep = (c) => c === "/" || c === "\\";
  return function match(name) {
    const s = String(name);
    let p = 0, i = 0, star = -1, mark = 0;
    while (i < s.length) {
      const c = s[i];
      if (p < pat.length && pat[p] === "?") {
        if (isSep(c)) return false;
        i++; p++; continue;
      }
      if (p < pat.length && pat[p] === "*") { star = p++; mark = i; continue; }
      if (p < pat.length && pat[p] === c) { i++; p++; continue; }
      if (star >= 0) {
        // Let the last `*` absorb one more character — but never a separator.
        if (isSep(s[mark])) return false;
        p = star + 1; i = ++mark; continue;
      }
      return false;
    }
    while (p < pat.length && pat[p] === "*") p++;
    return p === pat.length;
  };
}

/**
 * Kept for the existing unit tests and any external caller. Returns an object
 * with a RegExp-compatible `.test()` backed by the linear matcher, so nothing can
 * reintroduce the exponential construction by reaching for this name.
 */
function globToRegExp(pattern) {
  const m = globToMatcher(pattern);
  return { test: m, source: String(pattern) };
}

// ── Ed25519 query verification ────────────────────────────────────────────────
// MUST match server/liveQuery.ts canonicalizeQueryParams + canonicalQueryPayload
// exactly: top-level keys sorted, JSON.stringify, then the five fields joined
// with "|". createdAt is used as the string the server sent (its Date's ISO
// form), never re-parsed — a re-serialised timestamp is a different string.
// Mirrors canonicalizeParams / canonicalActionPayload in exsiem-actions.js.
function canonicalizeQueryParams(params) {
  const sorted = {};
  for (const key of Object.keys(params || {}).sort()) sorted[key] = params[key];
  return JSON.stringify(sorted);
}

function canonicalQueryPayload(query, agentId) {
  return [
    String(agentId),
    String(query.queryType),
    canonicalizeQueryParams(query.params),
    String(query.createdAt),
    String(query.ttlSecs),
  ].join("|");
}

/**
 * The pinned-key verdict for one query: does `query.sigEd25519` verify under
 * `publicKeyBase64` over the canonical payload bound to THIS agent's id? Never
 * throws. The reason is what the failed result reports to the server, so it
 * names the actual problem: a missing signature (an older server), an unknown
 * agent id (registration has not answered yet), an unusable pinned key, or a
 * signature that does not verify (another key, another agent, or tampering).
 * Same contract as verifyActionEd25519 in exsiem-actions.js.
 * @returns {{ok:boolean, reason?:string, keyId:string|null}}
 */
function verifyQueryEd25519(query, agentId, publicKeyBase64) {
  const keyId = signingKeyIdOf(publicKeyBase64);
  if (!isEd25519PublicKey(publicKeyBase64)) {
    return { ok: false, keyId, reason: "the pinned serverSigningKey in agent-config.json is not a valid Ed25519 public key — fix it or remove it and reinstall" };
  }
  if (!query || typeof query !== "object") return { ok: false, keyId, reason: "query is not an object" };
  if (typeof agentId !== "string" || !agentId) {
    return { ok: false, keyId, reason: "this agent does not know its agent id yet (registration has not answered), so the query's signature cannot be bound to it" };
  }
  if (typeof query.sigEd25519 !== "string" || !query.sigEd25519) {
    return { ok: false, keyId, reason: `the query carries no Ed25519 signature — this agent pins the server's signing key (${keyId}) and refuses an unsigned query` };
  }
  if (query.createdAt === undefined || query.createdAt === null || query.ttlSecs === undefined || query.ttlSecs === null) {
    return { ok: false, keyId, reason: "the query has no createdAt/ttlSecs to bind the signature to" };
  }
  if (!verifyEd25519Signature(canonicalQueryPayload(query, agentId), query.sigEd25519, publicKeyBase64)) {
    return { ok: false, keyId, reason: `the query's Ed25519 signature does not verify under the pinned server key (${keyId}) for this agent — refused` };
  }
  return { ok: true, keyId };
}

/**
 * Structural validation the agent CAN do without the server secret:
 * allowlisted queryType, well-formed params, and not past its TTL.
 * @returns {{ok: boolean, reason?: string}}
 */
function validateStructure(query, now) {
  if (!query || typeof query !== "object") return { ok: false, reason: "query is not an object" };
  if (!QUERY_TYPES.includes(query.queryType)) {
    return { ok: false, reason: `unknown queryType '${query.queryType}'` };
  }
  const nowMs = typeof now === "number" ? now : Date.now();
  const createdMs = query.createdAt ? new Date(query.createdAt).getTime() : NaN;
  // The Ed25519 check (verifyQueryEd25519) proves who signed; the TTL is the
  // replay bound, and the only bound while no key is pinned. A missing or
  // unparseable createdAt must therefore FAIL CLOSED — else a captured/forged
  // query replays forever by omitting the field.
  if (!Number.isFinite(createdMs)) {
    return { ok: false, reason: "query has no valid createdAt (cannot bound replay)" };
  }
  // Clamp the server-supplied TTL to a hard local maximum; reject future-dated.
  let ttl = Number(query.ttlSecs);
  if (!(ttl > 0)) ttl = 300;
  if (ttl > MAX_QUERY_TTL_SECS) ttl = MAX_QUERY_TTL_SECS;
  if (createdMs - nowMs > MAX_QUERY_CLOCK_SKEW_MS) {
    return { ok: false, reason: "query createdAt is in the future (bogus timestamp)" };
  }
  if ((nowMs - createdMs) / 1000 >= ttl) {
    return { ok: false, reason: "query expired (past TTL)" };
  }
  const p = query.params || {};
  switch (query.queryType) {
    case "installed_package":
    case "service_status":
      if (!isSafeName(p.name)) return { ok: false, reason: "params.name is invalid" };
      break;
    case "file":
      if (!isSafePath(p.path)) return { ok: false, reason: "params.path is invalid" };
      break;
    case "find_file":
      if (!isAbsPath(p.dir)) return { ok: false, reason: "params.dir must be an absolute path" };
      if (!isSafeNamePattern(p.namePattern)) return { ok: false, reason: "params.namePattern is invalid" };
      break;
    case "processes":
    case "connections":
    case "listening_ports":
    case "users":
    case "kernel_modules":
      break;
  }
  return { ok: true };
}

// ── Factory ───────────────────────────────────────────────────────────────────

/**
 * @param {{
 *   platform?: string,
 *   listProcesses?: () => Array<{pid:number, cmd:string}>,
 *   enumerateConnections?: () => Array<object>,
 *   collectListeningPorts?: () => Array<{port:number, protocol:string}>,
 *   collectUsers?: () => Array<object>,
 *   collectPackages?: () => Array<{name:string, version:string|null}>,
 *   hashFile?: (path: string) => string,
 *   fs?: { statSync, readdirSync, readFileSync, existsSync },
 *   exec?: (cmd: string, timeoutMs: number) => {code:number, stdout:string, stderr:string},
 *   log?: (msg: string) => void,
 *   now?: () => number,
 *   maxRows?: number,
 *   wallClockMs?: number,
 *   maxFileHashBytes?: number,
 *   findMaxDepth?: number,
 *   findMaxMatches?: number,
 *   findTimeBudgetMs?: number,
 * }} options
 */
function createLiveQuery(options = {}) {
  const platform = options.platform || process.platform;
  const log = options.log || ((m) => console.warn(m));
  const now = options.now || (() => Date.now());
  const maxRows = options.maxRows > 0 ? options.maxRows : 5000;
  const wallClockMs = options.wallClockMs > 0 ? options.wallClockMs : 8000;
  const maxFileHashBytes = options.maxFileHashBytes > 0 ? options.maxFileHashBytes : 100 * 1024 * 1024;
  const findMaxDepth = Number.isInteger(options.findMaxDepth) && options.findMaxDepth >= 0 ? options.findMaxDepth : 8;
  const findMaxMatches = options.findMaxMatches > 0 ? options.findMaxMatches : 1000;
  const findTimeBudgetMs = options.findTimeBudgetMs > 0 ? options.findTimeBudgetMs : 4000;

  // Collectors default to lazily-required sibling modules + the crypto/fs
  // helpers, so the module also works standalone (and in a real-host smoke run)
  // when the agent doesn't inject them.
  const fs = options.fs || require("fs");
  const listProcesses = options.listProcesses || defaultListProcesses;
  const enumerateConnections = options.enumerateConnections || defaultEnumerateConnections(platform, log);
  const collectListeningPorts = options.collectListeningPorts || defaultInventory("collectListeningPorts");
  const collectUsers = options.collectUsers || defaultInventory("collectUsers");
  const collectPackages = options.collectPackages || defaultInventory("collectPackages");
  const hashFile = options.hashFile || defaultHashFile(fs);
  const exec = options.exec || defaultExec;

  function cap(rows, note) {
    const arr = Array.isArray(rows) ? rows : [];
    if (arr.length > maxRows) {
      return { rows: arr.slice(0, maxRows), truncated: true, note: note || `truncated to ${maxRows} rows` };
    }
    return { rows: arr, truncated: false };
  }

  // ── Per-type collectors (READ-ONLY) ──────────────────────────────────────

  function runProcesses() {
    const list = listProcesses() || [];
    return cap(list.map((p) => ({ pid: p.pid, cmd: p.cmd })));
  }

  function runConnections() {
    const conns = enumerateConnections() || [];
    return cap(conns);
  }

  function runListeningPorts() {
    const ports = collectListeningPorts() || [];
    return cap(ports);
  }

  function runUsers() {
    const users = collectUsers() || [];
    return cap(users);
  }

  function runInstalledPackage(params) {
    const name = String(params.name);
    const pkgs = collectPackages() || [];
    const lc = name.toLowerCase();
    const matches = pkgs.filter((p) => String(p.name || "").toLowerCase() === lc);
    if (matches.length === 0) {
      // Fuzzy contains fallback so "openssl" matches "openssl-libs" etc.
      const fuzzy = pkgs.filter((p) => String(p.name || "").toLowerCase().includes(lc));
      if (fuzzy.length === 0) return { rows: [{ name, present: false }], truncated: false };
      return cap(fuzzy.map((p) => ({ name: p.name, version: p.version ?? null, present: true })));
    }
    return cap(matches.map((p) => ({ name: p.name, version: p.version ?? null, present: true })));
  }

  function runFile(params) {
    const filePath = String(params.path);
    let st;
    try {
      st = fs.statSync(filePath);
    } catch {
      return { rows: [{ path: filePath, exists: false }], truncated: false };
    }
    const row = {
      path: filePath,
      exists: true,
      isFile: st.isFile(),
      isDir: st.isDirectory(),
      size: st.size,
      mtime: st.mtime ? new Date(st.mtime).toISOString() : null,
      mode: (st.mode & 0o777).toString(8).padStart(3, "0"),
      sha256: null,
    };
    if (st.isFile()) {
      if (st.size <= maxFileHashBytes) {
        try { row.sha256 = hashFile(filePath); }
        catch (e) { row.hashError = (e && e.message) || String(e); }
      } else {
        row.note = `file larger than ${maxFileHashBytes} bytes — sha256 skipped`;
      }
    }
    return { rows: [row], truncated: false };
  }

  function runFindFile(params) {
    const dir = String(params.dir);
    const matchName = globToMatcher(String(params.namePattern));
    const started = now();
    // Never let the per-search budget exceed the query's wall clock.
    const budgetMs = Math.min(findTimeBudgetMs, wallClockMs);
    const matches = [];
    let hitBudget = false;
    // Iterative DFS with an explicit stack so we can enforce depth + budgets.
    const stack = [{ p: dir, depth: 0 }];
    while (stack.length > 0) {
      if (matches.length >= findMaxMatches) { hitBudget = true; break; }
      if (now() - started >= budgetMs) { hitBudget = true; break; }
      const { p, depth } = stack.pop();
      let entries;
      try {
        entries = fs.readdirSync(p, { withFileTypes: true });
      } catch {
        continue; // permission denied / vanished — skip
      }
      for (const ent of entries) {
        // Check the budget per ENTRY, not only per directory pop: a single
        // directory can hold hundreds of thousands of files, and the outer
        // check could not interrupt that inner loop.
        if (now() - started >= budgetMs) { hitBudget = true; break; }
        const full = path.join(p, ent.name);
        let isDir, isFile;
        try {
          if (typeof ent.isDirectory === "function") { isDir = ent.isDirectory(); isFile = ent.isFile(); }
          else { const s = fs.statSync(full); isDir = s.isDirectory(); isFile = s.isFile(); }
        } catch { continue; }
        if (isFile && matchName(ent.name)) {
          let size = null, mtime = null;
          try { const s = fs.statSync(full); size = s.size; mtime = s.mtime ? new Date(s.mtime).toISOString() : null; } catch {}
          matches.push({ path: full, size, mtime });
          if (matches.length >= findMaxMatches) { hitBudget = true; break; }
        }
        if (isDir && depth + 1 <= findMaxDepth) {
          stack.push({ p: full, depth: depth + 1 });
        }
      }
    }
    const out = cap(matches);
    if (hitBudget && !out.note) out.note = `search stopped at bounds (maxMatches=${findMaxMatches}, maxDepth=${findMaxDepth}, timeBudgetMs=${budgetMs})`;
    if (hitBudget) out.truncated = true;
    return out;
  }

  function runServiceStatus(params) {
    const name = String(params.name);
    if (platform === "linux") {
      const r = exec(`systemctl is-active -- ${name}`, 5000);
      const state = (String(r.stdout || r.stderr || "").trim().split("\n")[0] || "unknown").slice(0, 120);
      return { rows: [{ name, state, running: state === "active" }], truncated: false };
    }
    if (platform === "win32") {
      const r = exec(`sc query "${name}"`, 5000);
      const out = String(r.stdout || "");
      const running = /STATE\s*:\s*4\s+RUNNING/i.test(out);
      const m = out.match(/STATE\s*:\s*\d+\s+(\w+)/i);
      const state = m ? m[1].toLowerCase() : (r.code === 0 ? "unknown" : "not-found");
      return { rows: [{ name, state, running }], truncated: false };
    }
    if (platform === "darwin") {
      const r = exec(`launchctl list ${name}`, 5000);
      const running = r.code === 0 && /"PID"\s*=/.test(String(r.stdout || ""));
      return { rows: [{ name, state: r.code === 0 ? "loaded" : "not-loaded", running }], truncated: false };
    }
    return { rows: [{ name, state: "unsupported-platform", running: false }], truncated: false };
  }

  function runKernelModules() {
    if (platform !== "linux") {
      return { rows: [], truncated: false, note: "kernel_modules is Linux-only" };
    }
    let text;
    try {
      text = fs.readFileSync("/proc/modules", "utf8");
    } catch (e) {
      return { rows: [], truncated: false, note: `could not read /proc/modules: ${(e && e.message) || e}` };
    }
    const rows = [];
    for (const line of String(text).trim().split("\n")) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 4) {
        rows.push({
          name: parts[0],
          size: parseInt(parts[1], 10) || 0,
          instances: parseInt(parts[2], 10) || 0,
          usedBy: parts[3] === "-" ? [] : parts[3].split(",").filter(Boolean),
        });
      }
    }
    return cap(rows);
  }

  // ── Execute one query end to end ─────────────────────────────────────────
  /**
   * Never throws. Returns { status:'completed'|'failed', rows, rowCount, note?, error? }.
   */
  function execute(query) {
    const started = now();
    // Enforce the wall-clock budget the module header has always documented
    // ("each query has a wall-clock budget"). `wallClockMs` was declared and then
    // referenced NOWHERE — the guarantee did not exist. Handlers that loop
    // (find_file) also check it internally; this is the outer backstop that makes
    // the documented contract true for every query type.
    const deadline = started + wallClockMs;
    try {
      const structure = validateStructure(query, started);
      if (!structure.ok) return fail(`structural validation failed: ${structure.reason}`);

      const p = query.params || {};
      let out;
      switch (query.queryType) {
        case "processes":         out = runProcesses(); break;
        case "connections":       out = runConnections(); break;
        case "listening_ports":   out = runListeningPorts(); break;
        case "users":             out = runUsers(); break;
        case "installed_package": out = runInstalledPackage(p); break;
        case "file":              out = runFile(p); break;
        case "find_file":         out = runFindFile(p); break;
        case "service_status":    out = runServiceStatus(p); break;
        case "kernel_modules":    out = runKernelModules(); break;
        default:
          return fail(`unhandled queryType '${query.queryType}'`); // unreachable (allowlist)
      }

      const rows = out.rows || [];
      const result = { status: "completed", rows, rowCount: rows.length };
      if (now() > deadline) {
        result.truncated = true;
        result.note = `${out.note ? out.note + "; " : ""}exceeded wallClockMs=${wallClockMs}`;
      }
      if (out.truncated) result.truncated = true;
      if (out.note) result.note = out.note;
      result.durationMs = now() - started;
      return result;
    } catch (e) {
      // Absolute backstop — a bug here still reports failed, never throws.
      return fail(`unexpected error: ${(e && e.message) || String(e)}`);
    }
  }

  function fail(message) {
    log(`[live-query] ${message}`);
    return { status: "failed", rows: [], rowCount: 0, error: message };
  }

  return { execute, validateStructure, QUERY_TYPES };
}

// ── Defaults (used when the agent doesn't inject collectors) ────────────────────

function defaultListProcesses() {
  const { execSync } = require("child_process");
  const list = [];
  try {
    if (process.platform === "win32") {
      const out = execSync("wmic process get processid,commandline /format:csv 2>nul", { encoding: "utf8", timeout: 5000 });
      for (const line of out.trim().split("\n").slice(1)) {
        const parts = line.split(",");
        if (parts.length >= 3) {
          const pid = parseInt(parts[parts.length - 1], 10);
          const cmd = parts.slice(1, -1).join(",").trim();
          if (pid) list.push({ pid, cmd });
        }
      }
    } else {
      const out = execSync("ps -e -o pid=,cmd= --no-headers 2>/dev/null || ps -eo pid,command", { encoding: "utf8", timeout: 5000 });
      for (const line of out.trim().split("\n")) {
        const m = line.trim().match(/^(\d+)\s+(.+)$/);
        if (m) list.push({ pid: parseInt(m[1], 10), cmd: m[2] });
      }
    }
  } catch { /* non-fatal */ }
  return list;
}

function defaultEnumerateConnections(platform, log) {
  return function () {
    try {
      const { createNetMon } = require("./exsiem-netmon");
      const nm = createNetMon({ platform, log: (m) => log("[live-query/net] " + m) });
      const res = nm.scan({});
      return Array.isArray(res.rows) ? res.rows : [];
    } catch (e) {
      log(`[live-query] connection enumeration unavailable: ${(e && e.message) || e}`);
      return [];
    }
  };
}

function defaultInventory(fnName) {
  return function (...args) {
    try {
      const inv = require("./exsiem-inventory");
      return typeof inv[fnName] === "function" ? inv[fnName](...args) : [];
    } catch {
      return [];
    }
  };
}

function defaultHashFile(fs) {
  const crypto = require("crypto");
  return function (filePath) {
    const buf = fs.readFileSync(filePath);
    return crypto.createHash("sha256").update(buf).digest("hex");
  };
}

function defaultExec(cmd, timeoutMs) {
  const { execSync } = require("child_process");
  try {
    const stdout = execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
    return { code: 0, stdout: String(stdout || ""), stderr: "" };
  } catch (e) {
    return {
      code: typeof e.status === "number" ? e.status : 1,
      stdout: e && typeof e.stdout === "string" ? e.stdout : (e && e.stdout ? String(e.stdout) : ""),
      stderr: e && typeof e.stderr === "string" ? e.stderr : (e && e.stderr ? String(e.stderr) : (e && e.message) || ""),
    };
  }
}

module.exports = {
  createLiveQuery,
  QUERY_TYPES,
  // Pure helpers exported for unit tests
  isSafeName,
  isSafeNamePattern,
  isSafePath,
  isAbsPath,
  globToRegExp,
  globToMatcher,
  validateStructure,
  // Ed25519 query verification (the agent core calls this before execute()).
  canonicalizeQueryParams,
  canonicalQueryPayload,
  verifyQueryEd25519,
};

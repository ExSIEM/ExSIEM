/**
 * The agent console: a small page, served by the running agent on this
 * machine's loopback address, for the person debugging it.
 *
 * Until now an agent could be looked into only through its log (journalctl,
 * the Windows scheduled task's output) and, on Windows, the read-only
 * status.json behind the notification-area icon. What an administrator at the
 * machine actually asks — is it talking to ExSIEM, which modules are running
 * and from what source, which setting is in force and who set it, what did it
 * just log, does it work if I try now — had no answer short of reading the
 * code. This page answers them, and the same module is a terminal tool for a
 * server with no browser:
 *
 *   sudo exsiem-console              the address of the page, with its key
 *   sudo exsiem-console status       the same overview in the terminal
 *   sudo exsiem-console logs         the agent's recent log lines
 *   sudo exsiem-console test         ask ExSIEM now, and say what happened
 *   sudo exsiem-console run <action> pull-config | flush | inventory | sca | rootcheck
 *   sudo exsiem-console debug on|off detailed delivery logging, for 30 minutes
 *
 * (On Windows: ExSIEMAgent.exe --agent-console, or "Agent console" in the icon's
 * menu; both ask for Administrator.)
 *
 * WHO CAN USE IT. Only someone who can read console.json, which the agent
 * writes on every start with a fresh 256-bit key: mode 0600 in the install
 * directory (root only) on Linux and macOS, and on Windows a new file in an
 * install directory only SYSTEM and Administrators can read. Every API call
 * carries the key in an Authorization header — never a cookie, so another web
 * page in the same browser cannot make the browser send it (no CSRF), and the
 * page reads it from the URL's #fragment, which a browser never sends anywhere.
 *
 * WHERE IT LISTENS. 127.0.0.1 only, on a port the kernel chooses (written to
 * console.json), and it answers only requests whose Host names a loopback
 * address: a web page that re-points its own domain at 127.0.0.1 (DNS
 * rebinding) is refused before the key is even looked at. Any port in Host is
 * accepted, so `ssh -L 8765:127.0.0.1:<port>` from a workstation works.
 *
 * WHAT IT CAN DO. Read, and the handful of things an administrator does while
 * debugging: contact ExSIEM now, pull the central configuration, deliver the
 * queue, run the inventory / configuration assessment / rootcheck now, and turn
 * on detailed delivery logging for a while. It changes no setting: a setting
 * is shown with where it comes from (central ones are changed in ExSIEM,
 * local ones in agent-config.json), because a second place to change them would
 * fight the signed central configuration.
 *
 * WHAT IT NEVER SHOWS: a setting whose name says it is a secret (key, token,
 * secret, password, certificate) is shown as "(set)", and any secret value that
 * appears in a log line is replaced before the line is kept.
 *
 * #StumpIndustriesLLC;)
 */
"use strict";

const fs = require("fs");
const http = require("http");
const path = require("path");
const crypto = require("crypto");

const SCHEMA = 1;
const STATE_FILE = "console.json";
const SECRET_KEY = /key|token|secret|password|passphrase|credential|cert|pem|cookie/i;
const LOOPBACK_HOST = /^(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$/i;
const MAX_BODY = 1024;
const DEBUG_MINUTES = 30;

/** A setting's value as the console shows it: secrets never leave the agent. */
function redactSetting(key, value) {
  if (SECRET_KEY.test(key)) {
    const set = value !== undefined && value !== null && value !== "" && !(Array.isArray(value) && value.length === 0);
    return set ? "(set)" : "(not set)";
  }
  if (value === undefined) return null;
  if (typeof value === "string" && value.length > 2000) return value.slice(0, 2000) + "…";
  return value;
}

/** Replace every secret value (longer than 5 characters) found in a text. */
function scrub(text, secrets) {
  let out = String(text);
  for (const s of secrets || []) {
    if (typeof s === "string" && s.length > 5) out = out.split(s).join("[redacted]");
  }
  // Credentials in a URL, and bearer tokens, whatever produced them.
  out = out.replace(/(\/\/[^/\s:@]+:)[^@\s/]+@/g, "$1[redacted]@").replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, "$1[redacted]");
  return out;
}

/**
 * The agent's recent log lines, kept in memory (last `max`) for the console.
 * hook(target) wraps target.log/warn/error so each line is still printed as
 * before and also kept — scrubbed of secrets first.
 */
function createLogRing(max, getSecrets) {
  const cap = max > 0 ? max : 500;
  const lines = [];
  let seq = 0;
  function add(level, args) {
    try {
      const text = args.map((a) => (typeof a === "string" ? a : a instanceof Error ? a.message : (() => { try { return JSON.stringify(a); } catch { return String(a); } })())).join(" ");
      lines.push({ seq: ++seq, t: new Date().toISOString(), level, text: scrub(text, getSecrets ? getSecrets() : []).slice(0, 4000) });
      if (lines.length > cap) lines.splice(0, lines.length - cap);
    } catch { /* keeping a log line never breaks logging */ }
  }
  return {
    add,
    hook(target) {
      for (const level of ["log", "warn", "error"]) {
        const orig = target[level].bind(target);
        target[level] = (...args) => { add(level === "log" ? "info" : level, args); return orig(...args); };
      }
    },
    since(after, limit) {
      const a = Number(after) || 0;
      const out = lines.filter((l) => l.seq > a);
      return out.slice(-(limit > 0 ? limit : cap));
    },
  };
}

function timingSafeEqualStr(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/**
 * Write console.json so that only its owner can read it: removed first, then
 * created exclusively with mode 0600 (writing over an existing file would keep
 * that file's mode).
 */
function writePrivate(file, data, fsimpl) {
  const f = fsimpl || fs;
  try { f.unlinkSync(file); } catch { /* not there */ }
  f.writeFileSync(file, data, { mode: 0o600, flag: "wx" });
  try { f.chmodSync(file, 0o600); } catch { /* Windows: the directory's ACL protects it */ }
}

/**
 * @param {{
 *   dir: string,                         where console.json goes (the install directory)
 *   port?: number,                       0 (default): one the kernel chooses
 *   version?: string,
 *   log?: (m: string) => void,
 *   overview: () => object,              status + modules, built by the agent on each request
 *   settings: () => Array<{ key: string, value: any, source: string }>,
 *   logs: ReturnType<typeof createLogRing>,
 *   actions: Record<string, { label: string, run: () => Promise<any> }>,
 *   debug: { get: () => any, set: (on: boolean) => any },
 *   fsimpl?: typeof fs, token?: string,
 * }} options
 */
function createLocalConsole(options) {
  const log = options.log || ((m) => console.log(m));
  const token = options.token || crypto.randomBytes(32).toString("hex");
  const stateFile = path.join(options.dir, STATE_FILE);
  let server = null;
  let port = 0;
  const failures = [];
  let lockedUntil = 0;

  function send(res, code, body, type) {
    const isJson = type === undefined;
    const payload = isJson ? JSON.stringify(body) : String(body);
    res.writeHead(code, {
      "Content-Type": isJson ? "application/json; charset=utf-8" : type,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    });
    res.end(payload);
  }

  function authorised(req) {
    const now = Date.now();
    if (now < lockedUntil) return "locked";
    const m = /^Bearer\s+([0-9a-f]{64})$/i.exec(String(req.headers.authorization || ""));
    if (m && timingSafeEqualStr(m[1].toLowerCase(), token)) return "ok";
    failures.push(now);
    while (failures.length && failures[0] < now - 60_000) failures.shift();
    if (failures.length >= 20) { lockedUntil = now + 60_000; failures.length = 0; }
    return "no";
  }

  function readBody(req) {
    return new Promise((resolve) => {
      let size = 0; const parts = [];
      req.on("data", (c) => { size += c.length; if (size <= MAX_BODY) parts.push(c); });
      req.on("end", () => {
        if (size > MAX_BODY) return resolve(null);
        try { resolve(parts.length ? JSON.parse(Buffer.concat(parts).toString("utf8")) : {}); } catch { resolve(null); }
      });
      req.on("error", () => resolve(null));
    });
  }

  async function handle(req, res) {
    // DNS rebinding: a page on evil.example re-pointed at 127.0.0.1 arrives
    // with Host: evil.example. Refused before anything else is read.
    const host = String(req.headers.host || "");
    if (!LOOPBACK_HOST.test(host)) return send(res, 421, { error: "this console answers only on the loopback address" });
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const p = url.pathname;

    if (req.method === "GET" && (p === "/" || p === "/index.html")) return send(res, 200, PAGE_HTML, "text/html; charset=utf-8");
    if (req.method === "GET" && p === "/console.js") return send(res, 200, PAGE_JS, "text/javascript; charset=utf-8");
    if (req.method === "GET" && p === "/console.css") return send(res, 200, PAGE_CSS, "text/css; charset=utf-8");
    if (!p.startsWith("/api/")) return send(res, 404, { error: "not found" });

    // A browser always sends Origin on a cross-site request; when present it
    // must be this page's own (any loopback host).
    const origin = req.headers.origin;
    if (origin !== undefined && !/^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$/i.test(String(origin))) {
      return send(res, 403, { error: "cross-origin request refused" });
    }
    const auth = authorised(req);
    if (auth === "locked") return send(res, 429, { error: "too many wrong keys; try again in a minute" });
    if (auth !== "ok") return send(res, 401, { error: "the console key is missing or wrong — open the address `exsiem-console` prints" });

    try {
      if (req.method === "GET" && p === "/api/overview") {
        return send(res, 200, {
          ...options.overview(),
          debug: options.debug.get(),
          actions: Object.entries(options.actions).map(([id, a]) => ({ id, label: a.label })),
          consoleVersion: SCHEMA,
          generatedAt: new Date().toISOString(),
        });
      }
      if (req.method === "GET" && p === "/api/settings") {
        const rows = options.settings().map((s) => ({ key: s.key, value: redactSetting(s.key, s.value), source: s.source }));
        return send(res, 200, { settings: rows });
      }
      if (req.method === "GET" && p === "/api/logs") {
        return send(res, 200, { lines: options.logs.since(url.searchParams.get("after"), Math.min(1000, Number(url.searchParams.get("limit")) || 300)) });
      }
      if (req.method === "POST" && p === "/api/debug") {
        const body = await readBody(req);
        if (!body || typeof body.on !== "boolean") return send(res, 400, { error: 'send {"on": true} or {"on": false}' });
        const state = options.debug.set(body.on);
        log(`[console] detailed delivery logging turned ${body.on ? `ON for ${DEBUG_MINUTES} minutes` : "off"} from the agent console`);
        return send(res, 200, { debug: state });
      }
      const am = /^\/api\/action\/([a-z-]{1,40})$/.exec(p);
      if (req.method === "POST" && am) {
        const action = Object.prototype.hasOwnProperty.call(options.actions, am[1]) ? options.actions[am[1]] : null;
        if (!action) return send(res, 404, { error: `no action "${am[1]}"` });
        const body = await readBody(req);
        if (body === null) return send(res, 400, { error: "the request body is not JSON" });
        log(`[console] "${action.label}" requested from the agent console`);
        const t0 = Date.now();
        let result;
        try { result = await action.run(); } catch (e) { result = { ok: false, detail: e && e.message ? e.message : String(e) }; }
        const r = result && typeof result === "object" ? result : { ok: !!result };
        return send(res, 200, { action: am[1], ok: r.ok !== false, detail: r.detail ?? null, ms: Date.now() - t0 });
      }
      return send(res, 404, { error: "not found" });
    } catch (e) {
      return send(res, 500, { error: e && e.message ? e.message : String(e) });
    }
  }

  return {
    token,
    stateFile,
    /** Listen on 127.0.0.1 and write console.json. Resolves to the port, or null if it could not listen. */
    start() {
      return new Promise((resolve) => {
        server = http.createServer((req, res) => { handle(req, res).catch(() => { try { send(res, 500, { error: "internal error" }); } catch {} }); });
        server.on("error", (e) => { log(`[console] not started: ${e.message}`); server = null; resolve(null); });
        server.listen(options.port > 0 ? options.port : 0, "127.0.0.1", () => {
          port = server.address().port;
          try {
            writePrivate(stateFile, JSON.stringify({ schema: SCHEMA, pid: process.pid, port, url: `http://127.0.0.1:${port}/`, token, version: options.version || "", startedAt: new Date().toISOString() }, null, 2) + "\n", options.fsimpl);
          } catch (e) {
            log(`[console] listening on 127.0.0.1:${port}, but ${stateFile} could not be written (${e.message}) — nobody can get its key, so it is closed again`);
            server.close(); server = null; return resolve(null);
          }
          if (server.unref) server.unref();
          resolve(port);
        });
      });
    },
    stop() {
      try { if (server) server.close(); } catch {}
      server = null;
      try {
        const cur = JSON.parse((options.fsimpl || fs).readFileSync(stateFile, "utf8"));
        if (cur && cur.pid === process.pid) (options.fsimpl || fs).unlinkSync(stateFile);
      } catch { /* already gone */ }
    },
    port: () => port,
    url: () => (port ? `http://127.0.0.1:${port}/#t=${token}` : null),
  };
}

/**
 * Detailed delivery logging, on for a while and then off by itself: it is for
 * watching a problem happen, and a forgotten switch would fill the log.
 */
function createDebugSwitch(opts) {
  const now = (opts && opts.now) || (() => Date.now());
  const minutes = (opts && opts.minutes) || DEBUG_MINUTES;
  let until = 0;
  return {
    on: () => now() < until,
    get: () => (now() < until ? { on: true, until: new Date(until).toISOString() } : { on: false, until: null }),
    set(on) { until = on ? now() + minutes * 60_000 : 0; return this.get(); },
  };
}

// ── the page ──────────────────────────────────────────────────────────────────
// One HTML page, one script, one stylesheet, served by the agent itself: no
// CDN, nothing downloaded, so it works on a host with no internet access. The
// script only talks to /api/ on the same origin, with the key from #t=.
const PAGE_HTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ExSIEM agent console</title><link rel="stylesheet" href="/console.css"></head>
<body>
<header><h1>ExSIEM agent console</h1><span id="host"></span><span id="conn" class="pill">…</span></header>
<nav><button data-tab="overview" class="on">Overview</button><button data-tab="modules">Modules</button><button data-tab="settings">Settings</button><button data-tab="logs">Log</button><button data-tab="tools">Debug tools</button></nav>
<main>
<section id="nokey" hidden><h2 id="nokeyhead">This page needs its key</h2><p>Open the address that <code>sudo exsiem-console</code> prints on this machine (on Windows: <code>ExSIEMAgent.exe --agent-console</code>, or <em>Agent console</em> in the icon's menu). The key changes every time the agent starts.</p></section>
<section id="overview" class="tab"><div id="facts" class="grid"></div></section>
<section id="modules" class="tab" hidden><input id="modfilter" placeholder="Filter modules"><table><thead><tr><th>Module</th><th>State</th></tr></thead><tbody id="modrows"></tbody></table></section>
<section id="settings" class="tab" hidden><p class="note">Settings are read-only here. <b>central</b> ones are changed in ExSIEM (Agents → Configure) and arrive signed; <b>local</b> ones come from agent-config.json or the service's environment. Secrets show only as (set).</p><input id="setfilter" placeholder="Filter settings"><table><thead><tr><th>Setting</th><th>Value</th><th>From</th></tr></thead><tbody id="setrows"></tbody></table></section>
<section id="logs" class="tab" hidden><div class="row"><label><input type="checkbox" id="follow" checked> Follow</label><select id="lvl"><option value="">All levels</option><option value="warn">Warnings and errors</option><option value="error">Errors</option></select><input id="logfilter" placeholder="Filter lines"></div><pre id="loglines"></pre></section>
<section id="tools" class="tab" hidden><p class="note">Each tool runs once, now, in the running agent, and is written to its log.</p><div id="actions" class="actions"></div><div class="row"><b>Detailed delivery logging</b> <span id="dbgstate"></span> <button id="dbgon">On for 30 minutes</button><button id="dbgoff">Off</button></div><pre id="actout"></pre></section>
</main>
<script src="/console.js"></script>
</body></html>
`;

const PAGE_CSS = `
:root{--bg:#0f1419;--panel:#171e26;--line:#26313d;--text:#d9e1e8;--dim:#8a99a8;--ok:#3fb950;--bad:#f85149;--warn:#d29922;--acc:#4ea1ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
header{display:flex;gap:12px;align-items:center;padding:12px 18px;border-bottom:1px solid var(--line)}h1{font-size:17px;margin:0}#host{color:var(--dim)}
.pill{margin-left:auto;padding:3px 10px;border-radius:12px;background:var(--line);font-weight:600}.pill.ok{background:#173d22;color:var(--ok)}.pill.bad{background:#4a1a1a;color:var(--bad)}
nav{display:flex;gap:4px;padding:8px 18px;border-bottom:1px solid var(--line)}nav button,button{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:6px;padding:6px 12px;cursor:pointer}
nav button.on{border-color:var(--acc);color:var(--acc)}button:hover{border-color:var(--acc)}button:disabled{opacity:.5;cursor:wait}
main{padding:16px 18px}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:10px}
.fact{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px}.fact b{display:block;color:var(--dim);font-weight:500;font-size:12px;text-transform:uppercase;letter-spacing:.04em}.fact span{word-break:break-word}
table{width:100%;border-collapse:collapse;margin-top:8px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--dim);font-weight:500}td code{word-break:break-all}
.off{color:var(--dim)}.on{color:var(--ok)}.src{font-size:12px;padding:1px 7px;border-radius:9px;background:var(--line)}.src.central{color:var(--acc)}
input,select{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:6px;padding:6px 9px}input[type=checkbox]{padding:0}
.row{display:flex;gap:10px;align-items:center;margin:10px 0;flex-wrap:wrap}.actions{display:flex;gap:8px;flex-wrap:wrap}.note{color:var(--dim)}
pre{background:#0a0e12;border:1px solid var(--line);border-radius:8px;padding:10px;max-height:65vh;overflow:auto;white-space:pre-wrap;word-break:break-word;font:12px/1.5 ui-monospace,Menlo,Consolas,monospace}
.l-warn{color:var(--warn)}.l-error{color:var(--bad)}
`;

const PAGE_JS = `"use strict";
(function () {
  var m = /[#&]t=([0-9a-f]{64})/i.exec(location.hash);
  if (m) { try { sessionStorage.setItem("exsiem-console-key", m[1]); } catch (e) {} history.replaceState(null, "", location.pathname); }
  var key = m ? m[1] : (function () { try { return sessionStorage.getItem("exsiem-console-key"); } catch (e) { return null; } })();
  var $ = function (id) { return document.getElementById(id); };
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
  function api(method, p, body) {
    return fetch(p, { method: method, headers: { "Authorization": "Bearer " + key, "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined, cache: "no-store" })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) { var e = new Error(j.error || ("HTTP " + r.status)); e.status = r.status; throw e; } return j; }); },
        function () { var e = new Error("The agent is not answering: it is stopped, or restarting"); e.status = 0; throw e; });
  }
  // A new address pasted into this tab changes only the #fragment, which
  // reloads nothing: read the new key.
  window.addEventListener("hashchange", function () { if (/[#&]t=[0-9a-f]{64}/i.test(location.hash)) location.reload(); });
  function needKey(heading) {
    if (heading) $("nokeyhead").textContent = heading;
    $("nokey").hidden = false; document.querySelectorAll(".tab").forEach(function (s) { s.hidden = true; });
  }
  if (!key) { needKey(); return; }
  var tab = "overview";
  document.querySelectorAll("nav button").forEach(function (b) {
    b.onclick = function () { tab = b.dataset.tab; document.querySelectorAll("nav button").forEach(function (x) { x.classList.toggle("on", x === b); });
      document.querySelectorAll(".tab").forEach(function (s) { s.hidden = s.id !== tab; }); refresh(); };
  });
  function fact(label, value) { var d = el("div", "fact"); d.appendChild(el("b", "", label)); d.appendChild(el("span", "", value === null || value === undefined || value === "" ? "—" : String(value))); return d; }
  var lastOverview = null;
  function overview() {
    return api("GET", "/api/overview").then(function (o) {
      lastOverview = o; var s = o.status || {};
      $("host").textContent = (s.hostname || "") + " · agent " + (s.agentVersion || "");
      var c = $("conn"); c.textContent = s.connected ? "Connected to ExSIEM" : "Not connected"; c.className = "pill " + (s.connected ? "ok" : "bad");
      var f = $("facts"); f.textContent = "";
      [["Connection", s.connectionDetail], ["Server", s.serverUrl], ["Agent id", s.agentId], ["Last answer from ExSIEM", s.lastContactAt], ["Last failure", s.lastFailure],
       ["Platform", s.platform], ["Running since", s.startedAt], ["Events sent", s.eventsSent], ["Waiting to send", s.eventsQueued], ["On disk (spool)", s.spoolKb === undefined ? null : s.spoolKb + " KB"],
       ["Dropped", s.eventsDropped], ["Delivery time avg / max", s.deliveryMsAvg === undefined ? null : s.deliveryMsAvg + " / " + s.deliveryMsMax + " ms"],
       ["Last error", s.lastError], ["Memory (agent)", s.rssMb === undefined ? null : s.rssMb + " MB"], ["Node.js", s.nodeVersion], ["Install directory", s.installDir],
       ["Central configuration applied", s.configUpdatedAt]].forEach(function (p) { f.appendChild(fact(p[0], p[1])); });
      renderModules(); renderActions(o.actions || []); renderDebug(o.debug);
    });
  }
  function renderModules() {
    if (!lastOverview) return; var q = $("modfilter").value.toLowerCase(), rows = $("modrows"); rows.textContent = "";
    (lastOverview.modules || []).forEach(function (mo) {
      if (q && (mo.name + " " + mo.state).toLowerCase().indexOf(q) < 0) return;
      var tr = el("tr"); tr.appendChild(el("td", "", mo.name)); tr.appendChild(el("td", /^disabled|^unavailable|^none/i.test(mo.state) ? "off" : "on", mo.state)); rows.appendChild(tr);
    });
  }
  var settingsRows = [];
  function settings() { return api("GET", "/api/settings").then(function (r) { settingsRows = r.settings || []; renderSettings(); }); }
  function renderSettings() {
    var q = $("setfilter").value.toLowerCase(), rows = $("setrows"); rows.textContent = "";
    settingsRows.forEach(function (s) {
      var v = typeof s.value === "string" ? s.value : JSON.stringify(s.value);
      if (q && (s.key + " " + v).toLowerCase().indexOf(q) < 0) return;
      var tr = el("tr"); tr.appendChild(el("td", "", s.key)); var td = el("td"); td.appendChild(el("code", "", v)); tr.appendChild(td);
      var t3 = el("td"); t3.appendChild(el("span", "src " + s.source, s.source)); tr.appendChild(t3); rows.appendChild(tr);
    });
  }
  var lastSeq = 0, allLines = [];
  function logs() {
    return api("GET", "/api/logs?after=" + lastSeq).then(function (r) {
      (r.lines || []).forEach(function (l) { allLines.push(l); lastSeq = l.seq; }); if (allLines.length > 2000) allLines = allLines.slice(-2000); renderLogs();
    });
  }
  function renderLogs() {
    var lvl = $("lvl").value, q = $("logfilter").value.toLowerCase(), pre = $("loglines"); pre.textContent = "";
    allLines.forEach(function (l) {
      if (lvl === "warn" && l.level === "info") return; if (lvl === "error" && l.level !== "error") return;
      if (q && l.text.toLowerCase().indexOf(q) < 0) return;
      pre.appendChild(el("div", "l-" + l.level, l.t.slice(11, 19) + "  " + l.text));
    });
    if ($("follow").checked) pre.scrollTop = pre.scrollHeight;
  }
  function renderActions(list) {
    var box = $("actions"); if (box.childElementCount === list.length) return; box.textContent = "";
    list.forEach(function (a) {
      var b = el("button", "", a.label);
      b.onclick = function () { b.disabled = true; $("actout").textContent = a.label + " …";
        api("POST", "/api/action/" + a.id, {}).then(function (r) { $("actout").textContent = (r.ok ? "✓ " : "✗ ") + a.label + " (" + r.ms + " ms)" + (r.detail ? "\\n" + (typeof r.detail === "string" ? r.detail : JSON.stringify(r.detail, null, 2)) : ""); })
          .catch(function (e) { $("actout").textContent = "✗ " + e.message; }).then(function () { b.disabled = false; overview(); }); };
      box.appendChild(b);
    });
  }
  function renderDebug(d) { $("dbgstate").textContent = d && d.on ? "on until " + d.until.slice(11, 16) + " UTC" : "off"; }
  $("dbgon").onclick = function () { api("POST", "/api/debug", { on: true }).then(function (r) { renderDebug(r.debug); }); };
  $("dbgoff").onclick = function () { api("POST", "/api/debug", { on: false }).then(function (r) { renderDebug(r.debug); }); };
  ["modfilter"].forEach(function (id) { $(id).oninput = renderModules; });
  $("setfilter").oninput = renderSettings; $("logfilter").oninput = renderLogs; $("lvl").onchange = renderLogs;
  var timer = null, stopped = false;
  function fail(e) {
    var c = $("conn"); c.textContent = e.message; c.className = "pill bad";
    // A refused key stays refused (the agent restarted, so the key changed):
    // say so and stop asking: retrying it would count towards the lockout
    // that also shuts out whoever holds the new key.
    if (e.status === 401 || e.status === 429) {
      stopped = true; if (timer) clearInterval(timer);
      try { sessionStorage.removeItem("exsiem-console-key"); } catch (x) {}
      c.textContent = e.status === 401 ? "Key refused" : "Locked for a minute";
      needKey(e.status === 401 ? "This key is no longer valid: the agent has restarted since it was printed" : "Too many wrong keys: the console is locked for a minute");
    }
  }
  function refresh() {
    var p = overview();
    if (tab === "settings") p = p.then(settings);
    if (tab === "logs") p = p.then(logs);
    p.catch(fail);
  }
  refresh(); timer = setInterval(function () { if (!document.hidden && !stopped) refresh(); }, 5000);
})();
`;

// ── the terminal side: sudo exsiem-console [...] ─────────────────────────────
function readState(dir) {
  const file = path.join(dir, STATE_FILE);
  let raw;
  try { raw = fs.readFileSync(file, "utf8"); } catch (e) {
    if (e && (e.code === "EACCES" || e.code === "EPERM")) throw new Error(`${file} can be read only by root (Administrators on Windows) — run this with sudo`);
    if (e && e.code === "ENOENT") throw new Error(`${file} is not there: the agent is not running, or its console is turned off (enableLocalConsole). Check: systemctl status exsiem-agent`);
    throw e;
  }
  const st = JSON.parse(raw);
  if (!st || !st.port || !/^[0-9a-f]{64}$/.test(String(st.token))) throw new Error(`${file} is not a console file this version understands`);
  return st;
}

function request(st, method, p, body) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? null : JSON.stringify(body);
    const req = http.request({ host: "127.0.0.1", port: st.port, path: p, method, timeout: 120_000,
      headers: { Authorization: `Bearer ${st.token}`, ...(data ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(data) } : {}) } }, (res) => {
      const parts = []; res.on("data", (c) => parts.push(c));
      res.on("end", () => { let j; try { j = JSON.parse(Buffer.concat(parts).toString("utf8")); } catch { return reject(new Error(`HTTP ${res.statusCode}`)); }
        if (res.statusCode >= 400) return reject(new Error(j.error || `HTTP ${res.statusCode}`)); resolve(j); });
    });
    req.on("timeout", () => req.destroy(new Error("the agent did not answer within 2 minutes")));
    req.on("error", (e) => reject(e.code === "ECONNREFUSED" ? new Error(`nothing is listening on 127.0.0.1:${st.port} — the agent that wrote console.json is not running`) : e));
    if (data) req.write(data);
    req.end();
  });
}

const HELP = `exsiem-console — look into the ExSIEM agent running on this machine

  exsiem-console                 the address of the agent console page (with its key)
  exsiem-console status          connection, counters and every module, in the terminal
  exsiem-console settings        the settings in force and where each comes from
  exsiem-console logs [N]        the agent's last N log lines (default 100)
  exsiem-console test            contact ExSIEM now and say what happened
  exsiem-console run <action>    pull-config | flush | inventory | sca | rootcheck
  exsiem-console debug on|off    detailed delivery logging (turns itself off after 30 minutes)

Needs root (sudo) on Linux and macOS: the console's key is readable only by root.`;

async function cli(argv, dir, out) {
  const print = out || ((s) => process.stdout.write(s + "\n"));
  const [cmd = "", ...rest] = argv;
  if (cmd === "help" || cmd === "--help" || cmd === "-h") { print(HELP); return 0; }
  let st;
  try { st = readState(dir); } catch (e) { print(`exsiem-console: ${e.message}`); return 2; }
  try {
    if (cmd === "" || cmd === "url" || cmd === "--console") {
      const link = `http://127.0.0.1:${st.port}/#t=${st.token}`;
      print("Agent console for this machine (the key changes when the agent restarts):\n");
      print(`  ${link}\n`);
      print("Open it in a browser ON THIS MACHINE. From your workstation, forward the port first:");
      print(`  ssh -L 8765:127.0.0.1:${st.port} <you>@<this host>     then open  http://127.0.0.1:8765/#t=${st.token}`);
      print("\nNo browser? `exsiem-console status` shows the same overview here.");
      return 0;
    }
    if (cmd === "status") {
      const o = await request(st, "GET", "/api/overview");
      const s = o.status || {};
      print(`ExSIEM agent ${s.agentVersion || ""} on ${s.hostname || ""} (${s.platform || ""})`);
      print(`  ${s.connected ? "CONNECTED" : "NOT CONNECTED"} — ${s.connectionDetail || ""}`);
      print(`  server ${s.serverUrl || "?"} · agent id ${s.agentId || "(not yet)"}`);
      print(`  sent ${s.eventsSent ?? 0} · waiting ${s.eventsQueued ?? 0} · spool ${s.spoolKb ?? 0} KB · dropped ${s.eventsDropped ?? 0}`);
      if (s.lastFailure) print(`  last failure: ${s.lastFailure}`);
      if (s.lastError) print(`  last error: ${s.lastError}`);
      print(`  detailed delivery logging: ${o.debug && o.debug.on ? `on until ${o.debug.until}` : "off"}\n`);
      const w = Math.max(...(o.modules || []).map((m) => m.name.length), 6);
      for (const m of o.modules || []) print(`  ${m.name.padEnd(w)}  ${m.state}`);
      return s.connected ? 0 : 1;
    }
    if (cmd === "settings") {
      const r = await request(st, "GET", "/api/settings");
      const w = Math.max(...r.settings.map((x) => x.key.length), 6);
      for (const x of r.settings) print(`  ${x.key.padEnd(w)}  ${String(x.source).padEnd(7)}  ${typeof x.value === "string" ? x.value : JSON.stringify(x.value)}`);
      return 0;
    }
    if (cmd === "logs") {
      const n = Math.max(1, Math.min(1000, parseInt(rest[0], 10) || 100));
      const r = await request(st, "GET", `/api/logs?limit=${n}`);
      for (const l of r.lines) print(`${l.t}  ${l.level === "info" ? "" : l.level.toUpperCase() + " "}${l.text}`);
      return 0;
    }
    if (cmd === "test" || cmd === "run") {
      const id = cmd === "test" ? "test-connection" : String(rest[0] || "");
      if (!id) { print("run what? pull-config | flush | inventory | sca | rootcheck"); return 2; }
      const r = await request(st, "POST", `/api/action/${id}`, {});
      print(`${r.ok ? "OK" : "FAILED"} (${r.ms} ms)${r.detail ? `\n${typeof r.detail === "string" ? r.detail : JSON.stringify(r.detail, null, 2)}` : ""}`);
      return r.ok ? 0 : 1;
    }
    if (cmd === "debug") {
      const v = String(rest[0] || "").toLowerCase();
      if (v !== "on" && v !== "off") { print("debug on | debug off"); return 2; }
      const r = await request(st, "POST", "/api/debug", { on: v === "on" });
      print(`detailed delivery logging: ${r.debug.on ? `on until ${r.debug.until}` : "off"}`);
      return 0;
    }
    print(HELP);
    return 2;
  } catch (e) {
    print(`exsiem-console: ${e.message}`);
    return 1;
  }
}

module.exports = { createLocalConsole, createLogRing, createDebugSwitch, redactSetting, scrub, readState, cli, STATE_FILE, SECRET_KEY, LOOPBACK_HOST, PAGE_JS, PAGE_HTML };

if (require.main === module) {
  // The wrapper runs this file from the install directory; EXSIEM_INSTALL_DIR
  // points it at another one.
  cli(process.argv.slice(2), process.env.EXSIEM_INSTALL_DIR || __dirname).then((code) => process.exit(code), (e) => { console.error(e); process.exit(1); });
}

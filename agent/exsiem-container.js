/**
 * ExSIEM container / Docker runtime monitor.
 *
 * Gives the endpoint agent visibility into the container runtime that sits next
 * to its process (pre-detect), file (FIM), and network (netmon) coverage. The
 * agent already sees the host's processes and connections, but a workload
 * running inside a container — and especially a DANGEROUSLY-configured one
 * (--privileged, --network=host, the docker socket bind-mounted straight into
 * the container) — was previously invisible. Every cycle this collector
 * enumerates the running containers from the local runtime CLI — no daemon
 * library, no bundled binaries, no npm dependencies — and turns three signals
 * into events:
 *
 *   1. RISKY CONFIGURATIONS — a running container with a container-escape /
 *      privilege-escalation posture: --privileged, host network / host PID
 *      namespace sharing, the runtime socket (docker.sock) bind-mounted in
 *      (the classic container-escape vector), running as root (UID 0), or a
 *      dangerous added capability (SYS_ADMIN / SYS_PTRACE / NET_ADMIN). Each
 *      (container, risk) pair is reported ONCE — a still-running container with
 *      an unchanged posture is not re-flagged every cycle; a restart gets a new
 *      id and is re-assessed.
 *   2. LIFECYCLE CHANGES — a container that STARTED (a running id not seen last
 *      cycle) or STOPPED / was REMOVED (a previously-running id now gone). The
 *      first scan seeds the baseline silently (like the netmon connection
 *      baseline and the rootcheck SUID baseline).
 *   3. RULE-MATCHED CONTAINERS — each enumerated container is fed through the
 *      agent's pre-detection engine (target 'container'), so admin-authored
 *      detection rules fire (image regex for an untrusted registry,
 *      privileged==true, mountsSock==true, …). Those verdicts ride the same
 *      durable spool as every other pre-detect event, so a match made while the
 *      manager is offline is buffered and delivered on reconnect.
 *
 * ── Runtime detection ─────────────────────────────────────────────────────────
 *   Prefers `docker`, then `podman`, then `nerdctl` (they share a compatible
 *   `ps`/`inspect` surface). A runtime is considered usable only when its
 *   `<rt> version --format '{{.Server.Version}}'` probe returns a server version
 *   — so a docker CLI whose daemon is NOT running is honestly treated as
 *   unavailable rather than half-detected. When none is present/reachable the
 *   monitor logs once and disables itself (zero events), exactly like netmon's
 *   honest degradation when its OS interfaces are absent.
 *
 * ── Enumeration ───────────────────────────────────────────────────────────────
 *   `<rt> ps --format '{{json .}}'` lists running containers (one JSON object per
 *   line); `<rt> inspect <id…>` (batched, one call) supplies the security-
 *   relevant fields — Config.Cmd/User/Image, Image (id), HostConfig.Privileged /
 *   NetworkMode / PidMode / Binds / CapAdd, the Mounts array, and State. The two
 *   are merged into flat rows. The container count and the inspect payload are
 *   bounded; a container that inspect can't resolve still enumerates in a
 *   degraded (config-unknown) form rather than being dropped.
 *
 * ── Honest limits ─────────────────────────────────────────────────────────────
 *   - Poll-based snapshots: a container that starts AND stops entirely between
 *     two polls is never seen.
 *   - Needs a reachable docker/podman/nerdctl CLI; with no runtime it is
 *     disabled, not partial.
 *   - READ-ONLY: it only ever runs `ps`/`inspect`/`version`. It never starts,
 *     stops, execs into, or otherwise mutates a container.
 *   - Bounded by design: capped container count, capped events per cycle, and
 *     bounded lifecycle-baseline + reported-risk state with oldest-first
 *     eviction.
 *
 * All impurity (exec, fs, clock, log, and the pre-detect evalContainer hook) is
 * injectable through createContainerMonitor() so the module is fully unit-
 * testable without a live runtime — same testability pattern as
 * exsiem-netmon.js / exsiem-rootcheck.js.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync } = require("child_process");

// ── Bounds / defaults ─────────────────────────────────────────────────────────
const DEFAULT_EXEC_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_CONTAINERS = 512;        // containers enumerated / inspected per cycle
const DEFAULT_MAX_EVENTS_PER_CYCLE = 200;  // risk + lifecycle + rule events per cycle
const DEFAULT_MAX_BASELINE = 4096;         // running-container ids remembered for lifecycle diff
const DEFAULT_MAX_REPORTED_RISKS = 4096;   // containers whose reported risks are remembered

// Preferred runtimes, in order. They share a compatible ps/inspect/version CLI.
const RUNTIME_CANDIDATES = ["docker", "podman", "nerdctl"];

// Dangerous Linux capabilities that meaningfully weaken container isolation.
// SYS_ADMIN is effectively root-equivalent inside the namespace (escape vector);
// SYS_PTRACE and NET_ADMIN are strong but narrower — flagged as a warning.
const DANGEROUS_CAPS = {
  SYS_ADMIN: "error",
  SYS_PTRACE: "warn",
  NET_ADMIN: "warn",
};

// ── Pure parsing / classification helpers (exported for tests) ────────────────

/** Normalize a capability token ("CAP_SYS_ADMIN" / "sys_admin") to "SYS_ADMIN". */
function normalizeCap(cap) {
  return String(cap || "").trim().toUpperCase().replace(/^CAP_/, "");
}

/**
 * Does a Config.User value mean "root"? Empty (docker's default), "0", "root",
 * "0:0", "root:root", "0:<group>" and "root:<group>" all run as UID 0. A numeric
 * or named non-zero user is NOT root.
 */
function isRootUser(user) {
  const u = String(user == null ? "" : user).trim();
  if (u === "") return true; // docker default is root
  const uid = u.split(":")[0].trim().toLowerCase();
  return uid === "0" || uid === "root";
}

/**
 * Does this container mount the container-runtime socket (docker.sock)? Scans
 * both the HostConfig.Binds strings ("/var/run/docker.sock:/var/run/docker.sock")
 * and the resolved Mounts[].Source array. This is the classic container-escape
 * vector: a process in the container can drive the host daemon.
 */
function mountsRuntimeSock(inspect) {
  const hit = (s) => /docker\.sock|containerd\.sock|podman\.sock|\/run\/docker\.sock/i.test(String(s || ""));
  const hc = (inspect && inspect.HostConfig) || {};
  const binds = Array.isArray(hc.Binds) ? hc.Binds : [];
  for (const b of binds) if (hit(b)) return true;
  const mounts = Array.isArray(inspect && inspect.Mounts) ? inspect.Mounts : [];
  for (const m of mounts) if (m && (hit(m.Source) || hit(m.Name))) return true;
  const hcMounts = Array.isArray(hc.Mounts) ? hc.Mounts : [];
  for (const m of hcMounts) if (m && hit(m.Source)) return true;
  return false;
}

/**
 * Parse `<rt> ps --format '{{json .}}'` output (one JSON object per line) into
 * a light list of { id, image, name, command, ports, state, status }. Malformed
 * lines are skipped, never thrown on.
 */
function parseDockerPs(text) {
  const rows = [];
  for (const line of String(text || "").split("\n")) {
    const t = line.trim();
    if (!t) continue;
    let o;
    try { o = JSON.parse(t); } catch { continue; }
    if (!o || typeof o !== "object") continue;
    rows.push({
      id: String(o.ID || o.Id || o.ContainerID || "").trim(),
      image: String(o.Image || "").trim(),
      name: String(o.Names || o.Name || "").replace(/^\//, "").trim(),
      command: String(o.Command || "").replace(/^"|"$/g, ""),
      ports: String(o.Ports || "").trim(),
      state: String(o.State || "").trim(),
      status: String(o.Status || "").trim(),
    });
  }
  return rows;
}

/**
 * Parse `<rt> inspect <id…>` output (a JSON array of full container objects)
 * into a Map keyed by full container Id. Returns an empty Map on garbage /
 * non-array output — never throws.
 */
function parseInspect(text) {
  const map = new Map();
  let arr;
  try { arr = JSON.parse(String(text || "")); } catch { return map; }
  if (!Array.isArray(arr)) return map;
  for (const o of arr) {
    if (o && typeof o === "object" && o.Id) map.set(String(o.Id), o);
  }
  return map;
}

/**
 * Merge a `ps` row with its (optional) inspect object into a normalized, flat
 * container row carrying every field the pre-detection 'container' target and
 * the risk assessor read. When inspect is missing the row is degraded (security
 * booleans default false, capabilities empty) but still enumerated.
 */
function normalizeContainer(psRow, inspect, runtime) {
  const cfg = (inspect && inspect.Config) || {};
  const hc = (inspect && inspect.HostConfig) || {};
  const cmd = Array.isArray(cfg.Cmd) ? cfg.Cmd.join(" ") : "";
  const caps = (Array.isArray(hc.CapAdd) ? hc.CapAdd : []).map(normalizeCap).filter(Boolean);
  const stateObj = (inspect && inspect.State) || {};
  return {
    containerId: psRow.id,
    image: cfg.Image || psRow.image || "",
    imageId: inspect && inspect.Image ? String(inspect.Image) : "",
    name: String((inspect && inspect.Name) || psRow.name || "").replace(/^\//, ""),
    command: cmd || psRow.command || "",
    ports: psRow.ports || "",
    privileged: hc.Privileged === true,
    hostNetwork: String(hc.NetworkMode || "") === "host",
    hostPid: String(hc.PidMode || "") === "host",
    rootUser: inspect ? isRootUser(cfg.User) : false,
    mountsSock: inspect ? mountsRuntimeSock(inspect) : false,
    capabilities: caps,
    state: String(stateObj.Status || psRow.state || "").trim(),
    runtime: runtime || "",
    inspected: !!inspect,
  };
}

/**
 * Assess a normalized container row for risky configurations. Returns a list of
 * { risk, level, detail }. Pure; the caller handles once-per-(container,risk)
 * suppression and event building.
 */
function assessRisks(row) {
  const risks = [];
  if (row.privileged) risks.push({ risk: "privileged", level: "error", detail: "running in --privileged mode (full host device access)" });
  if (row.hostNetwork) risks.push({ risk: "hostNetwork", level: "error", detail: "shares the host network namespace (--network=host)" });
  if (row.hostPid) risks.push({ risk: "hostPid", level: "error", detail: "shares the host PID namespace (--pid=host)" });
  if (row.mountsSock) risks.push({ risk: "mountsSock", level: "error", detail: "mounts the container runtime socket (container-escape vector)" });
  if (row.rootUser) risks.push({ risk: "rootUser", level: "warn", detail: "runs as root (UID 0) inside the container" });
  for (const cap of row.capabilities || []) {
    const level = DANGEROUS_CAPS[cap];
    if (level) risks.push({ risk: `cap:${cap}`, level, detail: `added dangerous capability ${cap}` });
  }
  return risks;
}

// ── Factory ───────────────────────────────────────────────────────────────────
/**
 * @param {{
 *   now?: () => number,
 *   log?: (msg: string) => void,
 *   exec?: (cmd: string, timeoutMs: number) => string,
 *   readFile?: (p: string) => string,
 *   existsSync?: (p: string) => boolean,
 *   statSync?: (p: string) => any,
 *   evalContainer?: (row) => any[],   // pre-detect hook; returns detection events
 *   runtime?: string,                 // force a runtime (skip detection) — tests
 *   execTimeoutMs?, maxContainers?, maxEventsPerCycle?, maxBaseline?, maxReportedRisks?
 * }} options
 */
function createContainerMonitor(options = {}) {
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((msg) => console.warn(msg));
  const evalContainer = typeof options.evalContainer === "function" ? options.evalContainer : () => [];
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : DEFAULT_EXEC_TIMEOUT_MS;
  const maxContainers = options.maxContainers > 0 ? options.maxContainers : DEFAULT_MAX_CONTAINERS;
  const maxEventsPerCycle = options.maxEventsPerCycle > 0 ? options.maxEventsPerCycle : DEFAULT_MAX_EVENTS_PER_CYCLE;
  const maxBaseline = options.maxBaseline > 0 ? options.maxBaseline : DEFAULT_MAX_BASELINE;
  const maxReportedRisks = options.maxReportedRisks > 0 ? options.maxReportedRisks : DEFAULT_MAX_REPORTED_RISKS;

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
        // A non-zero exit (daemon down, no such container) has no usable stdout;
        // returning "" makes runtime detection + enumeration degrade honestly.
        return (e && typeof e.stdout === "string") ? e.stdout : "";
      }
    }),
    readFile: options.readFile || ((p) => fs.readFileSync(p, "utf8")),
    existsSync: options.existsSync || ((p) => fs.existsSync(p)),
    statSync: options.statSync || ((p) => fs.statSync(p)),
  };

  // Warn once per failure kind — a permanently broken runtime must not spam.
  const warned = new Set();
  function warnOnce(name, err) {
    if (warned.has(name)) return;
    warned.add(name);
    log(`[container] ${name} failed (continuing): ${err && err.message ? err.message : err}`);
  }
  function logOnce(key, msg) {
    if (warned.has(key)) return;
    warned.add(key);
    log(msg);
  }

  // ── State (bounded) ─────────────────────────────────────────────────────────
  let runtime = options.runtime || null;      // resolved container runtime, or null
  let runtimeResolved = !!options.runtime;     // detection runs once
  const baseline = new Map();                   // containerId -> { name, image } (lifecycle diff)
  const reportedRisks = new Map();              // containerId -> Set(riskKey) (suppression)
  let firstScan = true;

  function evictOldest(map, cap) {
    while (map.size > cap) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) break;
      map.delete(oldest);
    }
  }

  // ── Runtime detection ───────────────────────────────────────────────────────
  // A runtime is usable only when its server-version probe returns a version —
  // so a docker CLI with a dead daemon is honestly treated as unavailable.
  function resolveRuntime() {
    runtimeResolved = true;
    for (const rt of RUNTIME_CANDIDATES) {
      let out = "";
      try { out = String(deps.exec(`${rt} version --format '{{.Server.Version}}'`, execTimeoutMs) || ""); }
      catch { out = ""; }
      const ver = out.trim();
      if (ver) {
        runtime = rt;
        log(`[container] runtime '${rt}' detected (server ${ver}) — container monitoring active`);
        return rt;
      }
    }
    runtime = null;
    logOnce("no-runtime", "[container] no reachable container runtime (docker/podman/nerdctl) — container monitoring disabled");
    return null;
  }

  // ── Enumeration ─────────────────────────────────────────────────────────────
  function enumerate() {
    if (!runtime) return [];
    const psText = deps.exec(`${runtime} ps --format '{{json .}}'`, execTimeoutMs);
    let psRows = parseDockerPs(psText);
    if (psRows.length === 0) return [];
    if (psRows.length > maxContainers) psRows = psRows.slice(0, maxContainers);

    // Batched inspect for the security-relevant fields. Best-effort: if inspect
    // fails or returns garbage, containers still enumerate in degraded form.
    let inspectMap = new Map();
    const ids = psRows.map((r) => r.id).filter(Boolean);
    if (ids.length > 0) {
      try { inspectMap = parseInspect(deps.exec(`${runtime} inspect ${ids.join(" ")}`, execTimeoutMs)); }
      catch (e) { warnOnce("inspect", e); }
    }

    return psRows.map((r) => {
      // ps ids are the 12-char short form; inspect keys are the full 64-char id.
      let obj = null;
      if (r.id) {
        for (const [fullId, o] of inspectMap) {
          if (fullId === r.id || fullId.startsWith(r.id)) { obj = o; break; }
        }
      }
      return normalizeContainer(r, obj, runtime);
    });
  }

  // ── Event builders ──────────────────────────────────────────────────────────
  function riskEvent(row, risk) {
    return {
      message: `Container: ${row.name || row.containerId} (${row.image}) — ${risk.detail}`,
      source: "container-monitor",
      level: risk.level,
      category: "container",
      metadata: {
        event: "risky-config",
        containerId: row.containerId,
        name: row.name,
        image: row.image,
        risk: risk.risk,
        detail: risk.detail,
      },
    };
  }

  function lifecycleEvent(kind, id, meta) {
    const started = kind === "started";
    return {
      message: `Container ${started ? "started" : "stopped/removed"}: ${meta.name || id} (${meta.image})`,
      source: "container-monitor",
      level: "info",
      category: "container",
      metadata: {
        event: started ? "started" : "stopped",
        containerId: id,
        name: meta.name,
        image: meta.image,
      },
    };
  }

  // ── Scan ────────────────────────────────────────────────────────────────────
  /**
   * One monitoring cycle. Never throws: runtime detection, enumeration, and each
   * analysis stage is wrapped; a failure warns once and yields no events.
   * Returns { rows, events, counts, durationMs, runtime, errors }.
   */
  function scan() {
    const started = now();
    let errors = 0;

    if (!runtimeResolved) {
      try { resolveRuntime(); } catch (e) { errors++; warnOnce("detect-runtime", e); runtime = null; }
    }

    const counts = { enumerated: 0, risk: 0, started: 0, stopped: 0, ruleMatch: 0 };
    if (!runtime) {
      return { rows: [], events: [], counts, durationMs: now() - started, runtime: null, errors };
    }

    let rows;
    try { rows = enumerate(); }
    catch (e) { errors++; warnOnce("enumerate", e); rows = []; }
    if (!Array.isArray(rows)) rows = [];
    counts.enumerated = rows.length;

    const events = [];
    const pushEvent = (ev) => { if (events.length < maxEventsPerCycle) { events.push(ev); return true; } return false; };

    // Current running set (id -> meta) for the lifecycle diff.
    const currentIds = new Map();
    for (const r of rows) currentIds.set(r.containerId, { name: r.name, image: r.image });

    // 1. Risky-config flags — once per (container, risk).
    for (const r of rows) {
      let risks;
      try { risks = assessRisks(r); } catch { risks = []; }
      let reported = reportedRisks.get(r.containerId);
      if (!reported) { reported = new Set(); reportedRisks.set(r.containerId, reported); }
      for (const risk of risks) {
        if (reported.has(risk.risk)) continue;
        // B42-P2-02: mark a risk reported only AFTER it was actually admitted
        // to this cycle's output. Marking first meant a risk dropped by the
        // per-cycle cap was recorded as "already reported" and permanently
        // suppressed — the alert never reached the SIEM in any later cycle.
        // Left unmarked here, a capped risk is retried next cycle.
        if (pushEvent(riskEvent(r, risk))) {
          reported.add(risk.risk);
          counts.risk++;
        }
      }
    }

    // 2. Pre-detection: feed every container through the connection-style engine.
    for (const r of rows) {
      try {
        const ruleEvents = evalContainer(r) || [];
        for (const ev of ruleEvents) {
          if (pushEvent(ev)) counts.ruleMatch++;
        }
      } catch (e) { errors++; warnOnce("eval-container", e); }
    }

    // 3. Lifecycle diff vs the bounded baseline. First scan seeds silently.
    if (!firstScan) {
      for (const [id, meta] of currentIds) {
        if (!baseline.has(id)) { if (pushEvent(lifecycleEvent("started", id, meta))) counts.started++; }
      }
      for (const [id, meta] of baseline) {
        if (!currentIds.has(id)) { if (pushEvent(lifecycleEvent("stopped", id, meta))) counts.stopped++; }
      }
    }

    // Update baseline to the current running set (bounded).
    baseline.clear();
    for (const [id, meta] of currentIds) baseline.set(id, meta);
    evictOldest(baseline, maxBaseline);

    // Forget reported-risk state for containers that are no longer running so a
    // future container reusing the id (or a restart) is re-assessed cleanly.
    for (const id of [...reportedRisks.keys()]) {
      if (!currentIds.has(id)) reportedRisks.delete(id);
    }
    evictOldest(reportedRisks, maxReportedRisks);

    firstScan = false;
    return { rows, events, counts, durationMs: now() - started, runtime, errors };
  }

  return { scan, getRuntime: () => runtime };
}

module.exports = {
  createContainerMonitor,
  // Pure helpers exported for unit tests + reuse.
  parseDockerPs,
  parseInspect,
  normalizeContainer,
  assessRisks,
  isRootUser,
  mountsRuntimeSock,
  normalizeCap,
  RUNTIME_CANDIDATES,
  DANGEROUS_CAPS,
};

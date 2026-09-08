// Service health recorder — records what happened to the ExSIEM system.
//
// WHY THIS EXISTS
// ---------------
// During a long hardening session on a development container, all of the
// following happened and NONE of it was written down anywhere:
//
//   · PostgreSQL died unprompted at least three separate times
//   · the container itself restarted mid-run
//   · the host went from 8 CPUs to 4 CPUs
//   · /var/log/exsiem grew to 1.4 GB with a single 504 MB file in it
//
// Every one of those changes the behaviour of the test suite, and every one of
// them was invisible after the fact. Test output said "13 passed, 1 failed" and
// there was no way to answer the only question that mattered: was the database
// even alive when that assertion ran?
//
// This recorder answers that question. It samples PostgreSQL, Redis, ClickHouse,
// the ExSIEM node processes and the host itself, and it writes to /var/log —
// alongside the application's own logs, in the same format, so one timeline
// covers both.
//
// WHAT IT RECORDS
// ---------------
// Transitions and anomalies, not samples. A recorder that logs "postgres is up"
// every ten seconds produces a file nobody reads. This one is silent while
// things are steady and writes when something CHANGES:
//
//     postgres up → down            error   postgres_down
//     postmaster_start_time moved   error   postgres_restarted
//     /proc/uptime went backwards   error   host_restarted
//     cpu count 8 → 4               warn    cpu_count_changed
//     backends crossed 80% of max   warn    postgres_connections_high
//     new FATAL in the pg log       error   postgres_log_fatal
//     cgroup oom_kill incremented   error   oom_kill
//
// The full raw snapshot still goes to ExSIEM-health.jsonl so nothing is lost —
// but the narrative goes where a human will actually see it.
//
// WHERE IT WRITES  (all under /var/log, all created if missing)
// ---------------
//   /var/log/exsiem/ExSIEM.log          every health event   (winston JSON shape)
//   /var/log/exsiem/ExSIEM.error        error-severity only  (winston JSON shape)
//   /var/log/exsiem/ExSIEM-health.jsonl every raw snapshot   (forensic timeline)
//
// The first two are the application's own log files. This deliberately shares
// them: when the app dies you want its last words and the machine's condition
// interleaved in one file, ordered by time, not in two files you have to merge
// by hand at 3am.
//
// WHY IT IS A STANDALONE .mjs AND NOT PART OF THE SERVER
// -----------------------------------------------------
// Because it has to keep recording when the server is the thing that died. It
// imports nothing from server/, needs no build step, no tsx, and no database
// connection to start. `pg` is used when DATABASE_URL is set and the recorder
// degrades to a TCP reachability probe when it is not.
//
// USAGE
//   node tools/service-health-recorder.mjs --once     # one snapshot, human summary, exit
//   node tools/service-health-recorder.mjs            # watch (default 10s interval)
//   node tools/service-health-recorder.mjs --report   # read back: what happened?
//
//   npm run health:once  ·  npm run health:watch  ·  npm run health:report
//
// Exit codes for --once:  0 = healthy   1 = issues found   2 = recorder failed
//
//Stump Industries, LLC
import fs from "fs";
import path from "path";
import os from "os";
import net from "net";
import { fileURLToPath } from "url";

// ── Where we write ───────────────────────────────────────────────────────────
// Mirrors server/logger.ts: /var/log/exsiem when writable, ./logs otherwise.
// Kept in sync deliberately — a recorder that writes somewhere the app does not
// is a recorder whose output nobody finds.

const VAR_LOG_DIR = "/var/log/exsiem";
const LOCAL_LOG_DIR = path.join(process.cwd(), "logs");

export function resolveLogDir() {
  try {
    fs.mkdirSync(VAR_LOG_DIR, { recursive: true });
    const probe = path.join(VAR_LOG_DIR, ".exsiem-health-write-test");
    fs.writeFileSync(probe, "");
    fs.unlinkSync(probe);
    return VAR_LOG_DIR;
  } catch {
    try { fs.mkdirSync(LOCAL_LOG_DIR, { recursive: true }); } catch {}
    return LOCAL_LOG_DIR;
  }
}

// ── Thresholds ───────────────────────────────────────────────────────────────
// Every one of these is overridable, because "high" is site-specific. The
// defaults are set where a development box would genuinely be in trouble.

const num = (name, dflt) => {
  const v = parseInt(process.env[name] ?? "", 10);
  return Number.isFinite(v) ? v : dflt;
};

export const THRESHOLDS = {
  pgConnPct: num("HEALTH_PG_CONN_PCT", 80),          // % of max_connections
  pgIdleInTxn: num("HEALTH_PG_IDLE_IN_TXN", 5),      // idle-in-transaction backends
  pgLongXactSec: num("HEALTH_PG_LONG_XACT_SEC", 300),
  memAvailPct: num("HEALTH_MEM_AVAIL_PCT", 10),      // % of total still available
  diskAvailPct: num("HEALTH_DISK_AVAIL_PCT", 10),
  loadPerCpu: num("HEALTH_LOAD_PER_CPU", 4),         // 1-min loadavg / cpu count
  logDirMb: num("HEALTH_LOG_DIR_MB", 2048),          // /var/log/exsiem total
  // server/logger.ts rotates the main transport at maxSize '100m'. Any single
  // file materially past that means rotation is NOT running, so this is set to
  // 256MB rather than something larger: the file observed in the wild was
  // 504MB, and a 512MB threshold would have sat just above it and said nothing.
  logFileMb: num("HEALTH_LOG_FILE_MB", 256),         // any single log file
  probeTimeoutMs: num("HEALTH_PROBE_TIMEOUT_MS", 4000),
  maxLogLinesPerSample: num("HEALTH_MAX_LOG_LINES", 20),
};

// ── Probes ───────────────────────────────────────────────────────────────────
// Every probe returns a plain object and NEVER throws. A probe that throws takes
// the recorder down with it, which is the one failure mode that cannot be
// allowed: the recorder must outlive everything it watches.

function safeRead(file) {
  try { return fs.readFileSync(file, "utf8"); } catch { return null; }
}

async function withTimeout(promise, ms, onTimeout) {
  let timer;
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => resolve(onTimeout), ms);
  });
  try { return await Promise.race([promise, timeout]); }
  finally { clearTimeout(timer); }
}

// Is anything listening on host:port? The cheapest possible liveness signal, and
// the only one available when a service is up enough to bind but too sick to
// answer a query.
export function tcpProbe(host, port, timeoutMs = THRESHOLDS.probeTimeoutMs) {
  return new Promise((resolve) => {
    const started = Date.now();
    const sock = new net.Socket();
    let settled = false;
    const done = (open, error) => {
      if (settled) return;
      settled = true;
      try { sock.destroy(); } catch {}
      resolve({ open, latencyMs: Date.now() - started, error: error ?? null });
    };
    sock.setTimeout(timeoutMs);
    sock.once("connect", () => done(true));
    sock.once("timeout", () => done(false, "timeout"));
    sock.once("error", (e) => done(false, e?.code ?? e?.message ?? "error"));
    try { sock.connect(port, host); } catch (e) { done(false, e?.message ?? "connect threw"); }
  });
}

function parseUrl(raw, defaultPort) {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return {
      host: u.hostname || "127.0.0.1",
      port: parseInt(u.port, 10) || defaultPort,
      // Credentials are carried so a probe can authenticate. They are used and
      // never reported — nothing derived from them enters a snapshot.
      username: u.username ? decodeURIComponent(u.username) : "",
      password: u.password ? decodeURIComponent(u.password) : "",
    };
  } catch { return null; }
}

// Encode a Redis command as a RESP array rather than an inline command.
// Inline commands split on whitespace, so an AUTH with a password containing a
// space would silently authenticate against the wrong string. RESP is
// length-prefixed and takes any bytes.
function resp(...parts) {
  return `*${parts.length}\r\n` + parts.map((p) => `$${Buffer.byteLength(p)}\r\n${p}\r\n`).join("");
}

// PostgreSQL. The distinction that matters is unreachable vs reachable-but-sick,
// so a connection failure and a slow query are different events, never one
// "postgres unhealthy" bucket.
export async function probePostgres() {
  const target = parseUrl(process.env.DATABASE_URL, 5432) ?? { host: "127.0.0.1", port: 5432 };
  const tcp = await tcpProbe(target.host, target.port);
  const out = {
    service: "postgres",
    host: target.host, port: target.port,
    reachable: tcp.open, connectLatencyMs: tcp.latencyMs, error: tcp.error,
  };
  if (!tcp.open || !process.env.DATABASE_URL) return out;

  let pg;
  try { ({ default: pg } = await import("pg")); }
  catch { out.note = "pg module unavailable — TCP probe only"; return out; }

  const client = new pg.Client({
    connectionString: process.env.DATABASE_URL,
    connectionTimeoutMillis: THRESHOLDS.probeTimeoutMs,
    // A stuck recorder query must not become the thing that wedges the pool.
    statement_timeout: THRESHOLDS.probeTimeoutMs,
    application_name: "exsiem-health-recorder",
  });
  try {
    await client.connect();
    const started = Date.now();
    const { rows } = await client.query(`
      SELECT
        to_char(pg_postmaster_start_time() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS') AS postmaster_start,
        current_setting('max_connections')::int AS max_connections,
        (SELECT count(*) FROM pg_stat_activity)                                    AS backends,
        (SELECT count(*) FROM pg_stat_activity WHERE state = 'idle in transaction') AS idle_in_txn,
        (SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock')      AS waiting_on_lock,
        (SELECT coalesce(max(extract(epoch FROM (now() - xact_start))), 0)::int
           FROM pg_stat_activity WHERE xact_start IS NOT NULL)                      AS longest_xact_sec,
        (SELECT coalesce(sum(deadlocks), 0)::bigint     FROM pg_stat_database)      AS deadlocks,
        (SELECT coalesce(sum(xact_rollback), 0)::bigint FROM pg_stat_database)      AS rollbacks,
        (SELECT coalesce(sum(temp_bytes), 0)::bigint    FROM pg_stat_database)      AS temp_bytes,
        pg_database_size(current_database())::bigint                                AS db_bytes
    `);
    out.queryLatencyMs = Date.now() - started;
    const r = rows[0] ?? {};
    // Counters come back as strings from bigint columns; normalise once, here,
    // so the diff layer never has to think about it.
    out.postmasterStart = r.postmaster_start ?? null;
    out.maxConnections = Number(r.max_connections ?? 0);
    out.backends = Number(r.backends ?? 0);
    out.idleInTxn = Number(r.idle_in_txn ?? 0);
    out.waitingOnLock = Number(r.waiting_on_lock ?? 0);
    out.longestXactSec = Number(r.longest_xact_sec ?? 0);
    out.deadlocks = Number(r.deadlocks ?? 0);
    out.rollbacks = Number(r.rollbacks ?? 0);
    out.tempBytes = Number(r.temp_bytes ?? 0);
    out.dbBytes = Number(r.db_bytes ?? 0);
    out.queryable = true;
  } catch (e) {
    // Bound but not answering. This is its own failure mode and gets its own
    // field — folding it into `reachable` would hide the most interesting case.
    out.queryable = false;
    out.error = e?.message ?? String(e);
  } finally {
    try { await client.end(); } catch {}
  }
  return out;
}

// Redis, over raw TCP. No redis client dependency and no redis-cli on PATH
// required — inline commands are part of the protocol and work on every server.
export async function probeRedis() {
  // Redis is OPTIONAL. The ExSIEM server holds no Redis client and reads no
  // REDIS_URL; it exists only as a docker-compose convenience component. This
  // probe nevertheless defaulted to 127.0.0.1:6379 and reported DOWN on every
  // install that had simply never deployed it — putting a red ✗ at the TOP of
  // the issue report, the first thing an operator reads, for a service the
  // product does not use. Two field bundles opened on that false alarm.
  //
  // Treat an unset REDIS_URL as "not configured", exactly as ClickHouse is
  // treated. Still probe opportunistically, because a Redis that IS running is
  // worth reporting; only its ABSENCE stops being a failure.
  const configured = Boolean(process.env.REDIS_URL);
  const target = parseUrl(process.env.REDIS_URL, 6379) ?? { host: "127.0.0.1", port: 6379 };
  const out = { service: "redis", configured, host: target.host, port: target.port,
                reachable: configured ? false : null, error: null };
  const info = await withTimeout(
    new Promise((resolve) => {
      const sock = new net.Socket();
      let buf = "";
      let settled = false;
      const done = (v) => { if (settled) return; settled = true; try { sock.destroy(); } catch {} resolve(v); };
      sock.setTimeout(THRESHOLDS.probeTimeoutMs);
      sock.once("timeout", () => done({ error: "timeout" }));
      sock.once("error", (e) => done({ error: e?.code ?? e?.message ?? "error" }));
      sock.once("connect", () => {
        // AUTH first when the URL carries credentials — otherwise a
        // password-protected Redis answers -NOAUTH to INFO and the eviction and
        // rejected-connection counters, the two that actually matter, are lost
        // on the most common production configuration. Redis 6+ ACLs take a
        // username; a bare password is the 5.x form.
        let preamble = "";
        if (target.password) {
          preamble = target.username
            ? resp("AUTH", target.username, target.password)
            : resp("AUTH", target.password);
        }
        sock.write(preamble + resp("PING") + resp("INFO"));
      });
      sock.on("data", (d) => {
        buf += d.toString("utf8");
        // Stop as soon as INFO's payload has the two fields we key off, rather
        // than waiting for close — an idle Redis will hold the socket open.
        if (buf.includes("redis_version") && buf.includes("used_memory:")) done({ raw: buf });
        if (buf.includes("-NOAUTH") || buf.includes("-WRONGPASS")) done({ raw: buf });
      });
      sock.once("close", () => done({ raw: buf }));
      try { sock.connect(target.port, target.host); } catch (e) { done({ error: e?.message ?? "connect threw" }); }
    }),
    THRESHOLDS.probeTimeoutMs + 500,
    { error: "probe timeout" }
  );

  if (info.error && !info.raw) { out.error = info.error; return out; }
  const raw = info.raw ?? "";
  // Match the RESP ERROR form, with its leading '-', not a bare substring.
  //
  // Redis's own INFO payload contains `errorstat_NOAUTH:count=N` and
  // `errorstat_WRONGPASS:count=N` once the server has ever rejected a
  // connection. A bare `raw.includes("NOAUTH")` therefore matched the STATISTIC
  // inside a perfectly good INFO response, so a successfully authenticated
  // probe was reported as "authentication required" — permanently, on any Redis
  // that has ever seen one unauthenticated connection attempt, which on a real
  // deployment is all of them. `-NOAUTH` only ever appears as a reply.
  if (raw.includes("-WRONGPASS") || raw.includes("-ERR invalid username-password")) {
    // Credentials were supplied and REJECTED — a different operator action from
    // "no credentials configured", so it gets its own message. The password
    // itself is never echoed.
    out.reachable = true;
    out.note = "authentication FAILED — the configured REDIS_URL credentials were rejected";
    return out;
  }
  if (raw.includes("-NOAUTH")) {
    // Answering, but password-protected. Up, and we say so honestly rather than
    // reporting a healthy Redis we never actually measured.
    out.reachable = true;
    out.note = "authentication required — no credentials in REDIS_URL, so metrics are unavailable";
    return out;
  }
  if (!raw.includes("+PONG") && !raw.includes("redis_version")) {
    out.error = info.error ?? "no PONG";
    // Nothing answered AND no REDIS_URL was ever set: this deployment simply
    // does not run Redis, which is a supported configuration. null (not false)
    // is the "not configured" signal diffSnapshots already skips, so it stops
    // generating a spurious ✗ finding on every bundle.
    if (!out.configured) out.reachable = null;
    return out;
  }

  out.reachable = true;
  const field = (k) => {
    const m = raw.match(new RegExp(`^${k}:(.*)$`, "m"));
    return m ? m[1].trim() : null;
  };
  const n = (k) => { const v = field(k); const p = Number(v); return Number.isFinite(p) ? p : null; };
  out.version = field("redis_version");
  out.uptimeSec = n("uptime_in_seconds");
  out.connectedClients = n("connected_clients");
  out.usedMemoryBytes = n("used_memory");
  out.maxMemoryBytes = n("maxmemory");
  out.evictedKeys = n("evicted_keys");
  out.rejectedConnections = n("rejected_connections");
  out.blockedClients = n("blocked_clients");
  return out;
}

export async function probeClickHouse() {
  const url = process.env.CLICKHOUSE_URL;
  if (!url) return { service: "clickhouse", configured: false, reachable: null };
  const target = parseUrl(url, 8123) ?? { host: "127.0.0.1", port: 8123 };
  const tcp = await tcpProbe(target.host, target.port);
  return {
    service: "clickhouse", configured: true,
    host: target.host, port: target.port,
    reachable: tcp.open, connectLatencyMs: tcp.latencyMs, error: tcp.error,
  };
}

// The ExSIEM application itself: does it answer HTTP, and how many node
// processes are alive? Worker count matters because the server clusters — a
// fleet quietly running at 3 of 8 workers looks fine on a health endpoint.
export async function probeExSIEM() {
  const port = num("PORT", 5000);
  const out = { service: "exsiem", port, reachable: false, error: null };
  const tcp = await tcpProbe("127.0.0.1", port);
  out.listening = tcp.open;
  if (tcp.open) {
    const started = Date.now();
    try {
      const ctl = new AbortController();
      const t = setTimeout(() => ctl.abort(), THRESHOLDS.probeTimeoutMs);
      const res = await fetch(`http://127.0.0.1:${port}/api/health`, { signal: ctl.signal });
      clearTimeout(t);
      out.httpStatus = res.status;
      out.httpLatencyMs = Date.now() - started;
      out.reachable = res.ok;
      try {
        const body = await res.json();
        if (body && typeof body === "object") out.health = body.status ?? body.healthy ?? null;
      } catch { /* a non-JSON body is not itself an outage */ }
    } catch (e) {
      out.error = e?.name === "AbortError" ? "http timeout" : (e?.message ?? String(e));
    }
  } else {
    out.error = tcp.error;
  }
  Object.assign(out, scanNodeProcesses());
  return out;
}

// Process scan straight out of /proc — works where `ps` is trimmed down, and
// gives us RSS without shelling out.
export function scanNodeProcesses(procRoot = "/proc") {
  const result = { nodeProcesses: 0, nodeRssBytes: 0, pids: [] };
  let entries;
  try { entries = fs.readdirSync(procRoot); } catch { return result; }
  const pageSize = 4096;
  for (const e of entries) {
    if (!/^\d+$/.test(e)) continue;
    const cmdline = safeRead(path.join(procRoot, e, "cmdline"));
    if (!cmdline) continue;
    const argv = cmdline.split("\0").filter(Boolean).join(" ");
    // node running something out of this checkout — server, workers, tests.
    if (!/\bnode\b|\btsx\b/.test(argv)) continue;
    if (!/exsiem|ExSIEM|dist\/index\.js|server\/index\.ts|syslogWorker/i.test(argv)) continue;
    result.nodeProcesses += 1;
    result.pids.push(Number(e));
    const statm = safeRead(path.join(procRoot, e, "statm"));
    if (statm) {
      const rssPages = Number(statm.trim().split(/\s+/)[1] ?? 0);
      if (Number.isFinite(rssPages)) result.nodeRssBytes += rssPages * pageSize;
    }
  }
  result.pids.sort((a, b) => a - b);
  return result;
}

// Host. Reads cgroup limits as well as the kernel's numbers, because inside a
// container /proc/meminfo describes the machine and cgroup describes what we are
// actually allowed to use — and it is the second one that kills us.
export function probeHost(procRoot = "/proc", cgroupRoot = "/sys/fs/cgroup") {
  const out = { service: "host" };
  out.cpuCount = os.cpus().length;

  const cpuMax = safeRead(path.join(cgroupRoot, "cpu.max"));
  if (cpuMax) {
    const [quota, period] = cpuMax.trim().split(/\s+/);
    out.cgroupCpuLimit = quota === "max" ? null : Math.round((Number(quota) / Number(period)) * 100) / 100;
  }

  const [l1, l5, l15] = os.loadavg();
  out.load1 = Math.round(l1 * 100) / 100;
  out.load5 = Math.round(l5 * 100) / 100;
  out.load15 = Math.round(l15 * 100) / 100;

  const uptime = safeRead(path.join(procRoot, "uptime"));
  out.uptimeSec = uptime ? Math.round(Number(uptime.trim().split(/\s+/)[0])) : null;
  out.bootId = (safeRead(path.join(procRoot, "sys/kernel/random/boot_id")) ?? "").trim() || null;

  const meminfo = safeRead(path.join(procRoot, "meminfo"));
  if (meminfo) {
    const kb = (k) => {
      const m = meminfo.match(new RegExp(`^${k}:\\s+(\\d+) kB`, "m"));
      return m ? Number(m[1]) * 1024 : null;
    };
    out.memTotalBytes = kb("MemTotal");
    out.memAvailableBytes = kb("MemAvailable");
    out.swapTotalBytes = kb("SwapTotal");
    out.swapFreeBytes = kb("SwapFree");
  }

  const cgCur = safeRead(path.join(cgroupRoot, "memory.current"));
  const cgMax = safeRead(path.join(cgroupRoot, "memory.max"));
  if (cgCur) out.cgroupMemCurrentBytes = Number(cgCur.trim()) || null;
  if (cgMax) out.cgroupMemMaxBytes = cgMax.trim() === "max" ? null : Number(cgMax.trim()) || null;

  // The authoritative OOM record inside a container. dmesg is usually not
  // readable here; this file always is.
  const memEvents = safeRead(path.join(cgroupRoot, "memory.events"));
  if (memEvents) {
    const ev = (k) => { const m = memEvents.match(new RegExp(`^${k} (\\d+)`, "m")); return m ? Number(m[1]) : null; };
    out.oomEvents = ev("oom");
    out.oomKills = ev("oom_kill");
  }

  try {
    const s = fs.statfsSync("/");
    out.diskTotalBytes = s.blocks * s.bsize;
    out.diskAvailBytes = s.bavail * s.bsize;
  } catch { /* statfsSync needs Node 18.15+; absence is not an outage */ }

  return out;
}

// The log directory itself is a service that can fail. It filled to 1.4 GB on
// this container with a 504 MB single file and zero-byte .gz archives — silent
// rotation failure that would eventually have taken the disk with it.
export function probeLogs(logDir = resolveLogDir()) {
  const out = { service: "logs", dir: logDir, totalBytes: 0, fileCount: 0, largest: null, emptyArchives: 0 };
  let names;
  try { names = fs.readdirSync(logDir); } catch (e) { out.error = e?.code ?? String(e); return out; }
  for (const name of names) {
    let st;
    try { st = fs.lstatSync(path.join(logDir, name)); } catch { continue; }
    if (!st.isFile()) continue;          // skip the ExSIEM.log symlinks — they would double-count
    out.fileCount += 1;
    out.totalBytes += st.size;
    if (!out.largest || st.size > out.largest.bytes) out.largest = { name, bytes: st.size };
    if (name.endsWith(".gz") && st.size === 0) out.emptyArchives += 1;
  }
  return out;
}

// ── PostgreSQL's own log ─────────────────────────────────────────────────────
// The single richest source of "what happened" and the one nobody reads. We tail
// it by byte offset, so each sample only reports lines that are new since the
// last one, and a rotation (file shrank) resets the cursor instead of replaying
// the whole file as if it were fresh.

// Ubuntu 26.04 ships PostgreSQL 18 and 24.04 ships 16; the others are for
// hosts that were upgraded in place and kept their older cluster.
const PG_LOG_CANDIDATES = [
  process.env.HEALTH_PG_LOG,
  "/var/log/postgresql/postgresql-18-main.log",
  "/var/log/postgresql/postgresql-17-main.log",
  "/var/log/postgresql/postgresql-16-main.log",
  "/var/log/postgresql/postgresql-15-main.log",
  "/var/log/postgresql/postgresql-14-main.log",
].filter(Boolean);

export const PG_LOG_PATTERN =
  /\b(FATAL|PANIC)\b|server process .* was terminated|out of memory|could not fork|deadlock detected|database system was (not properly shut down|interrupted)|terminating connection|checkpoints are occurring too frequently|too many connections/i;

export function findPgLog() {
  for (const p of PG_LOG_CANDIDATES) {
    try { if (fs.statSync(p).isFile()) return p; } catch { /* next */ }
  }
  // Fall back to the newest *.log under /var/log/postgresql.
  try {
    const dir = "/var/log/postgresql";
    const best = fs.readdirSync(dir)
      .filter((f) => f.endsWith(".log"))
      .map((f) => ({ f, m: fs.statSync(path.join(dir, f)).mtimeMs }))
      .sort((a, b) => b.m - a.m)[0];
    return best ? path.join(dir, best.f) : null;
  } catch { return null; }
}

export function tailNewLines(file, cursor, pattern, limit) {
  const out = { cursor, lines: [], truncated: 0, rotated: false, error: null };
  let st;
  try { st = fs.statSync(file); } catch (e) { out.error = e?.code ?? String(e); return out; }
  if (st.size < cursor) { out.rotated = true; out.cursor = 0; }   // rotated or truncated under us
  if (st.size === out.cursor) return out;

  let fd;
  try {
    fd = fs.openSync(file, "r");
    // B42 (bundle-155 candidate, verified): the unread span was allocated in
    // ONE buffer — a first pass over a multi-GB log (cursor 0) tried to hold
    // the whole file in memory. Bound the read to the newest 16 MiB; anything
    // older is skipped (the monitor cares about recent transitions) and the
    // cursor still lands at EOF so the next tick is incremental.
    const MAX_READ = 16 * 1024 * 1024;
    const unread = st.size - out.cursor;
    const length = Math.min(unread, MAX_READ);
    const readStart = st.size - length;
    if (unread > length) out.skippedBytes = unread - length; // never silently
    const buf = Buffer.alloc(length);
    fs.readSync(fd, buf, 0, length, readStart);
    out.cursor = st.size;
    for (const line of buf.toString("utf8").split("\n")) {
      if (!line.trim()) continue;
      if (!pattern.test(line)) continue;
      if (out.lines.length >= limit) { out.truncated += 1; continue; }  // counted, never silently dropped
      out.lines.push(line.trim());
    }
  } catch (e) {
    out.error = e?.code ?? String(e);
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch {} }
  }
  return out;
}

// ── Snapshot ─────────────────────────────────────────────────────────────────

export async function takeSnapshot(state = {}) {
  const [postgres, redis, clickhouse, exsiem] = await Promise.all([
    probePostgres().catch((e) => ({ service: "postgres", reachable: false, error: `probe threw: ${e?.message}` })),
    probeRedis().catch((e) => ({ service: "redis", reachable: false, error: `probe threw: ${e?.message}` })),
    probeClickHouse().catch((e) => ({ service: "clickhouse", reachable: false, error: `probe threw: ${e?.message}` })),
    probeExSIEM().catch((e) => ({ service: "exsiem", reachable: false, error: `probe threw: ${e?.message}` })),
  ]);
  const snap = {
    ts: new Date().toISOString(),
    postgres, redis, clickhouse, exsiem,
    host: probeHost(),
    logs: probeLogs(state.logDir),
  };
  const pgLog = state.pgLogPath ?? findPgLog();
  if (pgLog) {
    const tail = tailNewLines(pgLog, state.pgLogCursor ?? 0, PG_LOG_PATTERN, THRESHOLDS.maxLogLinesPerSample);
    snap.pgLog = { path: pgLog, lines: tail.lines, truncated: tail.truncated, rotated: tail.rotated, error: tail.error };
    state.pgLogPath = pgLog;
    state.pgLogCursor = tail.cursor;
  }
  return snap;
}

// ── Diff: the part that turns samples into a story ───────────────────────────
// Pure function of (previous snapshot, next snapshot). No I/O, no clock, no
// globals — which is exactly why it is the part that gets unit tested.
//
// `prev` is null on the first sample. That case emits the baseline as info
// events rather than nothing, so the log always opens with the starting
// condition instead of leaving the reader to guess it.
//
//Stump Industries, LLC

const MB = 1024 * 1024;
const pct = (a, b) => (b > 0 ? Math.round((a / b) * 1000) / 10 : 0);

function ev(level, service, event, message, detail = {}) {
  return { level, service, event, message, ...detail };
}

// Was a counter incremented between samples? Guards against the counter being
// reset by a service restart, which would otherwise read as a huge negative.
function counterRose(prev, next) {
  if (typeof prev !== "number" || typeof next !== "number") return 0;
  return next > prev ? next - prev : 0;
}

export function diffSnapshots(prev, next) {
  const events = [];
  const first = !prev;

  // ── reachability, for every service that has the concept ──
  for (const key of ["postgres", "redis", "clickhouse", "exsiem"]) {
    const a = prev?.[key];
    const b = next?.[key];
    if (!b) continue;
    if (b.reachable === null) continue;                    // not configured — nothing to say
    if (first) {
      events.push(b.reachable
        ? ev("info", key, `${key}_baseline`, `${key} is up at recorder start`, { error: null })
        : ev("error", key, `${key}_down`, `${key} is NOT reachable at recorder start`, { error: b.error ?? null }));
      continue;
    }
    if (a?.reachable && !b.reachable) {
      events.push(ev("error", key, `${key}_down`, `${key} became unreachable`, { error: b.error ?? null, since: a.ts ?? prev.ts }));
    } else if (a && !a.reachable && b.reachable) {
      events.push(ev("info", key, `${key}_recovered`, `${key} is reachable again`, { downSince: prev.ts }));
    }
  }

  const p = next.postgres ?? {};
  const pp = prev?.postgres ?? {};

  // ── postgres restarted ──
  // The event this whole recorder was written for. postmaster_start_time moving
  // is unambiguous: the database process we are talking to is not the one we
  // were talking to before.
  if (p.postmasterStart && pp.postmasterStart && p.postmasterStart !== pp.postmasterStart) {
    events.push(ev("error", "postgres", "postgres_restarted",
      `PostgreSQL RESTARTED — postmaster start moved ${pp.postmasterStart} → ${p.postmasterStart}`,
      { from: pp.postmasterStart, to: p.postmasterStart }));
  } else if (first && p.postmasterStart) {
    events.push(ev("info", "postgres", "postgres_baseline", `PostgreSQL running since ${p.postmasterStart}`,
      { postmasterStart: p.postmasterStart, maxConnections: p.maxConnections ?? null }));
  }

  // ── postgres bound but not answering ──
  if (p.reachable && p.queryable === false && pp.queryable !== false) {
    events.push(ev("error", "postgres", "postgres_not_queryable",
      "PostgreSQL accepts connections but will not answer a query", { error: p.error ?? null }));
  }

  // ── connection pressure ──
  if (typeof p.backends === "number" && p.maxConnections > 0) {
    const used = pct(p.backends, p.maxConnections);
    const prevUsed = typeof pp.backends === "number" && pp.maxConnections > 0 ? pct(pp.backends, pp.maxConnections) : 0;
    // Edge-triggered: fires when the threshold is CROSSED, not every sample it
    // stays above. Level-triggered warnings are how alert fatigue starts.
    if (used >= THRESHOLDS.pgConnPct && prevUsed < THRESHOLDS.pgConnPct) {
      events.push(ev("warn", "postgres", "postgres_connections_high",
        `PostgreSQL at ${used}% of max_connections (${p.backends}/${p.maxConnections})`,
        { backends: p.backends, maxConnections: p.maxConnections, pct: used }));
    } else if (used < THRESHOLDS.pgConnPct && prevUsed >= THRESHOLDS.pgConnPct) {
      events.push(ev("info", "postgres", "postgres_connections_normal",
        `PostgreSQL connection use back to ${used}%`, { backends: p.backends, pct: used }));
    }
  }

  if (typeof p.idleInTxn === "number" && p.idleInTxn >= THRESHOLDS.pgIdleInTxn && (pp.idleInTxn ?? 0) < THRESHOLDS.pgIdleInTxn) {
    events.push(ev("warn", "postgres", "postgres_idle_in_transaction",
      `${p.idleInTxn} backends idle in transaction — they hold locks and block VACUUM`, { idleInTxn: p.idleInTxn }));
  }

  if (typeof p.longestXactSec === "number" && p.longestXactSec >= THRESHOLDS.pgLongXactSec && (pp.longestXactSec ?? 0) < THRESHOLDS.pgLongXactSec) {
    events.push(ev("warn", "postgres", "postgres_long_transaction",
      `Longest transaction has run ${p.longestXactSec}s`, { longestXactSec: p.longestXactSec }));
  }

  const newDeadlocks = counterRose(pp.deadlocks, p.deadlocks);
  if (newDeadlocks > 0) {
    events.push(ev("error", "postgres", "postgres_deadlock",
      `${newDeadlocks} new deadlock(s) since last sample`, { deadlocks: newDeadlocks, total: p.deadlocks }));
  }

  // ── postgres's own log ──
  for (const line of next.pgLog?.lines ?? []) {
    events.push(ev("error", "postgres", "postgres_log_fatal", "PostgreSQL log recorded a failure",
      { logLine: line, logPath: next.pgLog?.path ?? null }));
  }
  if ((next.pgLog?.truncated ?? 0) > 0) {
    events.push(ev("warn", "postgres", "postgres_log_truncated",
      `${next.pgLog.truncated} further matching log line(s) not recorded this sample`,
      { truncated: next.pgLog.truncated, limit: THRESHOLDS.maxLogLinesPerSample }));
  }
  if (next.pgLog?.error && next.pgLog.error !== prev?.pgLog?.error) {
    events.push(ev("warn", "postgres", "postgres_log_unreadable",
      `Cannot read the PostgreSQL log (${next.pgLog.error}) — failures there will go unrecorded`,
      { logPath: next.pgLog.path, error: next.pgLog.error }));
  }

  // ── redis ──
  const r = next.redis ?? {}, pr = prev?.redis ?? {};
  if (typeof r.uptimeSec === "number" && typeof pr.uptimeSec === "number" && r.uptimeSec < pr.uptimeSec) {
    events.push(ev("error", "redis", "redis_restarted",
      `Redis RESTARTED — uptime went ${pr.uptimeSec}s → ${r.uptimeSec}s`, { from: pr.uptimeSec, to: r.uptimeSec }));
  }
  const evicted = counterRose(pr.evictedKeys, r.evictedKeys);
  if (evicted > 0) {
    events.push(ev("warn", "redis", "redis_evictions",
      `Redis evicted ${evicted} key(s) — it is at its memory limit and losing data`,
      { evicted, total: r.evictedKeys, usedMemoryBytes: r.usedMemoryBytes ?? null }));
  }
  const rejected = counterRose(pr.rejectedConnections, r.rejectedConnections);
  if (rejected > 0) {
    events.push(ev("error", "redis", "redis_rejected_connections",
      `Redis rejected ${rejected} connection(s) — maxclients reached`, { rejected, total: r.rejectedConnections }));
  }

  // ── exsiem workers ──
  const x = next.exsiem ?? {}, px = prev?.exsiem ?? {};
  if (typeof x.nodeProcesses === "number" && typeof px.nodeProcesses === "number" && x.nodeProcesses < px.nodeProcesses) {
    const lost = px.nodeProcesses - x.nodeProcesses;
    events.push(ev(x.nodeProcesses === 0 ? "error" : "warn", "exsiem", "exsiem_workers_lost",
      `${lost} ExSIEM node process(es) disappeared (${px.nodeProcesses} → ${x.nodeProcesses})`,
      { from: px.nodeProcesses, to: x.nodeProcesses, lost, pidsBefore: px.pids ?? [], pidsNow: x.pids ?? [] }));
  } else if (typeof x.nodeProcesses === "number" && typeof px.nodeProcesses === "number" && x.nodeProcesses > px.nodeProcesses) {
    events.push(ev("info", "exsiem", "exsiem_workers_started",
      `ExSIEM node processes ${px.nodeProcesses} → ${x.nodeProcesses}`, { from: px.nodeProcesses, to: x.nodeProcesses }));
  }
  if (x.listening && x.reachable === false && px.reachable !== false) {
    events.push(ev("error", "exsiem", "exsiem_not_serving",
      "ExSIEM is listening but /api/health is not OK", { httpStatus: x.httpStatus ?? null, error: x.error ?? null }));
  }

  // ── host ──
  const h = next.host ?? {}, ph = prev?.host ?? {};
  if (h.bootId && ph.bootId && h.bootId !== ph.bootId) {
    events.push(ev("error", "host", "host_restarted",
      `HOST/CONTAINER RESTARTED — boot id changed`, { from: ph.bootId, to: h.bootId }));
  } else if (typeof h.uptimeSec === "number" && typeof ph.uptimeSec === "number" && h.uptimeSec < ph.uptimeSec) {
    events.push(ev("error", "host", "host_restarted",
      `HOST/CONTAINER RESTARTED — uptime went ${ph.uptimeSec}s → ${h.uptimeSec}s`,
      { from: ph.uptimeSec, to: h.uptimeSec }));
  }

  if (typeof h.cpuCount === "number" && typeof ph.cpuCount === "number" && h.cpuCount !== ph.cpuCount) {
    // Silently resizing the box invalidates every timing-sensitive test on it.
    events.push(ev("warn", "host", "cpu_count_changed",
      `CPU count changed ${ph.cpuCount} → ${h.cpuCount} — timing-sensitive results before and after are not comparable`,
      { from: ph.cpuCount, to: h.cpuCount }));
  } else if (first && typeof h.cpuCount === "number") {
    events.push(ev("info", "host", "host_baseline",
      `Host: ${h.cpuCount} cpu, load ${h.load1}, ${Math.round((h.memAvailableBytes ?? 0) / MB)}MB available`,
      { cpuCount: h.cpuCount, load1: h.load1, memAvailableBytes: h.memAvailableBytes ?? null, uptimeSec: h.uptimeSec ?? null }));
  }

  const oomKilled = counterRose(ph.oomKills, h.oomKills);
  if (oomKilled > 0) {
    events.push(ev("error", "host", "oom_kill",
      `${oomKilled} OOM kill(s) — the kernel killed a process for memory`, { kills: oomKilled, total: h.oomKills }));
  }

  if (typeof h.memAvailableBytes === "number" && typeof h.memTotalBytes === "number" && h.memTotalBytes > 0) {
    const avail = pct(h.memAvailableBytes, h.memTotalBytes);
    const prevAvail = typeof ph.memAvailableBytes === "number" && ph.memTotalBytes > 0 ? pct(ph.memAvailableBytes, ph.memTotalBytes) : 100;
    if (avail <= THRESHOLDS.memAvailPct && prevAvail > THRESHOLDS.memAvailPct) {
      events.push(ev("warn", "host", "memory_low",
        `Only ${avail}% of memory available (${Math.round(h.memAvailableBytes / MB)}MB)`,
        { availPct: avail, memAvailableBytes: h.memAvailableBytes }));
    }
  }

  if (typeof h.diskAvailBytes === "number" && typeof h.diskTotalBytes === "number" && h.diskTotalBytes > 0) {
    const avail = pct(h.diskAvailBytes, h.diskTotalBytes);
    const prevAvail = typeof ph.diskAvailBytes === "number" && ph.diskTotalBytes > 0 ? pct(ph.diskAvailBytes, ph.diskTotalBytes) : 100;
    if (avail <= THRESHOLDS.diskAvailPct && prevAvail > THRESHOLDS.diskAvailPct) {
      events.push(ev("warn", "host", "disk_low",
        `Only ${avail}% of disk free (${Math.round(h.diskAvailBytes / MB)}MB)`,
        { availPct: avail, diskAvailBytes: h.diskAvailBytes }));
    }
  }

  if (typeof h.load1 === "number" && h.cpuCount > 0) {
    const perCpu = h.load1 / h.cpuCount;
    const prevPerCpu = typeof ph.load1 === "number" && ph.cpuCount > 0 ? ph.load1 / ph.cpuCount : 0;
    if (perCpu >= THRESHOLDS.loadPerCpu && prevPerCpu < THRESHOLDS.loadPerCpu) {
      events.push(ev("warn", "host", "load_high",
        `Load ${h.load1} on ${h.cpuCount} cpu (${Math.round(perCpu * 100) / 100}× per-cpu)`,
        { load1: h.load1, cpuCount: h.cpuCount }));
    }
  }

  // ── the log directory ──
  const lg = next.logs ?? {}, pl = prev?.logs ?? {};
  if (typeof lg.totalBytes === "number") {
    const mb = Math.round(lg.totalBytes / MB);
    const prevMb = typeof pl.totalBytes === "number" ? Math.round(pl.totalBytes / MB) : 0;
    if (mb >= THRESHOLDS.logDirMb && prevMb < THRESHOLDS.logDirMb) {
      events.push(ev("warn", "logs", "log_dir_large",
        `${lg.dir} has reached ${mb}MB across ${lg.fileCount} files`,
        { totalBytes: lg.totalBytes, fileCount: lg.fileCount, largest: lg.largest }));
    }
  }
  if (lg.largest && lg.largest.bytes >= THRESHOLDS.logFileMb * MB &&
      !(pl.largest && pl.largest.name === lg.largest.name && pl.largest.bytes >= THRESHOLDS.logFileMb * MB)) {
    events.push(ev("warn", "logs", "log_file_large",
      `${lg.largest.name} is ${Math.round(lg.largest.bytes / MB)}MB — rotation is not keeping up`,
      { file: lg.largest.name, bytes: lg.largest.bytes }));
  }
  if ((lg.emptyArchives ?? 0) > 0 && (pl.emptyArchives ?? 0) === 0) {
    // Zero-byte .gz means rotation compressed nothing: the archive exists and
    // the data is gone. Worth an explicit event; it looks like success on `ls`.
    events.push(ev("warn", "logs", "log_archive_empty",
      `${lg.emptyArchives} zero-byte .gz archive(s) in ${lg.dir} — compression is failing and history is being lost`,
      { emptyArchives: lg.emptyArchives }));
  }
  if (lg.error && lg.error !== pl.error) {
    events.push(ev("error", "logs", "log_dir_unreadable",
      `Cannot read ${lg.dir} (${lg.error})`, { dir: lg.dir, error: lg.error }));
  }

  return events;
}

// ── Writers ──────────────────────────────────────────────────────────────────
// Match server/logger.ts's file format exactly — one JSON object per line with
// `timestamp` in 'YYYY-MM-DD HH:mm:ss.SSS' — so ExSIEM.log stays parseable by
// whatever already reads it. A recorder that corrupts the format of the file it
// writes into is worse than no recorder.

export function winstonTimestamp(d = new Date()) {
  const p = (n, w = 2) => String(n).padStart(w, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ` +
         `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

export function formatEvent(e, now = new Date()) {
  return JSON.stringify({
    timestamp: winstonTimestamp(now),
    level: e.level,
    message: e.message,
    service: `health:${e.service}`,
    event: e.event,
    recorder: "service-health-recorder",
    ...Object.fromEntries(Object.entries(e).filter(([k]) => !["level", "message", "service", "event"].includes(k))),
  });
}

function appendLine(file, line) {
  try { fs.appendFileSync(file, line + "\n"); return true; }
  catch { return false; }
}

export class HealthWriter {
  constructor(logDir = resolveLogDir(), opts = {}) {
    this.logDir = logDir;
    this.mainLog = path.join(logDir, "ExSIEM.log");
    this.errorLog = path.join(logDir, "ExSIEM.error");
    this.healthLog = path.join(logDir, "ExSIEM-health.jsonl");
    this.maxHealthBytes = opts.maxHealthBytes ?? 64 * MB;
    this.writeFailures = 0;
  }

  writeEvents(events, now = new Date()) {
    for (const e of events) {
      const line = formatEvent(e, now);
      if (!appendLine(this.mainLog, line)) this.writeFailures += 1;
      if (e.level === "error" && !appendLine(this.errorLog, line)) this.writeFailures += 1;
    }
  }

  // The raw timeline. Self-rotating with a single .1 generation — the recorder
  // must not become the thing that fills the disk it is watching.
  writeSnapshot(snap) {
    try {
      const st = fs.existsSync(this.healthLog) ? fs.statSync(this.healthLog) : null;
      if (st && st.size >= this.maxHealthBytes) {
        try { fs.renameSync(this.healthLog, this.healthLog + ".1"); } catch {}
      }
    } catch {}
    if (!appendLine(this.healthLog, JSON.stringify(snap))) this.writeFailures += 1;
  }
}

// ── Report: read the record back ─────────────────────────────────────────────
// The recorder is only half the job. This is the half you use afterwards.

export function summariseEvents(lines) {
  const byEvent = new Map();
  const timeline = [];
  for (const raw of lines) {
    let o;
    try { o = JSON.parse(raw); } catch { continue; }
    if (o.recorder !== "service-health-recorder") continue;
    // `service` is namespaced "health:postgres" on disk so health lines can never
    // collide with an application service name. Strip it for the report — the
    // reader already knows they are reading the health record.
    const key = `${String(o.service ?? "").replace(/^health:/, "")}/${o.event}`;
    const cur = byEvent.get(key) ?? { key, level: o.level, count: 0, first: o.timestamp, last: o.timestamp, sample: o.message };
    cur.count += 1;
    cur.last = o.timestamp;
    byEvent.set(key, cur);
    if (o.level === "error" || o.level === "warn") timeline.push(o);
  }
  return { byEvent: [...byEvent.values()].sort((a, b) => b.count - a.count), timeline };
}

function report(writer) {
  const file = writer.mainLog;
  let content;
  try { content = fs.readFileSync(file, "utf8"); }
  catch (e) { console.error(`✗ Cannot read ${file} (${e?.code ?? e}). Has the recorder run?`); return 2; }

  const { byEvent, timeline } = summariseEvents(content.split("\n").filter(Boolean));
  if (byEvent.length === 0) {
    console.log(`No health-recorder events in ${file}.`);
    console.log(`Run:  npm run health:watch   (or --once) to start recording.`);
    return 0;
  }

  console.log(`\nWhat happened to the ExSIEM system — from ${file}\n`);
  console.log("  events by kind");
  for (const e of byEvent) {
    const mark = e.level === "error" ? "✗" : e.level === "warn" ? "!" : "·";
    console.log(`  ${mark} ${String(e.count).padStart(5)}  ${e.key.padEnd(38)} ${e.first} → ${e.last}`);
  }

  const recent = timeline.slice(-40);
  if (recent.length) {
    console.log(`\n  last ${recent.length} problem event(s)`);
    for (const o of recent) {
      console.log(`  ${o.level === "error" ? "✗" : "!"} ${o.timestamp}  ${o.message}`);
    }
  }
  const errors = byEvent.filter((e) => e.level === "error").reduce((n, e) => n + e.count, 0);
  console.log(`\n  ${errors} error-level event(s) total. Full detail: ${writer.errorLog}\n`);
  return errors > 0 ? 1 : 0;
}

// ── Human summary for --once ─────────────────────────────────────────────────

function printSnapshot(snap, events) {
  const line = (ok, label, detail) => console.log(`  ${ok === null ? "·" : ok ? "✓" : "✗"} ${label.padEnd(12)} ${detail}`);
  const p = snap.postgres, r = snap.redis, c = snap.clickhouse, x = snap.exsiem, h = snap.host, l = snap.logs;

  console.log(`\nExSIEM service health — ${snap.ts}\n`);
  line(p.reachable && p.queryable !== false, "postgres",
    p.reachable
      ? (p.queryable === false ? `bound but not answering: ${p.error}`
        : `${p.backends}/${p.maxConnections} backends · up since ${p.postmasterStart} · db ${Math.round((p.dbBytes ?? 0) / MB)}MB · ${p.queryLatencyMs}ms`)
      : `unreachable at ${p.host}:${p.port} (${p.error})`);
  line(r.configured === false && !r.reachable ? null : r.reachable, "redis",
    r.reachable ? `${r.version ?? "?"} · ${r.connectedClients ?? "?"} clients · ${Math.round((r.usedMemoryBytes ?? 0) / MB)}MB${r.note ? ` · ${r.note}` : ""}`
                : (r.configured === false
                    ? "not configured (optional — ExSIEM does not require Redis)"
                    : `unreachable at ${r.host}:${r.port} (${r.error})`));
  line(c.configured ? c.reachable : null, "clickhouse",
    c.configured ? (c.reachable ? `${c.host}:${c.port} · ${c.connectLatencyMs}ms` : `unreachable (${c.error})`) : "not configured");
  line(x.reachable, "exsiem",
    x.listening ? `HTTP ${x.httpStatus ?? "?"} · ${x.nodeProcesses} node process(es) · ${Math.round(x.nodeRssBytes / MB)}MB RSS`
                : `nothing listening on :${x.port} · ${x.nodeProcesses} node process(es)`);
  line(true, "host",
    `${h.cpuCount} cpu · load ${h.load1} · ${Math.round((h.memAvailableBytes ?? 0) / MB)}MB free · disk ${Math.round((h.diskAvailBytes ?? 0) / MB)}MB · up ${Math.round((h.uptimeSec ?? 0) / 3600)}h`);
  line(!l.error, "logs",
    l.error ? `${l.dir}: ${l.error}` : `${l.dir} · ${Math.round(l.totalBytes / MB)}MB across ${l.fileCount} files · largest ${l.largest?.name ?? "-"} ${Math.round((l.largest?.bytes ?? 0) / MB)}MB`);

  const problems = events.filter((e) => e.level === "error" || e.level === "warn");
  if (problems.length) {
    console.log(`\n  ${problems.length} issue(s):`);
    for (const e of problems) console.log(`  ${e.level === "error" ? "✗" : "!"} ${e.message}`);
  } else {
    console.log("\n  No issues.");
  }
  return problems.some((e) => e.level === "error") ? 1 : 0;
}

// ── Main ─────────────────────────────────────────────────────────────────────
// Guarded so the module can be imported by tests without starting a daemon.

async function main(argv) {
  const flag = (name) => argv.includes(`--${name}`);
  const value = (name, dflt) => {
    const hit = argv.find((a) => a.startsWith(`--${name}=`));
    return hit ? hit.slice(name.length + 3) : dflt;
  };

  const writer = new HealthWriter(resolveLogDir());
  if (flag("report")) return report(writer);

  const state = { logDir: writer.logDir };

  if (flag("once")) {
    const snap = await takeSnapshot(state);
    const events = diffSnapshots(null, snap);
    writer.writeEvents(events);
    writer.writeSnapshot(snap);
    const code = printSnapshot(snap, events);
    console.log(`  recorded to ${writer.mainLog}${events.some((e) => e.level === "error") ? ` and ${writer.errorLog}` : ""}`);
    return code;
  }

  const intervalMs = Math.max(1000, parseInt(value("interval", "10"), 10) * 1000);
  const durationSec = parseInt(value("duration", "0"), 10) || 0;
  const deadline = durationSec > 0 ? Date.now() + durationSec * 1000 : null;

  console.log(`service-health-recorder: sampling every ${intervalMs / 1000}s → ${writer.mainLog}`);
  console.log(`  errors also → ${writer.errorLog}`);
  console.log(`  raw snapshots → ${writer.healthLog}`);
  if (deadline) console.log(`  stopping after ${durationSec}s`);
  console.log(`  read it back with: npm run health:report\n`);

  let prev = null;
  let stopping = false;
  const stop = () => { stopping = true; };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);

  while (!stopping && (!deadline || Date.now() < deadline)) {
    let snap;
    try {
      snap = await takeSnapshot(state);
    } catch (e) {
      // The recorder failing to sample is itself a recordable event.
      writer.writeEvents([ev("error", "recorder", "recorder_sample_failed",
        `Health sample failed: ${e?.message ?? e}`, { error: String(e?.stack ?? e) })]);
      await new Promise((r) => setTimeout(r, intervalMs));
      continue;
    }
    const events = diffSnapshots(prev, snap);
    if (events.length) {
      writer.writeEvents(events);
      for (const e of events) {
        if (e.level === "error" || e.level === "warn") {
          console.log(`${e.level === "error" ? "✗" : "!"} ${snap.ts} ${e.message}`);
        }
      }
    }
    writer.writeSnapshot(snap);
    prev = snap;
    await new Promise((r) => setTimeout(r, intervalMs));
  }

  console.log(`\nstopped. ${writer.writeFailures} write failure(s). Read the record: npm run health:report`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main(process.argv.slice(2))
    .then((code) => process.exit(code ?? 0))
    .catch((e) => { console.error(`✗ recorder failed: ${e?.stack ?? e}`); process.exit(2); });
}

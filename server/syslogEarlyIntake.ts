/**
 * The UDP syslog port, opened before anything else in the process.
 *
 * A restart closes the port in the old process and reopens it in the new one.
 * In between, the kernel refuses every datagram, and a UDP sender has no retry
 * and is told nothing. The listeners already open before the rule library is
 * loaded (syslogServer.ts, "Accepting before the pipeline is ready"), but that
 * is still after this process has loaded its modules, checked the schema and —
 * with CLUSTER_WORKERS > 1 — forked its workers and waited for one to start.
 * Measured on this tree, single process: 2.0–2.4 s from spawn to bound. The
 * service unit allows a cold start 180 s.
 *
 * So server/syslogEarlyIntakeBoot.ts is imported second in server/index.ts
 * (after the timezone pin, which reads no socket), and this module imports
 * nothing but node built-ins and lib/reusePort (which imports nothing). In the
 * primary process — which is also the only process when there are no workers —
 * it binds the port at once and keeps what arrives in memory. Nothing is
 * parsed or processed here: the pipeline that does that is not loaded yet.
 *
 * KEPT ON DISK AS WELL. Memory alone was the only copy, and this process can be
 * stopped before any listener has taken the lines: a restart ordered while the
 * first ingest worker was still starting discarded 585 received lines from the
 * primary's queue (EXSIEM-SYSLOG-122-01, 2026-12-28) — and keeping the SOCKET
 * across the restart did not help, because those datagrams had already been
 * read off it. So each datagram is also appended to a file, in the turn it
 * arrives (<spool>/syslog-early/<owner>/early-….ndjson, where the line journal
 * keeps its own). The file goes when the listener that took the lines says they
 * are in ITS journal — single process: a callback; cluster: the worker
 * acknowledges each chunk. Until then the file holds exactly what is not
 * acknowledged, and a stop, a crash, or a worker that went away leaves it for
 * the next listener to replay (server/syslogEarlyLeftovers.ts).
 *
 * When the real listener starts, it is given the SOCKET and the lines read
 * from it so far. The socket is never closed and reopened in between: closing
 * a UDP socket discards what the kernel has queued on it.
 *   - one process: startSyslogServer() calls takeEarlySocket() and listens on
 *     that socket instead of binding its own;
 *   - cluster: the first ingest worker to bind sends `syslog-intake-open`; the
 *     primary sends it the socket (`syslog-early-socket`), closes its own copy
 *     of the descriptor, and sends the lines (`syslog-early-lines`). The worker
 *     reads it next to its own socket; both are in one SO_REUSEPORT group.
 * The real listener journals the lines and, at start, holds them for the rule
 * library like every other line.
 *
 * A SOCKET THAT OUTLIVES THE PROCESS. Between the old process exiting and this
 * line running in the new one, nothing in this process can have the port. So
 * under systemd the socket is given to the service manager to keep: once bound,
 * its descriptor is put in the unit's file-descriptor store (`FDSTORE=1`, sent
 * with systemd-notify; the unit sets FileDescriptorStoreMax= and NotifyAccess=).
 * systemd keeps a store across a restart — `systemctl restart`, or its own
 * Restart= after a crash — and drops it when the unit is stopped. The next
 * process is handed the same kernel socket (LISTEN_FDS / LISTEN_FDNAMES) and
 * reads it instead of binding: what was sent in between is in its queue, up to
 * the receive buffer.
 *   - A stop that is not a restart drops the store, so a stopped service has
 *     no socket and is not started by traffic.
 *   - If the port was changed in between, the inherited socket is closed and
 *     taken out of the store, and the port is bound afresh.
 *   - Without systemd, or with a systemd-notify too old to send a descriptor
 *     (before 254), nothing is stored and a restart is as it was.
 */
import cluster from "node:cluster";
import { spawn } from "node:child_process";
import dgram from "node:dgram";
import { closeSync, fsyncSync, mkdirSync, openSync, renameSync, unlinkSync, utimesSync, writeSync } from "node:fs";
import { join } from "node:path";
import { isMainThread } from "node:worker_threads";
import { REUSE_PORT } from "./lib/reusePort";

export interface EarlyLine { ip: string; d: string }

const ENABLED =
  process.env.SYSLOG_ENABLED !== "false" &&
  process.env.SYSLOG_EARLY_INTAKE !== "off" &&
  cluster.isPrimary &&
  // A preload given with `node --import` is run again in every worker THREAD
  // (the parser pool), where cluster.isPrimary is also true. A socket opened
  // there joins the port's group, is never taken over, and swallows its share
  // of the datagrams.
  isMainThread;
const PORT = parseInt(process.env.SYSLOG_PORT ?? "5514", 10);
/** Beyond this the datagrams are counted and not kept: a start that never finishes must not exhaust memory. */
export const EARLY_MAX_DATAGRAMS = Math.max(1_000, parseInt(process.env.SYSLOG_EARLY_INTAKE_MAX ?? "250000", 10) || 250_000);
export const EARLY_MAX_BYTES = 256 * 1024 * 1024;
const HANDOVER_CHUNK = 2_000;

/** Whether early lines are also written to disk: wherever the line journal is on (syslogServer.ts RAW_JOURNAL_ENABLED). */
const KEEP_ON_DISK = process.env.INGEST_SPOOL_ENABLED === "true" || (process.env.INGEST_SPOOL_ENABLED === undefined && process.env.NODE_ENV === "production");
/** The environment variable naming THIS service's early file, so its own listeners do not replay it as a leftover. */
export const EARLY_FILE_ENV = "EXSIEM_SYSLOG_EARLY_FILE";

/** Where early files live: beside the line journal, one directory per spool owner. */
export function earlyJournalDir(env: NodeJS.ProcessEnv = process.env): { root: string; own: string } {
  const root = join(env.INGEST_SPOOL_DIR || join(process.cwd(), ".ingest-spool"), "syslog-early");
  const owner = String(env.EXSIEM_SPOOL_OWNER ?? "").trim().replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "_").slice(0, 128) || "local";
  return { root, own: join(root, owner) };
}

/** The name the socket is stored under in the unit's file-descriptor store. */
export const SYSLOG_FD_NAME = "syslog-udp";
const FD_STORE = process.env.SYSLOG_FD_STORE !== "off";

/**
 * Descriptors the service manager passed to THIS process under our name
 * (sd_listen_fds: they start at 3, and LISTEN_PID says whom they are for — a
 * forked worker inherits the variables but not the descriptors).
 */
export function inheritedSyslogFds(env: NodeJS.ProcessEnv = process.env, pid: number = process.pid): number[] {
  if (Number(env.LISTEN_PID) !== pid) return [];
  const n = Math.min(64, Math.max(0, parseInt(env.LISTEN_FDS ?? "0", 10) || 0));
  const names = (env.LISTEN_FDNAMES ?? "").split(":");
  const out: number[] = [];
  for (let i = 0; i < n; i++) if (names[i] === SYSLOG_FD_NAME) out.push(3 + i);
  return out;
}

/** The descriptor number behind a bound dgram socket (Linux), or -1. */
function fdOf(s: dgram.Socket): number {
  for (const k of Object.getOwnPropertySymbols(s)) {
    const fd = (s as any)[k]?.handle?.fd;
    if (typeof fd === "number" && fd >= 0) return fd;
  }
  return -1;
}

function notify(args: string[], fd: number, done: (ok: boolean, why: string) => void): void {
  try {
    const c = spawn("systemd-notify", args, { stdio: fd >= 0 ? ["ignore", "ignore", "pipe", fd] : ["ignore", "ignore", "pipe"] });
    let err = "";
    c.stderr?.on("data", (d) => { if (err.length < 300) err += String(d); });
    c.once("error", (e) => done(false, e.message));
    c.once("exit", (code) => done(code === 0, code === 0 ? "" : (err.trim().split("\n")[0] || `systemd-notify exited ${code}`)));
    c.unref();
  } catch (e: any) { done(false, e?.message ?? String(e)); }
}

/** Ask the service manager to keep this socket for the next process. */
function storeSocket(s: dgram.Socket): void {
  if (!FD_STORE) { stats.fdStore = "off"; return; }
  if (!process.env.NOTIFY_SOCKET) { stats.fdStore = "no service manager"; return; }
  const fd = fdOf(s);
  if (fd < 0) { stats.fdStore = "unavailable: no descriptor"; return; }
  // In the child the socket is descriptor 3.
  notify(["--fd=3", `--fdname=${SYSLOG_FD_NAME}`, "FDSTORE=1"], fd, (ok, why) => { stats.fdStore = ok ? "stored" : `unavailable: ${why}`; });
}

/**
 * Take our name out of the store. THE RULE: a stored socket is one a live
 * process is reading. The store's copy keeps the kernel socket open and in the
 * port's SO_REUSEPORT group whoever else has closed it — so a stored socket
 * nobody reads is handed its share of the datagrams and they are never seen.
 * Whenever its reader goes away for any reason but a stop, it is removed here
 * (the kernel socket then closes and the group is the readers again), and the
 * next restart is an ordinary one. Removing a name that is not stored does
 * nothing, so this may be called from any process of the service.
 */
export function forgetStoredSyslogSocket(): void {
  if (stats.fdStore === "stored") stats.fdStore = "removed: its reader went away";
  if (process.env.NOTIFY_SOCKET) notify(["FDSTOREREMOVE=1", `FDNAME=${SYSLOG_FD_NAME}`], -1, () => {});
}
const forgetStoredSocket = forgetStoredSyslogSocket;

/**
 * A socket in the store that this process is not going to read must not stay
 * open: it is in the port's SO_REUSEPORT group and would be given its share of
 * the datagrams with nobody reading them.
 */
function discardInherited(fds: number[]): void {
  if (fds.length === 0) return;
  for (const fd of fds) { try { closeSync(fd); } catch { /* not open */ } }
  forgetStoredSocket();
}

// The state lives on globalThis, not in this module. The port is opened by
// dist/syslog-early.js — a few lines preloaded with `node --import`, before
// the server bundle's own dependencies are read (1.1 s, measured) — and taken
// over by the copy of this module inside dist/index.js. Two copies, one state.
interface EarlyState {
  sock: dgram.Socket | null;
  kept: EarlyLine[];
  keptBytes: number;
  stats: { boundAfterMs: number; received: number; handedOver: number; overflow: number; openedAt: number; closedAt: number; error: string;
           /** This process was handed the socket the last one read, instead of binding. */ inherited: boolean;
           /** Whether the service manager was given the socket to keep: "stored", "off", "no service manager", "unavailable: …". */ fdStore: string };
  /** Lines a listener has been given and has not yet said are in its journal. Still this process's to keep. */
  unacked: EarlyLine[];
  /** The on-disk copy of `unacked` + `kept`. */
  disk: { file: string | null; fd: number; buf: string[]; scheduled: boolean; /** some lines in the file have been acknowledged: it holds more than is owed */ stale: boolean; error: string; beat: ReturnType<typeof setInterval> | null };
  started: boolean;
  handingOver: boolean;
  /** The listener the opening copy attached, so the other copy can detach exactly that one. */
  onDatagram: ((msg: Buffer, rinfo: dgram.RemoteInfo) => void) | null;
}
const KEY = Symbol.for("exsiem.syslogEarlyIntake");
const G: EarlyState = ((globalThis as any)[KEY] ??= {
  sock: null, kept: [], keptBytes: 0, unacked: [],
  disk: { file: null, fd: -1, buf: [], scheduled: false, stale: false, error: "", beat: null },
  stats: { boundAfterMs: -1, received: 0, handedOver: 0, overflow: 0, openedAt: 0, closedAt: 0, error: "", inherited: false, fdStore: "" },
  started: false, handingOver: false, onDatagram: null,
} satisfies EarlyState);
const stats = G.stats;

/** One line for the log on whether the socket was inherited and is being kept, or null when there is nothing to say. */
export function describeSyslogSocketKeeping(): string | null {
  if (!ENABLED) return null;
  if (stats.inherited) return `[Syslog] reading the UDP socket the last process read — it was kept across the restart, so nothing sent in between was refused (${stats.received} datagram(s) were waiting on it or arrived before the listener took over)`;
  if (stats.fdStore === "stored") return "[Syslog] the UDP socket has been given to systemd to keep: the next restart will not close the port";
  if (stats.fdStore.startsWith("unavailable")) return `[Syslog] the UDP socket could not be given to systemd to keep (${stats.fdStore.slice(13)}): a restart closes the port for a moment, as before`;
  return null;
}

/** What the early socket saw, for health and tests. */
export function getEarlyIntakeStats() {
  return { open: G.sock !== null, ...stats, waiting: G.kept.length, unacknowledged: G.unacked.length, openForMs: stats.openedAt ? (stats.closedAt || Date.now()) - stats.openedAt : 0,
    onDisk: KEEP_ON_DISK ? (G.disk.error ? `failed: ${G.disk.error}` : G.disk.fd >= 0 ? "kept" : "nothing to keep") : "off" };
}

const D = G.disk;

/** Append what arrived this turn to the early file. Synchronous: when it returns, the bytes are the kernel's. */
function writeEarly(): void {
  D.scheduled = false;
  if (D.buf.length === 0 || D.error) { D.buf = []; return; }
  const text = D.buf.join("");
  D.buf = [];
  try {
    if (D.fd < 0) {
      const file = D.file ?? process.env[EARLY_FILE_ENV];
      if (!file) return;
      mkdirSync(join(file, ".."), { recursive: true, mode: 0o700 });
      D.fd = openSync(file, "a", 0o600);
      D.file = file;
      // A file nobody has touched for a lease is taken for abandoned by another node's listener.
      if (!D.beat) { D.beat = setInterval(() => { if (D.fd >= 0 && D.file) { try { const t = new Date(); utimesSync(D.file, t, t); } catch { /* gone */ } } }, 15_000); D.beat.unref(); }
    }
    const b = Buffer.from(text, "utf8");
    let off = 0;
    while (off < b.length) off += writeSync(D.fd, b, off, b.length - off);
  } catch (e: any) {
    // The lines are still in memory and are handed over as before; what is
    // missing is the copy that survives this process, and that is reported.
    D.error = e?.code ?? e?.message ?? String(e);
  }
}

const lineOf = (l: EarlyLine) => JSON.stringify(l) + "\n";

/**
 * Make the file hold exactly what this process still owes: the lines not yet
 * acknowledged and the lines not yet handed over. Nothing owed: no file.
 * Written whole to a new file and renamed over the old one, so there is no
 * moment at which the only copy is half a file.
 */
function settleEarlyFile(): void {
  if (D.fd < 0 && !D.buf.length) return;
  writeEarly();
  if (D.fd < 0 || !D.file) return;
  const owed = G.unacked.length + G.kept.length;
  try {
    if (owed === 0 && G.sock === null) {
      closeSync(D.fd); D.fd = -1;
      unlinkSync(D.file);
      if (D.beat) { clearInterval(D.beat); D.beat = null; }
      D.stale = false;
      return;
    }
    if (!D.stale) return;                       // the file is what is owed already
    const tmp = `${D.file}.tmp`;
    const out = openSync(tmp, "w", 0o600);
    try { writeSync(out, G.unacked.map(lineOf).join("") + G.kept.map(lineOf).join("")); fsyncSync(out); } finally { closeSync(out); }
    renameSync(tmp, D.file);
    closeSync(D.fd);
    D.fd = openSync(D.file, "a", 0o600);
    D.stale = false;
  } catch (e: any) {
    // The old file is still there with everything in it: a line may be stored twice, none is dropped.
    D.error = `settle: ${e?.code ?? e?.message ?? String(e)}`;
  }
}

/** A listener says `n` of the lines it was given are in its journal. */
function acknowledge(n: number): void {
  if (!(n > 0)) return;
  G.unacked.splice(0, Math.min(n, G.unacked.length));
  D.stale = true;
  if (G.unacked.length === 0) settleEarlyFile();
}

function onDatagram(msg: Buffer, rinfo: dgram.RemoteInfo): void {
  stats.received++;
  if (G.kept.length >= EARLY_MAX_DATAGRAMS || G.keptBytes + msg.length > EARLY_MAX_BYTES) { stats.overflow++; return; }
  G.keptBytes += msg.length;
  const line: EarlyLine = { ip: rinfo.address, d: msg.toString("utf8") };
  G.kept.push(line);
  if (KEEP_ON_DISK && !D.error) {
    D.buf.push(lineOf(line));
    if (!D.scheduled) { D.scheduled = true; setImmediate(writeEarly); }
  }
}

function open(fromStore: number[] = FD_STORE ? inheritedSyslogFds() : []): void {
  // More than one under our name (the store does not always recognise a
  // duplicate): read the first, close the rest.
  const inherited = fromStore.length > 0 ? fromStore[0] : -1;
  for (const extra of fromStore.slice(1)) { try { closeSync(extra); } catch { /* not open */ } }
  try {
    // SO_REUSEPORT and NOT SO_REUSEADDR. The port is shared on purpose with this
    // service's own listeners (a worker, the next process): the kernel allows
    // that between sockets of one user that both ask for REUSEPORT. With
    // REUSEADDR as well, ANY socket that also set it could bind the same port
    // afterwards — and for unicast UDP the last one bound is handed every
    // datagram. Measured 2026-12-28: a second socket with only reuseAddr, bound
    // to a port this one was reading, received 200 of 200 lines; this one, 0,
    // with no error anywhere. Without it that bind fails with EADDRINUSE.
    const s = dgram.createSocket({ type: "udp4", reusePort: REUSE_PORT } as any);
    let bound = false;
    G.onDatagram = onDatagram;
    s.on("message", onDatagram);
    s.on("error", (err) => {
      // A port this process may not bind fails the same way for the real
      // listener a moment later, which reports it properly.
      stats.error = err.message;
      try { s.close(); } catch { /* never bound */ }
      if (G.sock === s) G.sock = null;
      // A descriptor from the store that could not be used: bind as usual.
      // (s.close() above closed the descriptor if the socket had taken it.)
      if (inherited >= 0 && !bound) { forgetStoredSocket(); open([]); }
    });
    const onBound = () => {
      bound = true;
      if (inherited >= 0) {
        let port = -1;
        try { port = s.address().port; } catch { /* not a bound socket */ }
        if (port !== PORT) {
          // The port was changed since that socket was stored.
          s.removeListener("message", onDatagram);
          try { s.close(); } catch { /* already closed */ }
          if (G.sock === s) G.sock = null;
          forgetStoredSocket();
          open([]);
          return;
        }
        stats.inherited = true;
        stats.fdStore = "stored";
        stats.error = "";
      }
      stats.boundAfterMs = Math.round(process.uptime() * 1000);
      stats.openedAt = Date.now();
      try { (s as any).setRecvBufferSize?.(64 * 1024 * 1024); } catch { /* the real listener reports a clamped buffer */ }
      if (inherited < 0) storeSocket(s);
    };
    // Before the bind: adopting a descriptor is synchronous — it is listening,
    // and onBound has run, by the time bind() returns.
    G.sock = s;
    if (inherited >= 0) (s as any).bind({ fd: inherited }, onBound);
    else s.bind(PORT, "0.0.0.0", onBound);
    // The socket alone must not keep a process alive that has decided to exit.
    if (G.sock === s) s.unref();
  } catch (e: any) {
    stats.error = e?.message ?? String(e);
    G.sock = null;
    // A descriptor from the store that is not a UDP socket: bind as usual.
    if (inherited >= 0) { try { closeSync(inherited); } catch { /* not open */ } forgetStoredSocket(); open([]); }
  }
}

let stopSignalled = false;
let leaving = false;

/**
 * Read what the kernel is still holding for the syslog port, then put what is
 * owed on disk. For a process that is about to leave while it is still
 * starting.
 *
 * A starting process loads its modules without returning to the event loop,
 * so what was SENT in that time is in the socket's queue in the kernel —
 * unread, and discarded when the process exits. The early stop above has read
 * that queue since it was written; the server's own stop-while-starting
 * (index.ts) did not, and exited at once. CI caught it on 2026-12-28: a node
 * signalled 1.2 s into its start lost the five lines sent 56 to 76 ms before
 * the signal — every datagram any process READ was stored, and those five
 * were never read. (Locally the loop had been blocked for less than the 50 ms
 * the gate allows around the signal, so the same exit lost nothing there.)
 *
 * The socket is read until two 20 ms turns bring nothing new, for at most
 * `maxMs`: under a stream that never pauses this is the whole `maxMs`, which a
 * stop during start can afford.
 */
export function drainEarlyIntake(maxMs = 1_500): Promise<void> {
  // Only the process whose early intake still holds the socket has a queue to
  // read. A worker, or a process whose listener has taken the socket, stops at
  // once as it always did: waiting there keeps the worker's OWN socket in the
  // port's group for those turns, and what is routed to it just before it
  // closes is lost (measured the same day: a starting worker held 60 ms longer
  // lost the three lines sent 86 to 97 ms after the signal).
  if (!G.sock) { settleEarlyFile(); return Promise.resolve(); }
  return new Promise<void>((resolve) => {
    const until = Date.now() + maxMs;
    let seen = -1, quiet = 0;
    const t = setInterval(() => {
      quiet = stats.received === seen ? quiet + 1 : 0;
      seen = stats.received;
      if (quiet < 2 && Date.now() <= until) return;
      clearInterval(t);
      settleEarlyFile();
      resolve();
    }, 20);
  });
}
const turn = () => new Promise<void>((r) => setImmediate(r));

/** Take the lines for a listener. They stay owed — in `unacked`, and in the file — until it acknowledges them. */
function takeKept(): EarlyLine[] {
  const out = G.kept;
  G.kept = []; G.keptBytes = 0;
  stats.handedOver += out.length;
  for (const l of out) G.unacked.push(l);
  return out;
}

/**
 * One process: give the real listener the SOCKET, and everything read from it
 * so far. The socket is never closed and reopened — closing a UDP socket
 * discards what the kernel has queued on it, and a second socket in the same
 * SO_REUSEPORT group does not inherit that queue. The caller attaches its own
 * `message` handler in the same turn, so nothing is read by nobody.
 */
export function takeEarlySocket(): { socket: dgram.Socket; lines: EarlyLine[]; /** call once the lines are in the listener's journal */ stored: () => void } | null {
  const s = G.sock;
  if (!s) return null;
  G.sock = null;
  if (G.onDatagram) s.removeListener("message", G.onDatagram);
  s.removeAllListeners("error");
  s.ref();
  stats.closedAt = Date.now();
  const lines = takeKept();
  return { socket: s, lines, stored: () => acknowledge(lines.length) };
}

/**
 * Cluster: send the socket itself to the first ingest worker that has its
 * listener open, then the lines read from it here. The worker reads the same
 * kernel socket through its own copy of the descriptor, so closing the
 * primary's copy afterwards discards nothing.
 */
function handOverTo(worker: import("node:cluster").Worker): void {
  const s = G.sock;
  if (G.handingOver || (!s && G.kept.length === 0)) return;
  // The socket went to a worker that then left with lines unacknowledged: they
  // are back in `kept`, and the next listener to announce itself gets them.
  if (!s) { sendLines(worker); return; }
  G.handingOver = true;
  worker.send({ type: "syslog-early-socket" }, s as any, (err: Error | null) => {
    G.handingOver = false;
    if (err) { stats.error = `handover: ${err.message}`; return; }   // still open here; the next worker to announce gets it
    G.sock = null;
    if (G.onDatagram) s.removeListener("message", G.onDatagram);
    try { s.close(); } catch { /* already closed */ }
    stats.closedAt = Date.now();
    // That worker is now the socket's only reader. If it goes away while the
    // service is not stopping, the stored copy would be read by nobody.
    worker.once("exit", () => { if (!stopSignalled) forgetStoredSyslogSocket(); });
    sendLines(worker);
  });
}

/**
 * Send the kept lines to a listener, a chunk at a time. Each stays owed here
 * until that listener acknowledges it (`syslog-early-ack`): a worker that
 * disconnects or exits first leaves its unacknowledged lines in this process —
 * and in the file — for the next listener, or for the next start.
 */
function sendLines(worker: import("node:cluster").Worker): void {
  const lines = takeKept();
  if (lines.length === 0) { settleEarlyFile(); return; }
  let settled = false;
  const back = () => {
    if (settled) return;
    settled = true;
    worker.removeListener("message", onAck);
    if (G.unacked.length === 0) return;
    stats.error = `handover: the worker went away with ${G.unacked.length} line(s) not acknowledged — kept for the next listener`;
    stats.handedOver -= G.unacked.length;
    G.kept = G.unacked.concat(G.kept);
    G.keptBytes = G.kept.reduce((n, l) => n + l.d.length, 0);
    G.unacked = [];
    settleEarlyFile();
  };
  const onAck = (msg: any) => { if (msg && msg.type === "syslog-early-ack") acknowledge(Number(msg.n)); };
  worker.on("message", onAck);
  worker.once("disconnect", back);
  worker.once("exit", back);
  void (async () => {
    for (let i = 0; i < lines.length; i += HANDOVER_CHUNK) {
      if (settled || !worker.isConnected()) { back(); return; }
      worker.send({ type: "syslog-early-lines", items: lines.slice(i, i + HANDOVER_CHUNK), ack: true });
      await turn();
    }
  })();
}

/**
 * Open the port. Called once, from server/syslogEarlyIntakeBoot.ts, which only
 * the server's entry point imports — so importing this module (a test, a tool)
 * binds nothing.
 */
export function openEarlyIntake(): Promise<void> {
  if (G.started) return Promise.resolve();
  if (!ENABLED || !FD_STORE) {
    // Not read here (syslog or the early intake is off, or the store is): what
    // the service manager kept must not sit unread in the port's group.
    if (cluster.isPrimary && isMainThread) { G.started = !ENABLED; discardInherited(inheritedSyslogFds()); }
    if (!ENABLED) return Promise.resolve();
  }
  G.started = true;
  if (KEEP_ON_DISK) {
    // Named now, created with the first datagram. Workers inherit the name, so
    // none of this service's listeners replays the file while it is in use.
    const name = `early-${Date.now()}-${process.pid}-${Math.random().toString(36).slice(2, 8)}.ndjson`;
    D.file = join(earlyJournalDir().own, name);
    process.env[EARLY_FILE_ENV] = D.file;
  }
  open();
  // Resolves once the port is bound (or has failed, or 2 s have passed). The
  // preload awaits this: binding is asynchronous, and node goes straight on to
  // read the server bundle and its dependencies without returning to the event
  // loop — unawaited, the bind happened after all of that (measured: 1.5 s).
  const s = G.sock;
  const bound = new Promise<void>((resolve) => {
    if (!s || stats.openedAt > 0) return resolve();   // no socket, or one adopted from the store (already listening)
    const t = setTimeout(resolve, 2000); t.unref();
    const done = () => { clearTimeout(t); resolve(); };
    s.once("listening", done); s.once("error", done);
  });
  cluster.on("message", (worker, msg: any) => {
    if (msg && msg.type === "syslog-intake-open") handOverTo(worker);
  });
  // A worker that exits because the service is stopping is not a reader lost.
  // What is still owed here is on disk before anything else the stop does, and
  // again as the process leaves (lines can arrive, or be acknowledged, in between).
  for (const sig of ["SIGTERM", "SIGINT"] as const) process.on(sig, () => {
    stopSignalled = true;
    settleEarlyFile();
    // This listener is installed before anything else in the process, and a
    // signal with a listener no longer ends it. Until the server installs its
    // own stop (index.ts startServer, cluster.ts), this one was the only
    // listener — and it only set a flag: a stop that arrived in the first
    // second or two of a start was swallowed, and the process ran on until its
    // supervisor killed it (measured 2026-12-28: signalled 1.2 s into a
    // single-process start, still running 45 s later). With nobody else
    // listening and no worker forked, nothing has been accepted but what is
    // on disk: leave, as the signal asked.
    //
    // Not in this turn, though. The process has been loading its modules
    // without returning to the event loop, so what was SENT in that time is
    // still in the socket's queue in the kernel — unread, and discarded when
    // the socket closes. (Measured: 230 lines sent in the 1.2 s before the
    // signal, 32 of them read by then.) The socket is read until a turn brings
    // nothing new, for at most a second and a half; then the file is settled.
    if (process.listenerCount(sig) <= 1 && Object.keys(cluster.workers ?? {}).length === 0 && !leaving) {
      leaving = true;
      void drainEarlyIntake().then(() => {
        // The server may have installed its own stop while this waited. It was
        // not listening when the signal came, so it is given the signal now and
        // stops the way it knows how; otherwise this process simply leaves.
        if (process.listenerCount(sig) > 1) { try { process.kill(process.pid, sig); return; } catch { /* fall through */ } }
        process.exit(0);
      });
    }
  });
  process.on("exit", () => {
    settleEarlyFile();
    // The other half of the listener's account (syslogServer.ts giveSyslogAccount):
    // what THIS process read off the socket before any listener existed.
    if (stats.received > 0) {
      try { process.stdout.write(`[Syslog] account: early intake read ${stats.received} datagram(s) off the socket; ${stats.handedOver - G.unacked.length} handed to a listener and acknowledged, ${G.unacked.length + G.kept.length} left on disk for the next start, ${stats.overflow} over the limit and not kept\n`); } catch { /* stdout is gone */ }
    }
  });
  return bound;
}

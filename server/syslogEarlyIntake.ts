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
 * nothing but node built-ins. In the
 * primary process — which is also the only process when there are no workers —
 * it binds the port at once and keeps what arrives in memory. Nothing is
 * parsed, journaled or processed here: the pipeline that does that is not
 * loaded yet.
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
import { closeSync } from "node:fs";
import { isMainThread } from "node:worker_threads";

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
  started: boolean;
  handingOver: boolean;
  /** The listener the opening copy attached, so the other copy can detach exactly that one. */
  onDatagram: ((msg: Buffer, rinfo: dgram.RemoteInfo) => void) | null;
}
const KEY = Symbol.for("exsiem.syslogEarlyIntake");
const G: EarlyState = ((globalThis as any)[KEY] ??= {
  sock: null, kept: [], keptBytes: 0,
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
  return { open: G.sock !== null, ...stats, waiting: G.kept.length, openForMs: stats.openedAt ? (stats.closedAt || Date.now()) - stats.openedAt : 0 };
}

function onDatagram(msg: Buffer, rinfo: dgram.RemoteInfo): void {
  stats.received++;
  if (G.kept.length >= EARLY_MAX_DATAGRAMS || G.keptBytes + msg.length > EARLY_MAX_BYTES) { stats.overflow++; return; }
  G.keptBytes += msg.length;
  G.kept.push({ ip: rinfo.address, d: msg.toString("utf8") });
}

function open(fromStore: number[] = FD_STORE ? inheritedSyslogFds() : []): void {
  // More than one under our name (the store does not always recognise a
  // duplicate): read the first, close the rest.
  const inherited = fromStore.length > 0 ? fromStore[0] : -1;
  for (const extra of fromStore.slice(1)) { try { closeSync(extra); } catch { /* not open */ } }
  try {
    const s = dgram.createSocket({ type: "udp4", reuseAddr: true, reusePort: true } as any);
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
const turn = () => new Promise<void>((r) => setImmediate(r));

function takeKept(): EarlyLine[] {
  const out = G.kept;
  G.kept = []; G.keptBytes = 0;
  stats.handedOver += out.length;
  return out;
}

/**
 * One process: give the real listener the SOCKET, and everything read from it
 * so far. The socket is never closed and reopened — closing a UDP socket
 * discards what the kernel has queued on it, and a second socket in the same
 * SO_REUSEPORT group does not inherit that queue. The caller attaches its own
 * `message` handler in the same turn, so nothing is read by nobody.
 */
export function takeEarlySocket(): { socket: dgram.Socket; lines: EarlyLine[] } | null {
  const s = G.sock;
  if (!s) return null;
  G.sock = null;
  if (G.onDatagram) s.removeListener("message", G.onDatagram);
  s.removeAllListeners("error");
  s.ref();
  stats.closedAt = Date.now();
  return { socket: s, lines: takeKept() };
}

/**
 * Cluster: send the socket itself to the first ingest worker that has its
 * listener open, then the lines read from it here. The worker reads the same
 * kernel socket through its own copy of the descriptor, so closing the
 * primary's copy afterwards discards nothing.
 */
function handOverTo(worker: import("node:cluster").Worker): void {
  const s = G.sock;
  if (G.handingOver || !s) return;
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
    void (async () => {
      const lines = takeKept();
      for (let i = 0; i < lines.length; i += HANDOVER_CHUNK) {
        if (!worker.isConnected()) { stats.error = `handover: the worker went away with ${lines.length - i} line(s) not sent`; return; }
        worker.send({ type: "syslog-early-lines", items: lines.slice(i, i + HANDOVER_CHUNK) });
        await turn();
      }
    })();
  });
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
  for (const sig of ["SIGTERM", "SIGINT"] as const) process.on(sig, () => { stopSignalled = true; });
  return bound;
}

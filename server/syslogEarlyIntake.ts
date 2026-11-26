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
 * What this does not do: the port is still closed between the old process
 * exiting and this line running in the new one (node starting and reading the
 * bundle). Closing that needs a socket that outlives the process.
 */
import cluster from "node:cluster";
import dgram from "node:dgram";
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

// The state lives on globalThis, not in this module. The port is opened by
// dist/syslog-early.js — a few lines preloaded with `node --import`, before
// the server bundle's own dependencies are read (1.1 s, measured) — and taken
// over by the copy of this module inside dist/index.js. Two copies, one state.
interface EarlyState {
  sock: dgram.Socket | null;
  kept: EarlyLine[];
  keptBytes: number;
  stats: { boundAfterMs: number; received: number; handedOver: number; overflow: number; openedAt: number; closedAt: number; error: string };
  started: boolean;
  handingOver: boolean;
  /** The listener the opening copy attached, so the other copy can detach exactly that one. */
  onDatagram: ((msg: Buffer, rinfo: dgram.RemoteInfo) => void) | null;
}
const KEY = Symbol.for("exsiem.syslogEarlyIntake");
const G: EarlyState = ((globalThis as any)[KEY] ??= {
  sock: null, kept: [], keptBytes: 0,
  stats: { boundAfterMs: -1, received: 0, handedOver: 0, overflow: 0, openedAt: 0, closedAt: 0, error: "" },
  started: false, handingOver: false, onDatagram: null,
} satisfies EarlyState);
const stats = G.stats;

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

function open(): void {
  try {
    const s = dgram.createSocket({ type: "udp4", reuseAddr: true, reusePort: true } as any);
    G.onDatagram = onDatagram;
    s.on("message", onDatagram);
    s.on("error", (err) => {
      // A port this process may not bind fails the same way for the real
      // listener a moment later, which reports it properly.
      stats.error = err.message;
      try { s.close(); } catch { /* never bound */ }
      if (G.sock === s) G.sock = null;
    });
    s.bind(PORT, "0.0.0.0", () => {
      stats.boundAfterMs = Math.round(process.uptime() * 1000);
      stats.openedAt = Date.now();
      try { (s as any).setRecvBufferSize?.(64 * 1024 * 1024); } catch { /* the real listener reports a clamped buffer */ }
    });
    // The socket alone must not keep a process alive that has decided to exit.
    s.unref();
    G.sock = s;
  } catch (e: any) {
    stats.error = e?.message ?? String(e);
    G.sock = null;
  }
}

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
  if (G.started || !ENABLED) return Promise.resolve();
  G.started = true;
  open();
  // Resolves once the port is bound (or has failed, or 2 s have passed). The
  // preload awaits this: binding is asynchronous, and node goes straight on to
  // read the server bundle and its dependencies without returning to the event
  // loop — unawaited, the bind happened after all of that (measured: 1.5 s).
  const s = G.sock;
  const bound = new Promise<void>((resolve) => {
    if (!s) return resolve();
    const t = setTimeout(resolve, 2000); t.unref();
    const done = () => { clearTimeout(t); resolve(); };
    s.once("listening", done); s.once("error", done);
  });
  cluster.on("message", (worker, msg: any) => {
    if (msg && msg.type === "syslog-intake-open") handOverTo(worker);
  });
  return bound;
}

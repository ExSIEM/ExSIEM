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

export interface EarlyLine { ip: string; d: string }

const ENABLED =
  process.env.SYSLOG_ENABLED !== "false" &&
  process.env.SYSLOG_EARLY_INTAKE !== "off" &&
  cluster.isPrimary;
const PORT = parseInt(process.env.SYSLOG_PORT ?? "5514", 10);
/** Beyond this the datagrams are counted and not kept: a start that never finishes must not exhaust memory. */
export const EARLY_MAX_DATAGRAMS = Math.max(1_000, parseInt(process.env.SYSLOG_EARLY_INTAKE_MAX ?? "250000", 10) || 250_000);
export const EARLY_MAX_BYTES = 256 * 1024 * 1024;
const HANDOVER_CHUNK = 2_000;

let sock: dgram.Socket | null = null;
let kept: EarlyLine[] = [];
let keptBytes = 0;
const stats = { boundAfterMs: -1, received: 0, handedOver: 0, overflow: 0, openedAt: 0, closedAt: 0, error: "" };

/** What the early socket saw, for health and tests. */
export function getEarlyIntakeStats() {
  return { open: sock !== null, ...stats, waiting: kept.length, openForMs: stats.openedAt ? (stats.closedAt || Date.now()) - stats.openedAt : 0 };
}

function onDatagram(msg: Buffer, rinfo: dgram.RemoteInfo): void {
  stats.received++;
  if (kept.length >= EARLY_MAX_DATAGRAMS || keptBytes + msg.length > EARLY_MAX_BYTES) { stats.overflow++; return; }
  keptBytes += msg.length;
  kept.push({ ip: rinfo.address, d: msg.toString("utf8") });
}

function open(): void {
  try {
    const s = dgram.createSocket({ type: "udp4", reuseAddr: true, reusePort: true } as any);
    s.on("message", onDatagram);
    s.on("error", (err) => {
      // A port this process may not bind fails the same way for the real
      // listener a moment later, which reports it properly.
      stats.error = err.message;
      try { s.close(); } catch { /* never bound */ }
      if (sock === s) sock = null;
    });
    s.bind(PORT, "0.0.0.0", () => {
      stats.boundAfterMs = Math.round(process.uptime() * 1000);
      stats.openedAt = Date.now();
      try { (s as any).setRecvBufferSize?.(64 * 1024 * 1024); } catch { /* the real listener reports a clamped buffer */ }
    });
    // The socket alone must not keep a process alive that has decided to exit.
    s.unref();
    sock = s;
  } catch (e: any) {
    stats.error = e?.message ?? String(e);
    sock = null;
  }
}

const turn = () => new Promise<void>((r) => setImmediate(r));

function takeKept(): EarlyLine[] {
  const out = kept;
  kept = []; keptBytes = 0;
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
  const s = sock;
  if (!s) return null;
  sock = null;
  s.removeListener("message", onDatagram);
  s.removeAllListeners("error");
  s.ref();
  stats.closedAt = Date.now();
  return { socket: s, lines: takeKept() };
}

let handingOver = false;
/**
 * Cluster: send the socket itself to the first ingest worker that has its
 * listener open, then the lines read from it here. The worker reads the same
 * kernel socket through its own copy of the descriptor, so closing the
 * primary's copy afterwards discards nothing.
 */
function handOverTo(worker: import("node:cluster").Worker): void {
  const s = sock;
  if (handingOver || !s) return;
  handingOver = true;
  worker.send({ type: "syslog-early-socket" }, s as any, (err: Error | null) => {
    handingOver = false;
    if (err) { stats.error = `handover: ${err.message}`; return; }   // still open here; the next worker to announce gets it
    sock = null;
    s.removeListener("message", onDatagram);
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

let started = false;
/**
 * Open the port. Called once, from server/syslogEarlyIntakeBoot.ts, which only
 * the server's entry point imports — so importing this module (a test, a tool)
 * binds nothing.
 */
export function openEarlyIntake(): void {
  if (started || !ENABLED) return;
  started = true;
  open();
  cluster.on("message", (worker, msg: any) => {
    if (msg && msg.type === "syslog-intake-open") handOverTo(worker);
  });
}

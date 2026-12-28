/**
 * A test that binds a hard-coded port cannot run beside another copy of itself,
 * or beside any other test that picked the same number. Two collisions showed up
 * the first time the suite was run in parallel against a live database:
 * otlp-agent-parity died with ECONNREFUSED on 44318 while a leftover server held
 * it, and the failure looked like a product bug rather than a port clash.
 *
 * Ask the kernel for an unused port instead of guessing one.
 */
import net from "net";
import dgram from "node:dgram";

/** Ports this process has already handed out: no two callers get the same one. */
const handed = new Set<number>();

/** Nothing has a UDP socket on the port (a plain bind fails if anything does). */
function udpFree(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const s = dgram.createSocket("udp4");
    s.once("error", () => { try { s.close(); } catch { /* never bound */ } resolve(false); });
    s.bind(port, "0.0.0.0", () => s.close(() => resolve(true)));
  });
}

function tcpFree(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on("error", reject);
    // Port 0 = "any free port"; the kernel picks one that is genuinely unused.
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => (port ? resolve(port) : reject(new Error("could not obtain a free port"))));
    });
  });
}

/**
 * A port nothing is using — for TCP or for UDP — and that this process has not
 * handed out before.
 *
 * It used to ask only whether the port was free for TCP, and could return the
 * same number twice: a test that takes one port for syslog and another for
 * NetFlow (both UDP) could be given the same one for both, and the second
 * listener then took every datagram sent to the first
 * (docs/audits/SYSLOG_RESTART_INCIDENT_2026-12-28.md).
 */
export async function freePort(): Promise<number> {
  for (let i = 0; i < 50; i++) {
    const port = await tcpFree();
    if (handed.has(port) || !(await udpFree(port))) continue;
    handed.add(port);
    return port;
  }
  throw new Error("could not obtain a free port");
}

/**
 * Take a UDP socket out of its port's SO_REUSEPORT group without closing it.
 *
 * Several sockets bound to one port with SO_REUSEPORT share its datagrams: the
 * kernel picks one per datagram. Closing one of them discards whatever it was
 * handed and had not yet read — and "read until it is quiet, then close" has a
 * gap no amount of reading shuts, because a datagram can be handed to the
 * socket between the last read and the close.
 *
 * Measured 2026-12-28 (Linux 6.18, three sockets, one sender at four lines a
 * millisecond): closing the socket the sender hashes to lost 8 of 16,668 lines
 * over 12 trials. `tests/the-syslog-socket-outlives-a-restart.test.ts` lost one
 * line, sent 9 ms after the stop signal, in one run of three the same day — a
 * worker closing its own socket during a stop.
 *
 * A CONNECTED UDP socket receives only from its peer. Connecting the socket to
 * a peer nobody sends from therefore stops the kernel choosing it for anyone
 * else's datagrams (Linux ≥ 5.0 skips a connected socket when it selects from a
 * reuseport group), while everything already queued on it stays readable. The
 * same measurement with a connect first: 0 of 16,780 lost, and not one line
 * sent after the call was read by the detached socket.
 *
 * On a kernel that does not skip it, the socket goes on receiving until it is
 * closed, as it did before: no worse.
 *
 * Only for a socket this process alone owns, and only when another socket in
 * the group will take what follows. A socket shared with another process (the
 * one the primary hands its workers, or the one the service manager keeps) must
 * never be connected: the connection belongs to the socket, not to the
 * descriptor, and would silence it for every holder.
 *
 * tests/a-worker-leaves-the-port-group-before-it-closes.test.ts
 */
import type dgram from "node:dgram";

/** The UDP discard port: a peer address:port nobody sends syslog from. */
const NOBODY_PORT = 9;

/**
 * Connect `sock` to a peer nobody sends from. Resolves true once the kernel
 * has taken the connection, false when it could not be made (the socket then
 * behaves as it did).
 */
export function detachFromPortGroup(sock: dgram.Socket, timeoutMs = 200): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    let settled = false;
    const done = (ok: boolean) => { if (!settled) { settled = true; clearTimeout(t); resolve(ok); } };
    const t = setTimeout(() => done(false), timeoutMs);
    t.unref?.();
    try {
      // A peer reachable from whatever address the socket is bound to: the bound address itself,
      // or a loopback address when it is bound to all of them.
      const bound = sock.address().address;
      const peer = bound === "0.0.0.0" || bound === "" ? "127.0.0.2" : bound === "::" ? "::1" : bound;
      sock.connect(NOBODY_PORT, peer, () => done(true));
    } catch {
      done(false); // not bound, already connected, or closed
    }
  });
}

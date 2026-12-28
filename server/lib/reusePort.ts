/**
 * Whether this platform's Node accepts `reusePort` on a listening socket.
 *
 * Every cluster worker binds the API, syslog, Beats and OTLP ports itself with
 * `reusePort`, so the kernel spreads connections and datagrams across them.
 * Node supports the option only where the kernel has load-balancing
 * SO_REUSEPORT (Linux, FreeBSD, Solaris, AIX) and RAISES on every other
 * platform: on Windows and macOS `listen({ reusePort: true })` fails with
 * ENOTSUP and the server never starts. There the option is left off; the
 * cluster module's shared handle distributes connections instead, and a UDP
 * port is read by one socket.
 */
export function reusePortSupported(platform: NodeJS.Platform = process.platform): boolean {
  return platform === "linux" || platform === "freebsd" || platform === "sunos" || platform === "aix";
}

export const REUSE_PORT: boolean = reusePortSupported();

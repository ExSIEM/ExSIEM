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

export function freePort(): Promise<number> {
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

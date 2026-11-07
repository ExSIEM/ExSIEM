/** ExSIEM — release regression test. */
/**
 * OPS-26 — through an egress proxy, the request goes to the address the SSRF
 * guard checked, not to a name the proxy resolves again.
 *
 * Direct requests pin the guard to the socket's own resolution. Through a
 * proxy the guard ran as a pre-flight and the proxy was then asked to
 * `CONNECT name:port` (or sent `GET http://name/…`), resolving the name a
 * second time — a DNS-rebinding window to a private or metadata address.
 * Now the CONNECT / absolute request-target names the checked IP; TLS still
 * verifies the hostname (servername) and plain HTTP keeps it in Host.
 *
 * A local recording proxy stands in for the corporate one; it answers 502, so
 * nothing leaves the host.
 *
 * Run: npx tsx tests/ops-proxy-egress-pins-checked-address.test.ts
 */
import { createServer, type Socket } from "node:net";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

const seen: string[] = [];
const proxy = createServer((sock: Socket) => {
  let buf = "";
  sock.on("data", (d) => {
    buf += d.toString("latin1");
    if (buf.includes("\r\n\r\n")) {
      seen.push(buf.split("\r\n\r\n")[0]);
      sock.end("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
  });
  sock.on("error", () => {});
});
await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", () => r()));
const port = (proxy.address() as any).port;

for (const k of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"]) delete process.env[k];
process.env.EXSIEM_PROXY = `http://127.0.0.1:${port}`;
// localhost is private; allow private (never metadata) so the guard admits it
// and the test needs no outside DNS.
process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";
const { safeFetchJson } = await import("../server/lib/ssrfGuard");
const loopbackLiteral = /^(127\.0\.0\.1|\[::1\])$/;

try {
  console.log("\n── https: the CONNECT names the checked IP ──");
  await safeFetchJson("https://localhost:9/probe", { timeoutMs: 3000 }).catch(() => undefined);
  const connect = seen.find((l) => l.startsWith("CONNECT ")) ?? "";
  const target = /^CONNECT (\S+):9 /.exec(connect)?.[1] ?? "";
  ok(loopbackLiteral.test(target), `the proxy was asked to CONNECT ${target || "(nothing)"}:9 — an address, not "localhost"`);

  console.log("\n── http: the absolute request-target names the checked IP, Host keeps the name ──");
  seen.length = 0;
  await safeFetchJson("http://localhost:9/probe", { timeoutMs: 3000 }).catch(() => undefined);
  const head = seen[0] ?? "";
  const reqLine = head.split("\r\n")[0] ?? "";
  const m = /^GET http:\/\/([^/]+):9\/probe HTTP/.exec(reqLine);
  ok(!!m && loopbackLiteral.test(m[1]), `request line targets the address (${reqLine || "(none)"})`);
  ok(/\r\nhost: localhost:9/i.test(head), "…and Host still names localhost:9");
} finally {
  proxy.close();
}

console.log(`\nOPS proxy egress pins checked address: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

/** ExSIEM — release regression test. */
/**
 * An https:// proxy is reached over TLS for an http:// target too, on 443 by
 * default — and a proxy scheme the agent does not speak is refused before
 * any credential is attached (2.1402.0 audit AGT-12).
 *
 * WHAT WAS WRONG. applyProxy()'s plain-HTTP branch rewrote the request to the
 * proxy's host with `Number(proxy.port) || 80` and attached
 * Proxy-Authorization, but attached no TLS transport: the caller's
 * http.request then sent the request AND the proxy credentials in cleartext,
 * to port 80 even for "https://proxy" (and in cleartext to :443 when the port
 * was explicit). A socks5:// proxy URL was dialled the same way.
 *
 * WHAT THIS PINS. The options applyProxy returns, and a real round trip in a
 * child process through a TLS-only proxy on 127.0.0.1 (trusted via
 * NODE_EXTRA_CA_CERTS) that records what it received.
 */
import { mkdtempSync, readFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";
import { execFileSync, spawn } from "child_process";
import * as tls from "tls";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);
const PROXY_JS = join(ROOT, "agent/exsiem-proxy.js");
const { applyProxy } = require(PROXY_JS);

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n1. the options for an http:// target through an https:// proxy");
{
  const o: any = { hostname: "siem.example.test", port: 80, path: "/api/agents/heartbeat", headers: {} };
  const r = applyProxy(o, "http://siem.example.test/api/agents/heartbeat", {}, "https://user:pw@proxy.example.test");
  ok(r.proxied && o.hostname === "proxy.example.test", "the request addresses the proxy");
  ok(o.port === 443, `an https:// proxy without a port is port 443 (got ${o.port})`);
  ok(typeof o.createConnection === "function" && o.agent === undefined, "the connection to the proxy is made by a TLS createConnection");
  ok(o.path === "http://siem.example.test/api/agents/heartbeat" && /^Basic /.test(o.headers["Proxy-Authorization"]), "absolute-URL request with the proxy's credentials");

  const e: any = { hostname: "siem.example.test", port: 80, path: "/", headers: {} };
  applyProxy(e, "http://siem.example.test/", {}, "https://proxy.example.test:8443");
  ok(e.port === 8443 && typeof e.createConnection === "function", "an explicit port is kept, still over TLS");

  const h: any = { hostname: "siem.example.test", port: 80, path: "/", headers: {} };
  applyProxy(h, "http://siem.example.test/", {}, "http://proxy.example.test");
  ok(h.port === 80 && h.createConnection === undefined, "control: an http:// proxy is plain HTTP on 80, as before");

  const s: any = { hostname: "siem.example.test", port: 80, path: "/", headers: {} };
  let threw: any = null;
  try { applyProxy(s, "http://siem.example.test/", {}, "socks5://user:pw@proxy.example.test:1080"); } catch (err) { threw = err; }
  ok(threw && /not supported/.test(threw.message), "a socks5:// proxy is refused");
  ok(!s.headers["Proxy-Authorization"] && s.hostname === "siem.example.test", "before any credential is attached or the request is rewritten");
  let threwHttps: any = null;
  try { applyProxy({ hostname: "siem.example.test", port: 443, path: "/", headers: {} }, "https://siem.example.test/", {}, "socks5://proxy.example.test:1080"); } catch (err) { threwHttps = err; }
  ok(threwHttps && /not supported/.test(threwHttps.message), "for an https:// target too");
}

console.log("\n2. a real round trip through a TLS-only proxy");
const dir = mkdtempSync(join(tmpdir(), "exsiem-agents-proxy-"));
let pem: { cert: string; key: string } | null = null;
try {
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"),
    "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], { stdio: "ignore" });
  pem = { cert: readFileSync(join(dir, "c.pem"), "utf8"), key: readFileSync(join(dir, "k.pem"), "utf8") };
} catch {
  console.log("  - openssl not on PATH here: the live round trip is not exercised (section 1 still pins the transport)");
}
if (pem) {
  let received = "";
  let handshakes = 0;
  const proxy = tls.createServer({ cert: pem.cert, key: pem.key }, (sock) => {
    handshakes++;
    sock.on("data", (d) => {
      received += d.toString("latin1");
      if (received.includes("\r\n\r\n")) sock.end("HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nvia-tls-proxy");
    });
  });
  await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", () => r()));
  const port = (proxy.address() as any).port;
  const child = `const http=require("http");const {applyProxy}=require(${JSON.stringify(PROXY_JS)});
const o={hostname:"siem.example.test",port:80,path:"/api/agents/heartbeat",method:"GET",headers:{},timeout:5000};
applyProxy(o,"http://siem.example.test/api/agents/heartbeat",{},"https://agent:s3cret@127.0.0.1:${port}");
const req=http.request(o,(res)=>{let b="";res.on("data",(c)=>b+=c);res.on("end",()=>{process.stdout.write(res.statusCode+" "+b);});});
req.on("error",(e)=>{process.stdout.write("ERR "+e.message);});req.end();`;
  const out = await new Promise<string>((resolve) => {
    const c = spawn(process.execPath, ["-e", child], { env: { ...process.env, NODE_EXTRA_CA_CERTS: join(dir, "c.pem") } });
    let o = "";
    c.stdout.on("data", (d) => (o += d));
    const t = setTimeout(() => c.kill("SIGKILL"), 10000);
    c.on("exit", () => { clearTimeout(t); resolve(o); });
  });
  proxy.close();
  ok(out === "200 via-tls-proxy", `the request completed through the TLS proxy (${out || "no output"})`);
  ok(handshakes === 1, "the proxy hop was a TLS handshake");
  ok(/^GET http:\/\/siem\.example\.test\/api\/agents\/heartbeat HTTP\/1\.1/.test(received), "and carried the absolute-URL request");
  ok(/Proxy-Authorization: Basic /.test(received), "with the credentials — inside TLS, not in cleartext");
}
rmSync(dir, { recursive: true, force: true });

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

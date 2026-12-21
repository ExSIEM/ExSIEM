/** ExSIEM — release regression test. */
/**
 * A request through a proxy is given its socket when the TLS handshake is
 * done — never mid-handshake.
 *
 * The CONNECT tunnel (agent/exsiem-proxy.js: the agents' and the server's way
 * through an egress proxy) handed the request its TLS socket as soon as the
 * proxy answered 200. Node 22.24, 24.24 and 26.15 fail a request with a bare
 * "socket hang up" when bytes from the peer are already waiting on the socket
 * it is given (nodejs/node#68144), and mid-handshake the server's half of the
 * handshake is exactly that. Whether they had arrived by the next tick was a
 * race: on Node 22.24.0 the two proxy gates failed 10 runs in 30, CI failed
 * four times in a row, and a deployment behind a proxy would have lost roughly
 * one HTTPS request in ten — heartbeats, threat feeds, webhooks — with nothing
 * in the error to say why.
 *
 * The race cannot be asserted directly; the rule that removes it can:
 *
 *   1. when the callback runs, the handshake is over (true on every Node).
 *   2. requests through a working tunnel succeed, every time.
 *   3. the wait for the handshake is bounded and its failures say what failed:
 *      a target that never finishes TLS, a tunnel that closes, a certificate
 *      that does not verify — each reported once.
 *
 *   npx tsx tests/a-tunnelled-request-gets-its-socket-after-the-handshake.test.ts
 */
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import { connect as netConnect, createServer as createNetServer } from "node:net";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const proxyMod = createRequire(import.meta.url)("../agent/exsiem-proxy.js") as { createTunnelAgent(proxy: URL, tls: Record<string, unknown>): any };
const listen = (srv: any): Promise<number> => new Promise((r) => srv.listen(0, "127.0.0.1", () => r(srv.address().port)));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** A CONNECT proxy that sends every tunnel to `port` on loopback (the names used here do not resolve). */
function proxyTo(port: number, after200: (sock: any, up: any) => void = () => {}) {
  const srv = createHttpServer();
  srv.on("connect", (_req, sock, head) => {
    const up = netConnect(port, "127.0.0.1", () => { sock.write("HTTP/1.1 200 Connection Established\r\n\r\n"); if (head?.length) up.write(head); up.pipe(sock); sock.pipe(up); after200(sock, up); });
    up.on("error", () => { try { sock.destroy(); } catch { /* closed */ } });
    sock.on("error", () => { try { up.destroy(); } catch { /* closed */ } });
  });
  return srv;
}
/** Open one tunnel directly, as the http agent would, and report every callback. */
function open(agent: any, port: number, timeout?: number): Promise<{ calls: Array<{ err?: string; handshaking?: boolean; protocol?: string | null; authorized?: boolean }>; ms: number }> {
  return new Promise((resolve) => {
    const calls: any[] = []; const t0 = Date.now();
    agent.createConnection({ host: "tunnel.test", port, ...(timeout ? { timeout } : {}) }, (err: Error | null, s?: any) => {
      calls.push(err ? { err: String(err.message) } : { handshaking: s.secureConnecting === true || !s.getProtocol(), protocol: s.getProtocol(), authorized: s.authorized });
      if (s) s.on("error", () => {});
      if (calls.length === 1) setTimeout(() => { try { s?.destroy(); } catch { /* closed */ } resolve({ calls, ms: Date.now() - t0 }); }, 400);
    });
  });
}
const get = (agent: any, port: number): Promise<{ status?: number; body?: string; error?: string }> =>
  new Promise((resolve) => {
    const req = httpsRequest({ host: "tunnel.test", port, path: "/ok", method: "GET", agent, timeout: 8000 }, (res) => { let b = ""; res.on("data", (c) => (b += c)); res.on("end", () => resolve({ status: res.statusCode, body: b })); });
    req.on("error", (e) => resolve({ error: String(e.message) }));
    req.end();
  });

const work = mkdtempSync(join(tmpdir(), "exsiem-tunnel-"));
const closers: Array<() => void> = [];
try {
  const key = join(work, "key.pem"), cert = join(work, "cert.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=tunnel.test", "-addext", "subjectAltName=DNS:tunnel.test"], { stdio: "ignore" });
  const ca = readFileSync(cert);
  const target = createHttpsServer({ key: readFileSync(key), cert: ca }, (_q, res) => { res.writeHead(200); res.end("through the tunnel"); });
  const TP = await listen(target); closers.push(() => target.close());
  const good = proxyTo(TP); const GP = await listen(good); closers.push(() => good.close());
  const proxyUrl = new URL(`http://127.0.0.1:${GP}`);

  console.log(`\n── 1. when the request gets its socket, the handshake is over  (${process.version}) ──`);
  const one = await open(proxyMod.createTunnelAgent(proxyUrl, { ca }), TP);
  ok(one.calls.length === 1 && !one.calls[0].err, `the tunnel opened, and the callback ran once  [${JSON.stringify(one.calls)}]`);
  ok(one.calls[0]?.handshaking === false && /^TLSv1\.[23]$/.test(String(one.calls[0]?.protocol)) && one.calls[0]?.authorized === true,
    `at that moment the handshake was complete and the certificate verified — nothing of the handshake can be waiting on the socket  [${one.calls[0]?.protocol}, handshaking=${one.calls[0]?.handshaking}]`);

  console.log("\n── 2. requests through a working tunnel succeed, every time ──");
  const agent = proxyMod.createTunnelAgent(proxyUrl, { ca });
  let fine = 0; const bad: string[] = [];
  for (let i = 0; i < 60; i++) { const r = await get(agent, TP); if (r.status === 200 && r.body === "through the tunnel") fine++; else bad.push(JSON.stringify(r)); }
  ok(fine === 60, `60 of 60  [${fine}${bad.length ? `; ${bad.slice(0, 3).join(" ")}` : ""}]`);
  const burst = await Promise.all(Array.from({ length: 25 }, () => get(agent, TP)));
  ok(burst.every((r) => r.status === 200), `25 at once  [${burst.filter((r) => r.status === 200).length}]`);

  console.log("\n── 3. the wait is bounded, and a failure says what failed ──");
  // A target that accepts the connection and never speaks TLS.
  const mute = createNetServer((c) => { c.on("error", () => {}); }); const MP = await listen(mute); closers.push(() => mute.close());
  const muteProxy = proxyTo(MP); const MPP = await listen(muteProxy); closers.push(() => muteProxy.close());
  const stuck = await open(proxyMod.createTunnelAgent(new URL(`http://127.0.0.1:${MPP}`), { ca }), 443, 700);
  ok(stuck.calls.length === 1 && /tunnel\.test:443 did not finish the TLS handshake through proxy 127\.0\.0\.1:\d+ within 700 ms/.test(stuck.calls[0].err ?? ""), `a target that never finishes TLS is given up on at the caller's timeout, and the error says so  [${stuck.calls[0]?.err ?? JSON.stringify(stuck.calls)}]`);
  ok(stuck.ms >= 650 && stuck.ms < 3000, `…at about that time, not never  [${stuck.ms} ms]`);
  // A proxy that opens the tunnel and then closes it.
  const dropper = proxyTo(TP, (sock, up) => { sock.destroy(); up.destroy(); }); const DP = await listen(dropper); closers.push(() => dropper.close());
  const dropped = await open(proxyMod.createTunnelAgent(new URL(`http://127.0.0.1:${DP}`), { ca }), TP);
  ok(dropped.calls.length === 1 && !!dropped.calls[0].err && !/socket hang up/.test(dropped.calls[0].err!), `a tunnel that closes mid-handshake is an error, reported once, and not a bare "socket hang up"  [${dropped.calls[0]?.err ?? JSON.stringify(dropped.calls)}]`);
  // A certificate that does not verify.
  const unverified = await open(proxyMod.createTunnelAgent(proxyUrl, {}), TP);
  ok(unverified.calls.length === 1 && /self.signed|unable to verify|certificate/i.test(unverified.calls[0].err ?? ""), `a certificate that does not verify is reported as that, once — the request never gets the socket  [${unverified.calls[0]?.err ?? JSON.stringify(unverified.calls)}]`);
  const viaRequest = await get(proxyMod.createTunnelAgent(proxyUrl, {}), TP);
  ok(/self.signed|unable to verify|certificate/i.test(viaRequest.error ?? ""), `…and a request sees the same error  [${viaRequest.error ?? JSON.stringify(viaRequest)}]`);
  // A proxy that refuses is still the proxy's failure.
  const refuser = createHttpServer(); refuser.on("connect", (_q, sock) => { sock.end("HTTP/1.1 403 Forbidden\r\n\r\n"); }); const RP = await listen(refuser); closers.push(() => refuser.close());
  const refused = await open(proxyMod.createTunnelAgent(new URL(`http://127.0.0.1:${RP}`), { ca }), TP);
  ok(refused.calls.length === 1 && /refused CONNECT to tunnel\.test:\d+ \(HTTP 403\)/.test(refused.calls[0].err ?? ""), `a proxy that refuses the tunnel is still reported as the proxy refusing  [${refused.calls[0]?.err}]`);
  await sleep(50);
} finally {
  for (const c of closers) { try { c(); } catch { /* closed */ } }
  rmSync(work, { recursive: true, force: true });
}
console.log(`\n${failed === 0 ? "✅" : "❌"} a-tunnelled-request-gets-its-socket-after-the-handshake: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);

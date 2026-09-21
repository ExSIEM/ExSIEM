/**
 * The agent must be able to reach its server through a corporate proxy.
 *
 * It could not. doRequest built `{hostname, port}` and connected straight out;
 * there was no proxy path anywhere in the agent. On any network that forces
 * egress through a proxy — which is most corporate networks — every request
 * failed, and what the operator saw was "the agent never checks in":
 * indistinguishable from a wrong URL, a dead service, or a firewall. It is the
 * single most likely reason a real deployment never gets off the ground.
 *
 * So this gate runs a REAL PROXY. A local server speaks the two shapes a proxy
 * actually has to speak — an absolute request-target for http, a CONNECT tunnel
 * for https — a REAL agent process is booted with only the proxy's address, and
 * the assertion is that the manager saw the traffic AND the proxy carried it.
 * Asserting that "a proxy option exists" would pass on code that reads the
 * setting and ignores it.
 *
 * Run:
 *   npx tsx tests/agent-proxy.test.ts
 */
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "http";
import { createServer as createHttpsServer, request as httpsRequest } from "https";
import { execFileSync, spawn } from "child_process";
import { connect as netConnect, createServer as createTcpServer } from "net";
import { createRequire } from "module";
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { RUNTIME_JS } from "../server/agentInstaller";
import { removeDirWhenFree, waitForExit } from "./_platform";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const AGENT_SRC = join(dirname(fileURLToPath(import.meta.url)), "..", "agent");
const proxyMod = createRequire(import.meta.url)("../agent/exsiem-proxy.js");

// ───────────────────────── 1. which requests go to a proxy at all
console.log("\n1. the proxy is chosen the way every other tool on the box chooses one");
{
  const { resolveProxy, noProxyMatches } = proxyMod;
  const env = { HTTPS_PROXY: "http://corp:8080", HTTP_PROXY: "http://corp-plain:3128", NO_PROXY: "localhost,.internal,10.0.0.5:443" };
  ok(resolveProxy("https://siem.example.com/x", env, null)?.hostname === "corp",
    "https uses HTTPS_PROXY");
  ok(resolveProxy("http://siem.example.com/x", env, null)?.hostname === "corp-plain",
    "http uses HTTP_PROXY — they are separate settings and conflating them sends traffic to the wrong hop");
  ok(resolveProxy("https://a.internal/x", env, null) === null, "NO_PROXY suffix wins");
  ok(resolveProxy("https://internal/x", env, null) === null, "…including the bare domain itself");
  ok(resolveProxy("https://10.0.0.5/x", env, null) === null, "…and a host:port entry when the port matches");
  ok(resolveProxy("https://10.0.0.5:8443/x", env, null)?.hostname === "corp",
    "…but NOT when the port does not");
  ok(resolveProxy("https://notcorp.local/x", { HTTPS_PROXY: "http://c:1", NO_PROXY: "corp.local" }, null)?.hostname === "c",
    "a NO_PROXY entry is a suffix, not a substring — notcorp.local is not corp.local");
  ok(resolveProxy("https://s/x", env, "http://explicit:9")?.hostname === "explicit",
    "an explicit proxyUrl beats the environment — a systemd service or scheduled task often has no environment at all");
  ok(resolveProxy("https://s/x", { NO_PROXY: "*" }, "http://explicit:9") === null,
    "NO_PROXY=* beats even that");
  ok(resolveProxy("https://s/x", {}, "10.1.1.1:3128")?.port === "3128",
    "a bare host:port is accepted — it is what people type, and the rest of their tooling accepts it");
  ok(noProxyMatches("", "any.host", "443") === false, "an empty NO_PROXY matches nothing");

  const auth = proxyMod.proxyAuthHeader(new URL("http://u:p%40ss@h:1"));
  ok(auth === `Basic ${Buffer.from("u:p@ss").toString("base64")}`,
    "credentials in the proxy URL become Proxy-Authorization, percent-decoded");
  ok(proxyMod.proxyAuthHeader(new URL("http://h:1")) === null, "and are absent when there are none");
}

// ───────────────────────── 2. a real agent, reaching a real manager through one
console.log("\n2. a real agent process reaches its manager through a real proxy");

interface Seen { manager: string[]; proxyAbsolute: string[]; connects: string[] }

/** A proxy that speaks both shapes, and records which one was used. */
function startProxy(seen: Seen) {
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    // Plain HTTP through a proxy: the request-target is an ABSOLUTE URL.
    const target = req.url ?? "";
    if (!/^https?:\/\//i.test(target)) {
      res.writeHead(400); res.end("proxy expects an absolute request-target");
      return;
    }
    seen.proxyAbsolute.push(target);
    const u = new URL(target);
    const upstream = httpRequest(
      { hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: req.method, headers: { ...req.headers, host: u.host } },
      (up) => { res.writeHead(up.statusCode ?? 502, up.headers); up.pipe(res); },
    );
    upstream.on("error", () => { try { res.writeHead(502); res.end("{}"); } catch {} });
    req.pipe(upstream);
  });
  // HTTPS through a proxy: CONNECT, then raw bytes both ways.
  srv.on("connect", (req, clientSocket, head) => {
    seen.connects.push(req.url ?? "");
    const [host, port] = String(req.url ?? "").split(":");
    const up = netConnect({ host, port: Number(port) }, () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head?.length) up.write(head);
      up.pipe(clientSocket); clientSocket.pipe(up);
    });
    up.on("error", () => { try { clientSocket.destroy(); } catch {} });
    clientSocket.on("error", () => { try { up.destroy(); } catch {} });
    // A real proxy closes both ends when either does; without this the client's
    // side sits half-read after the upstream closes and server.close() waits.
    up.on("close", () => { try { clientSocket.destroy(); } catch {} });
    clientSocket.on("close", () => { try { up.destroy(); } catch {} });
  });
  return new Promise<{ port: number; close: () => Promise<void> }>((r) =>
    srv.listen(0, "127.0.0.1", () => r({
      port: (srv.address() as any).port,
      close: () => new Promise<void>((d) => srv.close(() => d())),
    })));
}

function startManager(seen: Seen) {
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    seen.manager.push(`${req.method} ${(req.url ?? "").split("?")[0]}`);
    let body = ""; req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const json = (o: any) => { res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };
      if ((req.url ?? "").startsWith("/api/agents/register")) return json({ agentId: "proxied-1", status: "registered" });
      if ((req.url ?? "").startsWith("/api/agents/heartbeat")) return json({ ok: true });
      if ((req.url ?? "").startsWith("/api/agents/config")) return json({ config: {} });
      return json({});
    });
  });
  return new Promise<{ port: number; close: () => Promise<void> }>((r) =>
    srv.listen(0, "127.0.0.1", () => r({
      port: (srv.address() as any).port,
      close: () => new Promise<void>((d) => srv.close(() => d())),
    })));
}

function installedAgentDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "exsiem-proxy-agent-"));
  for (const n of RUNTIME_JS) copyFileSync(join(AGENT_SRC, n), join(dir, n));
  return dir;
}

async function bootAgent(env: Record<string, string>, managerPort: number, dir: string, waitMs: number) {
  const child = spawn(process.execPath, ["exsiem-agent.js"], {
    cwd: dir,
    env: {
      ...process.env,
      // Strip anything the host set, so the test controls the whole environment.
      HTTP_PROXY: "", HTTPS_PROXY: "", NO_PROXY: "", http_proxy: "", https_proxy: "", no_proxy: "",
      EXSIEM_URL: `http://127.0.0.1:${managerPort}`,
      EXSIEM_API_KEY: "exs_testonlykey_notasecret",
      EXSIEM_AGENT_NAME: "proxy-probe",
      HEARTBEAT_INTERVAL: "2",
      ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false",
      ENABLE_ROOTCHECK: "false", ENABLE_NETWORK_MONITOR: "false", ENABLE_REMOTE_UPGRADE: "false",
      ...env,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let out = "";
  child.stdout.on("data", (d) => { out += d.toString(); });
  child.stderr.on("data", (d) => { out += d.toString(); });
  await new Promise((r) => setTimeout(r, waitMs));
  try { child.kill("SIGKILL"); } catch {}
  // Windows keeps the agent's working directory busy until the process is
  // actually gone; the caller removes that directory right after this.
  await waitForExit(child);
  return out;
}

{
  const seen: Seen = { manager: [], proxyAbsolute: [], connects: [] };
  const proxy = await startProxy(seen);
  const manager = await startManager(seen);
  const dir = installedAgentDir();
  try {
    // NO_PROXY is empty and the manager is plain http, so every request must go
    // to the proxy with an absolute request-target. If the agent ignored the
    // setting the manager would still be reached — DIRECTLY — so the assertion
    // that matters is the one about the proxy having carried it.
    const out = await bootAgent({ HTTP_PROXY: `http://127.0.0.1:${proxy.port}` }, manager.port, dir, 12_000);

    ok(seen.proxyAbsolute.length > 0,
      `the proxy carried the agent's traffic (${seen.proxyAbsolute.length} request(s))`);
    ok(seen.proxyAbsolute.every((u) => /^http:\/\/127\.0\.0\.1:\d+\/api\/agents\//.test(u)),
      `…as absolute request-targets, which is what a proxy requires (${seen.proxyAbsolute[0] ?? "none"})`);
    ok(seen.manager.some((h) => h.includes("/api/agents/register")),
      `…and the manager received the registration through it (${seen.manager.join(", ") || "nothing"})`);
    ok(/Egress\s*:\s*http:\/\/127\.0\.0\.1:\d+/.test(out),
      "the startup banner says where egress is going, so a misconfigured proxy is visible at boot");

    // Same agent, NO_PROXY set: the proxy must be bypassed entirely.
    seen.proxyAbsolute.length = 0; seen.manager.length = 0;
    const direct = await bootAgent(
      { HTTP_PROXY: `http://127.0.0.1:${proxy.port}`, NO_PROXY: "127.0.0.1" },
      manager.port, dir, 12_000,
    );
    ok(seen.proxyAbsolute.length === 0, "with NO_PROXY covering the host, the proxy sees nothing");
    ok(seen.manager.some((h) => h.includes("/api/agents/register")),
      "…and the agent still reaches the manager directly");
    ok(/Egress\s*:\s*direct/.test(direct), "…and the banner says so");
  } finally {
    await proxy.close(); await manager.close();
    await removeDirWhenFree(dir);
  }
}

// ───────────────────────── 3. the tunnel, and what it must not break
console.log("\n3. https goes through a CONNECT tunnel, and TLS still terminates at the real server");
{
  const seen: Seen = { manager: [], proxyAbsolute: [], connects: [] };
  const proxy = await startProxy(seen);
  try {
    // A TCP listener standing in for an https server: we only need to prove the
    // agent asked the proxy to tunnel to it, and that the proxy was addressed
    // rather than the target.
    const target = createTcpServer(() => {});
    await new Promise<void>((r) => target.listen(0, "127.0.0.1", r));
    const targetPort = (target.address() as any).port;

    const opts: any = { hostname: "127.0.0.1", port: targetPort, path: "/x", headers: {}, rejectUnauthorized: true };
    const res = proxyMod.applyProxy(opts, `https://127.0.0.1:${targetPort}/x`,
      { HTTPS_PROXY: `http://127.0.0.1:${proxy.port}` }, null);
    ok(res.proxied === true, "an https target is proxied");
    ok(opts.agent && typeof opts.agent.createConnection === "function",
      "…through a tunnelling agent, not by rewriting the URL");
    ok(opts.hostname === "127.0.0.1" && opts.port === targetPort && opts.path === "/x",
      "…leaving the request addressed to the REAL server, so TLS terminates there and not at the proxy");

    // Plain http is the other shape entirely.
    const httpOpts: any = { hostname: "siem.example.com", port: 80, path: "/api/x", headers: {} };
    proxyMod.applyProxy(httpOpts, "http://siem.example.com/api/x",
      { HTTP_PROXY: "http://127.0.0.1:1" }, null);
    ok(httpOpts.hostname === "127.0.0.1" && httpOpts.path === "http://siem.example.com/api/x",
      "plain http addresses the PROXY and asks for an absolute URL");
    ok(httpOpts.headers.Host === "siem.example.com",
      "…while Host still names the real server, which is what lets the proxy route it");

    // No proxy: nothing may be touched. A rewrite here would break every direct
    // deployment, which is nearly all of them.
    const untouched: any = { hostname: "siem", port: 443, path: "/a", headers: {} };
    const r2 = proxyMod.applyProxy(untouched, "https://siem/a", {}, null);
    ok(r2.proxied === false && untouched.hostname === "siem" && !untouched.agent,
      "with no proxy configured the request options are left exactly as they were");
    target.close();
  } finally { await proxy.close(); }
}

// ───────────────────────── 4. a proxy that never answers CONNECT
console.log("\n4. a proxy that accepts the connection and never answers CONNECT cannot hang the agent");
{
  // Until the proxy answers CONNECT the request has no socket, and a
  // ClientRequest's `timeout` is armed on the socket it is eventually handed —
  // so it covered none of that phase. A proxy that accepted TCP and then said
  // nothing hung every request behind it forever: no error, no 'timeout', so no
  // retry, and every heartbeat, flush and action poll behind it stalled with
  // nothing in the log. This is a REAL reproduction: a TCP listener that
  // accepts and never writes a byte.
  const silent = createTcpServer((sock) => { sock.on("error", () => {}); });
  await new Promise<void>((r) => silent.listen(0, "127.0.0.1", r));
  const silentPort = (silent.address() as any).port;
  const hangsUp = createTcpServer((sock) => { sock.on("error", () => {}); sock.end(); });
  await new Promise<void>((r) => hangsUp.listen(0, "127.0.0.1", r));
  const hangsUpPort = (hangsUp.address() as any).port;

  type Outcome = { outcome: "response" | "timeout" | "error" | "hang"; ms: number; err?: any };
  const attempt = (proxyPort: number, timeout: number, budgetMs: number) => new Promise<Outcome>((resolve) => {
    const opts: any = { hostname: "127.0.0.1", port: 1, path: "/x", method: "GET", headers: {}, timeout, rejectUnauthorized: true };
    proxyMod.applyProxy(opts, "https://127.0.0.1:1/x", { HTTPS_PROXY: `http://127.0.0.1:${proxyPort}` }, null);
    const t0 = Date.now();
    let done = false;
    const finish = (o: Outcome) => { if (done) return; done = true; clearTimeout(guard); resolve(o); };
    const req = httpsRequest(opts, () => finish({ outcome: "response", ms: Date.now() - t0 }));
    const guard = setTimeout(() => { finish({ outcome: "hang", ms: Date.now() - t0 }); req.destroy(); }, budgetMs);
    req.on("timeout", () => { req.destroy(); finish({ outcome: "timeout", ms: Date.now() - t0 }); });
    req.on("error", (err) => finish({ outcome: "error", ms: Date.now() - t0, err }));
    req.end();
  });

  const r = await attempt(silentPort, 500, 4000);
  ok(r.outcome === "error", `the request FAILS instead of hanging (${r.outcome} after ${r.ms} ms)`);
  ok(r.ms >= 400 && r.ms < 3000, `…within the request's own timeout, which the CONNECT phase now honours (${r.ms} ms for timeout: 500)`);
  ok(/proxy 127\.0\.0\.1:\d+ did not answer CONNECT to 127\.0\.0\.1:1 within 500 ms/.test(r.err?.message ?? "") && r.err?.code === "ETIMEDOUT",
    `…with an error that names the proxy and the phase, and a code a retry loop recognises (${r.err?.message ?? "none"} / ${r.err?.code})`);

  const r2 = await attempt(hangsUpPort, 5000, 4000);
  ok(r2.outcome === "error" && r2.ms < 2000 && /closed the connection before answering CONNECT/.test(r2.err?.message ?? ""),
    `a proxy that hangs up without answering fails at once, not at the deadline (${r2.outcome} after ${r2.ms} ms: ${r2.err?.message ?? "none"})`);

  ok(proxyMod.DEFAULT_CONNECT_TIMEOUT_MS === 10_000,
    "with no request timeout the CONNECT phase is still bounded (10 s, the agent's request default)");

  silent.close(); hangsUp.close();
}

// ───────────────────────── 5. …and the bound must not break a proxy that answers
console.log("\n5. a proxy that does answer still carries the tunnel, with TLS ending at the real server");
{
  const seen: Seen = { manager: [], proxyAbsolute: [], connects: [] };
  const proxy = await startProxy(seen);
  const dir = mkdtempSync(join(tmpdir(), "exsiem-proxy-tls-"));
  const pem = ((): { cert: string; key: string } | null => {
    try {
      execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"),
        "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], { stdio: "ignore" });
      return { cert: readFileSync(join(dir, "c.pem"), "utf8"), key: readFileSync(join(dir, "k.pem"), "utf8") };
    } catch { return null; }
  })();
  if (!pem) {
    console.log("  (openssl not on PATH here — the completed tunnel is not exercised)");
  } else {
    const target = createHttpsServer({ cert: pem.cert, key: pem.key }, (_req, res) => { res.writeHead(200); res.end("tunnelled"); });
    await new Promise<void>((r) => target.listen(0, "127.0.0.1", r));
    const targetPort = (target.address() as any).port;
    // The same 500 ms deadline that failed the silent proxy above; the server's
    // own self-signed cert is the trust anchor, so verification is real.
    const opts: any = { hostname: "127.0.0.1", port: targetPort, path: "/x", method: "GET", headers: {}, timeout: 500, ca: [pem.cert], rejectUnauthorized: true };
    proxyMod.applyProxy(opts, `https://127.0.0.1:${targetPort}/x`, { HTTPS_PROXY: `http://127.0.0.1:${proxy.port}` }, null);
    const body = await new Promise<string>((resolve, reject) => {
      const req = httpsRequest(opts, (res) => { let b = ""; res.on("data", (c) => { b += c; }); res.on("end", () => resolve(`${res.statusCode} ${b}`)); });
      req.on("error", reject);
      req.on("timeout", () => { req.destroy(); reject(new Error("request timeout")); });
      req.end();
    }).catch((e) => `error: ${e.message}`);
    ok(body === "200 tunnelled", `the deadline does not fire on a proxy that answers: the request completed through the tunnel (${body})`);
    ok(seen.connects.includes(`127.0.0.1:${targetPort}`), `…and the proxy saw the CONNECT to the real server (${seen.connects.join(", ") || "none"})`);
    await new Promise<void>((r) => target.close(() => r()));
  }
  await proxy.close();
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} agent-proxy: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log("   - " + f); process.exit(1); }

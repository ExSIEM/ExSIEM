/**
 * The SERVER reaches the internet through a corporate proxy.
 *
 * It could not. The agent learned to (tests/agent-proxy.test.ts); nothing under
 * server/ read HTTPS_PROXY, and Node's fetch and http.request ignore it — so on
 * a network that forces egress through a proxy every threat-intel feed, the
 * update check, every AI provider, webhook and cloud collector failed, and the
 * operator saw "feed not fetched" or "provider unreachable".
 *
 * So this gate runs a REAL PROXY that speaks both shapes (absolute request-
 * target for http, CONNECT tunnel for https), a REAL TLS target with a
 * certificate minted by openssl, and REAL child processes given only the
 * proxy's address — and asserts that each outbound path the server has
 * (guardedFetch, safeFetchJson, guardedHttpsAgent, and global fetch once
 * wrapped) reached the target AND that the proxy carried it. It also asserts
 * that the SSRF guard still refuses what it refused before, proxy or not, and
 * that NO_PROXY sends a host direct. "A proxy option exists" would pass on
 * code that reads the setting and ignores it.
 *
 * DB-free. Run:  npx tsx tests/egress-proxy.test.ts
 */
process.env.DATABASE_URL ||= "postgres://ci:ci@localhost:5432/ci_import_only";
process.env.SESSION_SECRET ||= "ci-only-0123456789abcdef0123456789abcdef";
import { createServer as createHttpServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "http";
import { createServer as createHttpsServer } from "https";
import { connect as netConnect } from "net";
import { spawn, execFileSync } from "child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + (/socket hang up|ECONNRESET|ETIMEDOUT/.test(msg) ? traced(msg) : msg)); } }
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
// tsx's real entry file, resolved through the package, not node_modules/.bin/tsx.
// Under pnpm that .bin entry is a POSIX shell shim, and `node <shim>` dies on
// its first line of shell ("SyntaxError: missing ) after argument list") — so
// every child here "crashed" and 26 assertions read as failures of the proxy
// code that never ran. The package entry is the same file on both layouts.
const TSX = createRequire(import.meta.url).resolve("tsx/cli");

// ───────────────────────── 1. which proxy, for which target — in process
console.log("\n1. the proxy is chosen the way everything else on the box chooses one");
{
  const { egressProxyFor, egressConfigured, describeEgress, _resetEgressForTests, installGlobalFetchProxy } = await import("../server/lib/egressProxy");
  const saved = { ...process.env };
  const setEnv = (e: Record<string, string | undefined>) => {
    for (const k of Object.keys(process.env)) if (/proxy/i.test(k)) delete process.env[k];
    Object.assign(process.env, e);
  };
  setEnv({});
  ok(!egressConfigured(), "nothing set → not configured");
  ok(egressProxyFor("https://feeds.example.com/x") === null, "…and every target is direct");
  ok(/^direct/.test(describeEgress()), `…and the banner says so (${describeEgress().slice(0, 40)}…)`);
  const before = globalThis.fetch;
  _resetEgressForTests();
  ok(installGlobalFetchProxy().active === false && globalThis.fetch === before, "with no proxy configured, global fetch is untouched");

  setEnv({ HTTPS_PROXY: "http://corp:8080", HTTP_PROXY: "http://corp-plain:3128", NO_PROXY: "localhost,.internal,10.0.0.5:443" });
  ok(egressProxyFor("https://feeds.example.com/x")?.hostname === "corp", "https uses HTTPS_PROXY");
  ok(egressProxyFor("http://feeds.example.com/x")?.hostname === "corp-plain", "http uses HTTP_PROXY — separate settings, separate hops");
  ok(egressProxyFor("https://a.internal/x") === null, "NO_PROXY suffix wins");
  ok(egressProxyFor("https://localhost:5000/api/health") === null, "…and the loopback health check the installer makes stays direct");
  ok(egressProxyFor("https://10.0.0.5/x") === null && egressProxyFor("https://10.0.0.5:8443/x")?.hostname === "corp", "host:port entries match on port");
  setEnv({ https_proxy: "http://lower:1", no_proxy: "keep.me" });
  ok(egressProxyFor("https://x.example/")?.hostname === "lower" && egressProxyFor("https://keep.me/") === null, "lower-case variants are honoured");
  setEnv({ HTTPS_PROXY: "http://env:1", EXSIEM_PROXY: "explicit:9" });
  ok(egressProxyFor("https://x.example/")?.hostname === "explicit" && egressProxyFor("https://x.example/")?.port === "9", "EXSIEM_PROXY beats the environment, and a bare host:port is accepted");
  setEnv({ HTTPS_PROXY: "http://user:s3cret@corp:8080", NO_PROXY: "localhost" });
  const banner = describeEgress();
  ok(!banner.includes("s3cret") && banner.includes("corp:8080") && banner.includes("authenticated") && banner.includes("NO_PROXY=localhost"),
    `the banner names the proxy and NO_PROXY and never the credentials (${banner})`);
  setEnv({});
  process.env = saved;
  _resetEgressForTests();
}

// ───────────────────────── 2. real processes, real proxy, real TLS
console.log("\n2. every outbound path the server has reaches a real target through a real proxy");

// What each stand-in saw, in order, printed only when an assertion fails: this
// gate has failed CI with a bare "socket hang up" on a different request each
// time and nothing to say which side closed the connection (2026-12-21).
const T0 = Date.now();
const trace: string[] = [];
const note = (what: string) => { if (trace.length < 600) trace.push(`+${Date.now() - T0}ms ${what}`); };
const traced = (msg: string) => `${msg}\n      trace: ${trace.join(" | ") || "(nothing recorded)"}`;
interface Seen { connects: string[]; absolute: string[]; auth: string[] }
function startProxy(seen: Seen) {
  const srv = createHttpServer((req: IncomingMessage, res: ServerResponse) => {
    const target = req.url ?? "";
    if (!/^https?:\/\//i.test(target)) { res.writeHead(400); res.end("proxy expects an absolute request-target"); return; }
    seen.absolute.push(target);
    if (req.headers["proxy-authorization"]) seen.auth.push(String(req.headers["proxy-authorization"]));
    const u = new URL(target);
    const up = httpRequest({ hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: req.method, headers: { ...req.headers, host: u.host } },
      (r) => { res.writeHead(r.statusCode ?? 502, r.headers); r.pipe(res); });
    up.on("error", () => { try { res.writeHead(502); res.end("{}"); } catch { /* closed */ } });
    req.pipe(up);
  });
  srv.on("connect", (req, sock, head) => {
    seen.connects.push(req.url ?? "");
    if (req.headers["proxy-authorization"]) seen.auth.push(String(req.headers["proxy-authorization"]));
    const [host, port] = String(req.url).split(":");
    note(`proxy CONNECT ${req.url}`);
    const up = netConnect(Number(port) || 443, host, () => { note(`proxy upstream-open ${req.url}`); sock.write("HTTP/1.1 200 Connection Established\r\n\r\n"); if (head?.length) up.write(head); up.pipe(sock); sock.pipe(up); });
    up.on("error", (e: any) => { note(`proxy upstream-error ${e.code || e.message}`); try { sock.end(`HTTP/1.1 502 ${e.code}\r\n\r\n`); } catch { /* closed */ } });
    sock.on("error", (e: any) => { note(`proxy client-error ${e.code || e.message}`); try { up.destroy(); } catch { /* closed */ } });
    up.on("close", (hadErr: boolean) => note(`proxy upstream-close${hadErr ? " (error)" : ""}`));
    sock.on("close", (hadErr: boolean) => note(`proxy client-close${hadErr ? " (error)" : ""}`));
  });
  return new Promise<{ port: number; close: () => void }>((r) => srv.listen(0, "127.0.0.1", () => r({ port: (srv.address() as any).port, close: () => srv.close() })));
}

const work = mkdtempSync(join(tmpdir(), "exsiem-egress-"));
const key = join(work, "key.pem"), cert = join(work, "cert.pem");
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], { stdio: "ignore" });

const targetHits: string[] = [];
const handler = (req: IncomingMessage, res: ServerResponse) => {
  targetHits.push(`${req.method} ${req.url}`);
  if (req.url === "/ok") { res.writeHead(200, { "content-type": "text/plain" }); res.end("hello from the target"); return; }
  if (req.url === "/json") { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ a: 1 })); return; }
  if (req.url === "/redir") { res.writeHead(302, { location: "/ok" }); res.end(); return; }
  if (req.url === "/echo") { let b = ""; req.on("data", (c) => b += c); req.on("end", () => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ body: b, ct: req.headers["content-type"] ?? null, cl: req.headers["content-length"] ?? null })); }); return; }
  res.writeHead(404); res.end();
};
const tlsSrv = createHttpsServer({ key: readFileSync(key), cert: readFileSync(cert) }, handler);
tlsSrv.on("connection", (c) => { note("target-tls tcp-open"); c.on("close", (hadErr: boolean) => note(`target-tls tcp-close${hadErr ? " (error)" : ""}`)); c.on("error", (e: any) => note(`target-tls tcp-error ${e.code || e.message}`)); });
tlsSrv.on("secureConnection", () => note("target-tls handshake-done"));
tlsSrv.on("tlsClientError", (e: any) => note(`target-tls tlsClientError ${e.code || e.message}`));
tlsSrv.on("clientError", (e: any) => note(`target-tls clientError ${e.code || e.message}`));
const plainSrv = createHttpServer(handler);
const TP: number = await new Promise((r) => tlsSrv.listen(0, "127.0.0.1", () => r((tlsSrv.address() as any).port)));
const HP: number = await new Promise((r) => plainSrv.listen(0, "127.0.0.1", () => r((plainSrv.address() as any).port)));

const CHILD = `
process.env.DATABASE_URL ||= "postgres://ci:ci@localhost:5432/ci_import_only";
const out = {};
const { guardedFetch, safeFetchJson, guardedHttpsAgent, guardedHttpsAgentFor } = await import(${JSON.stringify(join(ROOT, "server", "lib", "ssrfGuard.ts"))});
const { installGlobalFetchProxy, describeEgress } = await import(${JSON.stringify(join(ROOT, "server", "lib", "egressProxy.ts"))});
out.banner = describeEgress();
const TP = ${TP}, HP = ${HP};
try { const r = await guardedFetch("https://localhost:" + TP + "/ok", {}, { allowPrivateExceptMetadata: true }); out.guardedFetch = { status: r.status, text: await r.text() }; } catch (e) { out.guardedFetch = { error: String(e.message || e) }; }
try { const r = await safeFetchJson("http://localhost:" + HP + "/json"); out.safeFetchJson = { ok: r.ok, status: r.status, json: r.json() }; } catch (e) { out.safeFetchJson = { error: String(e.message || e) }; }
try { const r = await guardedFetch("http://169.254.169.254/latest/meta-data/", {}, { allowPrivateExceptMetadata: true }); out.metadata = { status: r.status }; } catch (e) { out.metadata = { error: String(e.message || e) }; }
try { const r = await guardedFetch("https://localhost:" + TP + "/ok"); out.strictPrivate = { status: r.status }; } catch (e) { out.strictPrivate = { error: String(e.message || e) }; }
const https = await import("node:https");
const viaAgent = (agent) => new Promise((res) => { https.get("https://localhost:" + TP + "/ok", { agent }, (r) => { let b = ""; r.on("data", (c) => b += c); r.on("end", () => res({ status: r.statusCode, text: b })); }).on("error", (e) => res({ error: String(e.message) })); });
out.agentStrict = await viaAgent(guardedHttpsAgent);
out.agent = await viaAgent(guardedHttpsAgentFor({ allowPrivateExceptMetadata: true }));
const installed = installGlobalFetchProxy(); out.installed = installed.active;
try { const r = await fetch("https://localhost:" + TP + "/ok"); out.fetchGet = { status: r.status, text: await r.text() }; } catch (e) { out.fetchGet = { error: String(e.message || e) }; }
try { const r = await fetch("https://localhost:" + TP + "/echo", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ hi: 1 }) }); out.fetchPost = await r.json(); } catch (e) { out.fetchPost = { error: String(e.message || e) }; }
try { const r = await fetch("https://localhost:" + TP + "/echo", { method: "POST", body: new URLSearchParams({ q: "1" }) }); out.fetchForm = await r.json(); } catch (e) { out.fetchForm = { error: String(e.message || e) }; }
try { const r = await fetch("https://localhost:" + TP + "/redir"); out.fetchRedirect = { status: r.status, text: await r.text() }; } catch (e) { out.fetchRedirect = { error: String(e.message || e) }; }
try { const r = await fetch("http://localhost:" + HP + "/json"); out.fetchHttp = await r.json(); } catch (e) { out.fetchHttp = { error: String(e.message || e) }; }
try { const r = await fetch(new Request("https://localhost:" + TP + "/echo", { method: "POST", body: "from-request" })); out.fetchRequest = await r.json(); } catch (e) { out.fetchRequest = { error: String(e.message || e) }; }
console.log("RESULT " + JSON.stringify(out));
process.exit(0);
`;
const childPath = join(work, "child.mts");
writeFileSync(childPath, CHILD);

async function runChild(env: Record<string, string>): Promise<any> {
  const base = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/proxy/i.test(k)));
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [TSX, childPath], { cwd: ROOT, env: { ...base, NODE_EXTRA_CA_CERTS: cert, EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS: "true", SESSION_SECRET: process.env.SESSION_SECRET!, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    p.stdout.on("data", (d) => out += d); p.stderr.on("data", (d) => out += d);
    p.on("exit", () => { const m = /RESULT (\{.*\})/.exec(out); resolve(m ? JSON.parse(m[1]) : { crash: out.slice(-1500) }); });
  });
}

const seen: Seen = { connects: [], absolute: [], auth: [] };
const proxy = await startProxy(seen);
const PROXY = `http://user:p%40ss@127.0.0.1:${proxy.port}`;
try {
  console.log("  (through the proxy)");
  const r = await runChild({ HTTPS_PROXY: PROXY, HTTP_PROXY: PROXY, NO_PROXY: "" });
  ok(!r.crash, `the child ran (${r.crash ? r.crash.slice(0, 300) : "ok"})`);
  ok(r.guardedFetch?.status === 200 && r.guardedFetch?.text === "hello from the target", `guardedFetch reached the TLS target (${JSON.stringify(r.guardedFetch)})`);
  ok(r.safeFetchJson?.ok === true && r.safeFetchJson?.json?.a === 1, `safeFetchJson reached the http target (${JSON.stringify(r.safeFetchJson)})`);
  ok(/SSRF blocked/.test(r.agentStrict?.error ?? ""), `the strict guardedHttpsAgent (web-push) refuses a loopback target BEFORE any tunnel is opened (${JSON.stringify(r.agentStrict)})`);
  ok(r.agent?.status === 200 && r.agent?.text === "hello from the target", `the metadata-only guarded agent reached the TLS target through the tunnel (${JSON.stringify(r.agent)})`);
  ok(r.installed === true, "installGlobalFetchProxy wrapped fetch because a proxy is configured");
  ok(r.fetchGet?.status === 200 && r.fetchGet?.text === "hello from the target", `global fetch GET (${JSON.stringify(r.fetchGet)})`);
  ok(r.fetchPost?.body === JSON.stringify({ hi: 1 }) && r.fetchPost?.ct === "application/json" && r.fetchPost?.cl === String(JSON.stringify({ hi: 1 }).length), `global fetch POST carries body, content-type and content-length (${JSON.stringify(r.fetchPost)})`);
  ok(r.fetchForm?.body === "q=1" && /x-www-form-urlencoded/.test(r.fetchForm?.ct ?? ""), `URLSearchParams body gets its content-type (${JSON.stringify(r.fetchForm)})`);
  ok(r.fetchRedirect?.status === 200 && r.fetchRedirect?.text === "hello from the target", `redirects are followed like fetch does (${JSON.stringify(r.fetchRedirect)})`);
  ok(r.fetchHttp?.a === 1, `global fetch to an http target goes as an absolute request to the proxy (${JSON.stringify(r.fetchHttp)})`);
  ok(r.fetchRequest?.body === "from-request", `a Request object input is carried (${JSON.stringify(r.fetchRequest)})`);
  ok(/SSRF blocked/.test(r.metadata?.error ?? ""), `the metadata address is still refused with a proxy configured (${JSON.stringify(r.metadata)})`);
  ok(/SSRF blocked|private|loopback/i.test(r.strictPrivate?.error ?? ""), `a strict guardedFetch still refuses a loopback target before any tunnel is opened (${JSON.stringify(r.strictPrivate)})`);

  const tunnels = seen.connects.filter((c) => c === `localhost:${TP}`).length;
  ok(tunnels >= 6, `the proxy carried the https traffic: ${tunnels} CONNECT tunnels to localhost:${TP} (guardedFetch, agent, four fetches, redirect hop)`);
  ok(seen.absolute.some((u) => u === `http://localhost:${HP}/json`), `…and the http traffic as absolute request-targets (${seen.absolute.length} seen)`);
  const expectedAuth = `Basic ${Buffer.from("user:p@ss").toString("base64")}`;
  ok(seen.auth.length > 0 && seen.auth.every((a) => a === expectedAuth), `credentials in the proxy URL reach the proxy as Proxy-Authorization, percent-decoded (${seen.auth.length} seen)`);
  ok(!seen.connects.some((c) => c.startsWith("169.254.")), "no tunnel was ever opened towards the metadata address");
  ok(targetHits.filter((h) => h === "GET /ok").length >= 4, `the target itself saw the requests (${targetHits.filter((h) => h === "GET /ok").length} GET /ok of ${targetHits.length} hits)`);

  console.log("  (NO_PROXY exempts the host)");
  const before = { c: seen.connects.length, a: seen.absolute.length };
  const r2 = await runChild({ HTTPS_PROXY: PROXY, HTTP_PROXY: PROXY, NO_PROXY: "localhost" });
  ok(!r2.crash && r2.guardedFetch?.status === 200 && r2.fetchGet?.status === 200 && r2.safeFetchJson?.ok === true, `every path still reaches the target (${JSON.stringify({ g: r2.guardedFetch, f: r2.fetchGet, s: r2.safeFetchJson })})`);
  ok(seen.connects.length === before.c && seen.absolute.length === before.a, "…and the proxy saw none of it — NO_PROXY means direct");

  console.log("  (the proxy module is absent — a container image without agent/)");
  const before2 = { c: seen.connects.length, a: seen.absolute.length };
  const r3 = await runChild({ HTTPS_PROXY: PROXY, HTTP_PROXY: PROXY, NO_PROXY: "", EXSIEM_EGRESS_MODULE_PATH: join(work, "no-such-module.js") });
  ok(!r3.crash, `the server code still loads and runs — the first version threw at import and took the whole server down (${r3.crash ? r3.crash.slice(0, 200) : "ok"})`);
  ok(r3.guardedFetch?.status === 200 && r3.fetchGet?.status === 200 && r3.safeFetchJson?.ok === true, `every path reaches the target directly (${JSON.stringify({ g: r3.guardedFetch, f: r3.fetchGet, s: r3.safeFetchJson })})`);
  ok(r3.installed === false, "global fetch is left untouched when the module cannot proxy it");
  ok(r3.banner && /DIRECT although a proxy is configured/.test(r3.banner) && /agent\/exsiem-proxy\.js/.test(r3.banner), `the banner says so, naming the missing module (${r3.banner})`);
  ok(seen.connects.length === before2.c && seen.absolute.length === before2.a, "…and the proxy saw nothing");
} finally {
  proxy.close(); tlsSrv.close(); plainSrv.close();
  rmSync(work, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} egress-proxy: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
process.exit(0);

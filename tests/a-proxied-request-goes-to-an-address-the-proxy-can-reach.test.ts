/** ExSIEM — release regression test. */
/**
 * Through an egress proxy, the request goes to an address the proxy can reach.
 *
 * OPS-26 pinned proxied egress to an address the SSRF guard approved, so a
 * proxy cannot re-resolve a name into a rebind. It pinned the resolver's FIRST
 * answer. Current Ubuntu lists ::1 before 127.0.0.1 for localhost, and a
 * dual-stack name's AAAA usually comes first, so the proxy was told to CONNECT
 * to an IPv6 address: refused by an IPv4-only corporate proxy, and refused for
 * a service listening on 127.0.0.1. CI's runner showed it as
 * "proxy … refused CONNECT to ::1:39557 (HTTP 502)" in tests/egress-proxy.
 *
 * This gate does not depend on the host's resolver order. A child process
 * answers a test name IPv6-first (::1, then 127.0.0.1), as that runner did for
 * localhost, and sends the three proxied paths — guardedFetch (https),
 * safeFetchJson (http) and the guarded https.Agent — through a real proxy to
 * real targets on 127.0.0.1. It checks what the proxy was asked to connect to
 * and that the targets were reached; plus the pick itself, as a pure function.
 *
 * Run: npx tsx tests/a-proxied-request-goes-to-an-address-the-proxy-can-reach.test.ts
 */
process.env.DATABASE_URL ||= "postgres://ci:ci@localhost:5432/ci_import_only";
process.env.SESSION_SECRET ||= "ci-only-0123456789abcdef0123456789abcdef";

import { createServer as createHttpServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "http";
import { createServer as createHttpsServer } from "https";
import { connect as netConnect } from "net";
import { spawn, execFileSync } from "child_process";
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const TSX = join(ROOT, "node_modules", "tsx", "dist", "cli.mjs");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// ── 1. The pick ─────────────────────────────────────────────────────────────
console.log("\n1. which approved address the proxy is told to connect to");
const { pinnedAddressFor } = await import("../server/lib/ssrfGuard");
ok(pinnedAddressFor([{ address: "::1" }, { address: "127.0.0.1" }]) === "127.0.0.1", "localhost listed ::1-first → 127.0.0.1");
ok(pinnedAddressFor([{ address: "2606:2800:220:1::1" }, { address: "93.184.216.34" }]) === "93.184.216.34", "a dual-stack name AAAA-first → its IPv4 address");
ok(pinnedAddressFor([{ address: "10.0.0.7" }, { address: "10.0.0.8" }]) === "10.0.0.7", "among IPv4 addresses the resolver's order is kept");
ok(pinnedAddressFor([{ address: "2606:2800:220:1::1" }]) === "2606:2800:220:1::1", "an IPv6-only name still gets its IPv6 address");
ok(pinnedAddressFor([]) === null && pinnedAddressFor([null, { address: "" }]) === null, "no usable address → null (the caller refuses)");

// ── 2. The three proxied paths, end to end ──────────────────────────────────
console.log("\n2. a name that resolves IPv6-first, through a real proxy, to targets on 127.0.0.1");
const NAME = "dual.test";
const work = mkdtempSync(join(tmpdir(), "exsiem-pin-family-"));
const key = join(work, "key.pem"), cert = join(work, "cert.pem");
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2",
  "-subj", `/CN=${NAME}`, "-addext", `subjectAltName=DNS:${NAME}`], { stdio: "ignore" });

const hits: string[] = [];
// What each stand-in saw, in order, printed only when an assertion fails. Three
// CI runs failed here with a bare "socket hang up" on a different request each
// time and nothing to say which side closed the connection (2026-12-21).
const T0 = Date.now();
const trace: string[] = [];
const note = (what: string) => { if (trace.length < 400) trace.push(`+${Date.now() - T0}ms ${what}`); };
const traced = (msg: string) => `${msg}\n      trace: ${trace.join(" | ") || "(nothing recorded)"}`;
const handler = (req: IncomingMessage, res: ServerResponse) => {
  hits.push(`${req.method} ${req.url} host=${req.headers.host}`);
  if (req.url === "/ok") { res.writeHead(200, { "content-type": "text/plain" }); res.end("hello from the target"); return; }
  if (req.url === "/json") { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ a: 1 })); return; }
  res.writeHead(404); res.end();
};
const tlsSrv = createHttpsServer({ key: readFileSync(key), cert: readFileSync(cert) }, handler);
const plainSrv = createHttpServer(handler);
tlsSrv.on("connection", (c) => { note("target-tls tcp-open"); c.on("close", (hadErr: boolean) => note(`target-tls tcp-close${hadErr ? " (error)" : ""}`)); c.on("error", (e: any) => note(`target-tls tcp-error ${e.code || e.message}`)); });
tlsSrv.on("secureConnection", () => note("target-tls handshake-done"));
tlsSrv.on("tlsClientError", (e: any) => note(`target-tls tlsClientError ${e.code || e.message}`));
tlsSrv.on("clientError", (e: any) => note(`target-tls clientError ${e.code || e.message}`));
const TP: number = await new Promise((r) => tlsSrv.listen(0, "127.0.0.1", () => r((tlsSrv.address() as any).port)));
const HP: number = await new Promise((r) => plainSrv.listen(0, "127.0.0.1", () => r((plainSrv.address() as any).port)));

// A forwarding proxy that records what it is asked for and connects exactly there.
const connects: string[] = [], absolute: string[] = [];
const proxy = createHttpServer((req, res) => {
  const target = req.url ?? "";
  absolute.push(target);
  let u: URL;
  try { u = new URL(target); } catch { res.writeHead(400); res.end(); return; }
  const up = httpRequest({ hostname: u.hostname.replace(/^\[|\]$/g, ""), port: u.port, path: u.pathname + u.search, method: req.method, headers: req.headers },
    (r) => { res.writeHead(r.statusCode ?? 502, r.headers); r.pipe(res); });
  up.on("error", () => { try { res.writeHead(502); res.end("{}"); } catch { /* closed */ } });
  req.pipe(up);
});
proxy.on("connect", (req, sock, head) => {
  const target = String(req.url);
  connects.push(target);
  const m = /^\[?([^\]]+?)\]?:(\d+)$/.exec(target);
  note(`proxy CONNECT ${target}`);
  const up = netConnect(Number(m?.[2]) || 443, m?.[1] ?? target, () => {
    note(`proxy upstream-open ${target}`);
    sock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head?.length) up.write(head);
    up.pipe(sock); sock.pipe(up);
  });
  up.on("error", (e: any) => { note(`proxy upstream-error ${e.code || e.message}`); try { sock.end(`HTTP/1.1 502 ${e.code}\r\n\r\n`); } catch { /* closed */ } });
  sock.on("error", (e: any) => { note(`proxy client-error ${e.code || e.message}`); try { up.destroy(); } catch { /* closed */ } });
  up.on("close", (hadErr: boolean) => note(`proxy upstream-close${hadErr ? " (error)" : ""}`));
  sock.on("close", (hadErr: boolean) => note(`proxy client-close${hadErr ? " (error)" : ""}`));
});
const PP: number = await new Promise((r) => proxy.listen(0, "127.0.0.1", () => r((proxy.address() as any).port)));

const CHILD = `
import dns from "node:dns";
import { syncBuiltinESMExports } from "node:module";
// Answer ${NAME} IPv6-first, the order the CI runner's resolver gave localhost.
const real = dns.lookup;
dns.lookup = function (host, opts, cb) {
  if (typeof opts === "function") { cb = opts; opts = {}; }
  if (host === ${JSON.stringify(NAME)}) {
    const list = [{ address: "::1", family: 6 }, { address: "127.0.0.1", family: 4 }];
    if (opts && opts.all) return process.nextTick(cb, null, list);
    return process.nextTick(cb, null, list[0].address, list[0].family);
  }
  return real.call(dns, host, opts, cb);
};
syncBuiltinESMExports();
const out = {};
const { guardedFetch, safeFetchJson, guardedHttpsAgentFor } = await import(${JSON.stringify(join(ROOT, "server", "lib", "ssrfGuard.ts"))});
try { const r = await guardedFetch("https://${NAME}:${TP}/ok", {}, { allowPrivateExceptMetadata: true }); out.guardedFetch = { status: r.status, text: await r.text() }; } catch (e) { out.guardedFetch = { error: String(e.message || e) }; }
try { const r = await safeFetchJson("http://${NAME}:${HP}/json"); out.safeFetchJson = { ok: r.ok, status: r.status, json: r.json() }; } catch (e) { out.safeFetchJson = { error: String(e.message || e) }; }
const https = await import("node:https");
out.agent = await new Promise((res) => {
  https.get("https://${NAME}:${TP}/ok", { agent: guardedHttpsAgentFor({ allowPrivateExceptMetadata: true }) }, (r) => {
    let b = ""; r.on("data", (c) => b += c); r.on("end", () => res({ status: r.statusCode, text: b }));
  }).on("error", (e) => res({ error: String(e.message) }));
});
console.log("RESULT " + JSON.stringify(out));
process.exit(0);
`;
const childPath = join(work, "child.mts");
writeFileSync(childPath, CHILD);
const PROXY = `http://127.0.0.1:${PP}`;
const base = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/proxy/i.test(k)));
const r: any = await new Promise((resolve) => {
  const p = spawn(process.execPath, [TSX, childPath], {
    cwd: ROOT,
    env: { ...base, NODE_EXTRA_CA_CERTS: cert, EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS: "true", HTTPS_PROXY: PROXY, HTTP_PROXY: PROXY, NO_PROXY: "" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let out = "";
  p.stdout.on("data", (d) => out += d); p.stderr.on("data", (d) => out += d);
  p.on("exit", () => { const m = /RESULT (\{.*\})/.exec(out); resolve(m ? JSON.parse(m[1]) : { crash: out.slice(-1500) }); });
});

ok(!r.crash, `the child ran (${r.crash ? r.crash.slice(0, 300) : "ok"})`);
ok(r.guardedFetch?.status === 200 && r.guardedFetch?.text === "hello from the target", traced(`guardedFetch (https) reached the target (${JSON.stringify(r.guardedFetch)})`));
ok(r.safeFetchJson?.ok === true && r.safeFetchJson?.json?.a === 1, `safeFetchJson (http) reached the target (${JSON.stringify(r.safeFetchJson)})`);
ok(r.agent?.status === 200 && r.agent?.text === "hello from the target", traced(`the guarded https.Agent reached the target (${JSON.stringify(r.agent)})`));
ok(connects.length >= 2 && connects.every((c) => c === `127.0.0.1:${TP}`), `every CONNECT named the approved IPv4 address (${JSON.stringify(connects)})`);
ok(absolute.some((u) => u === `http://127.0.0.1:${HP}/json`), `the http request went to the approved IPv4 address (${JSON.stringify(absolute)})`);
ok(!connects.some((c) => c.includes("::1")) && !absolute.some((u) => u.includes("[::1]")), "the proxy was never sent to ::1");
ok(hits.filter((h) => h.startsWith("GET /ok")).length >= 2, `the https target saw both https requests (${JSON.stringify(hits)})`);
ok(hits.some((h) => h.startsWith("GET /json") && h.includes(`host=${NAME}:${HP}`)), "…and the http one still carries the name in Host, not the address");

tlsSrv.close(); plainSrv.close(); proxy.close();
rmSync(work, { recursive: true, force: true });

console.log(`\n${failed === 0 ? "✅" : "❌"} a proxied request goes to an address the proxy can reach: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
process.exit(0);

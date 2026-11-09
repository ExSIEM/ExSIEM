/** ExSIEM — release regression test. */
/**
 * The agent-installer trust probe connects only to THIS server (EXSIEM-109-012).
 *
 * WHAT WAS WRONG. Before an installer is handed out, the server opens a TLS
 * connection to the address the installer bakes, to learn which certificate
 * the agent must trust (server/lib/serverTrustAnchor.ts) — and, when the chain
 * shows no root, sends GET /.well-known/exsiem/server-ca.pem to it. That
 * address is chosen per request: a `baseUrl` typed on the Agents page, or, with
 * no PUBLIC_BASE_URL, the Host / X-Forwarded-Host the request came in with
 * (install.sh's nginx passes X-Forwarded-Host through). Nothing checked that it
 * was this server. Reproduced on main 087584c3 with a disposable TLS listener:
 *
 *   - a content developer's GET /api/agents/:id/installer?baseUrl=https://127.0.0.1:<port>
 *     opened two connections to it, and X-ExSIEM-Installer-Trust reported the
 *     listener's certificate subject and its verification error;
 *   - POST /api/agents/fleet-installer did the same (its first answer came from
 *     a five-minute cache — still the probe's result);
 *   - a VIEWER's GET /api/agents/installer-capabilities with a forged
 *     X-Forwarded-Host opened two connections — wider than the assessment,
 *     which named only the content-developer routes.
 *
 * WHAT THIS PINS.
 *   1. Over the real routes (registerRoutes, a real database, a content
 *      developer and a viewer): none of the three opens a connection to, or
 *      sends a request to, a local TLS listener the request named — and each
 *      says why in its trust decision (source `policy`).
 *   2. The flow the probe exists for still works over the same routes:
 *      PUBLIC_BASE_URL is probed, and so is this host's own address on a port
 *      it serves — the listener receives the handshake and the installer
 *      carries its certificate.
 *   3. The rule, address class by address class (injected interfaces and
 *      resolver, so it holds on any machine): loopback on an unserved port,
 *      link-local / metadata, a private neighbour, a name resolving anywhere
 *      but here, and a name resolving here AND elsewhere are refused; this
 *      host's addresses on 443 / PORT / PUBLIC_BASE_URL's port are allowed; a
 *      name is resolved once and the connection goes to the checked address;
 *      a cached decision is not served to a caller that may not probe.
 *   4. Wiring: both download routes and the capabilities route go through the
 *      guarded resolver; the unguarded one is reached only for PUBLIC_BASE_URL.
 *
 * Run: DATABASE_URL=… npx tsx tests/the-installer-trust-probe-connects-only-to-this-server.test.ts
 */
import express from "express";
import https from "node:https";
import net from "node:net";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { networkInterfaces, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real installer routes against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// The process environment is the server's configuration here; start from none.
const savedEnv = { PUBLIC_BASE_URL: process.env.PUBLIC_BASE_URL, PORT: process.env.PORT, AGENT_SERVER_CA_FILE: process.env.AGENT_SERVER_CA_FILE };
delete process.env.PUBLIC_BASE_URL; delete process.env.PORT; delete process.env.AGENT_SERVER_CA_FILE;

// ── certificates ─────────────────────────────────────────────────────────────
const pki = mkdtempSync(join(tmpdir(), "exsiem-trust-scope-"));
const openssl = (args: string[]) => execFileSync("openssl", args, { cwd: pki, stdio: "ignore" });
const SAN = "subjectAltName=IP:127.0.0.1,DNS:localhost,DNS:siem.gate.test";
// Self-signed and naming the address: what install.sh's nginx serves. The probe classifies it `anchor`.
openssl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256", "-days", "30",
  "-subj", "/CN=exsiem-gate-self", "-addext", SAN, "-keyout", "self.key", "-out", "self.crt"]);
// A leaf whose root is NOT in the handshake: on the old code the probe then
// also sent GET /.well-known/exsiem/server-ca.pem to the target.
openssl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256", "-days", "30",
  "-subj", "/CN=Somebody Else's Root", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
  "-keyout", "root.key", "-out", "root.crt"]);
openssl(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=internal-service", "-keyout", "leaf.key", "-out", "leaf.csr"]);
writeFileSync(join(pki, "leaf.ext"), `${SAN}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n`);
openssl(["x509", "-req", "-in", "leaf.csr", "-CA", "root.crt", "-CAkey", "root.key", "-CAcreateserial", "-days", "30", "-sha256", "-extfile", "leaf.ext", "-out", "leaf.crt"]);
const pem = (f: string) => readFileSync(join(pki, f), "utf8");
const SELF = { cert: pem("self.crt"), key: pem("self.key") };
const LEAF = { cert: pem("leaf.crt"), key: pem("leaf.key") };

// ── a TLS listener that counts what reaches it ──────────────────────────────
interface Target { port: number; connections: number; requests: string[]; close: () => Promise<void> }
function listen(tlsPair: { cert: string; key: string }, host = "127.0.0.1"): Promise<Target> {
  const t = { port: 0, connections: 0, requests: [] as string[], close: async () => {} } as Target;
  const srv = https.createServer(tlsPair, (req, res) => { t.requests.push(`${req.method} ${req.url}`); res.writeHead(404); res.end(); });
  srv.on("connection", () => { t.connections++; });
  return new Promise((resolve) => srv.listen(0, host, () => {
    t.port = (srv.address() as net.AddressInfo).port;
    t.close = () => new Promise<void>((d) => { srv.closeAllConnections(); srv.close(() => d()); });
    resolve(t);
  }));
}
const touched = (t: Target) => `${t.connections} connection(s), ${t.requests.length} request(s)`;

// This machine's own non-loopback IPv4 address: what a forged X-Forwarded-Host
// needs for resolveInstallerBaseUrl to take it as "the address you reached us at".
const ownLanIPv4 = Object.values(networkInterfaces()).flat()
  .find((a) => a && !a.internal && (a.family === "IPv4" || (a.family as unknown as number) === 4))?.address;

const { thisServerProbeScope, resolveServerTrust, resolveRequestedServerTrust, _resetServerTrustCache } =
  await import("../server/lib/serverTrustAnchor");

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 4 });
const S = randomUUID().slice(0, 8);
const tenant = randomUUID(), dev = randomUUID(), viewer = randomUUID(), agentId = randomUUID();
const token = randomBytes(32).toString("hex");
const targets: Target[] = [];
let actor = dev;

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: actor, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`;
  const ui = { "x-requested-with": "XMLHttpRequest" };
  const perAgent = (q: string, headers: Record<string, string> = {}) =>
    fetch(`${base}/api/agents/${agentId}/installer?os=linux${q}`, { headers: { ...ui, ...headers } });
  const fleet = (body: Record<string, unknown>) =>
    fetch(`${base}/api/agents/fleet-installer`, { method: "POST", headers: { ...ui, "content-type": "application/json" }, body: JSON.stringify({ os: "linux", token, ...body }) });
  const trustOf = (r: Response) => String(r.headers.get("x-exsiem-installer-trust") || "");

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `trust-scope-${S}`, `t-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Dee','Veloper',$3,'content_developer')`, [dev, `dev-${S}@example.test`, tenant]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Vi','Ewer',$3,'viewer')`, [viewer, `viewer-${S}@example.test`, tenant]);
    await pool.query(`INSERT INTO agents (id, tenant_id, name, type, api_key_hash, status) VALUES ($1,$2,$3,'endpoint',$4,'active')`, [agentId, tenant, `trust-scope-${S}`, `h-${S}`]);
    await pool.query(`INSERT INTO agent_enrollment_tokens (tenant_id, name, token_hash, token_prefix, expires_at) VALUES ($1,'trust-scope',$2,$3, now() + interval '1 day')`,
      [tenant, createHash("sha256").update(token).digest("hex"), token.slice(0, 8)]);

    // ───────────────────────────────────────────────────────────────── 1
    console.log("\n1. a request cannot point the probe at a local service (no PUBLIC_BASE_URL, PORT unset)");
    {
      actor = dev;
      _resetServerTrustCache();
      const a = await listen(LEAF); targets.push(a);
      const r = await perAgent(`&baseUrl=${encodeURIComponent(`https://127.0.0.1:${a.port}`)}`);
      ok(r.status === 200, `content developer, per-agent installer with baseUrl=https://127.0.0.1:${a.port}: still answers 200  [got ${r.status}]`);
      ok(a.connections === 0 && a.requests.length === 0, `…and the listener it named received nothing  [${touched(a)}]`);
      ok(/^unknown; /.test(trustOf(r)) && /did not connect to 127\.0\.0\.1:\d+/.test(trustOf(r)) && /PUBLIC_BASE_URL/.test(trustOf(r)),
        `…and X-ExSIEM-Installer-Trust says it did not connect, and what to set  [${trustOf(r).slice(0, 140)}]`);
      ok(!/internal-service|Somebody Else/.test(trustOf(r)), "…and reports nothing about the target's certificate");

      _resetServerTrustCache();
      const b = await listen(LEAF); targets.push(b);
      const f = await fleet({ baseUrl: `https://127.0.0.1:${b.port}` });
      ok(f.status === 200, `content developer, fleet installer with baseUrl=https://127.0.0.1:${b.port}: still answers 200  [got ${f.status}]`);
      ok(b.connections === 0 && b.requests.length === 0, `…and the listener it named received nothing  [${touched(b)}]`);
      ok(/^unknown; /.test(trustOf(f)), `…and the trust decision is "unknown"  [${trustOf(f).slice(0, 80)}]`);

      // The same port the per-agent call named, asked again by the fleet route:
      // a cached answer must not stand in for a probe the caller may not make.
      await resolveServerTrust(`https://127.0.0.1:${b.port}`); // the UNGUARDED resolver caches a decision for it
      const seen = b.connections;
      const f2 = await fleet({ baseUrl: `https://127.0.0.1:${b.port}` });
      ok(/^unknown; /.test(trustOf(f2)) && /did not connect/.test(trustOf(f2)) && b.connections === seen,
        `…and a decision cached for that address is not served to the request  [${trustOf(f2).slice(0, 80)}]`);

      actor = viewer;
      _resetServerTrustCache();
      if (ownLanIPv4) {
        const c = await listen(LEAF, "0.0.0.0"); targets.push(c);
        const cap = await fetch(`${base}/api/agents/installer-capabilities`, { headers: { "x-forwarded-host": `${ownLanIPv4}:${c.port}`, "x-forwarded-proto": "https" } });
        const j: any = await cap.json().catch(() => null);
        ok(cap.status === 200 && j?.serverAddress?.url === `https://${ownLanIPv4}:${c.port}`,
          `viewer, installer-capabilities with X-Forwarded-Host ${ownLanIPv4}:${c.port}: the forged host is still what the dialog shows  [${j?.serverAddress?.url}]`);
        ok(c.connections === 0 && c.requests.length === 0, `…but the listener on it received nothing  [${touched(c)}]`);
        ok(j?.serverTrust?.mode === "unknown" && j?.serverTrust?.source === "policy", `…and the dialog's trust says why (unknown, source policy)  [${j?.serverTrust?.mode}/${j?.serverTrust?.source}]`);
      } else {
        console.log("  - SKIPPED: this machine has no non-loopback IPv4 address, so a forged X-Forwarded-Host cannot be routed to a local listener");
      }
      actor = dev;
    }

    // ───────────────────────────────────────────────────────────────── 2
    console.log("\n2. the probe still reads the certificate of THIS server — the flow it exists for");
    {
      _resetServerTrustCache();
      const s = await listen(SELF); targets.push(s);
      process.env.PUBLIC_BASE_URL = `https://127.0.0.1:${s.port}`;
      const r = await perAgent("");
      ok(r.headers.get("x-exsiem-installer-base-url-source") === "PUBLIC_BASE_URL" && /^anchor; /.test(trustOf(r)),
        `PUBLIC_BASE_URL is probed: the installer carries its self-signed certificate  [${r.headers.get("x-exsiem-installer-base-url-source")}; ${trustOf(r).slice(0, 80)}]`);
      ok(s.connections > 0, `…the listener at PUBLIC_BASE_URL received the handshake  [${touched(s)}]`);
      delete process.env.PUBLIC_BASE_URL;

      _resetServerTrustCache();
      const own = await listen(SELF); targets.push(own);
      process.env.PORT = String(own.port);
      const o = await perAgent(`&baseUrl=${encodeURIComponent(`https://localhost:${own.port}`)}`);
      ok(/^anchor; /.test(trustOf(o)) && own.connections > 0,
        `this host's own name on the port it serves (PORT) is probed: an agent on this host gets the certificate  [${trustOf(o).slice(0, 60)}; ${touched(own)}]`);
      const fl = await fleet({ baseUrl: `https://127.0.0.1:${own.port}` });
      ok(/^anchor; /.test(trustOf(fl)), `…and the fleet route resolves the same for this host's own address  [${trustOf(fl).slice(0, 60)}]`);
      delete process.env.PORT;
    }

    // ───────────────────────────────────────────────────────────────── 3
    console.log("\n3. the rule, one address class at a time");
    {
      const HERE = ["192.0.2.10", "127.0.0.1", "::1"];
      const scope = (url: string, env: Record<string, string> = {}, names: Record<string, string[]> = {}) =>
        thisServerProbeScope(new URL(url), { env, ownAddresses: () => HERE, lookup: async (h) => names[h] ?? [] });
      const refused = async (url: string, why: RegExp, env?: Record<string, string>, names?: Record<string, string[]>) => {
        const s = await scope(url, env, names);
        ok(s.probe === false && why.test((s as any).reason), `${url} is refused  [${s.probe ? "probe" : (s as any).reason}]`);
      };
      await refused("https://127.0.0.1:5432", /port 5432 is not one this server serves/);
      await refused("https://127.0.0.1:22", /port 22 /);
      await refused("https://169.254.169.254", /169\.254\.169\.254 is not an address this server holds/);
      await refused("https://10.0.0.9", /10\.0\.0\.9 is not an address this server holds/);
      await refused("https://192.0.2.11:5000", /192\.0\.2\.11 is not an address/);
      await refused("https://metadata.example", /resolves to 169\.254\.169\.254/, {}, { "metadata.example": ["169.254.169.254"] });
      await refused("https://split.example", /resolves to 10\.0\.0\.9/, {}, { "split.example": ["192.0.2.10", "10.0.0.9"] });
      await refused("https://nowhere.example", /does not resolve on this server/);
      await refused("https://192.0.2.10:8443", /port 8443/);

      const allowed = async (url: string, connect: string | undefined, env?: Record<string, string>, names?: Record<string, string[]>) => {
        const s = await scope(url, env, names);
        const given = Object.entries(env ?? {}).map(([k, v]) => `${k}=${v}`).join(" ");
        ok(s.probe === true && (s as any).connectHost === connect, `${url} is probed${connect ? ` at ${connect}` : " by name"}${given ? ` (${given})` : ""}  [${s.probe ? (s as any).connectHost ?? "by name" : (s as any).reason}]`);
      };
      await allowed("https://192.0.2.10", "192.0.2.10");
      await allowed("https://127.0.0.1", "127.0.0.1");
      await allowed("https://192.0.2.10:5000", "192.0.2.10");
      await allowed("https://192.0.2.10:9000", "192.0.2.10", { PORT: "9000" });
      await allowed("https://192.0.2.10:8443", "192.0.2.10", { PUBLIC_BASE_URL: "https://siem.example.com:8443" });
      await allowed("https://siem.lan", "192.0.2.10", {}, { "siem.lan": ["192.0.2.10"] });
      await allowed("https://myhost", "127.0.1.1", {}, { myhost: ["127.0.1.1"] });
      await allowed("https://dual.lan", "192.0.2.10", {}, { "dual.lan": ["::1", "192.0.2.10"] });
      await allowed("https://203.0.113.5:9443", undefined, { PUBLIC_BASE_URL: "https://203.0.113.5:9443/" });
      await refused("https://203.0.113.5:443", /203\.0\.113\.5 is not an address/, { PUBLIC_BASE_URL: "https://203.0.113.5:9443" });

      // A name is resolved ONCE, and the handshake goes to the address that was
      // checked: a resolver that answers differently the second time (DNS
      // rebinding) never gets a second question. siem.gate.test exists nowhere
      // but this injected resolver, so the handshake below can only have been
      // made to the checked address — and it verified for the NAME (SNI).
      _resetServerTrustCache();
      const t = await listen(SELF); targets.push(t);
      let lookups = 0;
      const pinned = await resolveRequestedServerTrust(`https://siem.gate.test:${t.port}`, {
        env: { PORT: String(t.port) }, ownAddresses: () => HERE,
        lookup: async () => (++lookups === 1 ? ["127.0.0.1"] : ["10.0.0.9"]),
      });
      ok(pinned.mode === "anchor" && t.connections > 0 && lookups === 1,
        `a name is resolved once and the probe dials the address that was checked, verifying the name  [${pinned.mode}; ${lookups} lookup(s); ${touched(t)}]`);

      const before = t.connections;
      const no = await resolveRequestedServerTrust(`https://127.0.0.1:${t.port}`, { env: {} });
      ok(no.mode === "unknown" && no.source === "policy" && t.connections === before,
        `the guarded resolver refuses an unserved port with no connection  [${no.mode}/${no.source}; ${t.connections - before} new]`);
      const plain = await resolveRequestedServerTrust("http://10.0.0.9:8080", { env: {} });
      ok(plain.mode === "plain", "plain http has nothing to probe and is still reported as plain");
    }

    // ───────────────────────────────────────────────────────────────── 4
    console.log("\n4. wiring");
    {
      const anchor = read("server/lib/serverTrustAnchor.ts");
      const helper = anchor.slice(anchor.indexOf("export async function installerTrustFor("));
      ok(/await resolveRequestedServerTrust\(baseUrl\)/.test(helper) && !/resolveServerTrust\(/.test(helper),
        "installerTrustFor (both download routes) resolves through the guarded resolver");
      const caps = read("server/routes/agentInstallerCapabilities.ts");
      ok(/resolveRequestedServerTrust\(serverAddress\.url\)/.test(caps) && !/\bresolveServerTrust\(/.test(caps),
        "the capabilities route resolves through the guarded resolver");
      const bootstrap = anchor.slice(anchor.indexOf("export async function bootstrapInstallerTrust("), anchor.indexOf("export async function installerTrustFor("));
      ok(/source === "PUBLIC_BASE_URL" \? resolveServerTrust\(baseUrl\)/.test(bootstrap),
        "the unguarded resolver is reached only for PUBLIC_BASE_URL (the unauthenticated one-liner)");
      const unguardedCalls = (anchor.match(/\bresolveServerTrust\(/g) || []).length;
      ok(unguardedCalls === 2, `serverTrustAnchor.ts names resolveServerTrust twice — its definition and that one call  [${unguardedCalls}]`);
      const offenders: string[] = [];
      const walk = (dir: string) => {
        for (const e of readdirSync(join(ROOT, dir), { withFileTypes: true })) {
          const p = `${dir}/${e.name}`;
          if (e.isDirectory()) { if (e.name !== "node_modules") walk(p); continue; }
          if (!/\.(ts|tsx)$/.test(e.name) || p === "server/lib/serverTrustAnchor.ts") continue;
          if (/\b(resolveServerTrust|probeServerChain)\(/.test(read(p))) offenders.push(p);
        }
      };
      walk("server");
      ok(offenders.length === 0, `no other server file calls the unguarded resolver or the raw probe  [${offenders.join(", ") || "none"}]`);
      const scopeFn = anchor.slice(anchor.indexOf("export async function thisServerProbeScope("), anchor.indexOf("function notThisServer("));
      ok(/connectHost: bareAddress\(/.test(scopeFn), "the scope hands back the address it checked, for the handshake to dial");
    }
  } finally {
    for (const t of targets) await t.close().catch(() => {});
    server.close();
    for (const [k, v] of Object.entries(savedEnv)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    await pool.query(`DELETE FROM agent_enrollment_tokens WHERE tenant_id=$1`, [tenant]).catch(() => {});
    await pool.query(`DELETE FROM agents WHERE tenant_id=$1`, [tenant]).catch(() => {});
    await pool.query(`DELETE FROM users WHERE tenant_id=$1`, [tenant]).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id=$1`, [tenant]).catch(() => {});
    await pool.end();
    rmSync(pki, { recursive: true, force: true });
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });

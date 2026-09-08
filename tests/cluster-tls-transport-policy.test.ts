/**
 * Cluster transport policy: IPv6 hostnames, and mTLS vs. browser-admin auth.
 *
 * Pins EX25-005 and EX25-006 from the external 2.749.0 review.
 *
 * EX25-006 — https.request received the BRACKETED IPv6 host. WHATWG URL keeps the
 * brackets (`new URL("https://[::1]:5000").hostname === "[::1]"`), and that literal
 * string went to the DNS resolver instead of being parsed as an address. Measured
 * in this container:
 *     hostname "[::1]"   -> ENOTFOUND        (sent to DNS — the bug)
 *     hostname "::1"     -> connect attempted (parsed as an IP — correct)
 * so every TLS-enabled IPv6 manager/ingest node failed to register, heartbeat,
 * forward, poll or update. SNI is a second bug in the same line: RFC 6066 forbids a
 * literal address in server_name, and an IP belongs in the iPAddress SAN rather
 * than dNSName, so servername must be omitted for IP literals.
 *
 * EX25-005 — enforceClusterTransport ran as ROUTE MIDDLEWARE on POST
 * /api/system/update, i.e. before the handler chose which of its two auth methods
 * applied. With the installer's default EXSIEM_CLUSTER_MTLS=true a browser (which
 * has no cluster client certificate) was rejected 403 before its valid admin
 * session was ever considered, so the Update Center could not start an update.
 * The fix splits the policy: TLS for both paths, mTLS for the cluster-key
 * (node-to-node) path only. The node path must NOT get weaker.
 *
 * Run: npx tsx tests/cluster-tls-transport-policy.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";

import { readFileSync } from "fs";
import http from "http";
import net from "net";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── EX25-006: IPv6 host normalization ────────────────────────────────────────
console.log("\n── An IPv6 cluster URL must reach the socket, not the resolver ──");

// The behaviour that makes this a bug in the first place.
ok(new URL("https://[::1]:5000/x").hostname === "[::1]",
   "WHATWG URL keeps the brackets on hostname (the input the old code forwarded)");

// Ask Node directly whether a bracketed host is treated as a name or an address.
// ENOTFOUND == it went to DNS; anything else == it was parsed as an IP literal.
const probe = (h: string) => new Promise<string>((resolve) => {
  const q = http.request({ hostname: h, port: 9, path: "/", method: "GET", timeout: 2500 }, (r) => { r.resume(); resolve("CONNECTED"); });
  q.on("error", (e: any) => resolve(e.code || e.message));
  q.on("timeout", () => { q.destroy(); resolve("TIMEOUT"); });
  q.end();
});
const bracketed = await probe("[::1]");
const bare = await probe("::1");
ok(bracketed === "ENOTFOUND", `bracketed "[::1]" is sent to the DNS resolver (got ${bracketed})`);
ok(bare !== "ENOTFOUND", `bare "::1" is parsed as an address, not resolved (got ${bare})`);

// The shipped code must strip the brackets and drop SNI for IP literals.
const src = readFileSync(new URL("../server/lib/clusterTls.ts", import.meta.url), "utf8");
const reqFn = /function nodeHttpsRequest[\s\S]*?\n}/.exec(src)?.[0] ?? "";
ok(/replace\(\/\^\\\[\|\\\]\$\/g?,?\s*""\)/.test(reqFn) || /socketHost/.test(reqFn),
   "nodeHttpsRequest derives a bracket-free socket host");
ok(!/hostname:\s*u\.hostname\b/.test(reqFn),
   "the raw bracketed u.hostname is no longer passed as hostname");
ok(/net\.isIP\(/.test(reqFn) && /isIpLiteral\s*\?\s*\{\}/.test(reqFn),
   "servername (SNI) is omitted for IP literals, per RFC 6066");

// The same normalization must keep working for the ordinary cases.
const strip = (h: string) => h.replace(/^\[|\]$/g, "");
ok(strip("[fd00::1]") === "fd00::1" && net.isIP("fd00::1") === 6, "IPv6 ULA normalizes and is recognised as an IP");
ok(strip("10.0.0.5") === "10.0.0.5" && net.isIP("10.0.0.5") === 4, "IPv4 is unchanged and recognised as an IP");
ok(strip("mgr.example") === "mgr.example" && net.isIP("mgr.example") === 0, "a DNS name is unchanged and keeps SNI");

// ── EX25-005: dual-auth transport split ──────────────────────────────────────
console.log("\n── mTLS gates the NODE path; a browser admin keeps TLS + session ──");

process.env.EXSIEM_CLUSTER_TLS_REQUIRE = "true";
process.env.EXSIEM_CLUSTER_MTLS = "true";
const { enforceClusterTlsOnly, clusterMtlsSatisfied, enforceClusterTransport } =
  await import("../server/lib/clusterTls");

const mkRes = () => { const r: any = { code: 0, body: null }; r.status = (c: number) => { r.code = c; return r; }; r.json = (b: any) => { r.body = b; return r; }; return r; };
const mkReq = (o: any = {}) => ({ method: "POST", path: "/api/system/update", ip: "10.0.0.9", headers: {}, ...o });

// A browser: TLS yes, client cert no.
{
  const req = mkReq({ secure: true, socket: { authorized: false } });
  const res = mkRes(); let nexted = false;
  enforceClusterTlsOnly(req, res, () => { nexted = true; });
  ok(nexted && res.code === 0, "browser over TLS with NO client cert passes the transport floor");
  ok(clusterMtlsSatisfied(req) === false, "…and is still correctly reported as not satisfying mTLS");
  // The old middleware is what rejected it — keep proving that, so the split is meaningful.
  const res2 = mkRes(); let nexted2 = false;
  enforceClusterTransport(mkReq({ secure: true, socket: { authorized: false } }), res2, () => { nexted2 = true; });
  ok(!nexted2 && res2.code === 403, "the full enforceClusterTransport would have 403'd that same browser");
}

// A peer node: TLS + a cert chaining to the cluster CA.
{
  const req = mkReq({ secure: true, socket: { authorized: true } });
  ok(clusterMtlsSatisfied(req) === true, "a node presenting a CA-chained client cert satisfies mTLS");
}

// The node path must NOT have been weakened: cluster-key callers still need mTLS.
{
  const upd = readFileSync(new URL("../server/updateService.ts", import.meta.url), "utf8");
  // (The window admits the ingest-node-only check that now precedes the mTLS one.)
  ok(/hasValidClusterKey\)\s*\{[\s\S]{0,1200}?clusterMtlsSatisfied\(req\)/.test(upd),
     "the cluster-key branch still requires clusterMtlsSatisfied (node path keeps full mTLS)");
  ok(/enforceClusterTlsOnly/.test(upd), "the route uses the TLS-only transport floor");
}

// Plaintext is still refused for BOTH paths when TLS is required.
{
  const res = mkRes(); let nexted = false;
  enforceClusterTlsOnly(mkReq({ secure: false, socket: { authorized: true } }), res, () => { nexted = true; });
  ok(!nexted && res.code === 403, "plaintext is refused even with a valid client cert (TLS floor holds)");
}

delete process.env.EXSIEM_CLUSTER_TLS_REQUIRE;
delete process.env.EXSIEM_CLUSTER_MTLS;

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Cluster transport policy gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ IPv6 host handling or the mTLS/browser auth split is broken.");
  process.exit(1);
}
console.log("✅ IPv6 cluster URLs reach the socket, and mTLS gates nodes without locking out admins!");
process.exit(0);
